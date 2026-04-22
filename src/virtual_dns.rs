use crate::{
    bypass_route::DynamicBypassController,
    dns,
    domain_rule::{ConnectionMode, DomainRuleMatcher, normalize_domain},
    error::Result,
};
use hashlink::{LruCache, linked_hash_map::RawEntryMut};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{Name, RecordType},
};
use std::{
    collections::{HashMap, hash_map::Entry},
    convert::TryInto,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tproxy_config::IpCidr;

const PROXY_MAPPING_TIMEOUT: u64 = 60;
const DIRECT_MAPPING_TIMEOUT: u64 = 300;
const DNS_QUERY_TIMEOUT: u64 = 5;

struct FakeNameCacheEntry {
    name: String,
    expiry: Instant,
}

#[derive(Clone)]
pub struct ResolvedTarget {
    pub mode: ConnectionMode,
    pub domain_name: Option<String>,
}

struct RealIpCacheEntry {
    target: ResolvedTarget,
    expiry: Instant,
}

pub struct DnsQueryResult {
    pub response: Vec<u8>,
    pub domain: String,
    pub mode: ConnectionMode,
    pub resolved_ips: Vec<IpAddr>,
}

/// A DNS decision engine that returns fake IPs for proxied domains and real
/// answers for direct domains.
pub struct VirtualDns {
    trailing_dot: bool,
    fake_lru_cache: LruCache<IpAddr, FakeNameCacheEntry>,
    fake_name_to_ip: HashMap<String, IpAddr>,
    real_ip_cache: HashMap<IpAddr, RealIpCacheEntry>,
    network_addr: IpAddr,
    broadcast_addr: IpAddr,
    next_addr: IpAddr,
    upstream_dns: IpAddr,
    ipv6_enabled: bool,
    rules: DomainRuleMatcher,
    bypass_controller: DynamicBypassController,
}

impl VirtualDns {
    pub fn new(
        ip_pool: IpCidr,
        upstream_dns: IpAddr,
        ipv6_enabled: bool,
        rules: DomainRuleMatcher,
        bypass_controller: DynamicBypassController,
    ) -> Self {
        Self {
            trailing_dot: false,
            next_addr: ip_pool.first_address(),
            fake_name_to_ip: HashMap::default(),
            fake_lru_cache: LruCache::new_unbounded(),
            real_ip_cache: HashMap::default(),
            network_addr: ip_pool.first_address(),
            broadcast_addr: ip_pool.last_address(),
            upstream_dns,
            ipv6_enabled,
            rules,
            bypass_controller,
        }
    }

    pub async fn generate_query(&mut self, data: &[u8]) -> Result<DnsQueryResult> {
        let message = dns::parse_data_to_dns_message(data, false)?;
        let qname = dns::extract_domain_from_dns_message(&message)?;
        let decision = self.rules.decide(&qname);

        match decision {
            ConnectionMode::Proxy => self.generate_proxy_query(message, qname),
            ConnectionMode::Direct => self.generate_direct_query(data, qname).await,
        }
    }

    pub fn touch_ip(&mut self, addr: &IpAddr) {
        self.cleanup_expired();

        let now = Instant::now();
        if let Some(entry) = self.fake_lru_cache.get_mut(addr) {
            entry.expiry = now + Duration::from_secs(PROXY_MAPPING_TIMEOUT);
        }
        if let Some(entry) = self.real_ip_cache.get_mut(addr) {
            entry.expiry = now + Duration::from_secs(DIRECT_MAPPING_TIMEOUT);
        }
    }

    pub fn resolve_ip(&mut self, addr: &IpAddr) -> Option<ResolvedTarget> {
        self.cleanup_expired();

        if let Some(entry) = self.fake_lru_cache.get(addr) {
            return Some(ResolvedTarget {
                mode: ConnectionMode::Proxy,
                domain_name: Some(entry.name.clone()),
            });
        }

        self.real_ip_cache.get(addr).map(|entry| entry.target.clone())
    }

    fn generate_proxy_query(&mut self, message: hickory_proto::op::Message, qname: String) -> Result<DnsQueryResult> {
        let ip = self.find_or_allocate_ip(qname.clone())?;
        let response = dns::build_dns_response(message, &qname, ip, 5)?.to_vec()?;
        Ok(DnsQueryResult {
            response,
            domain: qname,
            mode: ConnectionMode::Proxy,
            resolved_ips: vec![ip],
        })
    }

    async fn generate_direct_query(&mut self, request: &[u8], qname: String) -> Result<DnsQueryResult> {
        let request_message = dns::parse_data_to_dns_message(request, false)?;
        let response = query_upstream_dns(self.upstream_dns, request).await?;
        let mut message = dns::parse_data_to_dns_message(&response, false)?;
        let mut resolved_records = dns::extract_ipaddrs_with_ttl_from_dns_message(&message).unwrap_or_default();

        for query_type in supplemental_query_types(&request_message, self.ipv6_enabled) {
            let supplemental_response = query_upstream_dns(
                self.upstream_dns,
                &build_dns_query(&qname, query_type, request_message.id())?.to_vec()?,
            )
            .await?;
            let supplemental_message = dns::parse_data_to_dns_message(&supplemental_response, false)?;
            resolved_records.extend(dns::extract_ipaddrs_with_ttl_from_dns_message(&supplemental_message).unwrap_or_default());
        }
        let resolved_records = normalize_resolved_records(resolved_records);

        if !self.ipv6_enabled {
            dns::remove_ipv6_entries(&mut message);
        }

        let resolved_ips: Vec<IpAddr> = resolved_records.iter().map(|(ip, _)| *ip).collect();
        self.cache_real_ips(&qname, &resolved_records);
        self.bypass_controller.add_ips(&resolved_ips).await;

        Ok(DnsQueryResult {
            response: message.to_vec()?,
            domain: qname,
            mode: ConnectionMode::Direct,
            resolved_ips,
        })
    }

    fn cache_real_ips(&mut self, qname: &str, resolved_records: &[(IpAddr, u32)]) {
        self.cleanup_expired();

        let domain_name = normalize_name(qname, self.trailing_dot);
        for (ip, ttl) in resolved_records {
            let expiry = Instant::now() + Duration::from_secs((*ttl).max(1).into());
            self.real_ip_cache.insert(
                *ip,
                RealIpCacheEntry {
                    target: ResolvedTarget {
                        mode: ConnectionMode::Direct,
                        domain_name: Some(domain_name.clone()),
                    },
                    expiry,
                },
            );
        }
    }

    fn cleanup_expired(&mut self) {
        let now = Instant::now();

        loop {
            let (ip, entry) = match self.fake_lru_cache.iter().next() {
                None => break,
                Some((ip, entry)) => (*ip, entry),
            };

            if now <= entry.expiry {
                break;
            }

            let name = entry.name.clone();
            self.fake_lru_cache.remove(&ip);
            self.fake_name_to_ip.remove(&name);
        }

        self.real_ip_cache.retain(|_, entry| now <= entry.expiry);
    }

    fn increment_ip(addr: IpAddr) -> Result<IpAddr> {
        let mut ip_bytes = match addr {
            IpAddr::V4(ip) => Vec::<u8>::from(ip.octets()),
            IpAddr::V6(ip) => Vec::<u8>::from(ip.octets()),
        };

        for j in 0..ip_bytes.len() {
            let i = ip_bytes.len() - 1 - j;
            if ip_bytes[i] != 255 {
                ip_bytes[i] += 1;
                break;
            } else {
                ip_bytes[i] = 0;
            }
        }

        let addr = if addr.is_ipv4() {
            let bytes: [u8; 4] = ip_bytes.as_slice().try_into()?;
            IpAddr::V4(Ipv4Addr::from(bytes))
        } else {
            let bytes: [u8; 16] = ip_bytes.as_slice().try_into()?;
            IpAddr::V6(Ipv6Addr::from(bytes))
        };
        Ok(addr)
    }

    fn find_or_allocate_ip(&mut self, name: String) -> Result<IpAddr> {
        self.cleanup_expired();

        let insert_name = normalize_name(&name, self.trailing_dot);

        if let Some(ip) = self.fake_name_to_ip.get(&insert_name) {
            let ip = *ip;
            self.touch_ip(&ip);
            return Ok(ip);
        }

        let started_at = self.next_addr;

        loop {
            if let RawEntryMut::Vacant(vacant) = self.fake_lru_cache.raw_entry_mut().from_key(&self.next_addr) {
                let expiry = Instant::now() + Duration::from_secs(PROXY_MAPPING_TIMEOUT);
                let key = insert_name.clone();
                vacant.insert(self.next_addr, FakeNameCacheEntry { name: insert_name, expiry });
                self.fake_name_to_ip.insert(key, self.next_addr);
                return Ok(self.next_addr);
            }

            self.next_addr = Self::increment_ip(self.next_addr)?;
            if self.next_addr == self.broadcast_addr {
                self.next_addr = self.network_addr;
            }
            if self.next_addr == started_at {
                return Err("Virtual IP space for DNS exhausted".into());
            }
        }
    }
}

fn normalize_name(name: &str, trailing_dot: bool) -> String {
    let trimmed = if name.ends_with('.') && !trailing_dot {
        name.trim_end_matches('.')
    } else {
        name
    };

    normalize_domain(trimmed).unwrap_or_else(|| trimmed.to_string())
}

fn supplemental_query_types(request: &Message, ipv6_enabled: bool) -> Vec<RecordType> {
    let requested = request.queries().first().map(|query| query.query_type()).unwrap_or(RecordType::A);

    let mut types = Vec::new();
    if requested != RecordType::A {
        types.push(RecordType::A);
    }
    if ipv6_enabled && requested != RecordType::AAAA {
        types.push(RecordType::AAAA);
    }
    types
}

fn build_dns_query(domain: &str, query_type: RecordType, id: u16) -> Result<Message> {
    let name = Name::from_str(domain)?;
    let query = Query::query(name, query_type);

    let mut message = Message::new();
    message
        .set_id(id)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(query);
    Ok(message)
}

fn normalize_resolved_records(records: Vec<(IpAddr, u32)>) -> Vec<(IpAddr, u32)> {
    let mut deduped = HashMap::new();
    for (ip, ttl) in records {
        match deduped.entry(ip) {
            Entry::Occupied(mut entry) => {
                if ttl > *entry.get() {
                    entry.insert(ttl);
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(ttl);
            }
        }
    }
    deduped.into_iter().collect()
}

async fn query_upstream_dns(upstream_dns: IpAddr, request: &[u8]) -> Result<Vec<u8>> {
    let bind_addr = match upstream_dns {
        IpAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        IpAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let server_addr = SocketAddr::new(upstream_dns, 53);

    let socket = UdpSocket::bind(bind_addr).await?;
    socket.connect(server_addr).await?;
    socket.send(request).await?;

    let mut buf = [0_u8; 4096];
    let len = timeout(Duration::from_secs(DNS_QUERY_TIMEOUT), socket.recv(&mut buf))
        .await
        .map_err(|err| format!("upstream DNS query timed out: {err}"))??;
    Ok(buf[..len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::{ResolvedTarget, VirtualDns, normalize_resolved_records, supplemental_query_types};
    use crate::{
        bypass_route::DynamicBypassController,
        domain_rule::{ConnectionMode, DomainRuleMatcher},
    };
    use hickory_proto::{
        op::{Message, Query},
        rr::{DNSClass, Name, RecordType},
    };
    use std::net::{IpAddr, Ipv4Addr};
    use tproxy_config::IpCidr;

    #[test]
    fn default_mode_tracks_rule_shape() {
        let dns = VirtualDns::new(
            IpCidr::new_host(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            false,
            DomainRuleMatcher::new(&[], &["proxy.example".into()]),
            DynamicBypassController::disabled(),
        );
        assert_eq!(dns.rules.default_mode(), ConnectionMode::Direct);
    }

    #[test]
    fn direct_cache_is_returned() {
        let mut dns = VirtualDns::new(
            "198.18.0.0/15".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            false,
            DomainRuleMatcher::new(&["direct.example".into()], &[]),
            DynamicBypassController::disabled(),
        );
        dns.cache_real_ips("direct.example.", &[(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 60)]);
        let resolved = dns.resolve_ip(&IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(matches!(
            resolved,
            Some(ResolvedTarget {
                mode: ConnectionMode::Direct,
                ..
            })
        ));
    }

    #[test]
    fn supplement_queries_missing_family() {
        let mut request = Message::new();
        let mut query = Query::query(Name::from_ascii("direct.example.").unwrap(), RecordType::A);
        query.set_query_class(DNSClass::IN);
        request.add_query(query);

        let types = supplemental_query_types(&request, true);
        assert_eq!(types, vec![RecordType::AAAA]);
    }

    #[test]
    fn normalize_resolved_records_keeps_max_ttl_per_ip() {
        let records = normalize_resolved_records(vec![
            (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 30),
            (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 60),
            (IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)), 15),
        ]);

        let ttl_map: std::collections::HashMap<_, _> = records.into_iter().collect();
        assert_eq!(ttl_map.get(&IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), Some(&60));
        assert_eq!(ttl_map.get(&IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))), Some(&15));
    }

    #[test]
    fn direct_cache_stores_multiple_real_ips() {
        let mut dns = VirtualDns::new(
            "198.18.0.0/15".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            false,
            DomainRuleMatcher::new(&["direct.example".into()], &[]),
            DynamicBypassController::disabled(),
        );
        dns.cache_real_ips(
            "direct.example.",
            &[
                (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 60),
                (IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)), 120),
            ],
        );

        assert!(matches!(
            dns.resolve_ip(&IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Some(ResolvedTarget {
                mode: ConnectionMode::Direct,
                ..
            })
        ));
        assert!(matches!(
            dns.resolve_ip(&IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))),
            Some(ResolvedTarget {
                mode: ConnectionMode::Direct,
                ..
            })
        ));
    }
}
