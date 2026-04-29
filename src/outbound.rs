use crate::{Error, Result, dns, rules::normalize_domain};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{Name, RecordType},
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
    sync::{
        OnceLock,
        atomic::{AtomicU16, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::Mutex,
    time::timeout,
};
use udp_stream::UdpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectMode {
    System,
    Direct,
}

#[cfg(target_os = "windows")]
#[derive(Debug, Clone)]
pub struct WindowsDirectContext {
    pub interface_index: u32,
    pub local_ipv4: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub dns_servers: Vec<IpAddr>,
}

#[cfg(not(target_os = "windows"))]
#[derive(Debug, Clone)]
pub struct WindowsDirectContext;

#[cfg(target_os = "windows")]
static WINDOWS_DIRECT_CONTEXT: OnceLock<std::sync::Mutex<Option<WindowsDirectContext>>> = OnceLock::new();

#[cfg(target_os = "windows")]
fn context_slot() -> &'static std::sync::Mutex<Option<WindowsDirectContext>> {
    WINDOWS_DIRECT_CONTEXT.get_or_init(|| std::sync::Mutex::new(None))
}

#[cfg(target_os = "windows")]
pub fn store_windows_direct_context(context: Option<WindowsDirectContext>) {
    if let Ok(mut slot) = context_slot().lock() {
        *slot = context;
    }
}

#[cfg(target_os = "windows")]
pub fn load_windows_direct_context() -> Option<WindowsDirectContext> {
    context_slot().lock().ok().and_then(|slot| slot.clone())
}

#[cfg(not(target_os = "windows"))]
pub fn store_windows_direct_context(_context: Option<WindowsDirectContext>) {}

#[cfg(not(target_os = "windows"))]
pub fn load_windows_direct_context() -> Option<WindowsDirectContext> {
    None
}

#[derive(Debug, Clone)]
pub struct DirectSocketFactory {
    #[cfg(target_os = "windows")]
    windows: WindowsDirectContext,
}

impl DirectSocketFactory {
    #[cfg(target_os = "windows")]
    pub fn new(windows: WindowsDirectContext) -> Self {
        Self { windows }
    }

    #[cfg(not(target_os = "windows"))]
    pub fn new(_windows: WindowsDirectContext) -> Self {
        Self {}
    }

    pub async fn connect_tcp(&self, peer: SocketAddr) -> io::Result<TcpStream> {
        #[cfg(target_os = "windows")]
        {
            if !peer.is_ipv4() {
                return Err(io::Error::other("direct IPv6 is not supported on Windows yet"));
            }
            let socket = TcpSocket::new_v4()?;
            set_windows_unicast_interface(&socket, self.windows.interface_index)?;
            socket.bind(SocketAddr::new(self.windows.local_ipv4.into(), 0))?;
            return socket.connect(peer).await;
        }

        #[cfg(not(target_os = "windows"))]
        {
            TcpStream::connect(peer).await
        }
    }

    pub async fn connect_udp(&self, peer: SocketAddr) -> io::Result<UdpStream> {
        #[cfg(target_os = "windows")]
        {
            if !peer.is_ipv4() {
                return Err(io::Error::other("direct IPv6 is not supported on Windows yet"));
            }

            let std_socket = std::net::UdpSocket::bind(SocketAddr::new(self.windows.local_ipv4.into(), 0))?;
            std_socket.set_nonblocking(true)?;
            set_windows_unicast_interface(&std_socket, self.windows.interface_index)?;
            std_socket.connect(peer)?;
            let socket = UdpSocket::from_std(std_socket)?;
            return UdpStream::from_tokio(socket, peer).await;
        }

        #[cfg(not(target_os = "windows"))]
        {
            UdpStream::connect(peer).await
        }
    }
}

#[derive(Debug)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

#[derive(Debug)]
pub struct DirectDnsResolver {
    factory: DirectSocketFactory,
    servers: Vec<SocketAddr>,
    cache: Mutex<HashMap<String, CacheEntry>>,
    rr_cursor: Mutex<HashMap<String, usize>>,
    next_id: AtomicU16,
}

impl DirectDnsResolver {
    pub fn new(factory: DirectSocketFactory, servers: Vec<IpAddr>) -> Result<Self> {
        let servers: Vec<_> = servers
            .into_iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(SocketAddr::new(IpAddr::V4(v4), 53)),
                IpAddr::V6(_) => None,
            })
            .collect();

        if servers.is_empty() {
            return Err(Error::from("no usable IPv4 upstream DNS servers available for direct resolution"));
        }

        Ok(Self {
            factory,
            servers,
            cache: Mutex::new(HashMap::new()),
            rr_cursor: Mutex::new(HashMap::new()),
            next_id: AtomicU16::new(1),
        })
    }

    pub async fn resolve_ipv4_candidates(&self, domain_name: &str) -> Result<Vec<IpAddr>> {
        let domain_name = normalize_domain(domain_name);
        if let Some(ips) = self.lookup_cache(&domain_name).await {
            return Ok(self.rotate_candidates(&domain_name, &ips).await);
        }

        let query = build_dns_query(self.next_id.fetch_add(1, Ordering::Relaxed), &domain_name)?;
        let mut last_error = None;
        for server in &self.servers {
            match self.resolve_server(&query, *server).await {
                Ok(ips) => {
                    let ips: Vec<IpAddr> = ips.into_iter().filter(|ip| ip.is_ipv4()).collect();
                    if ips.is_empty() {
                        last_error = Some(Error::from("no IPv4 address in DNS response"));
                        continue;
                    }
                    self.store_cache(domain_name.clone(), ips.clone()).await;
                    let ordered = self.rotate_candidates(&domain_name, &ips).await;
                    log::debug!("Direct DNS query: {} -> {:?} via {}", domain_name, ordered, server);
                    return Ok(ordered);
                }
                Err(err) => last_error = Some(err),
            }
        }

        Err(last_error.unwrap_or_else(|| Error::from("direct DNS resolution failed")))
    }

    async fn lookup_cache(&self, domain_name: &str) -> Option<Vec<IpAddr>> {
        let mut cache = self.cache.lock().await;
        match cache.get(domain_name) {
            Some(entry) if entry.expires_at > Instant::now() => Some(entry.ips.clone()),
            Some(_) => {
                cache.remove(domain_name);
                None
            }
            None => None,
        }
    }

    async fn store_cache(&self, domain_name: String, ips: Vec<IpAddr>) {
        let mut cache = self.cache.lock().await;
        cache.insert(
            domain_name,
            CacheEntry {
                ips,
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
    }

    async fn resolve_server(&self, query: &[u8], server: SocketAddr) -> Result<Vec<IpAddr>> {
        match self.resolve_via_udp(query, server).await {
            Ok(ips) => Ok(ips),
            Err(_) => self.resolve_via_tcp(query, server).await,
        }
    }

    async fn resolve_via_udp(&self, query: &[u8], server: SocketAddr) -> Result<Vec<IpAddr>> {
        let mut stream = self.factory.connect_udp(server).await?;
        stream.write_all(query).await?;
        let mut buf = [0_u8; 4096];
        let len = timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .map_err(|_| Error::from("direct DNS UDP query timed out"))??;
        parse_dns_response(&buf[..len])
    }

    async fn resolve_via_tcp(&self, query: &[u8], server: SocketAddr) -> Result<Vec<IpAddr>> {
        let mut stream = self.factory.connect_tcp(server).await?;
        let len = u16::try_from(query.len())?;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(query).await?;

        let mut prefix = [0_u8; 2];
        timeout(Duration::from_secs(3), stream.read_exact(&mut prefix))
            .await
            .map_err(|_| Error::from("direct DNS TCP query timed out"))??;
        let payload_len = u16::from_be_bytes(prefix) as usize;
        let mut payload = vec![0_u8; payload_len];
        timeout(Duration::from_secs(3), stream.read_exact(&mut payload))
            .await
            .map_err(|_| Error::from("direct DNS TCP response timed out"))??;
        parse_dns_response(&payload)
    }

    async fn rotate_candidates(&self, domain_name: &str, ips: &[IpAddr]) -> Vec<IpAddr> {
        if ips.len() <= 1 {
            return ips.to_vec();
        }
        let mut cursor = self.rr_cursor.lock().await;
        let start = cursor.entry(domain_name.to_string()).or_insert(0);
        let offset = *start % ips.len();
        *start = (*start + 1) % ips.len();

        let mut ordered = Vec::with_capacity(ips.len());
        ordered.extend_from_slice(&ips[offset..]);
        ordered.extend_from_slice(&ips[..offset]);
        ordered
    }
}

fn build_dns_query(id: u16, domain_name: &str) -> Result<Vec<u8>> {
    let name = Name::from_str(domain_name)?;
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, RecordType::A));
    Ok(message.to_vec()?)
}

fn parse_dns_response(data: &[u8]) -> Result<Vec<IpAddr>> {
    let message = dns::parse_data_to_dns_message(data, false)?;
    dns::extract_ipaddrs_from_dns_message(&message).map_err(Error::from)
}

#[cfg(target_os = "windows")]
fn set_windows_unicast_interface<T: std::os::windows::io::AsRawSocket>(socket: &T, interface_index: u32) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{IP_UNICAST_IF, IPPROTO_IP, SOCKET_ERROR, setsockopt};

    let value = interface_index.to_be_bytes();
    let raw_socket = socket.as_raw_socket() as usize;
    let ret = unsafe {
        setsockopt(
            raw_socket,
            IPPROTO_IP as i32,
            IP_UNICAST_IF as i32,
            value.as_ptr(),
            value.len() as i32,
        )
    };
    if ret == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn capture_windows_direct_context() -> io::Result<WindowsDirectContext> {
    use std::net::SocketAddr;
    use windows_sys::Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS},
        NetworkManagement::{
            IpHelper::{
                GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211,
                IP_ADAPTER_ADDRESSES_LH,
            },
            Ndis::IfOperStatusUp,
        },
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6},
    };

    let mut size = 0;
    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    let family = AF_UNSPEC as u32;

    let result = unsafe { GetAdaptersAddresses(family, flags, std::ptr::null_mut(), std::ptr::null_mut(), &mut size) };
    if result != ERROR_BUFFER_OVERFLOW {
        return Err(io::Error::from_raw_os_error(result as _));
    }

    let mut addresses = vec![0_u8; (size + 16) as usize];
    let addrs = addresses.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
    let result = unsafe { GetAdaptersAddresses(family, flags, std::ptr::null_mut(), addrs, &mut size) };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as _));
    }

    let mut current = addresses.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !current.is_null() {
        let adapter = unsafe { &*current };
        let has_supported_type = [IF_TYPE_IEEE80211, IF_TYPE_ETHERNET_CSMACD].contains(&adapter.IfType);
        if adapter.OperStatus == IfOperStatusUp && has_supported_type {
            let local_ipv4 = extract_first_unicast_ipv4(adapter);
            let gateway = extract_first_gateway_ipv4(adapter);
            if let (Some(local_ipv4), Some(gateway)) = (local_ipv4, gateway) {
                let dns_servers = extract_dns_servers(adapter);
                return Ok(WindowsDirectContext {
                    interface_index: unsafe { adapter.Anonymous1.Anonymous.IfIndex },
                    local_ipv4,
                    gateway,
                    dns_servers,
                });
            }
        }
        current = unsafe { (*current).Next };
    }

    return Err(io::Error::other(
        "failed to find a usable active IPv4 adapter for direct connections",
    ));

    fn extract_first_unicast_ipv4(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Option<Ipv4Addr> {
        let mut current = adapter.FirstUnicastAddress;
        while !current.is_null() {
            let addr = unsafe { &*current };
            let sockaddr = addr.Address.lpSockaddr as *const SOCKADDR;
            let socket_addr = unsafe { sockaddr_to_socket_addr(sockaddr) }.ok()?;
            if let IpAddr::V4(ip) = socket_addr.ip() {
                return Some(ip);
            }
            current = addr.Next;
        }
        None
    }

    fn extract_first_gateway_ipv4(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Option<Ipv4Addr> {
        let mut current = adapter.FirstGatewayAddress;
        while !current.is_null() {
            let gateway = unsafe { &*current };
            let sockaddr = gateway.Address.lpSockaddr as *const SOCKADDR;
            let socket_addr = unsafe { sockaddr_to_socket_addr(sockaddr) }.ok()?;
            if let IpAddr::V4(ip) = socket_addr.ip() {
                return Some(ip);
            }
            current = gateway.Next;
        }
        None
    }

    fn extract_dns_servers(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Vec<IpAddr> {
        let mut servers = Vec::new();
        let mut current = adapter.FirstDnsServerAddress;
        while !current.is_null() {
            let server = unsafe { &*current };
            let sockaddr = server.Address.lpSockaddr as *const SOCKADDR;
            if let Ok(socket_addr) = unsafe { sockaddr_to_socket_addr(sockaddr) } {
                servers.push(socket_addr.ip());
            }
            current = server.Next;
        }
        servers
    }

    unsafe fn sockaddr_to_socket_addr(sock_addr: *const SOCKADDR) -> io::Result<SocketAddr> {
        let address = match unsafe { (*sock_addr).sa_family } {
            AF_INET => unsafe { sockaddr_in_to_socket_addr(&*(sock_addr as *const SOCKADDR_IN)) },
            AF_INET6 => unsafe { sockaddr_in6_to_socket_addr(&*(sock_addr as *const SOCKADDR_IN6)) },
            _ => return Err(io::Error::other("unsupported address family")),
        };
        Ok(address)
    }

    unsafe fn sockaddr_in_to_socket_addr(sockaddr_in: &SOCKADDR_IN) -> SocketAddr {
        let ip_bytes = unsafe { sockaddr_in.sin_addr.S_un.S_addr.to_ne_bytes() };
        let ip = IpAddr::from(ip_bytes);
        let port = u16::from_be(sockaddr_in.sin_port);
        SocketAddr::new(ip, port)
    }

    unsafe fn sockaddr_in6_to_socket_addr(sockaddr_in6: &SOCKADDR_IN6) -> SocketAddr {
        let ip = IpAddr::from(unsafe { sockaddr_in6.sin6_addr.u.Byte });
        let port = u16::from_be(sockaddr_in6.sin6_port);
        SocketAddr::new(ip, port)
    }
}

#[cfg(not(target_os = "windows"))]
pub fn capture_windows_direct_context() -> io::Result<WindowsDirectContext> {
    Err(io::Error::other("windows direct context is only available on Windows"))
}
