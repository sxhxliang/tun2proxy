use crate::{ArgDns, Args, Error, Result};
use std::{collections::HashMap, net::IpAddr, path::Path};
use tproxy_config::IpCidr;

#[repr(C)]
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum, serde::Serialize, serde::Deserialize)]
pub enum RuleAction {
    #[default]
    Direct,
    Proxy,
}

impl std::fmt::Display for RuleAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleAction::Direct => write!(f, "direct"),
            RuleAction::Proxy => write!(f, "proxy"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleMatch {
    Domain(String),
    DomainSuffix(String),
    Cidr(IpCidr),
}

#[derive(Debug, Clone)]
pub struct RouteDecision {
    pub action: RuleAction,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct RuleSet {
    default_action: RuleAction,
    exact_domains: HashMap<String, RuleAction>,
    suffix_domains: Vec<(String, RuleAction)>,
    cidrs: Vec<(IpCidr, RuleAction)>,
    has_domain_rules: bool,
    has_direct_rules: bool,
    has_proxy_rules: bool,
}

impl RuleSet {
    pub fn from_file(path: impl AsRef<Path>, default_action: RuleAction) -> Result<Self> {
        let path = path.as_ref();
        let contents = std::fs::read_to_string(path)?;
        let mut exact_domains = HashMap::new();
        let mut suffix_domains = Vec::new();
        let mut cidrs = Vec::new();
        let mut has_domain_rules = false;
        let mut has_direct_rules = false;
        let mut has_proxy_rules = false;

        for (index, raw_line) in contents.lines().enumerate() {
            let line_number = index + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(action_str) = parts.next() else {
                return Err(Error::from(format!(
                    "invalid rule at {}:{}: expected `<direct|proxy> <matcher>`",
                    path.display(),
                    line_number
                )));
            };
            let Some(matcher_str) = parts.next() else {
                return Err(Error::from(format!(
                    "invalid rule at {}:{}: expected `<direct|proxy> <matcher>`",
                    path.display(),
                    line_number
                )));
            };
            if parts.next().is_some() {
                return Err(Error::from(format!(
                    "invalid rule at {}:{}: too many fields in rule",
                    path.display(),
                    line_number
                )));
            }
            let action = parse_action(action_str)
                .map_err(|err| Error::from(format!("invalid rule at {}:{}: {err}", path.display(), line_number)))?;
            let matcher = parse_matcher(matcher_str.trim())
                .map_err(|err| Error::from(format!("invalid rule at {}:{}: {err}", path.display(), line_number)))?;

            match action {
                RuleAction::Direct => has_direct_rules = true,
                RuleAction::Proxy => has_proxy_rules = true,
            }

            match matcher {
                RuleMatch::Domain(domain) => {
                    has_domain_rules = true;
                    exact_domains.insert(domain, action);
                }
                RuleMatch::DomainSuffix(suffix) => {
                    has_domain_rules = true;
                    suffix_domains.push((suffix, action));
                }
                RuleMatch::Cidr(cidr) => cidrs.push((cidr, action)),
            }
        }

        suffix_domains.sort_by(|a, b| b.0.len().cmp(&a.0.len()));

        Ok(Self {
            default_action,
            exact_domains,
            suffix_domains,
            cidrs,
            has_domain_rules,
            has_direct_rules,
            has_proxy_rules,
        })
    }

    pub fn validate(&self, args: &Args) -> Result<()> {
        if self.has_domain_rules && args.dns != ArgDns::Virtual {
            return Err(Error::from("domain rules require `--dns virtual`"));
        }

        let needs_proxy_support = self.default_action == RuleAction::Proxy || self.has_proxy_rules;
        if needs_proxy_support && args.proxy.proxy_type == crate::ProxyType::None {
            return Err(Error::from("proxy rules require a real proxy; `--proxy none` is not valid here"));
        }

        Ok(())
    }

    pub fn decide(&self, ip: IpAddr, domain_name: Option<&str>) -> RouteDecision {
        if let Some(domain_name) = domain_name {
            let domain_name = normalize_domain(domain_name);
            if let Some(action) = self.exact_domains.get(&domain_name) {
                return RouteDecision {
                    action: *action,
                    reason: format!("domain:{domain_name}"),
                };
            }
            for (suffix, action) in &self.suffix_domains {
                if domain_name == *suffix || domain_name.ends_with(&format!(".{suffix}")) {
                    return RouteDecision {
                        action: *action,
                        reason: format!("domain-suffix:{suffix}"),
                    };
                }
            }
        }

        for (cidr, action) in &self.cidrs {
            if cidr.contains(&ip) {
                return RouteDecision {
                    action: *action,
                    reason: format!("cidr:{cidr}"),
                };
            }
        }

        RouteDecision {
            action: self.default_action,
            reason: format!("default:{}", self.default_action),
        }
    }

    pub fn has_direct_support(&self) -> bool {
        self.default_action == RuleAction::Direct || self.has_direct_rules
    }

    pub fn summary(&self) -> String {
        format!(
            "exact_domains={}, suffix_domains={}, cidrs={}, default={}",
            self.exact_domains.len(),
            self.suffix_domains.len(),
            self.cidrs.len(),
            self.default_action
        )
    }
}

fn parse_action(value: &str) -> std::result::Result<RuleAction, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "direct" => Ok(RuleAction::Direct),
        "proxy" => Ok(RuleAction::Proxy),
        other => Err(format!("unknown action `{other}`")),
    }
}

fn parse_matcher(value: &str) -> std::result::Result<RuleMatch, String> {
    let Some((kind, raw_value)) = value.split_once(':') else {
        return Err("expected matcher in the form `<kind>:<value>`".into());
    };
    let raw_value = raw_value.trim();
    if raw_value.is_empty() {
        return Err("empty matcher value".into());
    }

    match kind.trim().to_ascii_lowercase().as_str() {
        "domain" => Ok(RuleMatch::Domain(normalize_domain(raw_value))),
        "domain-suffix" => Ok(RuleMatch::DomainSuffix(normalize_domain(raw_value))),
        "cidr" => raw_value
            .parse::<IpCidr>()
            .map(RuleMatch::Cidr)
            .map_err(|err| format!("invalid cidr `{raw_value}`: {err}")),
        other => Err(format!("unknown matcher kind `{other}`")),
    }
}

pub fn normalize_domain(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_domain_wins() {
        let mut rules = RuleSet {
            default_action: RuleAction::Direct,
            exact_domains: HashMap::from([(String::from("baidu.com"), RuleAction::Proxy)]),
            suffix_domains: vec![(String::from("baidu.com"), RuleAction::Direct)],
            cidrs: vec![],
            has_domain_rules: true,
            has_direct_rules: true,
            has_proxy_rules: true,
        };
        rules.suffix_domains.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        let decision = rules.decide("1.1.1.1".parse().unwrap(), Some("baidu.com"));
        assert_eq!(decision.action, RuleAction::Proxy);
    }

    #[test]
    fn suffix_domain_matches_subdomain() {
        let rules = RuleSet {
            default_action: RuleAction::Direct,
            exact_domains: HashMap::new(),
            suffix_domains: vec![(String::from("baidu.com"), RuleAction::Proxy)],
            cidrs: vec![],
            has_domain_rules: true,
            has_direct_rules: false,
            has_proxy_rules: true,
        };
        let decision = rules.decide("1.1.1.1".parse().unwrap(), Some("www.baidu.com"));
        assert_eq!(decision.action, RuleAction::Proxy);
    }
}
