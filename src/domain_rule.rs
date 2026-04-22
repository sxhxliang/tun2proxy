#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionMode {
    Proxy,
    Direct,
}

#[derive(Clone, Debug, Default)]
pub struct DomainRuleMatcher {
    direct_rules: Vec<String>,
    proxy_rules: Vec<String>,
}

impl DomainRuleMatcher {
    pub fn new(direct_rules: &[String], proxy_rules: &[String]) -> Self {
        Self {
            direct_rules: normalize_rules(direct_rules),
            proxy_rules: normalize_rules(proxy_rules),
        }
    }

    pub fn decide(&self, domain: &str) -> ConnectionMode {
        let Some(domain) = normalize_domain(domain) else {
            return self.default_mode();
        };

        if matches_any(&self.direct_rules, &domain) {
            return ConnectionMode::Direct;
        }

        if matches_any(&self.proxy_rules, &domain) {
            return ConnectionMode::Proxy;
        }

        self.default_mode()
    }

    pub fn default_mode(&self) -> ConnectionMode {
        if self.proxy_rules.is_empty() {
            ConnectionMode::Proxy
        } else {
            ConnectionMode::Direct
        }
    }

    pub fn has_rules(&self) -> bool {
        !self.direct_rules.is_empty() || !self.proxy_rules.is_empty()
    }
}

fn normalize_rules(rules: &[String]) -> Vec<String> {
    let mut normalized = Vec::new();
    for rule in rules {
        if let Some(rule) = normalize_domain(rule) {
            if !normalized.contains(&rule) {
                normalized.push(rule);
            }
        }
    }
    normalized
}

fn matches_any(rules: &[String], domain: &str) -> bool {
    rules.iter().any(|rule| domain == rule || domain.ends_with(&format!(".{rule}")))
}

pub fn normalize_domain(domain: &str) -> Option<String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let domain = domain.trim_start_matches("*.");
    let domain = domain.trim_start_matches('.');
    if domain.is_empty() { None } else { Some(domain.to_string()) }
}

#[cfg(test)]
mod tests {
    use super::{ConnectionMode, DomainRuleMatcher};

    #[test]
    fn direct_rules_win() {
        let matcher = DomainRuleMatcher::new(&["api.example.com".into()], &["example.com".into()]);
        assert_eq!(matcher.decide("api.example.com"), ConnectionMode::Direct);
    }

    #[test]
    fn suffix_matching_covers_subdomains() {
        let matcher = DomainRuleMatcher::new(&["example.com".into()], &[]);
        assert_eq!(matcher.decide("www.example.com"), ConnectionMode::Direct);
        assert_eq!(matcher.decide("example.com."), ConnectionMode::Direct);
    }

    #[test]
    fn proxy_allow_list_defaults_to_direct() {
        let matcher = DomainRuleMatcher::new(&[], &["proxy-only.example".into()]);
        assert_eq!(matcher.decide("proxy-only.example"), ConnectionMode::Proxy);
        assert_eq!(matcher.decide("other.example"), ConnectionMode::Direct);
    }
}
