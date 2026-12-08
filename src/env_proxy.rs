//! `http_proxy` / `https_proxy` / `all_proxy` / `no_proxy` support.
//!
//! When set, these variables take precedence over the PAC script, the same way
//! they do for curl and most command line tools.

use crate::proxy_types::ProxyType;
use crate::upstream::{Credentials, Route};
use std::net::IpAddr;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct EnvProxies {
    pub http: Option<Route>,
    pub https: Option<Route>,
    pub all: Option<Route>,
    pub no_proxy: NoProxy,
}

impl EnvProxies {
    /// Reads the variables from the process environment (lower case wins, as for curl).
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|name| {
            std::env::var(name.to_ascii_lowercase())
                .ok()
                .or_else(|| std::env::var(name.to_ascii_uppercase()).ok())
                .filter(|v| !v.trim().is_empty())
        })
    }

    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let parse = |name: &str| lookup(name).map(|v| parse_proxy_url(&v).map_err(|e| format!("{name}: {e}"))).transpose();
        Ok(Self {
            http: parse("http_proxy")?,
            https: parse("https_proxy")?,
            all: parse("all_proxy")?,
            no_proxy: lookup("no_proxy").map(|v| NoProxy::parse(&v)).unwrap_or_default(),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.http.is_none() && self.https.is_none() && self.all.is_none()
    }

    /// Returns the route forced by the environment for this request, if any.
    pub fn route_for(&self, scheme: &str, host: &str, port: u16) -> Option<Route> {
        if self.is_empty() {
            return None;
        }
        if self.no_proxy.matches(host, port) {
            return Some(Route::direct());
        }
        let specific = match scheme {
            "https" | "wss" => self.https.as_ref(),
            "http" | "ws" => self.http.as_ref(),
            _ => None,
        };
        specific.or(self.all.as_ref()).cloned()
    }
}

/// Parses `http://user:pass@host:port`, `socks5://host:1080`, `host:port`, ...
pub fn parse_proxy_url(value: &str) -> Result<Route, String> {
    let value = value.trim();
    let (scheme, rest) = match value.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => ("http".to_string(), value),
    };
    let rest = rest.split('/').next().unwrap_or_default();
    let (userinfo, hostport) = match rest.rsplit_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, rest),
    };
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        "socks" | "socks4" | "socks4a" | "socks5" | "socks5h" => 1080,
        other => return Err(format!("unsupported proxy scheme {other:?}")),
    };
    let (host, port) = split_host_port(hostport, default_port).ok_or_else(|| format!("invalid proxy address {hostport:?}"))?;
    let proxy = match scheme.as_str() {
        "http" => ProxyType::Http { host, port },
        "https" => ProxyType::Https { host, port },
        "socks4" => ProxyType::Socks4 { host, port },
        "socks4a" => ProxyType::Socks4a { host, port },
        _ => ProxyType::Socks5 { host, port },
    };
    let credentials = userinfo.map(|u| {
        let (user, password) = u.split_once(':').unwrap_or((u, ""));
        Credentials { username: percent_decode(user), password: percent_decode(password) }
    });
    Ok(Route::with_credentials(proxy, credentials))
}

fn split_host_port(value: &str, default_port: u16) -> Option<(String, u16)> {
    if value.is_empty() {
        return None;
    }
    if let Some(rest) = value.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        return Some((format!("[{host}]"), port));
    }
    match value.rsplit_once(':') {
        Some((host, port)) => Some((host.to_string(), port.parse().ok()?)),
        None => Some((value.to_string(), default_port)),
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Some(b) = std::str::from_utf8(&bytes[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Debug, Clone, PartialEq)]
enum NoProxyEntry {
    Wildcard,
    Domain { suffix: String, port: Option<u16> },
    Network { ip: IpAddr, prefix: u8 },
}

/// A parsed `no_proxy` list.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NoProxy(Vec<NoProxyEntry>);

impl NoProxy {
    pub fn parse(value: &str) -> Self {
        let entries = value
            .split([',', ' '])
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .filter_map(|entry| {
                if entry == "*" {
                    return Some(NoProxyEntry::Wildcard);
                }
                if let Some((ip, prefix)) = entry.split_once('/') {
                    let ip: IpAddr = ip.parse().ok()?;
                    return Some(NoProxyEntry::Network { ip, prefix: prefix.parse().ok()? });
                }
                if let Ok(ip) = entry.trim_matches(['[', ']']).parse::<IpAddr>() {
                    let prefix = if ip.is_ipv4() { 32 } else { 128 };
                    return Some(NoProxyEntry::Network { ip, prefix });
                }
                let (host, port) = match entry.rsplit_once(':') {
                    Some((h, p)) => (h, Some(p.parse().ok()?)),
                    None => (entry, None),
                };
                let suffix = host.trim_start_matches('*').trim_start_matches('.').to_ascii_lowercase();
                Some(NoProxyEntry::Domain { suffix, port })
            })
            .collect();
        NoProxy(entries)
    }

    pub fn matches(&self, host: &str, port: u16) -> bool {
        let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
        let ip = host.parse::<IpAddr>().ok();
        self.0.iter().any(|entry| match entry {
            NoProxyEntry::Wildcard => true,
            NoProxyEntry::Domain { suffix, port: p } => {
                p.is_none_or(|p| p == port) && (host == *suffix || host.ends_with(&format!(".{suffix}")))
            }
            NoProxyEntry::Network { ip: net, prefix } => match (ip, net) {
                (Some(IpAddr::V4(ip)), IpAddr::V4(net)) if *prefix <= 32 => {
                    let mask = if *prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                    u32::from(ip) & mask == u32::from(*net) & mask
                }
                (Some(IpAddr::V6(ip)), IpAddr::V6(net)) if *prefix <= 128 => {
                    let mask = if *prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
                    u128::from(ip) & mask == u128::from(*net) & mask
                }
                _ => false,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_urls() {
        let r = parse_proxy_url("http://user:p%40ss@proxy.corp:3128/").unwrap();
        assert_eq!(r.hops[0].proxy, ProxyType::Http { host: "proxy.corp".into(), port: 3128 });
        assert_eq!(r.hops[0].credentials, Some(Credentials { username: "user".into(), password: "p@ss".into() }));
        assert_eq!(parse_proxy_url("proxy.corp:8080").unwrap().hops[0].proxy, ProxyType::Http { host: "proxy.corp".into(), port: 8080 });
        assert_eq!(parse_proxy_url("socks5h://s:1081").unwrap().hops[0].proxy, ProxyType::Socks5 { host: "s".into(), port: 1081 });
        assert_eq!(parse_proxy_url("https://p").unwrap().hops[0].proxy, ProxyType::Https { host: "p".into(), port: 443 });
        assert_eq!(parse_proxy_url("http://[::1]:3128").unwrap().hops[0].proxy, ProxyType::Http { host: "[::1]".into(), port: 3128 });
        assert!(parse_proxy_url("ftp://p:21").is_err());
    }

    #[test]
    fn no_proxy() {
        let n = NoProxy::parse("localhost, .corp.example,internal:8080, 10.0.0.0/8 ,::1");
        assert!(n.matches("localhost", 80));
        assert!(n.matches("corp.example", 443));
        assert!(n.matches("www.corp.example", 443));
        assert!(!n.matches("notcorp.example", 443));
        assert!(n.matches("internal", 8080));
        assert!(!n.matches("internal", 80));
        assert!(n.matches("10.2.3.4", 80));
        assert!(n.matches("[::1]", 80));
        assert!(!n.matches("11.0.0.1", 80));
        assert!(NoProxy::parse("*").matches("anything", 1));
    }

    #[test]
    fn routes() {
        let env = EnvProxies::from_lookup(|name| match name {
            "https_proxy" => Some("http://secure:3128".into()),
            "all_proxy" => Some("socks5://s:1080".into()),
            "no_proxy" => Some(".local".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(env.route_for("https", "a.example", 443).unwrap().hops[0].proxy, ProxyType::Http { host: "secure".into(), port: 3128 });
        assert_eq!(env.route_for("http", "a.example", 80).unwrap().hops[0].proxy, ProxyType::Socks5 { host: "s".into(), port: 1080 });
        assert_eq!(env.route_for("http", "printer.local", 80).unwrap(), Route::direct());
        assert_eq!(EnvProxies::default().route_for("http", "a", 80), None);
    }
}
