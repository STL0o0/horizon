//! Cached Windows manual proxy settings. PAC/automatic detection is deliberately not read.
use std::{
    process::Command,
    sync::Mutex,
    time::{Duration, Instant},
};
use winreg::{enums::HKEY_CURRENT_USER, RegKey};

const SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const REFRESH: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, Default)]
struct ManualProxy {
    http: Option<String>,
    https: Option<String>,
    socks: Option<String>,
    bypass: Vec<String>,
}

impl ManualProxy {
    fn parse(server: &str, overrides: &str) -> Option<Self> {
        let mut result = Self {
            bypass: overrides
                .split(';')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_ascii_lowercase)
                .collect(),
            ..Self::default()
        };
        if server.contains('=') {
            for part in server.split(';') {
                let Some((scheme, address)) = part.split_once('=') else {
                    continue;
                };
                let slot = match scheme.trim().to_ascii_lowercase().as_str() {
                    "http" => &mut result.http,
                    "https" => &mut result.https,
                    "socks" => &mut result.socks,
                    _ => continue,
                };
                *slot = address_for(address, scheme.trim().eq_ignore_ascii_case("socks"));
            }
        } else {
            let proxy = address_for(server.trim().trim_end_matches(';'), false);
            result.http = proxy.clone();
            result.https = proxy;
        }
        (result.http.is_some() || result.https.is_some() || result.socks.is_some())
            .then_some(result)
    }

    fn read(key: &RegKey) -> Option<Self> {
        if key.get_value::<u32, _>("ProxyEnable").ok()? != 1 {
            return None;
        }
        let server = key.get_value::<String, _>("ProxyServer").ok()?;
        let bypass = key
            .get_value::<String, _>("ProxyOverride")
            .unwrap_or_default();
        Self::parse(&server, &bypass)
    }

    fn scheme(&self, scheme: &str) -> Option<&str> {
        let proxy = match scheme {
            "http" => self.http.as_deref(),
            "https" => self.https.as_deref(),
            _ => return None,
        };
        proxy.or(self.socks.as_deref())
    }

    fn for_url(&self, url: &str) -> Option<String> {
        let url = reqwest::Url::parse(url).ok()?;
        let host = url
            .host_str()?
            .trim_matches(['[', ']'])
            .trim_end_matches('.');
        if self
            .bypass
            .iter()
            .any(|entry| matches_override(entry, host, &url))
        {
            return None;
        }
        self.scheme(url.scheme()).map(str::to_owned)
    }

    /// Cargo's curl backend understands exact hosts, suffixes and CIDR, not Windows' general
    /// glob language or <local> (all single-label DNS names). Never silently proxy a host that
    /// the player's Windows setting excludes. An unrepresentable bypass leaves Cargo alone.
    fn cargo_exclusions(&self) -> Option<String> {
        let mut entries = vec![
            "localhost".to_owned(),
            ".localhost".to_owned(),
            "127.0.0.0/8".to_owned(),
            "::1".to_owned(),
            "0.0.0.0".to_owned(),
        ];
        for pattern in &self.bypass {
            if pattern == "<local>" {
                return None;
            }
            let pattern = pattern
                .split_once("://")
                .map_or(pattern.as_str(), |(_, host)| host);
            let (pattern, _) = host_port(pattern);
            if pattern == "*" {
                entries.push("*".to_owned());
            } else if let Some(suffix) = pattern.strip_prefix("*.") {
                if suffix.is_empty() || suffix.contains('*') || suffix.contains('?') {
                    return None;
                }
                entries.push(format!(".{suffix}"));
            } else if let Some(cidr) = ipv4_glob(pattern) {
                entries.push(cidr);
            } else if pattern.contains(['*', '?', '<', '>', '/', '\\']) {
                return None;
            } else {
                entries.push(pattern.to_owned());
            }
        }
        if let Some(existing) = std::env::var("NO_PROXY")
            .ok()
            .filter(|v| !v.trim().is_empty())
        {
            entries.push(existing);
        }
        Some(entries.join(","))
    }
}

fn address_for(address: &str, socks: bool) -> Option<String> {
    let address = address.trim();
    if address.is_empty() {
        return None;
    }
    let spec = if address.contains("://") {
        address.to_owned()
    } else if socks {
        format!("socks5://{address}")
    } else {
        // https= is the proxy for HTTPS destinations, not TLS to the proxy itself.
        format!("http://{address}")
    };
    horizon_port_pack::net::parse(&spec).map(|_| spec)
}

fn host_port(pattern: &str) -> (&str, Option<u16>) {
    if let Some((host, port)) = pattern.rsplit_once(':').and_then(|(host, port)| {
        if !host.contains(':') || host.ends_with(']') {
            port.parse::<u16>().ok().map(|port| (host, port))
        } else {
            None
        }
    }) {
        return (host.trim_matches(['[', ']']), Some(port));
    }
    (pattern.trim_matches(['[', ']']), None)
}

fn matches_override(pattern: &str, host: &str, url: &reqwest::Url) -> bool {
    if pattern == "<local>" {
        return !host.contains(['.', ':']);
    }
    let pattern = if let Some((scheme, host)) = pattern.split_once("://") {
        if scheme != "*" && !scheme.eq_ignore_ascii_case(url.scheme()) {
            return false;
        }
        host
    } else {
        pattern
    };
    let (pattern, port) = host_port(pattern);
    if port.is_some() && port != url.port_or_known_default() {
        return false;
    }
    glob(pattern.trim_end_matches('.').as_bytes(), host.as_bytes())
}

// Windows' host wildcard is case-insensitive. Backtrack only to the most recent '*'.
fn glob(pattern: &[u8], host: &[u8]) -> bool {
    let (mut p, mut h, mut star, mut after) = (0, 0, None, 0);
    while h < host.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            after = h;
        } else if p < pattern.len()
            && (pattern[p] == b'?' || pattern[p].eq_ignore_ascii_case(&host[h]))
        {
            p += 1;
            h += 1;
        } else if let Some(at) = star {
            after += 1;
            h = after;
            p = at + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&b| b == b'*')
}

fn ipv4_glob(pattern: &str) -> Option<String> {
    let prefix = pattern.strip_suffix(".*")?;
    let parts = prefix.split('.').collect::<Vec<_>>();
    if !(1..=3).contains(&parts.len()) {
        return None;
    }
    let mut octets = [0u8; 4];
    for (slot, part) in octets.iter_mut().zip(&parts) {
        *slot = part.parse().ok()?;
    }
    let ip = std::net::Ipv4Addr::from(octets);
    Some(format!("{ip}/{}", parts.len() * 8))
}

fn env_set() -> bool {
    horizon_port_pack::net::env_for("http").is_some()
        || horizon_port_pack::net::env_for("https").is_some()
}

fn current() -> Option<ManualProxy> {
    static CACHE: Mutex<Option<(Instant, Option<ManualProxy>)>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap_or_else(|error| error.into_inner());
    if let Some((_, proxy)) = cache.as_ref().filter(|(at, _)| at.elapsed() < REFRESH) {
        return proxy.clone();
    }
    let proxy = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(SETTINGS)
        .ok()
        .and_then(|key| ManualProxy::read(&key));
    *cache = Some((Instant::now(), proxy.clone()));
    proxy
}

pub(super) fn for_url(url: &str) -> Option<String> {
    if env_set() {
        return None;
    }
    current()?.for_url(url)
}

pub(super) fn available() -> bool {
    !env_set() && current().is_some()
}

pub(super) fn inherit(command: &mut Command) {
    if env_set() || std::env::var_os("CARGO_HTTP_PROXY").is_some_and(|v| !v.is_empty()) {
        return;
    }
    let Some(proxy) = current() else {
        return;
    };
    let Some(exclusions) = proxy.cargo_exclusions() else {
        return;
    };
    for (scheme, env) in [("http", "HTTP_PROXY"), ("https", "HTTPS_PROXY")] {
        if let Some(spec) = proxy.scheme(scheme) {
            command.env(env, crate::downloads::proxy_address(spec.to_owned()));
        }
    }
    command.env("NO_PROXY", exclusions);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_proxy_routes_by_scheme_and_respects_windows_exclusions() {
        let proxy = ManualProxy::parse(
            "http=first:8080;https=second:8443;socks=third:1080",
            "*.example.com;127.*;<local>;api.test:8444;foo*bar.test",
        )
        .unwrap();
        assert_eq!(
            proxy.for_url("http://outside.test/").as_deref(),
            Some("http://first:8080")
        );
        assert_eq!(
            proxy.for_url("https://outside.test/").as_deref(),
            Some("http://second:8443")
        );
        for direct in [
            "https://A.Example.Com/",
            "http://intranet/",
            "http://127.3.4.5/",
            "https://api.test:8444/",
            "https://fooxbar.test/",
        ] {
            assert_eq!(proxy.for_url(direct), None, "{direct}");
        }
        assert!(proxy.for_url("https://api.test:8445/").is_some());
        assert!(proxy.for_url("https://notexample.com/").is_some());
        let bare = ManualProxy::parse("proxy.test:7890", "").unwrap();
        assert_eq!(bare.scheme("https"), bare.scheme("http"));
        let socks = ManualProxy::parse("socks=proxy.test:1080", "").unwrap();
        assert_eq!(socks.scheme("https"), Some("socks5://proxy.test:1080"));
        assert!(proxy.cargo_exclusions().is_none());
    }
}
