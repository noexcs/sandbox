//! Outbound allowlist, SSRF protection, and DNS-rebinding defence (§19.2 module 3).
//!
//! Two checks always happen in order:
//! 1. `allows(host:port)` matches the policy allowlist exactly (default deny)
//!    and rejects literal forbidden IPs.
//! 2. `resolve_and_check` resolves the hostname, validates **every** returned
//!    address, and returns the validated `SocketAddr`s. The proxy connects to
//!    one of those IPs directly and never resolves the name a second time, so a
//!    TTL=0 rebinding record cannot swap the target after validation.

use crate::policy::NetworkSpec;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostPort {
    pub host: String,
    pub port: u16,
}

impl HostPort {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        let host = host.into().to_ascii_lowercase();
        Self { host, port }
    }

    /// `host:port`, with IPv6 literals bracketed.
    pub fn authority(&self) -> String {
        if self.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Value for the HTTP `Host` header; the default port is omitted.
    pub fn host_header_value(&self, default_port: u16) -> String {
        if self.port == default_port {
            if self.host.parse::<Ipv6Addr>().is_ok() {
                format!("[{}]", self.host)
            } else {
                self.host.clone()
            }
        } else {
            self.authority()
        }
    }
}

impl std::fmt::Display for HostPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.authority())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EgressError {
    #[error("target {0} is not in the egress allowlist")]
    Blocked(HostPort),
    #[error("target {host} resolved to forbidden ip {ip} ({reason})")]
    ForbiddenIp {
        host: String,
        ip: IpAddr,
        reason: &'static str,
    },
    #[error("invalid host:port {0:?}")]
    InvalidHostPort(String),
    #[error("missing port in authority {0:?}")]
    MissingPort(String),
    #[error("URL contains userinfo, which is rejected")]
    UserInfoInUrl,
    #[error("unsupported URL scheme {0:?}")]
    UnsupportedScheme(String),
    #[error("invalid URL {0:?}")]
    InvalidUrl(String),
    #[error("DNS resolution failed for {host}: {reason}")]
    DnsFailure { host: String, reason: String },
    #[error("DNS resolution returned no addresses for {0}")]
    EmptyResolution(String),
    #[error("redirect target {location:?} rejected: {reason}")]
    RedirectBlocked { location: String, reason: String },
}

/// Parsed absolute URL (http/https) safe for proxy use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host_port: HostPort,
    pub path_and_query: String,
}

/// Parse `http://host[:port]/path?q` or `https://...`; rejects userinfo (`@`)
/// and fragments, which are classic SSRF/request-splitting tricks.
pub fn parse_url(url: &str) -> Result<ParsedUrl, EgressError> {
    if url.is_empty() || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(EgressError::InvalidUrl(url.to_string()));
    }
    let Some(pos) = url.find("://") else {
        return Err(EgressError::InvalidUrl(url.to_string()));
    };
    let scheme = url[..pos].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(EgressError::UnsupportedScheme(scheme));
    }
    let after = &url[pos + 3..];
    let auth_end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let authority = &after[..auth_end];
    let rest = &after[auth_end..];
    if authority.is_empty() {
        return Err(EgressError::InvalidUrl(url.to_string()));
    }
    if authority.contains('@') {
        return Err(EgressError::UserInfoInUrl);
    }
    if rest.contains('#') {
        return Err(EgressError::InvalidUrl(url.to_string()));
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let host_port = parse_host_port_with_default(authority, Some(default_port))?;
    let path_and_query = if rest.is_empty() {
        "/".to_string()
    } else if rest.starts_with('?') {
        format!("/{rest}")
    } else if rest.starts_with('/') {
        rest.to_string()
    } else {
        return Err(EgressError::InvalidUrl(url.to_string()));
    };
    Ok(ParsedUrl {
        scheme,
        host_port,
        path_and_query,
    })
}

/// Parse a `host:port` authority (port required).
pub fn parse_host_port(raw: &str) -> Result<HostPort, EgressError> {
    parse_host_port_with_default(raw.trim(), None)
}

fn parse_port(port: &str) -> Result<u16, EgressError> {
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EgressError::InvalidHostPort(port.to_string()));
    }
    let parsed: u16 = port
        .parse()
        .map_err(|_| EgressError::InvalidHostPort(port.to_string()))?;
    if parsed == 0 {
        return Err(EgressError::InvalidHostPort(port.to_string()));
    }
    Ok(parsed)
}

/// Parse a `host[:port]` or `[v6][:port]` authority, filling in `default_port`.
pub fn parse_host_port_with_default(
    raw: &str,
    default_port: Option<u16>,
) -> Result<HostPort, EgressError> {
    if raw.is_empty() {
        return Err(EgressError::InvalidHostPort(raw.to_string()));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '@' || c == '/' || c == '?' || c == '#')
    {
        return Err(EgressError::InvalidHostPort(raw.to_string()));
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(EgressError::InvalidHostPort(raw.to_string()));
        };
        let host = &rest[..end];
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(EgressError::InvalidHostPort(raw.to_string()));
        }
        let tail = &rest[end + 1..];
        let port = if tail.is_empty() {
            default_port.ok_or_else(|| EgressError::MissingPort(raw.to_string()))?
        } else if let Some(p) = tail.strip_prefix(':') {
            parse_port(p)?
        } else {
            return Err(EgressError::InvalidHostPort(raw.to_string()));
        };
        return Ok(HostPort::new(host, port));
    }
    let colon_count = raw.bytes().filter(|b| *b == b':').count();
    match colon_count {
        0 => {
            let port = default_port.ok_or_else(|| EgressError::MissingPort(raw.to_string()))?;
            Ok(HostPort::new(raw, port))
        }
        1 => {
            let (host, port) = raw.split_once(':').unwrap_or(("", ""));
            if host.is_empty() {
                return Err(EgressError::InvalidHostPort(raw.to_string()));
            }
            validate_host(host)?;
            Ok(HostPort::new(host, parse_port(port)?))
        }
        _ => {
            // Bare IPv6 literal without brackets.
            if raw.parse::<Ipv6Addr>().is_ok() {
                let port = default_port.ok_or_else(|| EgressError::MissingPort(raw.to_string()))?;
                return Ok(HostPort::new(raw, port));
            }
            Err(EgressError::InvalidHostPort(raw.to_string()))
        }
    }
}

fn validate_host(host: &str) -> Result<(), EgressError> {
    if host.is_empty() || host.len() > 253 {
        return Err(EgressError::InvalidHostPort(host.to_string()));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if host
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_'))
    {
        return Err(EgressError::InvalidHostPort(host.to_string()));
    }
    if host.starts_with('.') || host.ends_with('.') {
        return Err(EgressError::InvalidHostPort(host.to_string()));
    }
    Ok(())
}

/// Host suffix match with a label boundary: `pypi.org` matches `pypi.org` and
/// `files.pypi.org`, but **not** `evilpypi.org`.
pub fn host_matches_suffix(host: &str, suffix: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let suffix = suffix.to_ascii_lowercase();
    if suffix.is_empty() || host.is_empty() {
        return false;
    }
    host == suffix
        || host
            .strip_suffix(&suffix)
            .map(|prefix| prefix.ends_with('.'))
            .unwrap_or(false)
}

fn metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4 == Ipv4Addr::new(169, 254, 169, 254),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| v4 == Ipv4Addr::new(169, 254, 169, 254))
            .unwrap_or(false),
    }
}

/// True for addresses that must never be reached through the egress proxy:
/// metadata/link-local, loopback, private, CGNAT, ULA, unspecified, multicast,
/// broadcast. IPv4-mapped IPv6 addresses are unwrapped first.
pub fn is_forbidden_ip(ip: IpAddr, deny_metadata: bool) -> Option<&'static str> {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let seg = v6.segments();
                if v6.is_loopback() {
                    return Some("loopback");
                }
                if v6.is_unspecified() {
                    return Some("unspecified");
                }
                if v6.is_multicast() {
                    return Some("multicast");
                }
                if seg[0] & 0xffc0 == 0xfe80 {
                    return Some("link-local");
                }
                if seg[0] & 0xfe00 == 0xfc00 {
                    return Some("unique-local");
                }
                if deny_metadata && metadata_ip(IpAddr::V6(v6)) {
                    return Some("metadata");
                }
                return None;
            }
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    let IpAddr::V4(v4) = ip else {
        return None;
    };
    let o = v4.octets();
    if deny_metadata && v4 == Ipv4Addr::new(169, 254, 169, 254) {
        return Some("metadata");
    }
    if v4.is_link_local() {
        return Some("link-local");
    }
    if v4.is_loopback() {
        return Some("loopback");
    }
    if v4.is_private() {
        return Some("private");
    }
    if v4.is_unspecified() || o[0] == 0 {
        return Some("unspecified");
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return Some("cgnat");
    }
    if v4.is_multicast() || v4.is_broadcast() {
        return Some("multicast/broadcast");
    }
    None
}

/// Policy egress set plus literal-IP filtering.
#[derive(Debug, Clone)]
pub struct EgressSet {
    rules: Vec<HostPort>,
    deny_metadata: bool,
    /// Only the in-crate proxy tests may enable loopback upstreams; production
    /// constructors always leave this false.
    allow_loopback_for_tests: bool,
}

impl EgressSet {
    pub fn new(rules: Vec<HostPort>, deny_metadata: bool) -> Self {
        Self {
            rules,
            deny_metadata,
            allow_loopback_for_tests: false,
        }
    }

    pub fn from_policy(network: &NetworkSpec) -> Self {
        let rules = network
            .egress
            .iter()
            .map(|e| HostPort::new(e.host.clone(), e.port))
            .collect();
        Self::new(rules, network.deny_metadata)
    }

    pub fn rules(&self) -> &[HostPort] {
        &self.rules
    }

    pub fn deny_metadata(&self) -> bool {
        self.deny_metadata
    }

    /// Step 1: exact `host:port` allowlist match (default deny) plus literal
    /// IP filtering.
    pub fn allows(&self, target: &HostPort) -> bool {
        let listed = self
            .rules
            .iter()
            .any(|r| r.port == target.port && r.host.eq_ignore_ascii_case(&target.host));
        if !listed {
            return false;
        }
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            if is_forbidden_ip(ip, self.deny_metadata).is_some() && !self.allow_loopback_for_tests {
                return false;
            }
        }
        true
    }

    /// Step 2: validate every resolved address before connecting.
    pub fn validate_resolved(
        &self,
        target: &HostPort,
        addrs: &[SocketAddr],
    ) -> Result<(), EgressError> {
        if addrs.is_empty() {
            return Err(EgressError::EmptyResolution(target.host.clone()));
        }
        for addr in addrs {
            if let Some(reason) = is_forbidden_ip(addr.ip(), self.deny_metadata) {
                if addr.ip().is_loopback() && self.allow_loopback_for_tests {
                    continue;
                }
                return Err(EgressError::ForbiddenIp {
                    host: target.host.clone(),
                    ip: addr.ip(),
                    reason,
                });
            }
        }
        Ok(())
    }

    /// Resolve once, validate every IP, and return the addresses the caller must
    /// connect to directly (never re-resolve the hostname).
    pub async fn resolve_and_check(
        &self,
        target: &HostPort,
    ) -> Result<Vec<SocketAddr>, EgressError> {
        if let Ok(ip) = target.host.parse::<IpAddr>() {
            let addr = SocketAddr::new(ip, target.port);
            self.validate_resolved(target, std::slice::from_ref(&addr))?;
            return Ok(vec![addr]);
        }
        let resolved = tokio::net::lookup_host((target.host.as_str(), target.port))
            .await
            .map_err(|e| EgressError::DnsFailure {
                host: target.host.clone(),
                reason: e.to_string(),
            })?;
        let addrs: Vec<SocketAddr> = resolved.collect();
        self.validate_resolved(target, &addrs)?;
        Ok(addrs)
    }

    /// Validate a `Location` header on a 3xx response without following it.
    /// Relative locations stay on the already-validated host; absolute ones
    /// must pass the same allowlist and SSRF checks.
    pub fn check_redirect(
        &self,
        current: &HostPort,
        location: &str,
    ) -> Result<HostPort, EgressError> {
        let loc = location.trim();
        if loc.is_empty() || loc.chars().any(|c| c.is_control()) {
            return Err(EgressError::RedirectBlocked {
                location: location.to_string(),
                reason: "empty or control characters".to_string(),
            });
        }
        if loc.starts_with("//") {
            return Err(EgressError::RedirectBlocked {
                location: location.to_string(),
                reason: "network-path reference".to_string(),
            });
        }
        if loc.contains("://") {
            let parsed = parse_url(loc).map_err(|e| EgressError::RedirectBlocked {
                location: location.to_string(),
                reason: e.to_string(),
            })?;
            if !self.allows(&parsed.host_port) {
                return Err(EgressError::RedirectBlocked {
                    location: location.to_string(),
                    reason: "target not in egress allowlist".to_string(),
                });
            }
            if let Ok(ip) = parsed.host_port.host.parse::<IpAddr>() {
                if let Some(reason) = is_forbidden_ip(ip, self.deny_metadata) {
                    if !(ip.is_loopback() && self.allow_loopback_for_tests) {
                        return Err(EgressError::RedirectBlocked {
                            location: location.to_string(),
                            reason: format!("forbidden ip ({reason})"),
                        });
                    }
                }
            }
            return Ok(parsed.host_port);
        }
        // Reject other schemes like `file:` or `javascript:`.
        if let Some(colon) = loc.find(':') {
            let before_path = loc.find('/').map(|s| colon < s).unwrap_or(true);
            if before_path {
                let scheme = &loc[..colon];
                if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                    return Err(EgressError::RedirectBlocked {
                        location: location.to_string(),
                        reason: format!("unsupported scheme {scheme:?}"),
                    });
                }
            }
        }
        Ok(current.clone())
    }

    #[cfg(test)]
    pub(crate) fn allowing_loopback_for_tests(rules: Vec<HostPort>, deny_metadata: bool) -> Self {
        Self {
            rules,
            deny_metadata,
            allow_loopback_for_tests: true,
        }
    }
}
