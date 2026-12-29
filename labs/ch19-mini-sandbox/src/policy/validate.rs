//! Policy validator: rejects dangerous *combinations* before execution.

use super::{
    NetworkMode, Policy, API_VERSION, POLICY_KIND,
};
use std::net::IpAddr;
use std::path::{Component, Path};

/// Engine-side hard ceilings. A policy may ask for less, never for more.
pub const MAX_PIDS_CEILING: u32 = 4096;
pub const MAX_MEMORY_BYTES: u64 = 64 * 1024 * 1024 * 1024;
pub const MAX_CPU_MILLIS: u64 = 64_000;
pub const MAX_DISK_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
pub const MAX_TIMEOUT_SECONDS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("apiVersion must be {API_VERSION}, got {0:?}")]
    InvalidApiVersion(String),
    #[error("kind must be {POLICY_KIND}, got {0:?}")]
    InvalidKind(String),
    #[error("metadata.name {0:?} is empty or not a DNS label")]
    InvalidMetadataName(String),
    #[error("runtime.timeoutSeconds must be between 1 and {MAX_TIMEOUT_SECONDS}")]
    InvalidTimeout(u64),
    #[error("host path {0:?} must be absolute")]
    RelativeHostPath(String),
    #[error("mount target {0:?} must be absolute")]
    RelativeTargetPath(String),
    #[error("host path {0:?} is not canonical (contains '.'/'..' or redundant separators)")]
    NonCanonicalHostPath(String),
    #[error("mount target {0:?} is not canonical")]
    NonCanonicalTargetPath(String),
    #[error("mount target {0:?} is duplicated")]
    DuplicateMountTarget(String),
    #[error("refusing to mount over root target /")]
    MountTargetRoot,
    #[error("mounts {a:?} and {b:?} overlap on the host with different modes")]
    OverlappingMounts { a: String, b: String },
    #[error("masked path {0:?} must be absolute and canonical")]
    InvalidMaskedPath(String),
    #[error("tmpfs target {0:?} must be absolute and canonical and not /")]
    InvalidTmpfsPath(String),
    #[error("limit {field} value {value:?} is invalid")]
    InvalidLimit { field: &'static str, value: String },
    #[error("limit {field} exceeds engine ceiling {ceiling}")]
    ExceedsCeiling { field: &'static str, ceiling: u64 },
    #[error("network.mode=proxy requires network.proxyListen")]
    MissingProxyListen,
    #[error("network.proxyListen {0:?} is not a valid ip:port")]
    InvalidProxyListen(String),
    #[error("network.proxyListen {0:?} must not bind loopback/unspecified")]
    ProxyListenLoopback(String),
    #[error("network.egress host {0:?} is invalid")]
    InvalidEgressHost(String),
    #[error("network.egress port must be 1..=65535, got {0}")]
    InvalidEgressPort(u16),
    #[error("network.egress entry {0} is duplicated")]
    DuplicateEgress(String),
    #[error("network.egress cannot be set when network.mode=none")]
    EgressWithModeNone,
    #[error("credential placeholder {0:?} must look like __NAME__")]
    InvalidPlaceholder(String),
    #[error("credential placeholder {0:?} is duplicated")]
    DuplicatePlaceholder(String),
    #[error("credential upstream {0:?} must be an https URL without userinfo")]
    InvalidUpstream(String),
    #[error("credential inject.header {0:?} is not a valid HTTP token header name")]
    InvalidInjectHeader(String),
    #[error("credential inject.header {0:?} is a forbidden/hop-by-hop header")]
    ForbiddenInjectHeader(String),
    #[error("credential inject.format {0:?} must contain {{token}}")]
    InvalidInjectFormat(String),
    #[error("credential match.hostSuffix {0:?} is invalid")]
    InvalidHostSuffix(String),
    #[error("credential {0:?} is unreachable: no egress host matches match.hostSuffix")]
    UnreachableCredential(String),
    #[error("credentials require network.mode=proxy")]
    CredentialsWithoutProxy(String),
    #[error("audit.output must not be empty")]
    InvalidAuditOutput,
}

fn is_canonical_abs(raw: &str) -> bool {
    let path = Path::new(raw);
    if !path.is_absolute() || raw.contains("//") {
        return false;
    }
    if raw.len() > 1 && raw.ends_with('/') {
        return false;
    }
    path.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

/// Parse a byte size such as `512Mi`, `1Gi`, `64KiB` or `1048576`.
pub fn parse_size(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (num, mult) = if let Some(v) = s.strip_suffix("KiB").or_else(|| s.strip_suffix("Ki")) {
        (v, 1024u64)
    } else if let Some(v) = s.strip_suffix("MiB").or_else(|| s.strip_suffix("Mi")) {
        (v, 1024u64 * 1024)
    } else if let Some(v) = s.strip_suffix("GiB").or_else(|| s.strip_suffix("Gi")) {
        (v, 1024u64 * 1024 * 1024)
    } else if let Some(v) = s.strip_suffix("TiB").or_else(|| s.strip_suffix("Ti")) {
        (v, 1024u64 * 1024 * 1024 * 1024)
    } else if let Some(v) = s.strip_suffix('K').or_else(|| s.strip_suffix('k')) {
        (v, 1000u64)
    } else if let Some(v) = s.strip_suffix('M').or_else(|| s.strip_suffix('m')) {
        (v, 1000u64 * 1000)
    } else if let Some(v) = s.strip_suffix('G').or_else(|| s.strip_suffix('g')) {
        (v, 1000u64 * 1000 * 1000)
    } else if let Some(v) = s.strip_suffix('T').or_else(|| s.strip_suffix('t')) {
        (v, 1000u64 * 1000 * 1000 * 1000)
    } else {
        (s, 1u64)
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = num.parse().ok()?;
    n.checked_mul(mult)
}

/// Parse a CPU limit into milli-cores (e.g. `"2"` -> 2000, `"500m"` -> 500).
pub fn parse_cpu_millis(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(m) = s.strip_suffix('m') {
        let v: u64 = m.parse().ok()?;
        return (v > 0).then_some(v);
    }
    if let Some((whole, frac)) = s.split_once('.') {
        if whole.is_empty() || frac.is_empty() || frac.len() > 3 {
            return None;
        }
        if !whole.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let whole: u64 = whole.parse().ok()?;
        let mut f = frac.to_string();
        while f.len() < 3 {
            f.push('0');
        }
        let frac: u64 = f.parse().ok()?;
        let total = whole.checked_mul(1000)?.checked_add(frac)?;
        return (total > 0).then_some(total);
    }
    let v: u64 = s.parse().ok()?;
    v.checked_mul(1000).filter(|v| *v > 0)
}

/// Validate a user-supplied host suffix for credential matching.
pub fn valid_host_suffix(suffix: &str) -> bool {
    if suffix.is_empty() || suffix.len() > 253 || suffix.starts_with('.') || suffix.ends_with('.') {
        return false;
    }
    if suffix.contains('/') || suffix.contains(':') || suffix.contains('@') {
        return false;
    }
    suffix.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

fn valid_placeholder(p: &str) -> bool {
    if p.len() < 5 || !p.starts_with("__") || !p.ends_with("__") {
        return false;
    }
    let inner = &p[2..p.len() - 2];
    !inner.is_empty()
        && inner.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && !inner.starts_with('_')
        && !inner.ends_with('_')
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
        })
}

fn forbidden_inject_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "upgrade"
            | "proxy-connection"
            | "proxy-authorization"
            | "proxy-authenticate"
    ) || lower.starts_with("proxy-")
}

fn valid_dns_label_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

fn valid_egress_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.contains('@') || host.contains('/') {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    host.split('.').all(valid_dns_label_name)
}

fn host_matches_suffix(host: &str, suffix: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let suffix = suffix.to_ascii_lowercase();
    host == suffix
        || host
            .strip_suffix(&suffix)
            .map(|prefix| prefix.ends_with('.'))
            .unwrap_or(false)
}

fn valid_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    !(authority.is_empty() || authority.contains('@') || authority.contains(char::is_whitespace))
}

/// Validate a policy, returning every problem found.
pub fn validate(p: &Policy) -> Result<(), Vec<PolicyError>> {
    let mut errs = Vec::new();

    if p.api_version != API_VERSION {
        errs.push(PolicyError::InvalidApiVersion(p.api_version.clone()));
    }
    if p.kind != POLICY_KIND {
        errs.push(PolicyError::InvalidKind(p.kind.clone()));
    }
    if !valid_dns_label_name(&p.metadata.name) {
        errs.push(PolicyError::InvalidMetadataName(p.metadata.name.clone()));
    }
    if p.spec.runtime.timeout_seconds == 0 || p.spec.runtime.timeout_seconds > MAX_TIMEOUT_SECONDS {
        errs.push(PolicyError::InvalidTimeout(p.spec.runtime.timeout_seconds));
    }
    if !is_canonical_abs(&p.spec.image.rootfs) {
        errs.push(PolicyError::RelativeHostPath(p.spec.image.rootfs.clone()));
    }

    // 1) Mount paths: absolute and canonical.
    for m in &p.spec.mounts {
        if !m.host.starts_with('/') {
            errs.push(PolicyError::RelativeHostPath(m.host.clone()));
        } else if !is_canonical_abs(&m.host) {
            errs.push(PolicyError::NonCanonicalHostPath(m.host.clone()));
        }
        if !m.target.starts_with('/') {
            errs.push(PolicyError::RelativeTargetPath(m.target.clone()));
        } else if !is_canonical_abs(&m.target) {
            errs.push(PolicyError::NonCanonicalTargetPath(m.target.clone()));
        }
        if m.target == "/" {
            errs.push(PolicyError::MountTargetRoot);
        }
    }

    // 2) Duplicate targets and overlapping host paths with different modes.
    for (i, a) in p.spec.mounts.iter().enumerate() {
        for b in p.spec.mounts.iter().skip(i + 1) {
            if a.target == b.target {
                errs.push(PolicyError::DuplicateMountTarget(a.target.clone()));
            }
        }
    }
    for (i, a) in p.spec.mounts.iter().enumerate() {
        for b in p.spec.mounts.iter().skip(i + 1) {
            let overlaps = Path::new(&b.host).starts_with(Path::new(&a.host))
                || Path::new(&a.host).starts_with(Path::new(&b.host));
            if overlaps && a.mode != b.mode {
                errs.push(PolicyError::OverlappingMounts {
                    a: a.target.clone(),
                    b: b.target.clone(),
                });
            }
        }
    }

    for mp in &p.spec.masked_paths {
        if !is_canonical_abs(mp) || mp == "/" {
            errs.push(PolicyError::InvalidMaskedPath(mp.clone()));
        }
    }
    for t in &p.spec.tmpfs {
        if !is_canonical_abs(t) || t == "/" {
            errs.push(PolicyError::InvalidTmpfsPath(t.clone()));
        }
    }
    for (i, a) in p.spec.tmpfs.iter().enumerate() {
        for b in p.spec.tmpfs.iter().skip(i + 1) {
            if a == b {
                errs.push(PolicyError::InvalidTmpfsPath(a.clone()));
            }
        }
    }

    // 3) Limits and engine ceilings.
    match parse_cpu_millis(&p.spec.limits.cpu) {
        Some(v) if v <= MAX_CPU_MILLIS => {}
        Some(_) => errs.push(PolicyError::ExceedsCeiling {
            field: "cpu",
            ceiling: MAX_CPU_MILLIS,
        }),
        None => errs.push(PolicyError::InvalidLimit {
            field: "cpu",
            value: p.spec.limits.cpu.clone(),
        }),
    }
    match parse_size(&p.spec.limits.memory) {
        Some(v) if v > 0 && v <= MAX_MEMORY_BYTES => {}
        Some(_) => errs.push(PolicyError::ExceedsCeiling {
            field: "memory",
            ceiling: MAX_MEMORY_BYTES,
        }),
        None => errs.push(PolicyError::InvalidLimit {
            field: "memory",
            value: p.spec.limits.memory.clone(),
        }),
    }
    if p.spec.limits.pids == 0 {
        errs.push(PolicyError::InvalidLimit {
            field: "pids",
            value: p.spec.limits.pids.to_string(),
        });
    } else if p.spec.limits.pids > MAX_PIDS_CEILING {
        errs.push(PolicyError::ExceedsCeiling {
            field: "pids",
            ceiling: MAX_PIDS_CEILING as u64,
        });
    }
    match parse_size(&p.spec.limits.disk_quota) {
        Some(v) if v > 0 && v <= MAX_DISK_BYTES => {}
        Some(_) => errs.push(PolicyError::ExceedsCeiling {
            field: "diskQuota",
            ceiling: MAX_DISK_BYTES,
        }),
        None => errs.push(PolicyError::InvalidLimit {
            field: "diskQuota",
            value: p.spec.limits.disk_quota.clone(),
        }),
    }

    // 4) Network.
    let net = &p.spec.network;
    match net.mode {
        NetworkMode::None => {
            if !net.egress.is_empty() {
                errs.push(PolicyError::EgressWithModeNone);
            }
            if net.proxy_listen.is_some() {
                errs.push(PolicyError::InvalidProxyListen(
                    "proxyListen is only valid with mode=proxy".to_string(),
                ));
            }
        }
        NetworkMode::Proxy => match &net.proxy_listen {
            None => errs.push(PolicyError::MissingProxyListen),
            Some(listen) => match listen.parse::<std::net::SocketAddr>() {
                Ok(addr) => {
                    if addr.port() == 0 {
                        errs.push(PolicyError::InvalidProxyListen(listen.clone()));
                    } else if addr.ip().is_loopback() || addr.ip().is_unspecified() {
                        errs.push(PolicyError::ProxyListenLoopback(listen.clone()));
                    }
                }
                Err(_) => errs.push(PolicyError::InvalidProxyListen(listen.clone())),
            },
        },
    }
    for (i, e) in net.egress.iter().enumerate() {
        if !valid_egress_host(&e.host) {
            errs.push(PolicyError::InvalidEgressHost(e.host.clone()));
        }
        if e.port == 0 {
            errs.push(PolicyError::InvalidEgressPort(e.port));
        }
        for f in net.egress.iter().skip(i + 1) {
            if e.host.eq_ignore_ascii_case(&f.host) && e.port == f.port {
                errs.push(PolicyError::DuplicateEgress(format!("{}:{}", e.host, e.port)));
            }
        }
    }

    // 5) Credentials: must be reachable via egress, and only under proxy mode.
    for (i, c) in p.spec.credentials.iter().enumerate() {
        if !valid_placeholder(&c.placeholder) {
            errs.push(PolicyError::InvalidPlaceholder(c.placeholder.clone()));
        }
        for d in p.spec.credentials.iter().skip(i + 1) {
            if d.placeholder == c.placeholder {
                errs.push(PolicyError::DuplicatePlaceholder(c.placeholder.clone()));
            }
        }
        if !valid_https_url(&c.upstream) {
            errs.push(PolicyError::InvalidUpstream(c.upstream.clone()));
        }
        if !valid_header_name(&c.inject.header) {
            errs.push(PolicyError::InvalidInjectHeader(c.inject.header.clone()));
        } else if forbidden_inject_header(&c.inject.header) {
            errs.push(PolicyError::ForbiddenInjectHeader(c.inject.header.clone()));
        }
        if !c.inject.format.contains("{token}") {
            errs.push(PolicyError::InvalidInjectFormat(c.inject.format.clone()));
        }
        if !valid_host_suffix(&c.match_rule.host_suffix) {
            errs.push(PolicyError::InvalidHostSuffix(c.match_rule.host_suffix.clone()));
        }
        if net.mode != NetworkMode::Proxy {
            errs.push(PolicyError::CredentialsWithoutProxy(c.placeholder.clone()));
        }
        let covered = net
            .egress
            .iter()
            .any(|e| host_matches_suffix(&e.host, &c.match_rule.host_suffix));
        if !covered {
            errs.push(PolicyError::UnreachableCredential(c.placeholder.clone()));
        }
    }

    if p.spec.audit.output.trim().is_empty() {
        errs.push(PolicyError::InvalidAuditOutput);
    }

    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs)
    }
}

/// Join validation errors for human-readable reporting.
pub fn format_errors(errs: &[PolicyError]) -> String {
    errs.iter()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join("; ")
}
