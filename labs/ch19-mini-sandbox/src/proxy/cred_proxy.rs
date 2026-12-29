//! Module 3: placeholder credential proxy (§19.2).
//!
//! Listens on `network.proxyListen`, enforces the egress allowlist (including
//! post-DNS-resolution IP validation), tunnels `CONNECT` traffic, and rewrites
//! plain-HTTP headers only when placeholder + header + `match.hostSuffix` all
//! match. Reads and writes use `TcpStream::into_split()` so request parsing and
//! response writing never alias the same half.

use crate::auditor::auditlog::{AuditEvent, AuditLog};
use crate::policy::CredRule;
use crate::proxy::egress::{
    host_matches_suffix, parse_host_port_with_default, parse_url, EgressError, EgressSet, HostPort,
};
use crate::proxy::http::{
    header_values, read_request_head, read_response_head, relay_chunked, relay_exact,
    relay_until_eof, request_framing, response_framing, BodyFraming, Header, HttpError,
    RequestLine,
};
use crate::proxy::vault::{CredentialVault, VaultError};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

/// Maximum size of a request/response header block.
pub const MAX_HEAD_BYTES: usize = 64 * 1024;
/// Default per-hop I/O timeout.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);

type ClientReader = BufReader<OwnedReadHalf>;
type ClientWriter = OwnedWriteHalf;

/// Proxy configuration derived from a validated policy.
#[derive(Clone)]
pub struct ProxyConfig {
    pub listen: SocketAddr,
    pub egress: EgressSet,
    pub credentials: Vec<CredRule>,
    pub vault: CredentialVault,
    pub audit: Option<Arc<AuditLog>>,
    pub sandbox_id: String,
    pub io_timeout: Duration,
}

impl ProxyConfig {
    pub fn new(
        listen: SocketAddr,
        egress: EgressSet,
        credentials: Vec<CredRule>,
        vault: CredentialVault,
    ) -> Self {
        Self {
            listen,
            egress,
            credentials,
            vault,
            audit: None,
            sandbox_id: "proxy".to_string(),
            io_timeout: DEFAULT_IO_TIMEOUT,
        }
    }

    pub fn with_audit(mut self, audit: Arc<AuditLog>) -> Self {
        self.audit = Some(audit);
        self
    }

    pub fn with_sandbox_id(mut self, id: impl Into<String>) -> Self {
        self.sandbox_id = id.into();
        self
    }

    pub fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }
}

struct ProxyState {
    config: ProxyConfig,
}

/// Bind `config.listen` and serve forever.
pub async fn serve(config: ProxyConfig) -> std::io::Result<()> {
    let listener = TcpListener::bind(config.listen).await?;
    serve_with_listener(listener, config).await
}

/// Serve on an already-bound listener (used by tests with port 0).
pub async fn serve_with_listener(
    listener: TcpListener,
    config: ProxyConfig,
) -> std::io::Result<()> {
    let state = Arc::new(ProxyState { config });
    loop {
        match listener.accept().await {
            Ok((client, _peer)) => {
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    handle_connection(client, state).await;
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

async fn send_error(writer: &mut ClientWriter, status: u16, message: &str) -> std::io::Result<()> {
    let body = format!("{message}\n");
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reason_phrase(status),
        body.len()
    );
    writer.write_all(head.as_bytes()).await?;
    writer.write_all(body.as_bytes()).await?;
    writer.flush().await?;
    let _ = writer.shutdown().await;
    Ok(())
}

fn audit_egress_blocked(state: &ProxyState, target: &str, reason: &str) {
    if let Some(log) = &state.config.audit {
        let _ = log.emit(&AuditEvent::EgressBlocked {
            id: state.config.sandbox_id.clone(),
            target: target.to_string(),
            reason: reason.to_string(),
        });
    }
}

fn audit_credential_hit(state: &ProxyState, placeholder: &str, target: &HostPort) {
    if let Some(log) = &state.config.audit {
        let _ = log.emit(&AuditEvent::CredentialHit {
            id: state.config.sandbox_id.clone(),
            placeholder: placeholder.to_string(),
            target: target.authority(),
        });
    }
}

enum ResolvedTarget {
    Connect(HostPort),
    Http {
        host_port: HostPort,
        origin_form: String,
    },
}

struct ResolveError {
    status: u16,
    message: String,
    egress_blocked: bool,
}

impl ResolveError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: 400,
            message: message.into(),
            egress_blocked: false,
        }
    }

    fn blocked(message: impl Into<String>) -> Self {
        Self {
            status: 403,
            message: message.into(),
            egress_blocked: true,
        }
    }
}

fn resolve_request_target(
    rl: &RequestLine,
    headers: &[Header],
) -> Result<ResolvedTarget, ResolveError> {
    if rl.method == "CONNECT" {
        if rl.target.contains('@') {
            return Err(ResolveError::blocked("userinfo in CONNECT target is rejected"));
        }
        let hp = crate::proxy::egress::parse_host_port(&rl.target)
            .map_err(|e| ResolveError::bad_request(format!("invalid CONNECT target: {e}")))?;
        return Ok(ResolvedTarget::Connect(hp));
    }
    if rl.target.starts_with("http://") || rl.target.starts_with("https://") {
        let parsed = parse_url(&rl.target).map_err(|e| match e {
            EgressError::UserInfoInUrl => ResolveError::blocked("userinfo in URL is rejected"),
            other => ResolveError::bad_request(format!("invalid absolute URL: {other}")),
        })?;
        if parsed.scheme != "http" {
            return Err(ResolveError::bad_request(
                "https URLs require a CONNECT tunnel",
            ));
        }
        return Ok(ResolvedTarget::Http {
            host_port: parsed.host_port,
            origin_form: parsed.path_and_query,
        });
    }
    if rl.target.starts_with('/') {
        let hosts = header_values(headers, "host");
        let first = hosts
            .first()
            .ok_or_else(|| ResolveError::bad_request("origin-form request missing Host header"))?;
        for other in hosts.iter().skip(1) {
            if !other.eq_ignore_ascii_case(first) {
                return Err(ResolveError::bad_request("conflicting Host headers"));
            }
        }
        if first.contains('@') {
            return Err(ResolveError::blocked("userinfo in Host header is rejected"));
        }
        let hp = parse_host_port_with_default(first, Some(80))
            .map_err(|e| ResolveError::bad_request(format!("invalid Host header: {e}")))?;
        return Ok(ResolvedTarget::Http {
            host_port: hp,
            origin_form: rl.target.clone(),
        });
    }
    Err(ResolveError::bad_request(
        "unsupported request target form",
    ))
}

async fn handle_connection(client: TcpStream, state: Arc<ProxyState>) {
    let io_timeout = state.config.io_timeout;
    // Read/write separation: the request head is parsed on the read half and
    // every error/CONNECT response is written on the write half.
    let (read_half, mut write_half) = client.into_split();
    let mut reader = BufReader::new(read_half);

    let head = match timeout(
        io_timeout,
        read_request_head(&mut reader, MAX_HEAD_BYTES),
    )
    .await
    {
        Ok(Ok(head)) => head,
        Ok(Err(e)) => {
            let status = match e {
                HttpError::HeaderTooLarge => 413,
                _ => 400,
            };
            let _ = send_error(&mut write_half, status, &e.to_string()).await;
            return;
        }
        Err(_) => {
            let _ = send_error(&mut write_half, 408, "request header timeout").await;
            return;
        }
    };
    let (request_line, headers) = head;

    let resolved = match resolve_request_target(&request_line, &headers) {
        Ok(t) => t,
        Err(e) => {
            if e.egress_blocked {
                audit_egress_blocked(&state, &request_line.target, &e.message);
            }
            let _ = send_error(&mut write_half, e.status, &e.message).await;
            return;
        }
    };

    match resolved {
        ResolvedTarget::Connect(host_port) => {
            handle_connect(reader, write_half, host_port, state).await;
        }
        ResolvedTarget::Http {
            host_port,
            origin_form,
        } => {
            handle_http(
                reader,
                write_half,
                request_line,
                headers,
                host_port,
                origin_form,
                state,
            )
            .await;
        }
    }
}

async fn connect_any(addrs: &[SocketAddr], io_timeout: Duration) -> std::io::Result<TcpStream> {
    let mut last_err = None;
    for addr in addrs {
        match timeout(io_timeout, TcpStream::connect(*addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => last_err = Some(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connect timed out",
            )),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no resolved addresses")
    }))
}

/// Validate egress and resolve once; returns validated addresses to connect to.
async fn resolve_target(
    state: &ProxyState,
    host_port: &HostPort,
) -> Result<Vec<SocketAddr>, ResolveError> {
    if !state.config.egress.allows(host_port) {
        return Err(ResolveError::blocked("target not in egress allowlist"));
    }
    match state.config.egress.resolve_and_check(host_port).await {
        Ok(addrs) => Ok(addrs),
        Err(EgressError::ForbiddenIp { reason, .. }) => Err(ResolveError::blocked(format!(
            "resolved ip forbidden ({reason})"
        ))),
        Err(EgressError::EmptyResolution(_)) => Err(ResolveError {
            status: 502,
            message: "upstream resolved to no addresses".to_string(),
            egress_blocked: false,
        }),
        Err(EgressError::DnsFailure { .. }) => Err(ResolveError {
            status: 502,
            message: "upstream DNS resolution failed".to_string(),
            egress_blocked: false,
        }),
        Err(other) => Err(ResolveError::bad_request(other.to_string())),
    }
}

async fn handle_connect(
    mut reader: ClientReader,
    mut writer: ClientWriter,
    host_port: HostPort,
    state: Arc<ProxyState>,
) {
    let addrs = match resolve_target(&state, &host_port).await {
        Ok(addrs) => addrs,
        Err(e) => {
            if e.egress_blocked {
                audit_egress_blocked(&state, &host_port.authority(), &e.message);
            }
            let _ = send_error(&mut writer, e.status, &e.message).await;
            return;
        }
    };
    let upstream = match connect_any(&addrs, state.config.io_timeout).await {
        Ok(s) => s,
        Err(e) => {
            let _ = send_error(&mut writer, 502, &format!("upstream unreachable: {e}")).await;
            return;
        }
    };
    if writer
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    let _ = writer.flush().await;

    // CONNECT is a pure byte tunnel: TLS is end-to-end, so header rewriting is
    // intentionally not attempted here (§19.2 production note 1).
    let (mut up_rd, mut up_wr) = upstream.into_split();
    let client_to_upstream = async {
        let res = tokio::io::copy(&mut reader, &mut up_wr).await;
        let _ = up_wr.shutdown().await;
        res
    };
    let upstream_to_client = async {
        let res = tokio::io::copy(&mut up_rd, &mut writer).await;
        let _ = writer.shutdown().await;
        res
    };
    let _ = tokio::join!(client_to_upstream, upstream_to_client);
}

fn sanitize_headers(headers: &[Header], drop_proxy_auth: bool) -> Vec<Header> {
    let mut connection_tokens: Vec<String> = Vec::new();
    for value in header_values(headers, "connection") {
        for token in value.split(',') {
            let token = token.trim().to_ascii_lowercase();
            if !token.is_empty() {
                connection_tokens.push(token);
            }
        }
    }
    headers
        .iter()
        .filter(|h| {
            let lower = h.name.to_ascii_lowercase();
            if connection_tokens.iter().any(|t| t == &lower) {
                return false;
            }
            if matches!(
                lower.as_str(),
                "connection"
                    | "proxy-connection"
                    | "keep-alive"
                    | "te"
                    | "trailer"
                    | "upgrade"
                    | "proxy-authenticate"
            ) {
                return false;
            }
            if drop_proxy_auth && lower == "proxy-authorization" {
                return false;
            }
            true
        })
        .cloned()
        .collect()
}

/// Replace a header value with `inject.format` only when the placeholder is in
/// the header, the header name matches `inject.header`, and the target host
/// matches `match.hostSuffix` (with a label boundary). Returns the rewritten
/// headers and the placeholders that were substituted (for audit; no tokens).
pub async fn substitute_placeholders(
    headers: &[Header],
    target: &HostPort,
    creds: &[CredRule],
    vault: &CredentialVault,
) -> Result<(Vec<Header>, Vec<String>), VaultError> {
    let mut out = Vec::with_capacity(headers.len());
    let mut hits = Vec::new();
    for hdr in headers {
        let mut value = hdr.value.clone();
        for rule in creds {
            if !hdr.name.eq_ignore_ascii_case(&rule.inject.header) {
                continue;
            }
            if !host_matches_suffix(&target.host, &rule.match_rule.host_suffix) {
                continue;
            }
            if !value.contains(&rule.placeholder) {
                continue;
            }
            let token = vault.fetch(&rule.placeholder).await?;
            value = rule.inject.format.replace("{token}", &token);
            hits.push(rule.placeholder.clone());
            break;
        }
        out.push(Header {
            name: hdr.name.clone(),
            value,
        });
    }
    Ok((out, hits))
}

fn relay_failure_status(err: &HttpError) -> u16 {
    match err {
        HttpError::Io(_) => 502,
        _ => 400,
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_http(
    mut reader: ClientReader,
    mut writer: ClientWriter,
    request_line: RequestLine,
    request_headers: Vec<Header>,
    host_port: HostPort,
    origin_form: String,
    state: Arc<ProxyState>,
) {
    // 1) Egress allowlist + post-resolution IP validation.
    let addrs = match resolve_target(&state, &host_port).await {
        Ok(addrs) => addrs,
        Err(e) => {
            if e.egress_blocked {
                audit_egress_blocked(&state, &host_port.authority(), &e.message);
            }
            let _ = send_error(&mut writer, e.status, &e.message).await;
            return;
        }
    };

    // 2) Request body framing (reject smuggling attempts before reading).
    let framing = match request_framing(&request_headers) {
        Ok(f) => f,
        Err(e) => {
            let _ = send_error(&mut writer, 400, &e.to_string()).await;
            return;
        }
    };

    // 3) Header sanitization + placeholder substitution.
    let mut out_headers = sanitize_headers(&request_headers, true);
    out_headers.retain(|h| !h.name.eq_ignore_ascii_case("host"));
    out_headers.insert(
        0,
        Header {
            name: "Host".to_string(),
            value: host_port.host_header_value(80),
        },
    );
    let (mut out_headers, hits) = match substitute_placeholders(
        &out_headers,
        &host_port,
        &state.config.credentials,
        &state.config.vault,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            // Never forward a request whose placeholder could not be resolved:
            // the upstream would only see the placeholder, and an expired lease
            // is an operational signal, not a silent pass-through.
            let _ = send_error(&mut writer, 503, &format!("credential unavailable: {e}")).await;
            return;
        }
    };
    for placeholder in hits {
        audit_credential_hit(&state, &placeholder, &host_port);
    }
    out_headers.push(Header {
        name: "Connection".to_string(),
        value: "close".to_string(),
    });

    // 4) Connect to the already-validated IP (no second DNS lookup).
    let upstream = match connect_any(&addrs, state.config.io_timeout).await {
        Ok(s) => s,
        Err(e) => {
            let _ = send_error(&mut writer, 502, &format!("upstream unreachable: {e}")).await;
            return;
        }
    };
    let (up_rd, mut up_wr) = upstream.into_split();

    // 5) Forward request line + headers + body.
    let mut head = format!(
        "{} {} HTTP/1.1\r\n",
        request_line.method, origin_form
    );
    for h in &out_headers {
        head.push_str(&h.name);
        head.push_str(": ");
        head.push_str(&h.value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    if let Err(e) = up_wr.write_all(head.as_bytes()).await {
        let _ = send_error(&mut writer, 502, &format!("upstream write failed: {e}")).await;
        return;
    }

    let io_timeout = state.config.io_timeout;
    let body_result = match framing {
        BodyFraming::None => Ok(Ok(())),
        BodyFraming::Length(n) => {
            timeout(io_timeout, relay_exact(&mut reader, &mut up_wr, n)).await
        }
        BodyFraming::Chunked => timeout(io_timeout, relay_chunked(&mut reader, &mut up_wr)).await,
        BodyFraming::UntilEof => {
            let _ = send_error(&mut writer, 400, "request body framing is ambiguous").await;
            return;
        }
    };
    match body_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let status = relay_failure_status(&e);
            let _ = send_error(&mut writer, status, &format!("request body error: {e}")).await;
            return;
        }
        Err(_) => {
            let _ = send_error(&mut writer, 408, "request body timeout").await;
            return;
        }
    }
    if let Err(e) = up_wr.flush().await {
        let _ = send_error(&mut writer, 502, &format!("upstream write failed: {e}")).await;
        return;
    }

    // 6) Read upstream response head.
    let mut up_reader = BufReader::new(up_rd);
    let (status_line, resp_headers) = match timeout(
        io_timeout,
        read_response_head(&mut up_reader, MAX_HEAD_BYTES),
    )
    .await
    {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => {
            let _ = send_error(&mut writer, 502, &format!("invalid upstream response: {e}")).await;
            return;
        }
        Err(_) => {
            let _ = send_error(&mut writer, 504, "upstream response timeout").await;
            return;
        }
    };

    // 7) Redirect targets must pass the same egress/SSRF checks. We never
    // forward a Location header that points outside the allowlist.
    if (300..400).contains(&status_line.status) {
        for location in header_values(&resp_headers, "location") {
            if let Err(e) = state.config.egress.check_redirect(&host_port, location) {
                let reason = e.to_string();
                audit_egress_blocked(&state, location, &reason);
                let _ = send_error(
                    &mut writer,
                    403,
                    "redirect target not in egress allowlist",
                )
                .await;
                return;
            }
        }
    }

    let resp_framing = match response_framing(&request_line.method, status_line.status, &resp_headers)
    {
        Ok(f) => f,
        Err(e) => {
            let _ = send_error(&mut writer, 502, &format!("invalid upstream response framing: {e}"))
                .await;
            return;
        }
    };

    // 8) Write response head and body to the client.
    let mut sanitized = sanitize_headers(&resp_headers, false);
    sanitized.push(Header {
        name: "Connection".to_string(),
        value: "close".to_string(),
    });
    let mut resp_head = format!(
        "HTTP/1.1 {} {}\r\n",
        status_line.status, status_line.reason
    );
    for h in &sanitized {
        resp_head.push_str(&h.name);
        resp_head.push_str(": ");
        resp_head.push_str(&h.value);
        resp_head.push_str("\r\n");
    }
    resp_head.push_str("\r\n");
    if let Err(e) = writer.write_all(resp_head.as_bytes()).await {
        let _ = e;
        return;
    }

    let body_result = match resp_framing {
        BodyFraming::None => Ok(Ok(())),
        BodyFraming::Length(n) => {
            timeout(io_timeout, relay_exact(&mut up_reader, &mut writer, n)).await
        }
        BodyFraming::Chunked => timeout(io_timeout, relay_chunked(&mut up_reader, &mut writer)).await,
        BodyFraming::UntilEof => {
            timeout(io_timeout, relay_until_eof(&mut up_reader, &mut writer)).await
        }
    };
    match body_result {
        Ok(Ok(())) => {
            let _ = writer.flush().await;
        }
        Ok(Err(_)) | Err(_) => {
            // Response headers are already sent; the only safe signal left is
            // closing the client connection.
        }
    }
    let _ = writer.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Inject, MatchRule};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn rule(placeholder: &str, header: &str, format: &str, suffix: &str) -> CredRule {
        CredRule {
            placeholder: placeholder.to_string(),
            upstream: "https://vault.internal/test".to_string(),
            inject: Inject {
                header: header.to_string(),
                format: format.to_string(),
            },
            match_rule: MatchRule {
                host_suffix: suffix.to_string(),
            },
        }
    }

    async fn read_head_from(stream: &mut TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).await.expect("read head");
            if n == 0 {
                break;
            }
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        buf
    }

    async fn read_to_end(stream: &mut TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read body");
        buf
    }

    fn proxy_for(
        upstream_port: u16,
        audit: Arc<AuditLog>,
        creds: Vec<CredRule>,
        vault: CredentialVault,
    ) -> ProxyConfig {
        let egress = EgressSet::allowing_loopback_for_tests(
            vec![HostPort::new("127.0.0.1", upstream_port)],
            true,
        );
        ProxyConfig::new(
            "127.0.0.1:0".parse().expect("addr"),
            egress,
            creds,
            vault,
        )
        .with_audit(audit)
        .with_sandbox_id("sbx-test")
        .with_io_timeout(Duration::from_secs(5))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_forward_rewrites_matching_placeholder_and_relays_body() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.expect("accept");
            let head = read_head_from(&mut sock).await;
            let head_text = String::from_utf8_lossy(&head).to_string();
            let content_length = head_text
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; content_length];
            sock.read_exact(&mut body).await.expect("read body");
            let mut full = head.clone();
            full.extend_from_slice(&body);
            *captured_clone.lock().expect("lock") = full;
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok!";
            sock.write_all(resp).await.expect("write response");
            let _ = sock.shutdown().await;
        });

        let audit = Arc::new(AuditLog::memory());
        let vault = CredentialVault::new();
        vault.insert("__TEST_TOKEN__", "real-secret");
        let config = proxy_for(
            upstream_port,
            Arc::clone(&audit),
            vec![rule("__TEST_TOKEN__", "Authorization", "Bearer {token}", "127.0.0.1")],
            vault,
        );
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_addr = proxy_listener.local_addr().expect("proxy addr");
        let proxy_task = tokio::spawn(serve_with_listener(proxy_listener, config));

        let mut client = TcpStream::connect(proxy_addr).await.expect("connect proxy");
        let req = format!(
            "POST http://127.0.0.1:{upstream_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nAuthorization: __TEST_TOKEN__\r\nContent-Length: 5\r\n\r\nhello"
        );
        client.write_all(req.as_bytes()).await.expect("write request");
        let resp = timeout(Duration::from_secs(5), read_to_end(&mut client))
            .await
            .expect("response timeout");
        let resp_text = String::from_utf8_lossy(&resp);
        assert!(resp_text.starts_with("HTTP/1.1 200 OK"), "{resp_text}");
        assert!(resp_text.ends_with("ok!"), "{resp_text}");

        upstream_task.await.expect("upstream task");
        let seen = String::from_utf8_lossy(&captured.lock().expect("lock")).to_string();
        assert!(seen.starts_with("POST /upload HTTP/1.1\r\n"), "{seen}");
        assert!(seen.contains("Authorization: Bearer real-secret"), "{seen}");
        assert!(seen.contains("Connection: close"), "{seen}");
        assert!(seen.ends_with("\r\n\r\nhello"), "{seen}");
        assert!(!seen.contains("__TEST_TOKEN__"), "{seen}");

        let lines = audit.memory_lines();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("\"event\":\"CredentialHit\"") && l.contains("__TEST_TOKEN__")),
            "{lines:?}"
        );
        // The real token must never appear in the audit trail.
        assert!(lines.iter().all(|l| !l.contains("real-secret")));
        proxy_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_tunnel_relays_bytes_after_200() {
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let echo_port = echo.local_addr().expect("addr").port();
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = echo.accept().await.expect("accept");
            let mut buf = [0u8; 16];
            let n = sock.read(&mut buf).await.expect("echo read");
            sock.write_all(&buf[..n]).await.expect("echo write");
            let _ = sock.shutdown().await;
        });

        let audit = Arc::new(AuditLog::memory());
        let config = proxy_for(echo_port, audit, Vec::new(), CredentialVault::new());
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_addr = proxy_listener.local_addr().expect("addr");
        let proxy_task = tokio::spawn(serve_with_listener(proxy_listener, config));

        let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
        let req = format!(
            "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.expect("write connect");
        let head = timeout(Duration::from_secs(5), read_head_from(&mut client))
            .await
            .expect("head timeout");
        let head_text = String::from_utf8_lossy(&head);
        assert!(
            head_text.starts_with("HTTP/1.1 200 Connection Established"),
            "{head_text}"
        );
        client.write_all(b"ping").await.expect("tunnel write");
        let mut echoed = [0u8; 4];
        timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
            .await
            .expect("tunnel timeout")
            .expect("tunnel read");
        assert_eq!(&echoed, b"ping");
        echo_task.await.expect("echo task");
        proxy_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn redirect_to_metadata_is_blocked_and_audited() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.expect("accept");
            let _ = read_head_from(&mut sock).await;
            let resp = b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n";
            sock.write_all(resp).await.expect("write");
            let _ = sock.shutdown().await;
        });

        let audit = Arc::new(AuditLog::memory());
        let config = proxy_for(upstream_port, Arc::clone(&audit), Vec::new(), CredentialVault::new());
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_addr = proxy_listener.local_addr().expect("addr");
        let proxy_task = tokio::spawn(serve_with_listener(proxy_listener, config));

        let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
        let req = format!(
            "GET http://127.0.0.1:{upstream_port}/start HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.expect("write");
        let resp = timeout(Duration::from_secs(5), read_to_end(&mut client))
            .await
            .expect("timeout");
        let resp_text = String::from_utf8_lossy(&resp);
        assert!(resp_text.starts_with("HTTP/1.1 403 Forbidden"), "{resp_text}");
        assert!(!resp_text.contains("Location:"), "{resp_text}");
        upstream_task.await.expect("upstream task");

        let lines = audit.memory_lines();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("\"event\":\"EgressBlocked\"")
                    && l.contains("169.254.169.254")),
            "{lines:?}"
        );
        proxy_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_metadata_request_is_403_and_audited() {
        let audit = Arc::new(AuditLog::memory());
        let egress = EgressSet::new(vec![HostPort::new("pypi.org", 443)], true);
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse().expect("addr"),
            egress,
            Vec::new(),
            CredentialVault::new(),
        )
        .with_audit(Arc::clone(&audit))
        .with_sandbox_id("sbx-test");
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_addr = proxy_listener.local_addr().expect("addr");
        let proxy_task = tokio::spawn(serve_with_listener(proxy_listener, config));

        let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
        let req = "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n";
        client.write_all(req.as_bytes()).await.expect("write");
        let resp = timeout(Duration::from_secs(5), read_to_end(&mut client))
            .await
            .expect("timeout");
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 403 Forbidden"), "{text}");
        let lines = audit.memory_lines();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("\"event\":\"EgressBlocked\"")),
            "{lines:?}"
        );
        proxy_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn userinfo_url_is_rejected_without_forwarding() {
        let audit = Arc::new(AuditLog::memory());
        let egress = EgressSet::new(vec![HostPort::new("pypi.org", 443)], true);
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse().expect("addr"),
            egress,
            Vec::new(),
            CredentialVault::new(),
        )
        .with_audit(Arc::clone(&audit))
        .with_sandbox_id("sbx-test");
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_addr = proxy_listener.local_addr().expect("addr");
        let proxy_task = tokio::spawn(serve_with_listener(proxy_listener, config));

        let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
        let req = "GET http://pypi.org@169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n";
        client.write_all(req.as_bytes()).await.expect("write");
        let resp = timeout(Duration::from_secs(5), read_to_end(&mut client))
            .await
            .expect("timeout");
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 403 Forbidden"), "{text}");
        let lines = audit.memory_lines();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("\"event\":\"EgressBlocked\"")),
            "{lines:?}"
        );
        proxy_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn chunked_request_body_is_relayed() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        let captured: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.expect("accept");
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                match timeout(Duration::from_millis(300), sock.read(&mut tmp)).await {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.ends_with(b"0\r\n\r\n") {
                            break;
                        }
                    }
                    Ok(Err(_)) => break,
                }
            }
            *captured_clone.lock().expect("lock") = buf;
            let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
            sock.write_all(resp).await.expect("write");
            let _ = sock.shutdown().await;
        });

        let audit = Arc::new(AuditLog::memory());
        let config = proxy_for(upstream_port, audit, Vec::new(), CredentialVault::new());
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_addr = proxy_listener.local_addr().expect("addr");
        let proxy_task = tokio::spawn(serve_with_listener(proxy_listener, config));

        let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
        let req = format!(
            "POST http://127.0.0.1:{upstream_port}/chunked HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.expect("write");
        let resp = timeout(Duration::from_secs(5), read_to_end(&mut client))
            .await
            .expect("timeout");
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.ends_with("3\r\nabc\r\n0\r\n\r\n"), "{text}");
        upstream_task.await.expect("upstream task");
        let seen = String::from_utf8_lossy(&captured.lock().expect("lock")).to_string();
        assert!(seen.ends_with("\r\n\r\n3\r\nabc\r\n0\r\n\r\n"), "{seen}");
        proxy_task.abort();
    }
}
