//! Minimal HTTP/1.x parsing, header handling, and body relay helpers.
//!
//! Deliberately strict: header names are tokens, obs-fold is rejected, CR/LF
//! injection is impossible, and request framing rejects `Content-Length` +
//! `Transfer-Encoding` conflicts (request smuggling surface).

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestLine {
    pub method: String,
    pub target: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusLine {
    pub version: String,
    pub status: u16,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    None,
    Length(u64),
    Chunked,
    UntilEof,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    #[error("malformed request line")]
    MalformedRequestLine,
    #[error("malformed status line")]
    MalformedStatusLine,
    #[error("unsupported HTTP version")]
    UnsupportedVersion,
    #[error("malformed header")]
    MalformedHeader,
    #[error("header block too large")]
    HeaderTooLarge,
    #[error("invalid content length")]
    InvalidContentLength,
    #[error("conflicting body framing")]
    ConflictingFraming,
    #[error("unsupported transfer encoding")]
    UnsupportedTransferEncoding,
    #[error("unexpected end of stream")]
    UnexpectedEof,
    #[error("invalid chunked encoding")]
    InvalidChunked,
    #[error("invalid UTF-8 in HTTP head")]
    InvalidUtf8,
    #[error("io error: {0}")]
    Io(String),
}

fn io_err(e: std::io::Error) -> HttpError {
    HttpError::Io(e.to_string())
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

pub fn valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && name.bytes().all(is_tchar)
}

fn valid_version(v: &str) -> bool {
    v == "HTTP/1.1" || v == "HTTP/1.0"
}

/// Parse `<METHOD> <TARGET> <VERSION>`.
pub fn parse_request_line(line: &str) -> Result<RequestLine, HttpError> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.is_empty() || line.len() > 8192 {
        return Err(HttpError::MalformedRequestLine);
    }
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() != 3 {
        return Err(HttpError::MalformedRequestLine);
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if method.is_empty()
        || method.len() > 16
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return Err(HttpError::MalformedRequestLine);
    }
    if target.is_empty()
        || target.len() > 8192
        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(HttpError::MalformedRequestLine);
    }
    if !valid_version(version) {
        return Err(HttpError::UnsupportedVersion);
    }
    Ok(RequestLine {
        method: method.to_string(),
        target: target.to_string(),
        version: version.to_string(),
    })
}

/// Parse `<VERSION> <CODE> [<REASON>]`.
pub fn parse_status_line(line: &str) -> Result<StatusLine, HttpError> {
    let line = line.trim_end_matches(['\r', '\n']);
    let mut parts = line.splitn(3, ' ');
    let version = parts.next().ok_or(HttpError::MalformedStatusLine)?;
    let code = parts.next().ok_or(HttpError::MalformedStatusLine)?;
    let reason = parts.next().unwrap_or("");
    if !valid_version(version) {
        return Err(HttpError::UnsupportedVersion);
    }
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HttpError::MalformedStatusLine);
    }
    let status: u16 = code.parse().map_err(|_| HttpError::MalformedStatusLine)?;
    if !(100..=999).contains(&status) {
        return Err(HttpError::MalformedStatusLine);
    }
    if reason.chars().any(|c| c.is_control()) {
        return Err(HttpError::MalformedStatusLine);
    }
    Ok(StatusLine {
        version: version.to_string(),
        status,
        reason: reason.to_string(),
    })
}

/// Parse header lines (without the leading request/status line).
pub fn parse_header_lines(lines: &[String]) -> Result<Vec<Header>, HttpError> {
    let mut headers = Vec::with_capacity(lines.len());
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HttpError::MalformedHeader);
        }
        let Some((name, raw_value)) = line.split_once(':') else {
            return Err(HttpError::MalformedHeader);
        };
        if !valid_header_name(name) {
            return Err(HttpError::MalformedHeader);
        }
        let value = raw_value.trim_matches([' ', '\t']);
        if value
            .chars()
            .any(|c| c == '\r' || c == '\n' || c == '\0' || (c.is_control() && c != '\t'))
        {
            return Err(HttpError::MalformedHeader);
        }
        headers.push(Header {
            name: name.to_string(),
            value: value.to_string(),
        });
    }
    Ok(headers)
}

async fn read_lines_until_blank<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<String>, HttpError> {
    let mut lines = Vec::new();
    let mut total = 0usize;
    loop {
        let mut buf = Vec::new();
        let n = reader.read_until(b'\n', &mut buf).await.map_err(io_err)?;
        if n == 0 {
            return Err(HttpError::UnexpectedEof);
        }
        total = total.saturating_add(n);
        if total > max_bytes || n > max_bytes {
            return Err(HttpError::HeaderTooLarge);
        }
        if buf.last() != Some(&b'\n') {
            return Err(HttpError::UnexpectedEof);
        }
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        if buf.contains(&b'\r') {
            return Err(HttpError::MalformedHeader);
        }
        let line = String::from_utf8(buf).map_err(|_| HttpError::InvalidUtf8)?;
        if line.is_empty() {
            break;
        }
        lines.push(line);
    }
    Ok(lines)
}

/// Read a request line + headers from the stream (bounded by `max_bytes`).
pub async fn read_request_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<(RequestLine, Vec<Header>), HttpError> {
    let lines = read_lines_until_blank(reader, max_bytes).await?;
    let first = lines.first().ok_or(HttpError::MalformedRequestLine)?;
    let request_line = parse_request_line(first)?;
    let headers = parse_header_lines(&lines[1..])?;
    Ok((request_line, headers))
}

/// Read a status line + headers from an upstream response stream.
pub async fn read_response_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<(StatusLine, Vec<Header>), HttpError> {
    let lines = read_lines_until_blank(reader, max_bytes).await?;
    let first = lines.first().ok_or(HttpError::MalformedStatusLine)?;
    let status_line = parse_status_line(first)?;
    let headers = parse_header_lines(&lines[1..])?;
    Ok((status_line, headers))
}

pub fn header_values<'a>(headers: &'a [Header], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
        .collect()
}

pub fn header_value<'a>(headers: &'a [Header], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn parse_content_length(values: &[&str]) -> Result<u64, HttpError> {
    if values.is_empty() {
        return Err(HttpError::InvalidContentLength);
    }
    let mut parsed: Option<u64> = None;
    for raw in values {
        let v = raw.trim();
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HttpError::InvalidContentLength);
        }
        let n: u64 = v.parse().map_err(|_| HttpError::InvalidContentLength)?;
        match parsed {
            Some(prev) if prev != n => return Err(HttpError::ConflictingFraming),
            _ => parsed = Some(n),
        }
    }
    parsed.ok_or(HttpError::InvalidContentLength)
}

fn parse_transfer_encoding(values: &[&str]) -> Result<(), HttpError> {
    if values.is_empty() {
        return Ok(());
    }
    let mut seen = 0usize;
    for raw in values {
        for token in raw.split(',') {
            let token = token.trim();
            if token.is_empty() {
                return Err(HttpError::UnsupportedTransferEncoding);
            }
            if !token.eq_ignore_ascii_case("chunked") {
                return Err(HttpError::UnsupportedTransferEncoding);
            }
            seen += 1;
        }
    }
    if seen == 1 {
        Ok(())
    } else {
        Err(HttpError::UnsupportedTransferEncoding)
    }
}

/// Determine request body framing; rejects TE+CL and conflicting CL values.
pub fn request_framing(headers: &[Header]) -> Result<BodyFraming, HttpError> {
    let te = header_values(headers, "transfer-encoding");
    let cl = header_values(headers, "content-length");
    if !te.is_empty() {
        if !cl.is_empty() {
            return Err(HttpError::ConflictingFraming);
        }
        parse_transfer_encoding(&te)?;
        return Ok(BodyFraming::Chunked);
    }
    if !cl.is_empty() {
        return Ok(BodyFraming::Length(parse_content_length(&cl)?));
    }
    Ok(BodyFraming::None)
}

/// Determine response body framing using RFC 9112 rules.
pub fn response_framing(
    request_method: &str,
    status: u16,
    headers: &[Header],
) -> Result<BodyFraming, HttpError> {
    if request_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        return Ok(BodyFraming::None);
    }
    let te = header_values(headers, "transfer-encoding");
    let cl = header_values(headers, "content-length");
    if !te.is_empty() {
        // A response may be chunked even if a broken upstream sent both; TE wins
        // per RFC 9112 §6.3, but we require the only coding to be chunked.
        parse_transfer_encoding(&te)?;
        return Ok(BodyFraming::Chunked);
    }
    if !cl.is_empty() {
        return Ok(BodyFraming::Length(parse_content_length(&cl)?));
    }
    Ok(BodyFraming::UntilEof)
}

/// Copy exactly `len` bytes from `r` to `w` without buffering the whole body.
pub async fn relay_exact<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    r: &mut R,
    w: &mut W,
    mut len: u64,
) -> Result<(), HttpError> {
    let mut buf = [0u8; 8192];
    while len > 0 {
        let want = (len as usize).min(buf.len());
        let n = r.read(&mut buf[..want]).await.map_err(io_err)?;
        if n == 0 {
            return Err(HttpError::UnexpectedEof);
        }
        w.write_all(&buf[..n]).await.map_err(io_err)?;
        len -= n as u64;
    }
    Ok(())
}

async fn read_crlf<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<(), HttpError> {
    let mut crlf = [0u8; 2];
    let mut got = 0usize;
    while got < 2 {
        let n = r.read(&mut crlf[got..]).await.map_err(io_err)?;
        if n == 0 {
            return Err(HttpError::UnexpectedEof);
        }
        got += n;
    }
    if &crlf == b"\r\n" {
        Ok(())
    } else {
        Err(HttpError::InvalidChunked)
    }
}

async fn read_chunk_line<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<String, HttpError> {
    let mut buf = Vec::new();
    let n = r.read_until(b'\n', &mut buf).await.map_err(io_err)?;
    if n == 0 {
        return Err(HttpError::UnexpectedEof);
    }
    if n > 1024 {
        return Err(HttpError::InvalidChunked);
    }
    if buf.last() != Some(&b'\n') {
        return Err(HttpError::UnexpectedEof);
    }
    buf.pop();
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.contains(&b'\r') {
        return Err(HttpError::InvalidChunked);
    }
    String::from_utf8(buf).map_err(|_| HttpError::InvalidChunked)
}

fn parse_chunk_size(line: &str) -> Result<u64, HttpError> {
    let size_part = line.split(';').next().unwrap_or("").trim();
    if size_part.is_empty() || size_part.len() > 16 {
        return Err(HttpError::InvalidChunked);
    }
    if !size_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(HttpError::InvalidChunked);
    }
    u64::from_str_radix(size_part, 16).map_err(|_| HttpError::InvalidChunked)
}

/// Relay a chunked body from `r` to `w`, validating chunk framing and trailers.
pub async fn relay_chunked<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    r: &mut R,
    w: &mut W,
) -> Result<(), HttpError> {
    loop {
        let line = read_chunk_line(r).await?;
        let size = parse_chunk_size(&line)?;
        w.write_all(format!("{size:x}\r\n").as_bytes())
            .await
            .map_err(io_err)?;
        if size == 0 {
            // Trailer section ends with an empty line.
            loop {
                let trailer = read_chunk_line(r).await?;
                if trailer.is_empty() {
                    w.write_all(b"\r\n").await.map_err(io_err)?;
                    return Ok(());
                }
                w.write_all(trailer.as_bytes()).await.map_err(io_err)?;
                w.write_all(b"\r\n").await.map_err(io_err)?;
            }
        }
        relay_exact(r, w, size).await?;
        read_crlf(r).await?;
        w.write_all(b"\r\n").await.map_err(io_err)?;
    }
}

/// Relay until the upstream closes the connection (response with no framing).
pub async fn relay_until_eof<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    r: &mut R,
    w: &mut W,
) -> Result<(), HttpError> {
    tokio::io::copy(r, w).await.map_err(io_err)?;
    Ok(())
}
