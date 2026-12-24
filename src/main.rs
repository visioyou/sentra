//! Sentra: a fast website security scanner.
//!
//! Checks HTTPS, security headers, the TLS certificate, cookie flags, and
//! mixed content for a site the user enters, then returns a score with
//! clear recommendations. Sentra only reads public responses; it never
//! exploits, brute forces, or probes beyond normal page requests.

use serde::Serialize;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const USER_AGENT: &str = concat!("Sentra/", env!("CARGO_PKG_VERSION"), " (+https://github.com/visioyou/sentra)");

// ---------------------------------------------------------------------------
// Report types
// ---------------------------------------------------------------------------

#[derive(Serialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Status {
    Pass,
    Warn,
    Fail,
    Info,
}

#[derive(Serialize, Clone)]
struct Check {
    id: &'static str,
    title: &'static str,
    status: Status,
    detail: String,
    recommendation: Option<String>,
    points: f64,
    max_points: f64,
}

impl Check {
    fn new(
        id: &'static str,
        title: &'static str,
        status: Status,
        detail: impl Into<String>,
        recommendation: Option<&str>,
        max_points: f64,
    ) -> Self {
        let points = match status {
            Status::Pass => max_points,
            Status::Warn => max_points / 2.0,
            Status::Fail => 0.0,
            Status::Info => max_points,
        };
        Check {
            id,
            title,
            status,
            detail: detail.into(),
            recommendation: recommendation.map(str::to_string),
            points,
            max_points,
        }
    }
}

#[derive(Serialize, Clone)]
struct TlsInfo {
    protocol: String,
    cipher_suite: String,
    issuer: String,
    subject: String,
    valid_from: String,
    valid_until: String,
    days_remaining: i64,
}

#[derive(Serialize, Clone)]
struct Report {
    url: String,
    final_url: String,
    status_code: u16,
    score: u32,
    grade: &'static str,
    checks: Vec<Check>,
    tls: Option<TlsInfo>,
    scanned_at: String,
    duration_ms: u128,
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Format a unix timestamp as YYYY-MM-DD (UTC) without a date crate.
fn format_date(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    // Civil-from-days algorithm (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn format_datetime(unix: i64) -> String {
    let secs = unix.rem_euclid(86_400);
    format!(
        "{} {:02}:{:02}:{:02} UTC",
        format_date(unix),
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

#[derive(Clone, Debug)]
struct ParsedUrl {
    scheme: String,
    host: String,
    port: Option<u16>,
    path: String,
}

impl ParsedUrl {
    fn parse(raw: &str) -> Result<ParsedUrl, String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err("Enter a website address first.".into());
        }
        let with_scheme = if raw.contains("://") {
            raw.to_string()
        } else {
            format!("https://{raw}")
        };
        let (scheme, rest) = with_scheme
            .split_once("://")
            .ok_or("That does not look like a valid URL.")?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err("Only http:// and https:// sites can be scanned.".into());
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        // Strip any userinfo; credentials never belong in a scan target.
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let (h, tail) = stripped
                .split_once(']')
                .ok_or("That does not look like a valid URL.")?;
            let port = tail
                .strip_prefix(':')
                .map(|p| p.parse::<u16>().map_err(|_| "Invalid port in URL.".to_string()))
                .transpose()?;
            (h.to_string(), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            (
                h.to_string(),
                Some(p.parse::<u16>().map_err(|_| "Invalid port in URL.".to_string())?),
            )
        } else {
            (authority.to_string(), None)
        };
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.contains(char::is_whitespace) {
            return Err("That does not look like a valid URL.".into());
        }
        // Never scan cloud metadata endpoints.
        if host == "169.254.169.254" || host == "metadata.google.internal" {
            return Err("That address cannot be scanned.".into());
        }
        Ok(ParsedUrl {
            scheme,
            host,
            port,
            path: if path.is_empty() { "/".into() } else { path.into() },
        })
    }

    fn authority(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{}", self.host, p),
            None => self.host.clone(),
        }
    }

    fn to_string(&self) -> String {
        format!("{}://{}{}", self.scheme, self.authority(), self.path)
    }

    fn resolve_redirect(&self, location: &str) -> Option<ParsedUrl> {
        let location = location.trim();
        if location.contains("://") {
            ParsedUrl::parse(location).ok()
        } else if let Some(rest) = location.strip_prefix("//") {
            ParsedUrl::parse(&format!("{}://{}", self.scheme, rest)).ok()
        } else if location.starts_with('/') {
            let mut next = self.clone();
            next.path = location.to_string();
            Some(next)
        } else {
            let mut next = self.clone();
            let base = self.path.rsplit('/').next().unwrap_or("");
            let dir = &self.path[..self.path.len() - base.len()];
            next.path = format!("{dir}{location}");
            Some(next)
        }
    }
}

// ---------------------------------------------------------------------------
// Fetching
// ---------------------------------------------------------------------------

struct Fetched {
    final_url: ParsedUrl,
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Fetched {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn headers_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

fn proxy_url() -> Option<String> {
    for key in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim().to_string();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn is_local_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

#[allow(deprecated)] // ring provider; post-quantum key exchange is not needed here
fn tls_client_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Also trust the operating system store, so scans work behind
    // corporate proxies that present their own CA.
    {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// Minimal HTTP/1.1 GET client. Sentra only ever reads one page, so a
/// small client over TcpStream + rustls keeps the binary lean and gives
/// full control over redirects, headers, and proxy tunnelling.
fn fetch_once(url: &ParsedUrl) -> Result<(u16, Vec<(String, String)>, String), String> {
    let port = url.port.unwrap_or(if url.scheme == "https" { 443 } else { 80 });
    // Plain HTTP through a proxy uses absolute-form requests; HTTPS and
    // direct connections use origin-form.
    let use_proxy_form = url.scheme == "http" && !is_local_host(&url.host) && proxy_url().is_some();
    let sock = if use_proxy_form {
        let proxy = proxy_url().unwrap();
        let parsed = ParsedUrl::parse(&proxy)
            .map_err(|_| "The proxy address in the environment is not valid.".to_string())?;
        TcpStream::connect((parsed.host.as_str(), parsed.port.unwrap_or(8080)))
            .map_err(|e| format!("Could not connect to the proxy: {e}"))?
    } else {
        connect_tcp(&url.host, port)?
    };
    sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(8))).ok();

    let target = if use_proxy_form {
        url.to_string()
    } else {
        url.path.clone()
    };
    let mut request = format!(
        "GET {target} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept: text/html,application/xhtml+xml,*/*;q=0.8\r\nAccept-Encoding: gzip\r\nConnection: close\r\n",
        url.authority()
    );
    if use_proxy_form {
        if let Some(proxy) = proxy_url() {
            if let Some((_, rest)) = proxy.split_once("://") {
                if let Some((userinfo, _)) = rest.rsplit_once('@') {
                    request.push_str(&format!(
                        "Proxy-Authorization: Basic {}\r\n",
                        base64(userinfo.as_bytes())
                    ));
                }
            }
        }
    }
    request.push_str("\r\n");

    let raw = if url.scheme == "https" {
        let server_name = rustls::pki_types::ServerName::try_from(url.host.clone())
            .map_err(|_| "Invalid host name for TLS.".to_string())?;
        let mut conn = rustls::ClientConnection::new(tls_client_config(), server_name)
            .map_err(|e| format!("TLS setup failed: {e}"))?;
        let mut sock = sock;
        let mut stream = rustls::Stream::new(&mut conn, &mut sock);
        stream
            .write_all(request.as_bytes())
            .map_err(|e| format!("Could not reach {}: {e}", url.host))?;
        read_response(&mut stream, &url.host)?
    } else {
        let mut sock = sock;
        sock.write_all(request.as_bytes())
            .map_err(|e| format!("Could not reach {}: {e}", url.host))?;
        read_response(&mut sock, &url.host)?
    };
    parse_response(&raw, &url.host)
}

fn read_response(stream: &mut dyn Read, host: &str) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 4 * 1024 * 1024 {
                    break;
                }
                // Stop early once a Content-Length body is complete.
                if let Some(head_end) = find_subslice(&raw, b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
                    if let Some(len) = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                    {
                        if raw.len() >= head_end + 4 + len {
                            break;
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if raw.is_empty() {
                    return Err(format!("Timed out waiting for {host}."));
                }
                break;
            }
            Err(_) => {
                // Servers often close without a TLS close_notify after the
                // body; treat whatever arrived as the response.
                if raw.is_empty() {
                    return Err(format!("Could not reach {host}: connection closed."));
                }
                break;
            }
        }
    }
    if raw.is_empty() {
        return Err(format!("{host} sent an empty response."));
    }
    Ok(raw)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn parse_response(
    raw: &[u8],
    host: &str,
) -> Result<(u16, Vec<(String, String)>, String), String> {
    let head_end = find_subslice(raw, b"\r\n\r\n")
        .ok_or_else(|| format!("{host} sent a response Sentra could not parse."))?;
    let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("{host} sent a response Sentra could not parse."))?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    let mut body_bytes = raw[head_end + 4..].to_vec();
    let header_value = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default()
    };
    if header_value("transfer-encoding").contains("chunked") {
        body_bytes = decode_chunked(&body_bytes);
    }
    if header_value("content-encoding").contains("gzip") {
        let mut decoded = Vec::new();
        if flate2::read::GzDecoder::new(&body_bytes[..])
            .take(2 * 1024 * 1024)
            .read_to_end(&mut decoded)
            .is_ok()
        {
            body_bytes = decoded;
        }
    }
    body_bytes.truncate(2 * 1024 * 1024);
    Ok((status, headers, String::from_utf8_lossy(&body_bytes).to_string()))
}

fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let Some(line_end) = find_subslice(&data[pos..], b"\r\n") else {
            break;
        };
        let size_str = String::from_utf8_lossy(&data[pos..pos + line_end]).to_string();
        let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or("0"), 16)
            .unwrap_or(0);
        pos += line_end + 2;
        if size == 0 || pos >= data.len() {
            break;
        }
        let take = size.min(data.len() - pos);
        out.extend_from_slice(&data[pos..pos + take]);
        pos += take + 2; // chunk data plus trailing CRLF
    }
    out
}

fn fetch_following(start: &ParsedUrl) -> Result<Fetched, String> {
    let mut current = start.clone();
    for _ in 0..6 {
        let (status, headers, body) = fetch_once(&current)?;
        let location = headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.clone());
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = location {
                if let Some(next) = current.resolve_redirect(&loc) {
                    current = next;
                    continue;
                }
            }
        }
        return Ok(Fetched {
            final_url: current,
            status,
            headers,
            body,
        });
    }
    Err("Too many redirects (more than 5).".into())
}

// ---------------------------------------------------------------------------
// TLS certificate
// ---------------------------------------------------------------------------

/// Open a TCP connection to host:port, tunnelling through the HTTP proxy
/// from the environment when one is configured (and the host is not local).
fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
    if is_local_host(host) {
        return TcpStream::connect((host, port))
            .map_err(|e| format!("Could not open a TLS connection: {e}"));
    }
    let Some(proxy) = proxy_url() else {
        return TcpStream::connect((host, port))
            .map_err(|e| format!("Could not open a TLS connection: {e}"));
    };
    let parsed = ParsedUrl::parse(&proxy)
        .map_err(|_| "The proxy address in the environment is not valid.".to_string())?;
    let proxy_port = parsed.port.unwrap_or(8080);
    let mut sock = TcpStream::connect((parsed.host.as_str(), proxy_port))
        .map_err(|e| format!("Could not connect to the proxy: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(8))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(8))).ok();

    let mut request = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: keep-alive\r\n"
    );
    // Proxy credentials, when present, travel only to the proxy itself.
    if let Some((_, rest)) = proxy.split_once("://") {
        if let Some((userinfo, _)) = rest.rsplit_once('@') {
            request.push_str(&format!(
                "Proxy-Authorization: Basic {}\r\n",
                base64(userinfo.as_bytes())
            ));
        }
    }
    request.push_str("\r\n");
    sock.write_all(request.as_bytes())
        .map_err(|e| format!("Proxy tunnel failed: {e}"))?;

    // Read the proxy response head.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
        match sock.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => head.push(byte[0]),
            Err(e) => return Err(format!("Proxy tunnel failed: {e}")),
        }
    }
    let head = String::from_utf8_lossy(&head);
    if head.contains(" 200") {
        Ok(sock)
    } else {
        Err("The proxy refused the TLS tunnel.".into())
    }
}

fn base64(input: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn tls_info(host: &str, port: u16) -> Result<TlsInfo, String> {
    let config = tls_client_config();
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| "Invalid host name for TLS.".to_string())?;
    let mut conn = rustls::ClientConnection::new(config, server_name)
        .map_err(|e| format!("TLS setup failed: {e}"))?;
    let mut sock = connect_tcp(host, port)?;
    sock.set_read_timeout(Some(Duration::from_secs(8))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(8))).ok();
    let mut stream = rustls::Stream::new(&mut conn, &mut sock);
    let _ = stream.write_all(
        format!("HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n\r\n").as_bytes(),
    );
    let mut buf = [0u8; 512];
    let _ = stream.read(&mut buf);

    let certs = conn
        .peer_certificates()
        .ok_or("The server did not present a certificate.")?;
    let leaf = certs.first().ok_or("The server did not present a certificate.")?;
    let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|_| "Could not parse the TLS certificate.".to_string())?;
    let validity = cert.validity();
    let not_before = validity.not_before.timestamp();
    let not_after = validity.not_after.timestamp();
    let name_of = |dn: &x509_parser::x509::X509Name| -> String {
        dn.iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_string)
            .unwrap_or_else(|| dn.to_string())
    };
    Ok(TlsInfo {
        protocol: conn
            .protocol_version()
            .map(|v| {
                format!("{v:?}")
                    .replace("TLSv1_3", "TLS 1.3")
                    .replace("TLSv1_2", "TLS 1.2")
            })
            .unwrap_or_else(|| "unknown".into()),
        cipher_suite: conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite()))
            .unwrap_or_else(|| "unknown".into()),
        issuer: name_of(cert.issuer()),
        subject: name_of(cert.subject()),
        valid_from: format_date(not_before),
        valid_until: format_date(not_after),
        days_remaining: (not_after - now_unix()) / 86_400,
    })
}

// ---------------------------------------------------------------------------
// The scan itself
// ---------------------------------------------------------------------------

fn scan(raw_url: &str) -> Result<Report, String> {
    let started = std::time::Instant::now();
    let start = ParsedUrl::parse(raw_url)?;
    let fetched = fetch_following(&start)?;
    let final_url = fetched.final_url.clone();
    let is_https = final_url.scheme == "https";
    let mut checks: Vec<Check> = Vec::new();

    // 1. HTTPS
    if is_https {
        checks.push(Check::new(
            "https",
            "HTTPS",
            Status::Pass,
            format!("The site is served over HTTPS ({}).", final_url.to_string()),
            None,
            15.0,
        ));
    } else {
        checks.push(Check::new(
            "https",
            "HTTPS",
            Status::Fail,
            "The site is served over plain HTTP. Traffic can be read or changed in transit.",
            Some("Install a TLS certificate (for example from Let's Encrypt) and serve the site over HTTPS."),
            15.0,
        ));
    }

    // 2. HTTP redirects to HTTPS
    let http_probe = ParsedUrl {
        scheme: "http".into(),
        host: final_url.host.clone(),
        port: None,
        path: "/".into(),
    };
    match fetch_once(&http_probe) {
        Ok((status, headers, _)) => {
            let location = headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            if matches!(status, 301 | 302 | 303 | 307 | 308)
                && location.to_ascii_lowercase().starts_with("https://")
            {
                checks.push(Check::new(
                    "http_redirect",
                    "HTTP redirects to HTTPS",
                    Status::Pass,
                    format!("http://{} redirects to HTTPS.", final_url.host),
                    None,
                    10.0,
                ));
            } else if (200..400).contains(&status) {
                checks.push(Check::new(
                    "http_redirect",
                    "HTTP redirects to HTTPS",
                    Status::Fail,
                    format!("http://{} answers without redirecting to HTTPS.", final_url.host),
                    Some("Redirect every HTTP request to the HTTPS version with a 301 response."),
                    10.0,
                ));
            } else {
                checks.push(Check::new(
                    "http_redirect",
                    "HTTP redirects to HTTPS",
                    Status::Info,
                    format!("The HTTP version answered with status {status}."),
                    None,
                    10.0,
                ));
            }
        }
        Err(_) => {
            checks.push(Check::new(
                "http_redirect",
                "HTTP redirects to HTTPS",
                Status::Info,
                "The plain HTTP version does not answer, which is acceptable when HTTPS works.",
                None,
                10.0,
            ));
        }
    }

    // 3. HSTS
    match fetched.header("strict-transport-security") {
        Some(value) => {
            let max_age: i64 = value
                .split(';')
                .filter_map(|part| part.trim().strip_prefix("max-age="))
                .filter_map(|n| n.trim().parse().ok())
                .next()
                .unwrap_or(0);
            if max_age >= 15_552_000 {
                checks.push(Check::new(
                    "hsts",
                    "Strict-Transport-Security (HSTS)",
                    Status::Pass,
                    format!("HSTS is set with max-age={max_age}."),
                    None,
                    10.0,
                ));
            } else {
                checks.push(Check::new(
                    "hsts",
                    "Strict-Transport-Security (HSTS)",
                    Status::Warn,
                    format!("HSTS max-age is only {max_age} seconds."),
                    Some("Raise HSTS max-age to at least 15552000 (180 days) and add includeSubDomains."),
                    10.0,
                ));
            }
        }
        None => checks.push(Check::new(
            "hsts",
            "Strict-Transport-Security (HSTS)",
            if is_https { Status::Fail } else { Status::Info },
            "No Strict-Transport-Security header was sent.",
            Some("Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses."),
            10.0,
        )),
    }

    // 4. Content-Security-Policy
    match fetched.header("content-security-policy") {
        Some(csp) => {
            let lower = csp.to_ascii_lowercase();
            let weak: Vec<&str> = ["'unsafe-inline'", "'unsafe-eval'"]
                .into_iter()
                .filter(|w| lower.contains(w))
                .collect();
            if weak.is_empty() {
                checks.push(Check::new(
                    "csp",
                    "Content-Security-Policy",
                    Status::Pass,
                    "A Content-Security-Policy header is present without unsafe-inline or unsafe-eval.",
                    None,
                    15.0,
                ));
            } else {
                checks.push(Check::new(
                    "csp",
                    "Content-Security-Policy",
                    Status::Warn,
                    format!("CSP is present but allows {}.", weak.join(" and ")),
                    Some("Remove unsafe-inline and unsafe-eval from the policy; use nonces or hashes for inline scripts."),
                    15.0,
                ));
            }
        }
        None => checks.push(Check::new(
            "csp",
            "Content-Security-Policy",
            Status::Fail,
            "No Content-Security-Policy header was sent, so injected scripts have no second line of defence.",
            Some("Add a Content-Security-Policy that only allows scripts and styles from your own origin."),
            15.0,
        )),
    }

    // 5. X-Content-Type-Options
    match fetched.header("x-content-type-options") {
        Some(v) if v.trim().eq_ignore_ascii_case("nosniff") => checks.push(Check::new(
            "nosniff",
            "X-Content-Type-Options",
            Status::Pass,
            "X-Content-Type-Options: nosniff is set.",
            None,
            5.0,
        )),
        _ => checks.push(Check::new(
            "nosniff",
            "X-Content-Type-Options",
            Status::Fail,
            "X-Content-Type-Options: nosniff is missing, so browsers may sniff content types.",
            Some("Send X-Content-Type-Options: nosniff on every response."),
            5.0,
        )),
    }

    // 6. Clickjacking protection
    let frame_options = fetched.header("x-frame-options");
    let csp_frame = fetched
        .header("content-security-policy")
        .map(|c| c.to_ascii_lowercase().contains("frame-ancestors"))
        .unwrap_or(false);
    if frame_options.is_some() || csp_frame {
        checks.push(Check::new(
            "frame",
            "Clickjacking protection",
            Status::Pass,
            if csp_frame {
                "CSP frame-ancestors restricts who can embed this page.".into()
            } else {
                format!("X-Frame-Options: {} is set.", frame_options.unwrap_or(""))
            },
            None,
            10.0,
        ));
    } else {
        checks.push(Check::new(
            "frame",
            "Clickjacking protection",
            Status::Fail,
            "Neither X-Frame-Options nor CSP frame-ancestors was sent, so the page can be framed by other sites.",
            Some("Send X-Frame-Options: SAMEORIGIN or a CSP frame-ancestors directive."),
            10.0,
        ));
    }

    // 7. Referrer-Policy
    match fetched.header("referrer-policy") {
        Some(v) => checks.push(Check::new(
            "referrer",
            "Referrer-Policy",
            Status::Pass,
            format!("Referrer-Policy: {} is set.", v.trim()),
            None,
            5.0,
        )),
        None => checks.push(Check::new(
            "referrer",
            "Referrer-Policy",
            Status::Warn,
            "No Referrer-Policy header was sent, so full URLs may leak to other sites.",
            Some("Send Referrer-Policy: strict-origin-when-cross-origin."),
            5.0,
        )),
    }

    // 8. Permissions-Policy
    match fetched.header("permissions-policy") {
        Some(_) => checks.push(Check::new(
            "permissions",
            "Permissions-Policy",
            Status::Pass,
            "A Permissions-Policy header limits browser features such as camera and microphone.",
            None,
            5.0,
        )),
        None => checks.push(Check::new(
            "permissions",
            "Permissions-Policy",
            Status::Warn,
            "No Permissions-Policy header was sent.",
            Some("Send a Permissions-Policy that disables features the site does not use, for example camera=(), microphone=(), geolocation=()."),
            5.0,
        )),
    }

    // 9. TLS certificate
    let mut tls = None;
    if is_https {
        let port = final_url.port.unwrap_or(443);
        match tls_info(&final_url.host, port) {
            Ok(info) => {
                let (status, detail, rec) = if info.days_remaining < 0 {
                    (
                        Status::Fail,
                        format!("The certificate expired on {}.", info.valid_until),
                        Some("Renew the TLS certificate immediately."),
                    )
                } else if info.days_remaining < 30 {
                    (
                        Status::Warn,
                        format!(
                            "The certificate from {} expires in {} days ({}).",
                            info.issuer, info.days_remaining, info.valid_until
                        ),
                        Some("Renew the certificate soon and automate renewal so it cannot lapse."),
                    )
                } else {
                    (
                        Status::Pass,
                        format!(
                            "{} certificate from {}, valid until {} ({} days left).",
                            info.protocol, info.issuer, info.valid_until, info.days_remaining
                        ),
                        None,
                    )
                };
                checks.push(Check::new("tls", "TLS certificate", status, detail, rec, 15.0));
                tls = Some(info);
            }
            Err(e) => checks.push(Check::new(
                "tls",
                "TLS certificate",
                Status::Fail,
                format!("The TLS handshake could not be verified: {e}"),
                Some("Use a certificate from a public authority that matches the host name."),
                15.0,
            )),
        }
    } else {
        checks.push(Check::new(
            "tls",
            "TLS certificate",
            Status::Fail,
            "There is no TLS certificate because the site does not use HTTPS.",
            Some("Install a TLS certificate and serve the site over HTTPS."),
            15.0,
        ));
    }

    // 10. Cookie flags
    let cookies = fetched.headers_all("set-cookie");
    if cookies.is_empty() {
        checks.push(Check::new(
            "cookies",
            "Cookie flags",
            Status::Info,
            "The page set no cookies, so there are no cookie flags to check.",
            None,
            5.0,
        ));
    } else {
        let mut problems: Vec<String> = Vec::new();
        for cookie in &cookies {
            let name = cookie.split('=').next().unwrap_or("cookie").trim();
            let lower = cookie.to_ascii_lowercase();
            if is_https && !lower.contains("secure") {
                problems.push(format!("{name} has no Secure flag"));
            }
            if !lower.contains("httponly") {
                problems.push(format!("{name} has no HttpOnly flag"));
            }
            if !lower.contains("samesite") {
                problems.push(format!("{name} has no SameSite attribute"));
            }
        }
        if problems.is_empty() {
            checks.push(Check::new(
                "cookies",
                "Cookie flags",
                Status::Pass,
                format!("All {} cookie(s) use Secure, HttpOnly, and SameSite.", cookies.len()),
                None,
                5.0,
            ));
        } else {
            checks.push(Check::new(
                "cookies",
                "Cookie flags",
                Status::Warn,
                format!("{}.", problems.join("; ")),
                Some("Set Secure, HttpOnly, and SameSite=Lax (or Strict) on every cookie."),
                5.0,
            ));
        }
    }

    // 11. Mixed content
    if is_https {
        let body_lower = fetched.body.to_ascii_lowercase();
        let mut found: Vec<String> = Vec::new();
        for needle in [
            "src=\"http://",
            "src='http://",
            "href=\"http://",
            "href='http://",
            "url(http://",
        ] {
            let mut from = 0;
            while let Some(pos) = body_lower[from..].find(needle) {
                let start = from + pos + needle.len();
                let snippet: String = fetched.body[start..].chars().take(60).collect();
                let clean: String = snippet
                    .split(|c| c == '"' || c == '\'' || c == ')' || c == ' ' || c == '>')
                    .next()
                    .unwrap_or("")
                    .to_string();
                if !clean.is_empty() {
                    found.push(format!("http://{clean}"));
                }
                from = start;
                if found.len() >= 20 {
                    break;
                }
            }
        }
        found.sort();
        found.dedup();
        if found.is_empty() {
            checks.push(Check::new(
                "mixed_content",
                "Mixed content",
                Status::Pass,
                "No plain HTTP resources were found on the HTTPS page.",
                None,
                5.0,
            ));
        } else {
            let shown = found.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
            checks.push(Check::new(
                "mixed_content",
                "Mixed content",
                Status::Fail,
                format!(
                    "{} HTTP resource(s) load on this HTTPS page, for example {shown}.",
                    found.len()
                ),
                Some("Load every script, style, image, and font over HTTPS."),
                5.0,
            ));
        }
    } else {
        checks.push(Check::new(
            "mixed_content",
            "Mixed content",
            Status::Info,
            "Mixed content only applies once the page itself uses HTTPS.",
            None,
            5.0,
        ));
    }

    // 12. Information disclosure (not scored)
    let mut disclosures = Vec::new();
    if let Some(server) = fetched.header("server") {
        if server.chars().any(|c| c.is_ascii_digit()) {
            disclosures.push(format!("Server: {}", server.trim()));
        }
    }
    if let Some(powered) = fetched.header("x-powered-by") {
        disclosures.push(format!("X-Powered-By: {}", powered.trim()));
    }
    if disclosures.is_empty() {
        checks.push(Check::new(
            "disclosure",
            "Version disclosure",
            Status::Info,
            "No server version headers were exposed.",
            None,
            0.0,
        ));
    } else {
        checks.push(Check::new(
            "disclosure",
            "Version disclosure",
            Status::Info,
            format!("The response reveals {}.", disclosures.join(" and ")),
            Some("Hide version numbers in Server and X-Powered-By headers; they help attackers pick known exploits."),
            0.0,
        ));
    }

    let total: f64 = checks.iter().map(|c| c.max_points).sum();
    let earned: f64 = checks.iter().map(|c| c.points).sum();
    let score = if total > 0.0 {
        (earned / total * 100.0).round() as u32
    } else {
        0
    };
    let grade = match score {
        95..=100 => "A+",
        90..=94 => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    };

    Ok(Report {
        url: start.to_string(),
        final_url: final_url.to_string(),
        status_code: fetched.status,
        score,
        grade,
        checks,
        tls,
        scanned_at: format_datetime(now_unix()),
        duration_ms: started.elapsed().as_millis(),
    })
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

fn print_report(report: &Report) {
    let tty = std::env::var_os("NO_COLOR").is_none() && std::env::var_os("TERM").is_some();
    let (green, yellow, red, dim, bold, reset) = if tty {
        ("\x1b[32m", "\x1b[33m", "\x1b[31m", "\x1b[2m", "\x1b[1m", "\x1b[0m")
    } else {
        ("", "", "", "", "", "")
    };
    println!("\n{bold}Sentra{reset} security scan");
    println!(
        "{dim}Target:{reset} {}  {dim}(HTTP {}){reset}",
        report.final_url, report.status_code
    );
    println!(
        "{dim}Scanned:{reset} {} in {} ms\n",
        report.scanned_at, report.duration_ms
    );
    for check in &report.checks {
        let (mark, color) = match check.status {
            Status::Pass => ("✓", green),
            Status::Warn => ("!", yellow),
            Status::Fail => ("✗", red),
            Status::Info => ("i", dim),
        };
        println!("  {color}{mark}{reset} {bold}{}{reset}", check.title);
        println!("    {}", check.detail);
        if let Some(rec) = &check.recommendation {
            println!("    {dim}Fix:{reset} {rec}");
        }
    }
    let filled = (report.score as usize * 30) / 100;
    let bar: String = "█".repeat(filled) + &"░".repeat(30 - filled);
    let color = if report.score >= 80 {
        green
    } else if report.score >= 60 {
        yellow
    } else {
        red
    };
    println!(
        "\n{bold}Score:{reset} {color}{}/100 ({}){reset}  {color}{bar}{reset}\n",
        report.score, report.grade
    );
}

fn usage() {
    println!(
        "Sentra {VERSION}: website security scanner\n\n\
         USAGE:\n  \
         sentra scan <url> [--json] [--fail-under <score>]\n  \
         sentra serve [--port <port>]\n  \
         sentra --help\n  \
         sentra --version\n\n\
         EXAMPLES:\n  \
         sentra scan example.com\n  \
         sentra scan https://example.com --json\n  \
         sentra serve --port 8787\n\n\
         Only scan sites you own or have permission to test."
    );
}

// ---------------------------------------------------------------------------
// Web dashboard
// ---------------------------------------------------------------------------

const INDEX_HTML: &str = include_str!("../static/index.html");
const LOGO_SVG: &str = include_str!("../static/logo.svg");

fn serve(port: u16) {
    let server = match tiny_http::Server::http(("127.0.0.1", port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Could not start the dashboard on port {port}: {e}");
            std::process::exit(1);
        }
    };
    println!("Sentra dashboard: http://127.0.0.1:{port}");
    println!("Press Ctrl+C to stop.");
    for mut request in server.incoming_requests() {
        let method = request.method().clone();
        let url = request.url().split('?').next().unwrap_or("/").to_string();
        let (status, content_type, body) = match (method, url.as_str()) {
            (tiny_http::Method::Get, "/") => {
                (200, "text/html; charset=utf-8", INDEX_HTML.to_string())
            }
            (tiny_http::Method::Get, "/logo.svg") => (200, "image/svg+xml", LOGO_SVG.to_string()),
            (tiny_http::Method::Get, "/api/health") => (
                200,
                "application/json",
                format!("{{\"ok\":true,\"version\":\"{VERSION}\"}}"),
            ),
            (tiny_http::Method::Post, "/api/scan") => {
                let mut payload = String::new();
                let _ = request
                    .as_reader()
                    .take(16 * 1024)
                    .read_to_string(&mut payload);
                let target = serde_json::from_str::<serde_json::Value>(&payload)
                    .ok()
                    .and_then(|v| v.get("url").and_then(|u| u.as_str()).map(str::to_string))
                    .unwrap_or_default();
                match scan(&target) {
                    Ok(report) => (
                        200,
                        "application/json",
                        serde_json::to_string(&report).unwrap_or_else(|_| "{}".into()),
                    ),
                    Err(e) => (
                        400,
                        "application/json",
                        serde_json::json!({ "error": e }).to_string(),
                    ),
                }
            }
            _ => (
                404,
                "application/json",
                "{\"error\":\"Not found.\"}".to_string(),
            ),
        };
        let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], content_type.as_bytes())
            .expect("valid header");
        let response = tiny_http::Response::from_string(body)
            .with_status_code(status)
            .with_header(header);
        let _ = request.respond(response);
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => serve(8787),
        Some("serve") => {
            let mut port = 8787u16;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--port" {
                    if let Some(v) = args.get(i + 1) {
                        port = v.parse().unwrap_or_else(|_| {
                            eprintln!("Invalid port: {v}");
                            std::process::exit(2);
                        });
                        i += 1;
                    }
                }
                i += 1;
            }
            serve(port);
        }
        Some("scan") => {
            let target = args.get(1).cloned().unwrap_or_else(|| {
                eprintln!("Usage: sentra scan <url> [--json] [--fail-under <score>]");
                std::process::exit(2);
            });
            let json = args.iter().any(|a| a == "--json");
            let fail_under: Option<u32> = args
                .iter()
                .position(|a| a == "--fail-under")
                .and_then(|i| args.get(i + 1))
                .and_then(|v| v.parse().ok());
            match scan(&target) {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_default()
                        );
                    } else {
                        print_report(&report);
                    }
                    if let Some(threshold) = fail_under {
                        if report.score < threshold {
                            eprintln!(
                                "Score {} is below the required {}.",
                                report.score, threshold
                            );
                            std::process::exit(1);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Scan failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some("--version") | Some("-V") | Some("version") => println!("sentra {VERSION}"),
        Some("--help") | Some("-h") | Some("help") => usage(),
        Some(other) if !other.starts_with('-') => match scan(other) {
            Ok(report) => print_report(&report),
            Err(e) => {
                eprintln!("Scan failed: {e}");
                std::process::exit(1);
            }
        },
        Some(other) => {
            eprintln!("Unknown option: {other}\n");
            usage();
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bare_domain_as_https() {
        let u = ParsedUrl::parse("example.com/path").unwrap();
        assert_eq!(u.scheme, "https");
        assert_eq!(u.host, "example.com");
        assert_eq!(u.path, "/path");
    }

    #[test]
    fn rejects_metadata_endpoint() {
        assert!(ParsedUrl::parse("http://169.254.169.254/latest/meta-data").is_err());
    }

    #[test]
    fn resolves_relative_redirect() {
        let u = ParsedUrl::parse("https://example.com/a/b").unwrap();
        assert_eq!(u.resolve_redirect("/login").unwrap().path, "/login");
        assert_eq!(
            u.resolve_redirect("https://example.org/").unwrap().host,
            "example.org"
        );
    }

    #[test]
    fn formats_dates() {
        assert_eq!(format_date(0), "1970-01-01");
        assert_eq!(format_date(1_798_156_800), "2026-12-25");
    }

    #[test]
    fn warn_scores_half_points() {
        let c = Check::new("x", "X", Status::Warn, "d", None, 10.0);
        assert_eq!(c.points, 5.0);
    }
}
