//! HTTP access for lookups and capture: one shared client, per-source rate
//! limits, response size limits and an in-memory cache seeded from the case.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};

pub const USER_AGENT: &str = concat!("Bananalyst/", env!("CARGO_PKG_VERSION"), " (local investigation workbench)");
pub const DESKTOP_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0";
/// Largest lookup response kept.
pub const MAX_LOOKUP_BYTES: u64 = 32 * 1024 * 1024;
/// Largest capture kept.
pub const MAX_CAPTURE_BYTES: u64 = 100 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedSocks5 {
    host: String,
    port: u16,
    remote_dns: bool,
    auth: Option<(String, String)>,
}

fn parse_socks5_url(url: &str) -> Result<Option<ParsedSocks5>, String> {
    let trimmed = url.trim();
    let (remote_dns, rest) = if let Some(r) = trimmed.strip_prefix("socks5h://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("socks5://") {
        (false, r)
    } else {
        return Ok(None);
    };
    let authority = rest.split('/').next().unwrap_or("");
    let (auth, hostport) = match authority.rsplit_once('@') {
        Some((creds, hp)) => {
            let (u, p) = creds.split_once(':').unwrap_or((creds, ""));
            (Some((u.to_string(), p.to_string())), hp)
        }
        None => (None, authority),
    };
    if hostport.is_empty() {
        return Err("proxy URL is missing a host".into());
    }
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        let (h, tail) = stripped.split_once(']').ok_or_else(|| "invalid IPv6 bracket in proxy URL".to_string())?;
        let port = match tail.strip_prefix(':') {
            Some(ps) => ps.parse::<u16>().map_err(|_| "invalid proxy port".to_string())?,
            None => 1080,
        };
        (h.to_string(), port)
    } else if let Some((h, ps)) = hostport.rsplit_once(':') {
        let port = ps.parse::<u16>().map_err(|_| "invalid proxy port".to_string())?;
        (h.to_string(), port)
    } else {
        (hostport.to_string(), 1080)
    };
    if host.is_empty() {
        return Err("proxy URL is missing a host".into());
    }
    Ok(Some(ParsedSocks5 { host, port, remote_dns, auth }))
}

/// Validate a per-case proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`).
pub fn validate_proxy_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if parse_socks5_url(trimmed)?.is_some() {
        return Ok(());
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        ureq::Proxy::new(trimmed).map_err(|e| format!("invalid proxy URL: {e}"))?;
        return Ok(());
    }
    Err("proxy URL must start with http://, https://, socks5://, or socks5h://".into())
}

/// Strip any embedded `user:pass@` credentials from a proxy URL before writing
/// it to audit logs or UI status badges.
pub fn redact_proxy_url(url: &str) -> String {
    let trimmed = url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return trimmed.to_string();
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let clean_auth = match authority.rsplit_once('@') {
        Some((_, hp)) => format!("***@{hp}"),
        None => authority.to_string(),
    };
    format!("{scheme}://{clean_auth}{path}")
}

/// True if the proxy URL points to a standard local Tor SOCKS5h endpoint.
pub fn is_tor_proxy(url: &str) -> bool {
    if let Ok(Some(s)) = parse_socks5_url(url) {
        s.remote_dns && matches!(s.host.as_str(), "127.0.0.1" | "localhost" | "::1") && matches!(s.port, 9050 | 9150)
    } else {
        false
    }
}

/// What to call a proxy in a message: "Tor", or its address without the user
/// name and password.
pub fn proxy_name(url: &str) -> String {
    if is_tor_proxy(url) {
        "Tor".into()
    } else {
        format!("the proxy {}", redact_proxy_url(url))
    }
}

/// Resolver that skips local DNS completely for `socks5h://` proxies (such as
/// Tor), ensuring hostnames are resolved strictly on the proxy side.
#[derive(Debug, Default)]
struct RemoteDnsResolver;

impl ureq::unversioned::resolver::Resolver for RemoteDnsResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        _timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let port = uri.port_u16().unwrap_or_else(|| if uri.scheme_str() == Some("https") { 443 } else { 80 });
        let mut addrs = self.empty();
        addrs.push(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)));
        Ok(addrs)
    }
}

/// Buffered TCP transport produced by [`Socks5Connector`].
struct Socks5Transport {
    stream: TcpStream,
    buffers: ureq::unversioned::transport::LazyBuffers,
}

impl std::fmt::Debug for Socks5Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5Transport").finish()
    }
}

impl ureq::unversioned::transport::Transport for Socks5Transport {
    fn buffers(&mut self) -> &mut dyn ureq::unversioned::transport::Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: ureq::unversioned::transport::NextTimeout) -> Result<(), ureq::Error> {
        use ureq::unversioned::transport::Buffers;
        let timeout = timeout.for_write();
        if timeout.after.is_zero() {
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        let _ = self.stream.set_write_timeout(timeout.not_zero().map(|d| *d));
        let data = &self.buffers.output()[..amount];
        self.stream.write_all(data).map_err(|e| {
            if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
                ureq::Error::Timeout(timeout.reason)
            } else {
                ureq::Error::Io(e)
            }
        })
    }

    fn await_input(&mut self, timeout: ureq::unversioned::transport::NextTimeout) -> Result<bool, ureq::Error> {
        use ureq::unversioned::transport::Buffers;
        let timeout = timeout.for_read();
        if timeout.after.is_zero() {
            return Err(ureq::Error::Timeout(timeout.reason));
        }
        let _ = self.stream.set_read_timeout(timeout.not_zero().map(|d| *d));
        let buf = self.buffers.input_append_buf();
        let n = loop {
            match self.stream.read(buf) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
                    return Err(ureq::Error::Timeout(timeout.reason));
                }
                Err(e) => return Err(ureq::Error::Io(e)),
            }
        };
        self.buffers.input_appended(n);
        Ok(n > 0)
    }

    fn is_open(&mut self) -> bool {
        // Conservative: close idle SOCKS5 tunnels after use so Tor circuits stay fresh.
        false
    }
}

/// RFC 1928 / RFC 1929 SOCKS5 connector for `ureq` (zero external crates).
#[derive(Debug, Clone)]
struct Socks5Connector {
    proxy: ParsedSocks5,
}

fn socks5_handshake_io<S: Read + Write>(
    stream: &mut S,
    target_host: &str,
    target_port: u16,
    remote_dns: bool,
    resolved_ip: Option<IpAddr>,
    auth: Option<&(String, String)>,
) -> io::Result<()> {
    // 1. Method negotiation (RFC 1928 §3).
    if auth.is_some() {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02])?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00])?;
    }
    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp)?;
    if method_resp[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 greeting reply"));
    }
    match method_resp[1] {
        0x00 => {}
        0x02 => {
            // RFC 1929 username/password sub-negotiation.
            let Some((user, pass)) = auth else {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 proxy requires authentication"));
            };
            if user.len() > 255 || pass.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "SOCKS5 credentials exceed 255 bytes"));
            }
            let mut auth_msg = Vec::with_capacity(3 + user.len() + pass.len());
            auth_msg.push(0x01);
            auth_msg.push(user.len() as u8);
            auth_msg.extend_from_slice(user.as_bytes());
            auth_msg.push(pass.len() as u8);
            auth_msg.extend_from_slice(pass.as_bytes());
            stream.write_all(&auth_msg)?;
            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp)?;
            if auth_resp[1] != 0x00 {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 authentication failed"));
            }
        }
        _ => return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 proxy rejected authentication method")),
    }

    // 2. CONNECT request (RFC 1928 §4).
    let mut req = vec![0x05, 0x01, 0x00];
    let parsed_ip: Option<IpAddr> = target_host.trim_matches(['[', ']']).parse().ok();
    if remote_dns {
        // Always send domain name (ATYP=0x03) unless it's already an IP literal.
        match parsed_ip {
            Some(IpAddr::V4(v4)) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            Some(IpAddr::V6(v6)) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
            None => {
                let hb = target_host.as_bytes();
                if hb.len() > 255 {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "hostname too long for SOCKS5"));
                }
                req.push(0x03);
                req.push(hb.len() as u8);
                req.extend_from_slice(hb);
            }
        }
    } else if let Some(ip) = resolved_ip {
        match ip {
            IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let hb = target_host.as_bytes();
        if hb.len() > 255 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "hostname too long for SOCKS5"));
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req)?;

    // 3. CONNECT reply (RFC 1928 §6).
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 connect reply"));
    }
    if head[1] != 0x00 {
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("SOCKS5 proxy error code 0x{:02x}", head[1])));
    }
    match head[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip)?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip)?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip)?;
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "unknown SOCKS5 ATYP in reply")),
    }
    Ok(())
}

impl Socks5Connector {
    fn handshake(&self, details: &ureq::unversioned::transport::ConnectionDetails) -> Result<TcpStream, ureq::Error> {
        let target_host = details.uri.host().ok_or_else(|| ureq::Error::Io(io::Error::new(io::ErrorKind::InvalidInput, "missing target host")))?;
        let target_port = details.uri.port_u16().unwrap_or_else(|| if details.uri.scheme_str() == Some("https") { 443 } else { 80 });

        let proxy_addrs: Vec<SocketAddr> = (self.proxy.host.as_str(), self.proxy.port)
            .to_socket_addrs()
            .map_err(ureq::Error::Io)?
            .collect();
        if proxy_addrs.is_empty() {
            return Err(ureq::Error::Io(io::Error::new(io::ErrorKind::AddrNotAvailable, "could not resolve SOCKS5 proxy address")));
        }

        let connect_timeout = details.timeout.not_zero().map(|d| *d).unwrap_or(Duration::from_secs(15));
        let mut last_err = None;
        let mut stream_opt = None;
        for addr in proxy_addrs {
            match TcpStream::connect_timeout(&addr, connect_timeout) {
                Ok(s) => {
                    stream_opt = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let mut stream = stream_opt.ok_or_else(|| ureq::Error::Io(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::ConnectionRefused, "SOCKS5 proxy connection refused"))))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(connect_timeout));
        let _ = stream.set_write_timeout(Some(connect_timeout));

        let resolved_ip = details.addrs.first().map(|sa| sa.ip());
        socks5_handshake_io(&mut stream, target_host, target_port, self.proxy.remote_dns, resolved_ip, self.proxy.auth.as_ref()).map_err(ureq::Error::Io)?;
        Ok(stream)
    }
}

impl ureq::unversioned::transport::Connector<()> for Socks5Connector {
    type Out = Socks5Transport;

    fn connect(
        &self,
        details: &ureq::unversioned::transport::ConnectionDetails,
        _chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let stream = self.handshake(details)?;
        let buffers = ureq::unversioned::transport::LazyBuffers::new(details.config.input_buffer_size(), details.config.output_buffer_size());
        Ok(Some(Socks5Transport { stream, buffers }))
    }
}

fn build_agent(proxy_url: Option<&str>, user_agent: &str) -> Result<ureq::Agent, String> {
    let mut cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .timeout_connect(Some(Duration::from_secs(15)))
        .http_status_as_error(false)
        .max_redirects(5)
        .save_redirect_history(true)
        .https_only(false)
        .user_agent(user_agent);

    if let Some(url) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(socks) = parse_socks5_url(url)? {
            use ureq::unversioned::transport::{Connector, RustlsConnector};
            let remote = socks.remote_dns;
            let config = cfg.build();
            let connector = Socks5Connector { proxy: socks }.chain(RustlsConnector::default());
            return if remote {
                Ok(ureq::Agent::with_parts(config, connector, RemoteDnsResolver))
            } else {
                Ok(ureq::Agent::with_parts(config, connector, ureq::unversioned::resolver::DefaultResolver::default()))
            };
        }
        let proxy = ureq::Proxy::new(url).map_err(|e| format!("invalid proxy URL: {e}"))?;
        cfg = cfg.proxy(Some(proxy));
    }

    Ok(cfg.build().into())
}

fn build_auth_lookup_agent(proxy_url: Option<&str>, user_agent: &str) -> Result<ureq::Agent, String> {
    let mut cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .timeout_connect(Some(Duration::from_secs(15)))
        .http_status_as_error(false)
        .max_redirects(0)
        .https_only(true)
        .user_agent(user_agent);

    if let Some(url) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(socks) = parse_socks5_url(url)? {
            use ureq::unversioned::transport::{Connector, RustlsConnector};
            let remote = socks.remote_dns;
            let config = cfg.build();
            let connector = Socks5Connector { proxy: socks }.chain(RustlsConnector::default());
            return if remote {
                Ok(ureq::Agent::with_parts(config, connector, RemoteDnsResolver))
            } else {
                Ok(ureq::Agent::with_parts(config, connector, ureq::unversioned::resolver::DefaultResolver::default()))
            };
        }
        let proxy = ureq::Proxy::new(url).map_err(|e| format!("invalid proxy URL: {e}"))?;
        cfg = cfg.proxy(Some(proxy));
    }

    Ok(cfg.build().into())
}

/// True when any extra HTTP header carries an API key, token, or auth credential
/// (`Authorization`, `Auth-Key`, `x-apikey`, `token`, `TRON-PRO-API-KEY`, etc.).
pub fn has_secret_header(headers: &[(&str, &str)]) -> bool {
    headers.iter().any(|(k, _)| {
        let l = k.trim().to_ascii_lowercase();
        l == "authorization" || l.contains("key") || l.contains("token") || l.contains("auth")
    })
}

/// The client for AI services on the internet. A long answer may take as long
/// as it needs, as long as something keeps arriving.
fn build_ai_cloud_agent(proxy_url: Option<&str>, user_agent: &str) -> Result<ureq::Agent, String> {
    let mut cfg = ureq::Agent::config_builder()
        .timeout_global(None)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_response(Some(Duration::from_secs(180)))
        .timeout_recv_body(None)
        .timeout_per_read(Some(Duration::from_secs(300)))
        .http_status_as_error(false)
        .max_redirects(0)
        .https_only(true)
        .user_agent(user_agent);

    if let Some(url) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(socks) = parse_socks5_url(url)? {
            use ureq::unversioned::transport::{Connector, RustlsConnector};
            let remote = socks.remote_dns;
            let config = cfg.build();
            let connector = Socks5Connector { proxy: socks }.chain(RustlsConnector::default());
            return if remote {
                Ok(ureq::Agent::with_parts(config, connector, RemoteDnsResolver))
            } else {
                Ok(ureq::Agent::with_parts(config, connector, ureq::unversioned::resolver::DefaultResolver::default()))
            };
        }
        let proxy = ureq::Proxy::new(url).map_err(|e| format!("invalid proxy URL: {e}"))?;
        cfg = cfg.proxy(Some(proxy));
    }

    Ok(cfg.build().into())
}

#[derive(Clone, Debug)]
pub struct CachedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub final_url: String,
    pub retrieved_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub request_key: String,
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub retrieved_at: DateTime<Utc>,
    pub from_cache: bool,
    /// True if the body was cut at the size limit.
    pub truncated: bool,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    pub fn media_type(&self) -> Option<String> {
        self.header("content-type").map(str::to_string)
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum NetError {
    #[error("network error: {0}")]
    Transport(String),
    #[error("{0} answered with HTTP {1}")]
    Status(String, u16),
    #[error("rate limited by {0}; try again later")]
    RateLimited(String),
    #[error("not allowed: {0}")]
    Refused(String),
}

/// Spaces out requests to each source so no service is hammered, across all
/// worker threads.
#[derive(Default)]
pub struct RateLimiter {
    next_slot: Mutex<HashMap<String, Instant>>,
}

impl RateLimiter {
    /// Wait until `source` may be contacted again, then reserve the slot.
    pub fn wait(&self, source: &str, interval: Duration) {
        let sleep_for = {
            let mut slots = self.next_slot.lock().expect("rate limiter lock");
            let now = Instant::now();
            let slot = slots.get(source).copied().filter(|t| *t > now).unwrap_or(now);
            slots.insert(source.to_string(), slot + interval);
            slot.saturating_duration_since(now)
        };
        if !sleep_for.is_zero() {
            std::thread::sleep(sleep_for);
        }
    }
}

/// Status of each source, for the sidebar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceHealth {
    Ok,
    RateLimited,
    Error(String),
}

pub struct Net {
    agent: RwLock<ureq::Agent>,
    auth_agent: RwLock<ureq::Agent>,
    ai_agent: RwLock<ureq::Agent>,
    limiter: Arc<RateLimiter>,
    cache: Mutex<HashMap<String, CachedResponse>>,
    health: Arc<Mutex<HashMap<String, SourceHealth>>>,
    /// When false, nothing is sent over the network (used by tests).
    online: bool,
    /// DNS-over-HTTPS resolver for the open case.
    doh: Mutex<String>,
    /// Active proxy URL (if configured for the open case).
    proxy_url: Mutex<Option<String>>,
    /// Why nothing may be sent: the proxy of the case cannot be used.
    proxy_fault: Mutex<Option<String>>,
}

impl Net {
    pub fn new() -> Arc<Net> {
        let agent = build_agent(None, USER_AGENT).expect("default ureq agent");
        let auth_agent = build_auth_lookup_agent(None, USER_AGENT).expect("default auth ureq agent");
        let ai_agent = build_ai_cloud_agent(None, USER_AGENT).expect("default ai ureq agent");
        Arc::new(Net {
            agent: RwLock::new(agent),
            auth_agent: RwLock::new(auth_agent),
            ai_agent: RwLock::new(ai_agent),
            limiter: Arc::default(),
            cache: Mutex::new(HashMap::new()),
            health: Arc::default(),
            online: true,
            doh: Mutex::new(crate::lookup::doh::DEFAULT_RESOLVER.to_string()),
            proxy_url: Mutex::new(None),
            proxy_fault: Mutex::new(None),
        })
    }

    /// A client for the case that is opened next. Work that is still running
    /// or waiting keeps this one, with the proxy of the case it belongs to.
    /// The pauses between requests to a source and what is known about the
    /// state of the sources are shared.
    pub fn for_next_case(&self) -> Arc<Net> {
        let mut next = Arc::try_unwrap(Net::new()).ok().expect("fresh Arc");
        next.limiter = self.limiter.clone();
        next.health = self.health.clone();
        next.online = self.online;
        Arc::new(next)
    }

    /// Reconfigure the active HTTP client for a case's outbound proxy and
    /// User-Agent profile. Applies immediately to all subsequent requests.
    /// With a proxy that cannot be used, nothing is sent any more: sending
    /// without it would show the analyst's own address.
    pub fn configure(&self, proxy_url: Option<&str>, user_agent: &str) -> Result<(), String> {
        let clean_proxy = proxy_url.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        let ua = if user_agent.trim().is_empty() { USER_AGENT } else { user_agent.trim() };
        let build = |p: Option<&str>| Ok::<_, String>((build_agent(p, ua)?, build_auth_lookup_agent(p, ua)?, build_ai_cloud_agent(p, ua)?));
        let built = build(clean_proxy.as_deref());
        *self.proxy_fault.lock().expect("proxy lock") =
            built.as_ref().err().map(|e| format!("the proxy of this case cannot be used ({e}), so nothing is sent. Correct it in Settings > This Case"));
        *self.proxy_url.lock().expect("proxy lock") = clean_proxy;
        let (agent, auth_agent, ai_agent) = built?;
        *self.agent.write().expect("agent lock") = agent;
        *self.auth_agent.write().expect("auth agent lock") = auth_agent;
        *self.ai_agent.write().expect("ai agent lock") = ai_agent;
        Ok(())
    }

    pub fn proxy_url(&self) -> Option<String> {
        self.proxy_url.lock().expect("proxy lock").clone()
    }

    /// Why nothing may be sent at the moment, if the proxy of the case cannot
    /// be used.
    pub fn proxy_fault(&self) -> Option<String> {
        self.proxy_fault.lock().expect("proxy lock").clone()
    }

    fn may_send(&self) -> Result<(), NetError> {
        if !self.online {
            return Err(NetError::Refused("network access is disabled".into()));
        }
        self.proxy_fault().map_or(Ok(()), |why| Err(NetError::Refused(why)))
    }

    fn agent(&self) -> ureq::Agent {
        self.agent.read().expect("agent lock").clone()
    }

    fn auth_agent(&self) -> ureq::Agent {
        self.auth_agent.read().expect("auth agent lock").clone()
    }

    pub(crate) fn ai_agent(&self) -> ureq::Agent {
        self.ai_agent.read().expect("ai agent lock").clone()
    }

    /// A client that refuses every request; for tests.
    pub fn offline() -> Arc<Net> {
        let mut n = Arc::try_unwrap(Net::new()).ok().expect("fresh Arc");
        n.online = false;
        Arc::new(n)
    }

    pub fn set_doh_url(&self, url: &str) {
        *self.doh.lock().expect("doh lock") = url.trim().to_string();
    }

    pub fn doh_url(&self) -> String {
        self.doh.lock().expect("doh lock").clone()
    }

    pub fn seed_cache(&self, entries: HashMap<String, CachedResponse>) {
        self.cache.lock().expect("cache lock").extend(entries);
    }

    pub fn clear_cache(&self) {
        self.cache.lock().expect("cache lock").clear();
    }

    pub fn health(&self) -> HashMap<String, SourceHealth> {
        self.health.lock().expect("health lock").clone()
    }

    fn set_health(&self, source: &str, h: SourceHealth) {
        self.health.lock().expect("health lock").insert(source.to_string(), h);
    }

    /// GET a URL for a lookup, using the cache, the source's rate limit and
    /// the lookup size limit.
    pub fn get(&self, source: &str, url: &str, accept: &str, interval: Duration) -> Result<HttpResponse, NetError> {
        let key = format!("GET {url}");
        if let Some(c) = self.cache.lock().expect("cache lock").get(&key).cloned() {
            return Ok(HttpResponse {
                request_key: key,
                url: url.to_string(),
                final_url: c.final_url,
                status: c.status,
                headers: c.headers,
                body: c.body,
                retrieved_at: c.retrieved_at,
                from_cache: true,
                truncated: false,
            });
        }
        let resp = self.fetch(source, url, accept, interval, MAX_LOOKUP_BYTES)?;
        match resp.status {
            200..=299 => {
                self.set_health(source, SourceHealth::Ok);
                self.cache.lock().expect("cache lock").insert(
                    key,
                    CachedResponse {
                        status: resp.status,
                        headers: resp.headers.clone(),
                        body: resp.body.clone(),
                        final_url: resp.final_url.clone(),
                        retrieved_at: resp.retrieved_at,
                    },
                );
            }
            429 => {
                self.set_health(source, SourceHealth::RateLimited);
                return Err(NetError::RateLimited(source.to_string()));
            }
            404 => self.set_health(source, SourceHealth::Ok),
            s => self.set_health(source, SourceHealth::Error(format!("HTTP {s}"))),
        }
        Ok(resp)
    }

    /// Fetch without the cache (used by Capture, which always wants a fresh copy).
    pub fn fetch(&self, source: &str, url: &str, accept: &str, interval: Duration, max_bytes: u64) -> Result<HttpResponse, NetError> {
        self.may_send()?;
        let parsed: ureq::http::Uri = url.parse().map_err(|_| NetError::Refused(format!("not a valid URL: {url}")))?;
        match parsed.scheme_str() {
            Some("http") | Some("https") => {}
            _ => return Err(NetError::Refused("only http and https addresses can be fetched".into())),
        }
        self.limiter.wait(source, interval);
        let retrieved_at = Utc::now();
        let mut resp = self.agent().get(url).header("Accept", accept).call().map_err(|e| {
            let msg = e.to_string();
            self.set_health(source, SourceHealth::Error(crate::util::shorten(&msg, 60)));
            NetError::Transport(msg)
        })?;
        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
            .collect();
        let final_url = {
            use ureq::ResponseExt;
            resp.get_uri().to_string()
        };
        let mut body = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(max_bytes + 1)
            .read_to_end(&mut body)
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let truncated = body.len() as u64 > max_bytes;
        body.truncate(max_bytes as usize);
        Ok(HttpResponse {
            request_key: format!("GET {url}"),
            url: url.to_string(),
            final_url,
            status,
            headers,
            body,
            retrieved_at,
            from_cache: false,
            truncated,
        })
    }

    /// GET with extra request headers (API keys). The cache key leaves the
    /// header values out, so secrets never end up in the case. When secret
    /// headers are present, enforces `https://` and zero redirects so custom
    /// API key headers (`x-apikey`, `Auth-Key`, `token`) are never forwarded
    /// across redirects or sent in cleartext.
    pub fn get_with(&self, source: &str, url: &str, accept: &str, headers: &[(&str, &str)], interval: Duration) -> Result<HttpResponse, NetError> {
        if headers.is_empty() {
            return self.get(source, url, accept, interval);
        }
        let keyed = has_secret_header(headers);
        if keyed {
            let parsed: ureq::http::Uri = url.parse().map_err(|_| NetError::Refused(format!("not a valid URL: {url}")))?;
            if parsed.scheme_str() != Some("https") {
                return Err(NetError::Refused("authenticated API requests must use https://".into()));
            }
        }
        let key = format!("GET {url}");
        if let Some(c) = self.cache.lock().expect("cache lock").get(&key).cloned() {
            return Ok(HttpResponse {
                request_key: key,
                url: url.to_string(),
                final_url: c.final_url,
                status: c.status,
                headers: c.headers,
                body: c.body,
                retrieved_at: c.retrieved_at,
                from_cache: true,
                truncated: false,
            });
        }
        self.may_send()?;
        self.limiter.wait(source, interval);
        let retrieved_at = Utc::now();
        let client = if keyed { self.auth_agent() } else { self.agent() };
        let mut req = client.get(url).header("Accept", accept);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let resp = req.call().map_err(|e| {
            let msg = e.to_string();
            self.set_health(source, SourceHealth::Error(crate::util::shorten(&msg, 60)));
            NetError::Transport(msg)
        })?;
        self.finish(source, url, &key, resp, retrieved_at)
    }

    /// POST a body with extra headers, returning the full response (used by
    /// APIs that take their query as JSON or form data). The cache key excludes
    /// headers so API keys never enter the case or cache; secret-bearing calls
    /// enforce `https://` and `max_redirects(0)`.
    pub fn post_with(&self, source: &str, url: &str, content_type: &str, headers: &[(&str, &str)], body: &[u8], interval: Duration) -> Result<HttpResponse, NetError> {
        let keyed = has_secret_header(headers);
        if keyed {
            let parsed: ureq::http::Uri = url.parse().map_err(|_| NetError::Refused(format!("not a valid URL: {url}")))?;
            if parsed.scheme_str() != Some("https") {
                return Err(NetError::Refused("authenticated API requests must use https://".into()));
            }
        }
        let key = format!("POST {url} {}", crate::util::sha256_hex(body));
        if let Some(c) = self.cache.lock().expect("cache lock").get(&key).cloned() {
            return Ok(HttpResponse {
                request_key: key,
                url: url.to_string(),
                final_url: c.final_url,
                status: c.status,
                headers: c.headers,
                body: c.body,
                retrieved_at: c.retrieved_at,
                from_cache: true,
                truncated: false,
            });
        }
        self.may_send()?;
        self.limiter.wait(source, interval);
        let retrieved_at = Utc::now();
        let client = if keyed { self.auth_agent() } else { self.agent() };
        let mut req = client.post(url).header("Content-Type", content_type).header("Accept", "application/json");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let resp = req.send(body).map_err(|e| {
            let msg = e.to_string();
            self.set_health(source, SourceHealth::Error(crate::util::shorten(&msg, 60)));
            NetError::Transport(msg)
        })?;
        self.finish(source, url, &key, resp, retrieved_at)
    }

    /// Uncached HTTPS GET/POST for opt-in cloud AI endpoints (`https://` only,
    /// `max_redirects(0)`) so API requests honor the case's configured proxy
    /// without exposing Bearer keys over cleartext HTTP or following redirects.
    pub fn ai_request(&self, method_post: bool, url: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> Result<(u16, String), NetError> {
        self.may_send()?;
        let parsed: ureq::http::Uri = url.parse().map_err(|_| NetError::Refused(format!("not a valid URL: {url}")))?;
        if parsed.scheme_str() != Some("https") {
            return Err(NetError::Refused("non-loopback AI endpoints must use https://".into()));
        }
        let mut resp = if method_post {
            let mut req = self.ai_agent().post(url).header("Content-Type", "application/json").header("Accept", "application/json");
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            req.send(body.unwrap_or(&[])).map_err(|e| NetError::Transport(e.to_string()))?
        } else {
            let mut req = self.ai_agent().get(url).header("Accept", "application/json");
            for (k, v) in headers {
                req = req.header(*k, *v);
            }
            req.call().map_err(|e| NetError::Transport(e.to_string()))?
        };
        let status = resp.status().as_u16();
        let mut raw = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(4 * 1024 * 1024)
            .read_to_end(&mut raw)
            .map_err(|e| NetError::Transport(e.to_string()))?;
        Ok((status, String::from_utf8_lossy(&raw).into_owned()))
    }

    /// Streaming HTTPS POST for opt-in cloud AI endpoints (`https://` only,
    /// `max_redirects(0)`, honors per-case proxy and cancellation flag).
    pub fn ai_post_stream(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        cancel: Option<&std::sync::atomic::AtomicBool>,
        on_line: &mut dyn FnMut(&str),
    ) -> Result<(u16, String), NetError> {
        use std::io::BufRead;
        use std::sync::atomic::Ordering;
        self.may_send()?;
        let parsed: ureq::http::Uri = url.parse().map_err(|_| NetError::Refused(format!("not a valid URL: {url}")))?;
        if parsed.scheme_str() != Some("https") {
            return Err(NetError::Refused("non-loopback AI endpoints must use https://".into()));
        }
        let mut req = self
            .ai_agent()
            .post(url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/x-ndjson, text/event-stream, application/json");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut resp = req.send(body).map_err(|e| NetError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        let mut reader = std::io::BufReader::new(resp.body_mut().as_reader().take(4 * 1024 * 1024));
        let mut all = String::new();
        let mut line = String::new();
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(NetError::Transport("cancelled".into()));
            }
            line.clear();
            let n = reader.read_line(&mut line).map_err(|e| NetError::Transport(e.to_string()))?;
            if n == 0 {
                break;
            }
            if (200..=299).contains(&status) {
                on_line(&line);
            }
            all.push_str(&line);
        }
        Ok((status, all))
    }

    fn finish(&self, source: &str, url: &str, key: &str, mut resp: ureq::http::Response<ureq::Body>, retrieved_at: DateTime<Utc>) -> Result<HttpResponse, NetError> {
        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> = resp.headers().iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
        let final_url = {
            use ureq::ResponseExt;
            resp.get_uri().to_string()
        };
        let mut body = Vec::new();
        resp.body_mut().as_reader().take(MAX_LOOKUP_BYTES + 1).read_to_end(&mut body).map_err(|e| NetError::Transport(e.to_string()))?;
        let truncated = body.len() as u64 > MAX_LOOKUP_BYTES;
        body.truncate(MAX_LOOKUP_BYTES as usize);
        match status {
            200..=299 => {
                self.set_health(source, SourceHealth::Ok);
                self.cache.lock().expect("cache lock").insert(
                    key.to_string(),
                    CachedResponse {
                        status,
                        headers: headers.clone(),
                        body: body.clone(),
                        final_url: final_url.clone(),
                        retrieved_at,
                    },
                );
            }
            404 => self.set_health(source, SourceHealth::Ok),
            429 => {
                self.set_health(source, SourceHealth::RateLimited);
                return Err(NetError::RateLimited(source.to_string()));
            }
            401 | 403 => self.set_health(source, SourceHealth::Error("key refused".into())),
            s => self.set_health(source, SourceHealth::Error(format!("HTTP {s}"))),
        }
        Ok(HttpResponse { request_key: key.to_string(), url: url.to_string(), final_url, status, headers, body, retrieved_at, from_cache: false, truncated })
    }

    /// POST bytes (used for RFC 3161 time-stamp requests).
    pub fn post(&self, source: &str, url: &str, content_type: &str, body: &[u8], interval: Duration) -> Result<(u16, Vec<u8>), NetError> {
        self.may_send()?;
        self.limiter.wait(source, interval);
        let mut resp = self
            .agent()
            .post(url)
            .header("Content-Type", content_type)
            .send(body)
            .map_err(|e| NetError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        let mut out = Vec::new();
        resp.body_mut().as_reader().take(1024 * 1024).read_to_end(&mut out).map_err(|e| NetError::Transport(e.to_string()))?;
        Ok((status, out))
    }
}

/// Percent-encode a value for use in a URL query or path segment
/// (RFC 3986 unreserved characters are kept).
pub fn encode_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_spaces_requests() {
        let rl = RateLimiter::default();
        let start = Instant::now();
        rl.wait("x", Duration::from_millis(40));
        rl.wait("x", Duration::from_millis(40));
        rl.wait("x", Duration::from_millis(40));
        assert!(start.elapsed() >= Duration::from_millis(80));
        let other = Instant::now();
        rl.wait("y", Duration::from_millis(40));
        assert!(other.elapsed() < Duration::from_millis(30));
    }

    #[test]
    fn the_next_case_gets_a_client_of_its_own() {
        const TOR: &str = "socks5h://127.0.0.1:9050";
        let first = Net::offline();
        first.configure(Some(TOR), USER_AGENT).unwrap();
        first.set_doh_url("https://doh.example/dns-query");
        let cached = CachedResponse { status: 200, headers: vec![], body: b"{}".to_vec(), final_url: "https://a.example/".into(), retrieved_at: Utc::now() };
        first.seed_cache(HashMap::from([("GET https://a.example/".to_string(), cached)]));
        let get = |net: &Net| net.get("a", "https://a.example/", "*/*", Duration::ZERO).map(|r| r.from_cache);

        let next = first.for_next_case();
        assert_eq!((next.proxy_url(), next.doh_url()), (None, crate::lookup::doh::DEFAULT_RESOLVER.to_string()));
        assert!(get(&next).is_err() && get(&first).unwrap(), "answers stay with their case");
        next.configure(None, USER_AGENT).unwrap();
        assert_eq!(first.proxy_url().as_deref(), Some(TOR), "work of the first case keeps its proxy");
        // The pause between requests to one source counts across cases.
        first.limiter.wait("a", Duration::from_millis(80));
        let start = Instant::now();
        next.limiter.wait("a", Duration::ZERO);
        assert!(start.elapsed() >= Duration::from_millis(60));
    }

    #[test]
    fn encodes_components() {
        assert_eq!(encode_component("%.example.com"), "%25.example.com");
        assert_eq!(encode_component("a b/c"), "a%20b%2Fc");
    }

    #[test]
    fn get_with_and_post_with_use_secret_free_cache_keys() {
        let net = Net::offline();
        let url = "https://api.example/search?q=test";
        let post_body = br#"{"query":"search_ioc","search_term":"1.2.3.4"}"#;
        let post_key = format!("POST {url} {}", crate::util::sha256_hex(post_body));
        let mut seed = HashMap::new();
        seed.insert(
            format!("GET {url}"),
            CachedResponse {
                status: 200,
                headers: vec![("content-type".into(), "application/json".into())],
                body: b"{\"ok\":true}".to_vec(),
                final_url: "https://api.example/search?q=test".into(),
                retrieved_at: Utc::now(),
            },
        );
        seed.insert(
            post_key.clone(),
            CachedResponse {
                status: 200,
                headers: vec![("content-type".into(), "application/json".into())],
                body: b"{\"data\":[]}".to_vec(),
                final_url: url.into(),
                retrieved_at: Utc::now(),
            },
        );
        net.seed_cache(seed);

        let g = net.get_with("opensanctions", url, "application/json", &[("Authorization", "ApiKey secret123")], Duration::ZERO).unwrap();
        assert!(g.from_cache);
        assert_eq!(g.request_key, format!("GET {url}"));
        assert!(!g.request_key.contains("secret123"));

        let p = net.post_with("threatfox", url, "application/json", &[("Auth-Key", "secret456")], post_body, Duration::ZERO).unwrap();
        assert!(p.from_cache);
        assert_eq!(p.request_key, post_key);
        assert!(!p.request_key.contains("secret456"));
    }

    #[test]
    fn proxy_validation_redaction_and_tor_detection() {
        assert!(validate_proxy_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_proxy_url("https://proxy.example:8443").is_ok());
        assert!(validate_proxy_url("socks5://127.0.0.1:1080").is_ok());
        assert!(validate_proxy_url("socks5h://127.0.0.1:9050").is_ok());
        assert!(validate_proxy_url("socks5h://user:secret@127.0.0.1:9050").is_ok());
        assert!(validate_proxy_url("ftp://127.0.0.1:21").is_err());

        assert_eq!(redact_proxy_url("socks5h://alice:s3cr3t@127.0.0.1:9050"), "socks5h://***@127.0.0.1:9050");
        assert_eq!(redact_proxy_url("http://127.0.0.1:8080"), "http://127.0.0.1:8080");
        assert!(is_tor_proxy("socks5h://127.0.0.1:9050"));
        assert!(is_tor_proxy("socks5h://localhost:9150"));
        assert!(!is_tor_proxy("http://127.0.0.1:8080"));
    }

    #[test]
    fn socks5h_handshake_sends_remote_dns_domain_and_optional_auth() {
        struct MockStream {
            written: Vec<u8>,
            reply: io::Cursor<Vec<u8>>,
        }
        impl Read for MockStream {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.reply.read(buf)
            }
        }
        impl Write for MockStream {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.written.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // Case 1: Tor-style socks5h (no auth) -> must emit ATYP=0x03 domain name.
        let mut s = MockStream {
            written: Vec::new(),
            reply: io::Cursor::new(vec![0x05, 0x00, 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80]),
        };
        socks5_handshake_io(&mut s, "test-target.onion", 443, true, None, None).unwrap();
        let mut expected = vec![0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x03, b"test-target.onion".len() as u8];
        expected.extend_from_slice(b"test-target.onion");
        expected.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(s.written, expected);

        // Case 2: RFC 1929 username/password auth + remote DNS.
        let mut s2 = MockStream {
            written: Vec::new(),
            reply: io::Cursor::new(vec![0x05, 0x02, 0x01, 0x00, 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80]),
        };
        let creds = ("alice".to_string(), "pass".to_string());
        socks5_handshake_io(&mut s2, "api.example", 80, true, None, Some(&creds)).unwrap();
        assert_eq!(&s2.written[..4], &[0x05, 0x02, 0x00, 0x02]);
        assert_eq!(&s2.written[4..16], &[0x01, 5, b'a', b'l', b'i', b'c', b'e', 4, b'p', b'a', b's', b's']);

        // Configure Net with Tor proxy and confirm configuration succeeds cleanly.
        let net = Net::new();
        net.configure(Some("socks5h://127.0.0.1:9050"), DESKTOP_USER_AGENT).unwrap();
        assert_eq!(net.proxy_url().as_deref(), Some("socks5h://127.0.0.1:9050"));
    }

    #[test]
    fn authenticated_lookup_headers_require_https_and_protect_custom_api_keys() {
        assert!(has_secret_header(&[("Authorization", "Bearer abc")]));
        assert!(has_secret_header(&[("Auth-Key", "abc")]));
        assert!(has_secret_header(&[("x-apikey", "abc")]));
        assert!(has_secret_header(&[("token", "abc")]));
        assert!(has_secret_header(&[("TRON-PRO-API-KEY", "abc")]));
        assert!(!has_secret_header(&[("User-Agent", "Bananalyst/0.1"), ("Accept-Language", "en-US")]));

        let net = Net::offline();
        assert!(matches!(
            net.get_with("virustotal", "http://www.virustotal.com/api/v3/ip_addresses/1.1.1.1", "application/json", &[("x-apikey", "secret")], Duration::ZERO),
            Err(NetError::Refused(_))
        ));
        assert!(matches!(
            net.post_with("malwarebazaar", "http://mb-api.abuse.ch/api/v1/", "application/x-www-form-urlencoded", &[("Auth-Key", "secret")], b"query=get_info", Duration::ZERO),
            Err(NetError::Refused(_))
        ));
    }
}
