//! Headless Chromium-family web preservation over Chrome DevTools Protocol (CDP).
//!
//! Drives any locally installed Chromium-based browser (Chrome, Brave, Chromium,
//! Microsoft Edge, Vivaldi, Arc) with a fresh ephemeral profile (`0700` temp
//! directory wiped on exit), strictly enforcing:
//! - Quiet Mode via a sealed [`crate::capture::CaptureTicket`],
//! - `http://` / `https://` URL scheme allowlist (no `file://`, `chrome://`, `data:`),
//! - Loopback-only CDP debugging socket (`127.0.0.1:<ephemeral-port>`),
//! - Per-case outbound proxy & Tor `socks5h://` anti-DNS-leak resolver rules,
//! - Hard timeouts and archive byte caps.
//!
//! Produces a ReplayWeb.page-compatible `.wacz` 1.1.1 archive, an optional
//! full-page PNG screenshot (with optional outbound C2PA Content Credentials),
//! and extracted visible page text.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde_json::{json, Value};
use sha1::{Digest as Sha1Digest, Sha1};
use uuid::Uuid;

use crate::c2pa_check::C2paSigningCredentials;
use crate::capture::{request_timestamp, CaptureTicket};
use crate::model::TimestampToken;
use crate::net::{redact_proxy_url, Net};
use crate::util::sha256_raw;
use crate::wacz::{build_wacz, WaczExchange, WaczInput};

/// Maximum cumulative subresource body bytes kept inside one WACZ archive.
pub const MAX_WACZ_BODY_BYTES: usize = 40 * 1024 * 1024;
/// Maximum single subresource body size fetched over CDP (10 MB).
pub const MAX_SINGLE_RESOURCE_BYTES: u64 = 10 * 1024 * 1024;
/// Maximum number of HTTP exchanges fetched from CDP per page capture.
pub const MAX_WACZ_EXCHANGES: usize = 350;
/// Maximum single CDP WebSocket message size (for large full-page PNGs).
const MAX_WS_FRAME_BYTES: usize = 64 * 1024 * 1024;
/// Maximum full-page screenshot height (CSS px) to prevent OOM on infinite scroll.
const MAX_SCREENSHOT_HEIGHT_PX: f64 = 16_000.0;
/// Maximum rendered DOM snapshot size embedded into the WARC.
const MAX_DOM_BYTES: usize = 4 * 1024 * 1024;

/// A locally discovered Chromium-family browser capable of `--headless=new` CDP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedBrowser {
    pub name: String,
    pub path: PathBuf,
}

/// Options for one rendered headless web capture.
#[derive(Clone)]
pub struct RenderedCaptureOptions {
    pub browser_path: PathBuf,
    pub proxy_url: Option<String>,
    pub user_agent: Option<String>,
    pub analyst: String,
    pub take_screenshot: bool,
    pub c2pa_signer: Option<C2paSigningCredentials>,
    /// Extra seconds to wait after the page `load` event for JS/XHR to settle.
    pub settle_secs: u64,
    /// Overall wall-clock timeout for the browser capture.
    pub timeout_secs: u64,
    /// Internal test-only switch allowing loopback `127.0.0.1` test servers.
    /// Always `false` in production so target pages cannot pivot to localhost/LAN.
    pub allow_loopback_for_tests: bool,
}

/// Artifacts returned by a successful rendered headless web capture.
#[derive(Clone, Debug)]
pub struct RenderedCaptureOutput {
    pub url: String,
    pub final_url: String,
    pub title: String,
    pub main_status: u16,
    pub main_headers: Vec<(String, String)>,
    pub browser_version: Option<String>,
    pub captured_at: DateTime<Utc>,
    pub wacz_bytes: Vec<u8>,
    pub wacz_records: usize,
    pub wacz_timestamp: Option<(TimestampToken, Vec<u8>)>,
    pub screenshot_png: Option<Vec<u8>>,
    pub screenshot_c2pa_signed: bool,
    pub screenshot_timestamp: Option<(TimestampToken, Vec<u8>)>,
    pub extracted_text: String,
    pub text_timestamp: Option<(TimestampToken, Vec<u8>)>,
    pub warnings: Vec<String>,
}

fn clean_single_line(s: &str, max_chars: usize) -> String {
    let sanitized = crate::util::sanitize_display(s);
    let collapsed: String = sanitized
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    crate::util::shorten(&collapsed, max_chars)
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// True if `ip` is loopback, private RFC 1918, link-local / cloud metadata,
/// CGNAT (`100.64/10`), unspecified (`0.0.0.0` / `::`), multicast, or IPv6 ULA.
pub fn is_private_or_loopback_ip(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_forbidden_capture_host(raw_host: &str) -> bool {
    let host = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return true;
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
    {
        return true;
    }
    if let Some(inner) = host.strip_prefix('[') {
        let Some(v6_str) = inner.strip_suffix(']') else {
            return true;
        };
        return match v6_str.parse::<std::net::Ipv6Addr>() {
            Ok(v6) => is_private_or_loopback_ip(std::net::IpAddr::V6(v6)),
            Err(_) => true,
        };
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        // Reject octal-ambiguous leading zeros like 0177.0.0.1
        if host.split('.').any(|part| part.len() > 1 && part.starts_with('0')) {
            return true;
        }
        return is_private_or_loopback_ip(std::net::IpAddr::V4(v4));
    }
    if host.contains(':') {
        return true;
    }
    // Block non-canonical IPv4 encodings (dword `2130706433`, hex `0x7f000001`, shorthand `127.1`):
    // valid ICANN DNS TLDs are never all-numeric or hex-prefixed.
    let last_label = host.rsplit('.').next().unwrap_or("");
    if last_label.bytes().all(|b| b.is_ascii_digit()) || last_label.starts_with("0x") {
        return true;
    }
    false
}

/// Validate that a URL is strictly `http://` or `https://` with a public host,
/// no embedded credentials, and no control characters.
pub fn validate_capture_url(url: &str) -> Result<String, String> {
    validate_capture_url_with_policy(url, false)
}

fn validate_capture_url_with_policy(url: &str, allow_loopback: bool) -> Result<String, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("enter a web address starting with http:// or https://".into());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("web address contains invalid control or whitespace characters".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        return Err("only http:// and https:// web addresses can be captured".into());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
    if authority.is_empty() {
        return Err("web address is missing a host name".into());
    }
    if authority.contains('@') {
        return Err("web address must not contain embedded user@password credentials".into());
    }
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        let Some((h, tail)) = stripped.split_once(']') else {
            return Err("invalid IPv6 address in URL".into());
        };
        if let Some(port_str) = tail.strip_prefix(':') {
            if port_str.parse::<u16>().ok().filter(|p| *p > 0).is_none() {
                return Err("invalid port in URL".into());
            }
        } else if !tail.is_empty() {
            return Err("invalid authority in URL".into());
        }
        format!("[{h}]")
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if port_str.parse::<u16>().ok().filter(|p| *p > 0).is_none() {
            return Err("invalid port in URL".into());
        }
        h.to_string()
    } else {
        authority.to_string()
    };
    if host.is_empty() {
        return Err("web address is missing a host name".into());
    }
    if !allow_loopback && is_forbidden_capture_host(&host) {
        return Err(format!(
            "headless browser capture refuses local or private network target '{host}'"
        ));
    }
    Ok(trimmed.to_string())
}

/// Detect installed Chromium-family browsers on macOS, Linux, and Windows.
pub fn detect_browsers() -> Vec<DetectedBrowser> {
    let mut found = Vec::new();
    let mut push_if_exists = |name: &str, path: PathBuf| {
        if is_executable_file(&path) && !found.iter().any(|b: &DetectedBrowser| b.path == path) {
            found.push(DetectedBrowser { name: name.to_string(), path });
        }
    };

    #[cfg(target_os = "macos")]
    {
        let candidates = [
            ("Google Chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            ("Brave Browser", "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
            ("Chromium", "/Applications/Chromium.app/Contents/MacOS/Chromium"),
            ("Microsoft Edge", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            ("Vivaldi", "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi"),
            ("Arc", "/Applications/Arc.app/Contents/MacOS/Arc"),
        ];
        for (name, p) in candidates {
            push_if_exists(name, PathBuf::from(p));
        }
        if let Some(home) = std::env::var_os("HOME") {
            let h = PathBuf::from(home);
            for (name, rel) in [
                ("Google Chrome", "Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                ("Brave Browser", "Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
                ("Chromium", "Applications/Chromium.app/Contents/MacOS/Chromium"),
                ("Microsoft Edge", "Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            ] {
                push_if_exists(name, h.join(rel));
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let roots: Vec<PathBuf> = ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"]
            .iter()
            .filter_map(|v| std::env::var_os(v).map(PathBuf::from))
            .collect();
        let rels = [
            ("Google Chrome", r"Google\Chrome\Application\chrome.exe"),
            ("Brave Browser", r"BraveSoftware\Brave-Browser\Application\brave.exe"),
            ("Microsoft Edge", r"Microsoft\Edge\Application\msedge.exe"),
            ("Chromium", r"Chromium\Application\chrome.exe"),
        ];
        for root in roots {
            for (name, rel) in rels {
                push_if_exists(name, root.join(rel));
            }
        }
    }

    // Also scan PATH on Unix/Linux/macOS for standard Chromium binaries.
    if let Some(path_env) = std::env::var_os("PATH") {
        let names = [
            ("Google Chrome", "google-chrome"),
            ("Google Chrome", "google-chrome-stable"),
            ("Chromium", "chromium"),
            ("Chromium", "chromium-browser"),
            ("Brave Browser", "brave-browser"),
            ("Brave Browser", "brave"),
            ("Microsoft Edge", "microsoft-edge"),
            ("Vivaldi", "vivaldi"),
        ];
        for dir in std::env::split_paths(&path_env) {
            for (label, bin) in names {
                push_if_exists(label, dir.join(bin));
            }
        }
    }

    found
}

/// Resolve the browser binary to use, honoring an explicit custom path if set.
pub fn resolve_browser(custom_path: Option<&Path>) -> Option<DetectedBrowser> {
    if let Some(p) = custom_path.filter(|p| !p.as_os_str().is_empty()) {
        if is_executable_file(p) {
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Custom browser")
                .to_string();
            return Some(DetectedBrowser { name, path: p.to_path_buf() });
        }
        return None;
    }
    detect_browsers().into_iter().next()
}

fn parse_strict_browser_proxy(raw_proxy: &str) -> Result<(String, String, u16, bool), String> {
    if raw_proxy
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, ',' | ';' | '=' | '?' | '#' | '\\'))
    {
        return Err("proxy URL contains disallowed delimiter or control characters".into());
    }
    let Some((scheme_raw, rest)) = raw_proxy.split_once("://") else {
        return Err("proxy URL must include a scheme (http://, https://, socks5://, or socks5h://)".into());
    };
    let rest = rest.trim_end_matches('/');
    if rest.contains('/') {
        return Err("proxy URL must not include a path segment".into());
    }
    if rest.contains('@') {
        return Err(format!(
            "headless browser capture cannot safely pass proxy credentials for {}; use an unauthenticated local proxy (e.g. Tor socks5h://127.0.0.1:9050) or Zero-script raw HTTP capture",
            redact_proxy_url(raw_proxy)
        ));
    }
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "socks5" | "socks5h" => 1080u16,
        "http" => 80u16,
        "https" => 443u16,
        _ => return Err(format!("unsupported proxy scheme for browser capture: {scheme_raw}")),
    };

    let (host_fmt, port, is_ip_literal) = if let Some(stripped) = rest.strip_prefix('[') {
        let Some((v6_str, tail)) = stripped.split_once(']') else {
            return Err("invalid IPv6 bracket in proxy URL".into());
        };
        let v6: std::net::Ipv6Addr = v6_str.parse().map_err(|_| "invalid IPv6 address in proxy URL".to_string())?;
        let p = match tail.strip_prefix(':') {
            Some(ps) => ps.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| "invalid proxy port".to_string())?,
            None if tail.is_empty() => default_port,
            None => return Err("invalid characters after IPv6 proxy host".into()),
        };
        (format!("[{v6}]"), p, true)
    } else if let Some((h, ps)) = rest.rsplit_once(':') {
        let p = ps.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| "invalid proxy port".to_string())?;
        if let Ok(v4) = h.parse::<std::net::Ipv4Addr>() {
            (v4.to_string(), p, true)
        } else {
            if h.is_empty()
                || h.starts_with('-')
                || h.starts_with('.')
                || h.ends_with('.')
                || h.contains("..")
                || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
            {
                return Err("invalid proxy host name".into());
            }
            (h.to_ascii_lowercase(), p, false)
        }
    } else if let Ok(v4) = rest.parse::<std::net::Ipv4Addr>() {
        (v4.to_string(), default_port, true)
    } else {
        if rest.is_empty()
            || rest.starts_with('-')
            || rest.starts_with('.')
            || rest.ends_with('.')
            || rest.contains("..")
            || !rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Err("invalid proxy host name".into());
        }
        (rest.to_ascii_lowercase(), default_port, false)
    };

    Ok((scheme, host_fmt, port, is_ip_literal))
}

/// Build hardened Chromium CLI arguments for an isolated headless CDP session.
///
/// Rejects proxies carrying embedded credentials or failover lists (`,direct://`),
/// blocks non-proxied WebRTC UDP STUN leaks, and enforces anti-DNS-leak host
/// resolver rules whenever a `socks5h://` proxy (such as Tor) is configured.
pub fn build_browser_args(profile_dir: &Path, proxy_url: Option<&str>) -> Result<Vec<String>, String> {
    let mut args = vec![
        "--headless=new".to_string(),
        "--remote-debugging-port=0".to_string(),
        "--remote-debugging-address=127.0.0.1".to_string(),
        format!("--user-data-dir={}", profile_dir.display()),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--disable-sync".to_string(),
        "--disable-extensions".to_string(),
        "--disable-background-networking".to_string(),
        "--disable-component-update".to_string(),
        "--disable-default-apps".to_string(),
        "--disable-popup-blocking".to_string(),
        "--disable-translate".to_string(),
        "--disable-gpu".to_string(),
        "--mute-audio".to_string(),
        "--hide-scrollbars".to_string(),
        "--metrics-recording-only".to_string(),
        "--disable-crash-reporter".to_string(),
        "--no-crash-upload".to_string(),
        "--safebrowsing-disable-auto-update".to_string(),
        "--password-store=basic".to_string(),
        "--use-mock-keychain".to_string(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
        "--enforce-webrtc-ip-permission-check".to_string(),
        "--window-size=1440,900".to_string(),
    ];

    if let Some(raw_proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let (scheme, host_fmt, port, is_ip_literal) = parse_strict_browser_proxy(raw_proxy)?;
        match scheme.as_str() {
            "socks5h" => {
                args.push(format!("--proxy-server=socks5://{host_fmt}:{port}"));
                // Prevent Chromium from performing any local DNS lookups (keeps Tor DNS strictly remote).
                if is_ip_literal {
                    args.push("--host-resolver-rules=MAP * ~NOTFOUND".to_string());
                } else {
                    args.push(format!("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE {host_fmt}"));
                }
            }
            "socks5" | "http" | "https" => {
                args.push(format!("--proxy-server={scheme}://{host_fmt}:{port}"));
            }
            _ => unreachable!(),
        }
    }

    args.push("about:blank".to_string());
    Ok(args)
}

/// RAII guard that removes the ephemeral browser profile directory on drop.
struct TempProfileGuard(PathBuf);

impl TempProfileGuard {
    fn create() -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!("bananalyst-cdp-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).map_err(|e| format!("could not create temporary browser profile: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(TempProfileGuard(dir))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempProfileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// RAII guard that ensures the headless browser subprocess is always killed and reaped.
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Minimal pure-Rust RFC 6455 WebSocket client restricted to loopback `127.0.0.1`.
struct CdpWebSocket {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl CdpWebSocket {
    fn connect_loopback(port: u16, path: &str, timeout: Duration) -> Result<Self, String> {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .map_err(|e| format!("could not connect to browser CDP socket: {e}"))?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let mut nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ws_key = base64::engine::general_purpose::STANDARD.encode(nonce);

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("CDP WebSocket handshake write failed: {e}"))?;

        let mut raw = Vec::with_capacity(512);
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("CDP WebSocket handshake read failed: {e}"))?;
            if n == 0 {
                return Err("browser closed CDP WebSocket during handshake".into());
            }
            raw.extend_from_slice(&chunk[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if raw.len() > 16 * 1024 {
                return Err("CDP WebSocket handshake header too large".into());
            }
        };

        let header_str = String::from_utf8_lossy(&raw[..header_end]);
        let status_line = header_str.lines().next().unwrap_or("");
        if !status_line.contains("101") {
            return Err(format!("browser rejected CDP WebSocket upgrade: {status_line}"));
        }

        // Verify RFC 6455 Sec-WebSocket-Accept
        let mut hasher = Sha1::new();
        hasher.update(ws_key.as_bytes());
        hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let expected_accept = base64::engine::general_purpose::STANDARD.encode(hasher.finalize());
        let accept_ok = header_str.lines().any(|line| {
            line.split_once(':')
                .map(|(k, v)| k.eq_ignore_ascii_case("sec-websocket-accept") && v.trim() == expected_accept)
                .unwrap_or(false)
        });
        if !accept_ok {
            return Err("invalid Sec-WebSocket-Accept from browser CDP".into());
        }

        let leftover = raw[header_end..].to_vec();
        Ok(CdpWebSocket { stream, buf: leftover })
    }

    fn set_read_timeout(&self, dur: Duration) {
        let _ = self.stream.set_read_timeout(Some(dur));
    }

    fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0F));
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut mask);
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.stream
            .write_all(&frame)
            .map_err(|e| format!("CDP WebSocket write failed: {e}"))
    }

    fn send_text(&mut self, text: &str) -> Result<(), String> {
        self.send_frame(0x1, text.as_bytes())
    }

    fn fill_at_least(&mut self, want: usize) -> Result<(), std::io::Error> {
        let mut tmp = [0u8; 16 * 1024];
        while self.buf.len() < want {
            let n = self.stream.read(&mut tmp)?;
            if n == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "CDP socket closed"));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }

    fn read_exact_bytes(&mut self, n: usize) -> Result<Vec<u8>, std::io::Error> {
        self.fill_at_least(n)?;
        let out = self.buf[..n].to_vec();
        self.buf.drain(..n);
        Ok(out)
    }

    /// Read one complete text message (handling fragmentation, ping/pong, and close).
    /// Returns `Ok(None)` on read timeout.
    fn read_text(&mut self) -> Result<Option<String>, String> {
        let mut assembled: Vec<u8> = Vec::new();
        let mut in_frag = false;
        loop {
            let head = match self.read_exact_bytes(2) {
                Ok(h) => h,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    if !in_frag {
                        return Ok(None);
                    }
                    return Err("timed out mid-frame reading CDP response".into());
                }
                Err(e) => return Err(format!("CDP WebSocket read error: {e}")),
            };
            // Once a frame header has started arriving, allow up to 15s for large
            // payloads (such as multi-megabyte full-page PNG screenshots).
            let _ = self.stream.set_read_timeout(Some(Duration::from_secs(15)));
            let fin = (head[0] & 0x80) != 0;
            let opcode = head[0] & 0x0F;
            let masked = (head[1] & 0x80) != 0;
            let len7 = (head[1] & 0x7F) as u64;
            let payload_len = if len7 < 126 {
                len7 as usize
            } else if len7 == 126 {
                let b = self.read_exact_bytes(2).map_err(|e| e.to_string())?;
                u16::from_be_bytes([b[0], b[1]]) as usize
            } else {
                let b = self.read_exact_bytes(8).map_err(|e| e.to_string())?;
                u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) as usize
            };
            if payload_len > MAX_WS_FRAME_BYTES || assembled.len().saturating_add(payload_len) > MAX_WS_FRAME_BYTES {
                return Err("CDP frame exceeded 64 MB safety limit".into());
            }
            let mask_key = if masked {
                let m = self.read_exact_bytes(4).map_err(|e| e.to_string())?;
                Some([m[0], m[1], m[2], m[3]])
            } else {
                None
            };
            let mut payload = self.read_exact_bytes(payload_len).map_err(|e| e.to_string())?;
            if let Some(m) = mask_key {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i % 4];
                }
            }

            match opcode {
                0x8 => return Err("browser closed CDP WebSocket".into()),
                0x9 => {
                    // Ping -> reply with Pong
                    let _ = self.send_frame(0xA, &payload);
                    continue;
                }
                0xA => continue, // Pong
                0x0..=0x2 => {
                    assembled.extend_from_slice(&payload);
                    if fin {
                        let text = String::from_utf8(assembled).map_err(|e| format!("invalid UTF-8 from CDP: {e}"))?;
                        return Ok(Some(text));
                    }
                    in_frag = true;
                }
                _ => continue,
            }
        }
    }
}

/// Plain loopback HTTP GET to Chromium's local DevTools HTTP endpoint (never touches external proxies).
/// Parses `Content-Length` so keep-alive DevTools connections return immediately instead of waiting for EOF.
fn loopback_http_get(port: u16, path: &str) -> Result<String, String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("could not reach local DevTools endpoint: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;

    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break raw.len();
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 64 * 1024 {
            return Err("DevTools HTTP header too large".into());
        }
    };

    let head_str = String::from_utf8_lossy(&raw[..header_end]);
    let content_len: Option<usize> = head_str.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("content-length") {
            v.trim().parse::<usize>().ok()
        } else {
            None
        }
    });

    if let Some(want) = content_len {
        let total = header_end.saturating_add(want);
        while raw.len() < total {
            let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        let end = total.min(raw.len());
        return Ok(String::from_utf8_lossy(&raw[header_end..end]).into_owned());
    }

    // Fallback when no Content-Length header is present
    let _ = stream.read_to_end(&mut raw);
    Ok(String::from_utf8_lossy(&raw[header_end..]).into_owned())
}

fn parse_devtools_port(line: &str) -> Option<u16> {
    let idx = line.find("ws://127.0.0.1:")?;
    let rest = &line[idx + "ws://127.0.0.1:".len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u16>().ok()
}

fn parse_ws_path(ws_url: &str, expected_port: u16) -> Option<String> {
    let prefix = format!("ws://127.0.0.1:{expected_port}");
    let rest = ws_url.strip_prefix(&prefix)?;
    if rest.starts_with('/') {
        Some(rest.to_string())
    } else {
        None
    }
}

#[derive(Default, Clone, Debug)]
struct TrackedRequest {
    url: String,
    method: String,
    request_headers: Vec<(String, String)>,
    status: u16,
    status_text: String,
    response_headers: Vec<(String, String)>,
    mime_type: String,
    encoded_len: u64,
    finished: bool,
    failed: bool,
    timestamp: Option<DateTime<Utc>>,
}

fn extract_headers_map(v: Option<&Value>) -> Vec<(String, String)> {
    let Some(obj) = v.and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(obj.len());
    for (k, val) in obj {
        let s = match val {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        out.push((k.clone(), s));
    }
    out
}

struct CdpSession {
    ws: CdpWebSocket,
    next_id: u64,
    allow_loopback: bool,
    blocked_ssrf: Option<String>,
    requests: HashMap<String, TrackedRequest>,
    request_order: Vec<String>,
    load_fired: bool,
    inflight: usize,
    last_activity: Instant,
}

impl CdpSession {
    fn new(ws: CdpWebSocket, allow_loopback: bool) -> Self {
        Self {
            ws,
            next_id: 1,
            allow_loopback,
            blocked_ssrf: None,
            requests: HashMap::new(),
            request_order: Vec::new(),
            load_fired: false,
            inflight: 0,
            last_activity: Instant::now(),
        }
    }

    fn send_async(&mut self, method: &str, params: Value) {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({ "id": id, "method": method, "params": params }).to_string();
        let _ = self.ws.send_text(&payload);
    }

    fn handle_event(&mut self, msg: &Value) {
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            return;
        };
        let params = msg.get("params");
        match method {
            "Fetch.requestPaused" => {
                let Some(p) = params else { return };
                let Some(fetch_id) = p.get("requestId").and_then(Value::as_str) else { return };
                let req_url = p
                    .pointer("/request/url")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let res_type = p.get("resourceType").and_then(Value::as_str).unwrap_or("");
                match validate_capture_url_with_policy(req_url, self.allow_loopback) {
                    Ok(_) => {
                        self.send_async("Fetch.continueRequest", json!({ "requestId": fetch_id }));
                    }
                    Err(reason) => {
                        if res_type.eq_ignore_ascii_case("Document") && self.blocked_ssrf.is_none() {
                            self.blocked_ssrf = Some(reason);
                        }
                        self.send_async(
                            "Fetch.failRequest",
                            json!({ "requestId": fetch_id, "errorReason": "BlockedByClient" }),
                        );
                    }
                }
            }
            "Page.loadEventFired" => {
                self.load_fired = true;
                self.last_activity = Instant::now();
            }
            "Network.requestWillBeSent" => {
                let Some(p) = params else { return };
                let Some(req_id) = p.get("requestId").and_then(Value::as_str) else { return };
                let Some(req) = p.get("request") else { return };
                let url = req.get("url").and_then(Value::as_str).unwrap_or("").to_string();
                let lower = url.to_ascii_lowercase();
                if !(lower.starts_with("http://") || lower.starts_with("https://")) {
                    return;
                }
                let method = req.get("method").and_then(Value::as_str).unwrap_or("GET").to_string();
                let headers = extract_headers_map(req.get("headers"));
                let is_new = !self.requests.contains_key(req_id);
                let entry = self.requests.entry(req_id.to_string()).or_default();
                entry.url = url;
                entry.method = method;
                entry.request_headers = headers;
                entry.timestamp = Some(Utc::now());
                if is_new {
                    self.request_order.push(req_id.to_string());
                    self.inflight = self.inflight.saturating_add(1);
                }
                self.last_activity = Instant::now();
            }
            "Network.responseReceived" => {
                let Some(p) = params else { return };
                let Some(req_id) = p.get("requestId").and_then(Value::as_str) else { return };
                let Some(resp) = p.get("response") else { return };
                // DNS-rebinding defense: inspect the actual resolved socket IP when direct (non-proxied)
                if !self.allow_loopback {
                    if let Some(rip) = resp.get("remoteIPAddress").and_then(Value::as_str) {
                        let clean_ip = rip.trim().trim_matches(['[', ']']);
                        if let Ok(ip) = clean_ip.parse::<std::net::IpAddr>() {
                            if is_private_or_loopback_ip(ip) {
                                if self.blocked_ssrf.is_none() {
                                    self.blocked_ssrf = Some(format!(
                                        "aborted capture: target resolved or redirected to local/private IP {ip}"
                                    ));
                                }
                                if let Some(entry) = self.requests.get_mut(req_id) {
                                    if !entry.finished && !entry.failed {
                                        entry.failed = true;
                                        self.inflight = self.inflight.saturating_sub(1);
                                    }
                                }
                                return;
                            }
                        }
                    }
                }
                if let Some(entry) = self.requests.get_mut(req_id) {
                    if let Some(u) = resp.get("url").and_then(Value::as_str) {
                        if !u.is_empty() {
                            entry.url = u.to_string();
                        }
                    }
                    entry.status = resp.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
                    entry.status_text = resp.get("statusText").and_then(Value::as_str).unwrap_or("").to_string();
                    entry.mime_type = resp.get("mimeType").and_then(Value::as_str).unwrap_or("application/octet-stream").to_string();
                    entry.response_headers = extract_headers_map(resp.get("headers"));
                    if let Some(cl) = entry
                        .response_headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.trim().parse::<u64>().ok())
                    {
                        entry.encoded_len = entry.encoded_len.max(cl);
                    }
                }
                self.last_activity = Instant::now();
            }
            "Network.loadingFinished" => {
                if let Some(p) = params {
                    if let Some(req_id) = p.get("requestId").and_then(Value::as_str) {
                        if let Some(entry) = self.requests.get_mut(req_id) {
                            if let Some(len) = p.get("encodedDataLength").and_then(Value::as_f64) {
                                if len.is_finite() && len > 0.0 {
                                    entry.encoded_len = entry.encoded_len.max(len as u64);
                                }
                            }
                            if !entry.finished && !entry.failed {
                                entry.finished = true;
                                self.inflight = self.inflight.saturating_sub(1);
                            }
                        }
                    }
                }
                self.last_activity = Instant::now();
            }
            "Network.loadingFailed" => {
                if let Some(req_id) = params.and_then(|p| p.get("requestId")).and_then(Value::as_str) {
                    if let Some(entry) = self.requests.get_mut(req_id) {
                        if !entry.finished && !entry.failed {
                            entry.failed = true;
                            self.inflight = self.inflight.saturating_sub(1);
                        }
                    }
                }
                self.last_activity = Instant::now();
            }
            _ => {}
        }
    }

    fn call(&mut self, method: &str, params: Value, deadline: Instant) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({ "id": id, "method": method, "params": params }).to_string();
        self.ws.send_text(&payload)?;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(format!("timed out waiting for browser CDP response to {method}"));
            }
            let remaining = deadline.saturating_duration_since(now).min(Duration::from_millis(500));
            self.ws.set_read_timeout(remaining);
            match self.ws.read_text()? {
                None => continue,
                Some(txt) => {
                    let Ok(msg) = serde_json::from_str::<Value>(&txt) else { continue };
                    if msg.get("id").and_then(Value::as_u64) == Some(id) {
                        if let Some(err) = msg.get("error") {
                            let emsg = err.get("message").and_then(Value::as_str).unwrap_or("CDP error");
                            return Err(format!("{method}: {emsg}"));
                        }
                        return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
                    }
                    self.handle_event(&msg);
                }
            }
        }
    }

    fn drain_until(&mut self, settle: Duration, deadline: Instant) -> Result<(), String> {
        let mut load_at: Option<Instant> = None;
        loop {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if self.load_fired {
                let fired = *load_at.get_or_insert(now);
                // Done once network is idle for `settle`, or max settle + 4s after load.
                if (self.inflight == 0 && now.saturating_duration_since(self.last_activity) >= settle)
                    || now.saturating_duration_since(fired) >= settle + Duration::from_secs(4)
                {
                    break;
                }
            }
            let slice = deadline.saturating_duration_since(now).min(Duration::from_millis(250));
            self.ws.set_read_timeout(slice);
            match self.ws.read_text()? {
                None => continue,
                Some(txt) => {
                    if let Ok(msg) = serde_json::from_str::<Value>(&txt) {
                        self.handle_event(&msg);
                    }
                }
            }
        }
        Ok(())
    }
}

/// Run a full headless browser capture on a worker thread.
///
/// Requires a [`CaptureTicket`] issued by [`crate::capture::begin_web_capture`]
/// so Quiet Mode has already been enforced and logged.
pub fn fetch_rendered_web_capture(
    net: &Arc<Net>,
    ticket: &CaptureTicket,
    opts: &RenderedCaptureOptions,
) -> Result<RenderedCaptureOutput, String> {
    let url = validate_capture_url_with_policy(&ticket.url, opts.allow_loopback_for_tests)?;
    if !is_executable_file(&opts.browser_path) {
        return Err(format!(
            "browser executable not found or not executable at {}",
            opts.browser_path.display()
        ));
    }

    let profile = TempProfileGuard::create()?;
    let args = build_browser_args(profile.path(), opts.proxy_url.as_deref())?;
    let deadline = Instant::now() + Duration::from_secs(opts.timeout_secs.clamp(15, 120));

    let mut cmd = Command::new(&opts.browser_path);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("could not launch browser {}: {e}", opts.browser_path.display()))?;

    let stderr = child.stderr.take().ok_or_else(|| "could not capture browser stderr".to_string())?;
    let _guard = ChildGuard(child);

    // Read stderr on a helper thread to locate `DevTools listening on ws://127.0.0.1:<port>/...`
    let port_slot: Arc<Mutex<Option<u16>>> = Arc::new(Mutex::new(None));
    let stderr_tail: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let port_slot = port_slot.clone();
        let stderr_tail = stderr_tail.clone();
        std::thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                if let Some(p) = parse_devtools_port(&line) {
                    *port_slot.lock().expect("cdp port lock") = Some(p);
                }
                let mut tail = stderr_tail.lock().expect("stderr tail lock");
                if tail.len() < 12 {
                    tail.push(clean_single_line(&line, 180));
                }
            }
        });
    }

    let startup_deadline = Instant::now() + Duration::from_secs(12);
    let port = loop {
        if let Some(p) = *port_slot.lock().expect("cdp port lock") {
            break p;
        }
        if Instant::now() >= startup_deadline || Instant::now() >= deadline {
            let tail = stderr_tail.lock().expect("stderr tail lock").join(" | ");
            return Err(format!(
                "browser did not open a local DevTools port in time{}",
                if tail.is_empty() { String::new() } else { format!(": {}", clean_single_line(&tail, 400)) }
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    };

    // Fetch browser version + page WebSocket URL over loopback HTTP
    let browser_version = loopback_http_get(port, "/json/version")
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("Browser").and_then(Value::as_str).map(|b| clean_single_line(b, 80)));

    let ws_path = {
        let mut found_path = None;
        for _ in 0..20 {
            if let Ok(list_json) = loopback_http_get(port, "/json/list") {
                if let Ok(Value::Array(targets)) = serde_json::from_str::<Value>(&list_json) {
                    if let Some(p) = targets.iter().find_map(|t| {
                        let is_page = t.get("type").and_then(Value::as_str) == Some("page");
                        let ws = t.get("webSocketDebuggerUrl").and_then(Value::as_str)?;
                        if is_page { parse_ws_path(ws, port) } else { None }
                    }) {
                        found_path = Some(p);
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        found_path.ok_or_else(|| "browser did not expose a page DevTools target".to_string())?
    };

    let ws = CdpWebSocket::connect_loopback(port, &ws_path, Duration::from_secs(10))?;
    let mut cdp = CdpSession::new(ws, opts.allow_loopback_for_tests);

    cdp.call(
        "Network.enable",
        json!({
            "maxTotalBufferSize": MAX_WACZ_BODY_BYTES as u64,
            "maxResourceBufferSize": MAX_SINGLE_RESOURCE_BYTES
        }),
        deadline,
    )?;
    if !opts.allow_loopback_for_tests {
        cdp.call("Fetch.enable", json!({ "patterns": [{ "urlPattern": "*" }] }), deadline)?;
    }
    cdp.call("Page.enable", json!({}), deadline)?;
    cdp.call("Runtime.enable", json!({}), deadline)?;

    if let Some(ua) = opts.user_agent.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let _ = cdp.call("Network.setUserAgentOverride", json!({ "userAgent": ua }), deadline);
    }

    let nav = cdp.call("Page.navigate", json!({ "url": url }), deadline)?;
    if let Some(ssrf_err) = cdp.blocked_ssrf.take() {
        return Err(ssrf_err);
    }
    if let Some(err_text) = nav.get("errorText").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        return Err(format!("browser navigation failed: {}", clean_single_line(err_text, 160)));
    }

    let settle = Duration::from_secs(opts.settle_secs.clamp(1, 10));
    cdp.drain_until(settle, deadline)?;
    if let Some(ssrf_err) = cdp.blocked_ssrf.take() {
        return Err(ssrf_err);
    }
    let captured_at = Utc::now();

    // Extract rendered page title, final URL, visible text, and DOM snapshot
    let eval_expr = r#"(function(){
        var title = (document && document.title) ? String(document.title) : "";
        var finalUrl = (window && window.location && window.location.href) ? String(window.location.href) : "";
        var text = (document && document.body && document.body.innerText) ? String(document.body.innerText) : "";
        var html = (document && document.documentElement && document.documentElement.outerHTML) ? String(document.documentElement.outerHTML) : "";
        return JSON.stringify({ title: title, finalUrl: finalUrl, text: text, html: html });
    })()"#;

    let mut page_title = String::new();
    let mut final_url = url.clone();
    let mut extracted_text = String::new();
    let mut rendered_dom: Option<String> = None;
    let mut warnings = Vec::new();

    if let Ok(eval_res) = cdp.call(
        "Runtime.evaluate",
        json!({ "expression": eval_expr, "returnByValue": true, "awaitPromise": false }),
        deadline,
    ) {
        if let Some(raw_json) = eval_res.pointer("/result/value").and_then(Value::as_str) {
            if let Ok(obj) = serde_json::from_str::<Value>(raw_json) {
                page_title = clean_single_line(obj.get("title").and_then(Value::as_str).unwrap_or(""), 240);
                let fu = obj.get("finalUrl").and_then(Value::as_str).unwrap_or("").trim();
                match validate_capture_url_with_policy(fu, opts.allow_loopback_for_tests) {
                    Ok(valid_fu) => final_url = valid_fu,
                    Err(e) if !fu.is_empty() && !fu.starts_with("about:") && !fu.starts_with("chrome-error:") => {
                        return Err(format!("redirected to disallowed address: {e}"));
                    }
                    _ => {}
                }
                extracted_text = crate::util::sanitize_display(obj.get("text").and_then(Value::as_str).unwrap_or(""));
                if let Some(h) = obj.get("html").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    if h.len() <= MAX_DOM_BYTES {
                        rendered_dom = Some(h.to_string());
                    } else {
                        let mut cut = MAX_DOM_BYTES;
                        while !h.is_char_boundary(cut) {
                            cut -= 1;
                        }
                        rendered_dom = Some(h[..cut].to_string());
                        warnings.push("Rendered DOM snapshot truncated at 4 MB.".into());
                    }
                }
            }
        }
    }

    // Collect HTTP response bodies for the WACZ archive (bounded by MAX_WACZ_EXCHANGES & MAX_WACZ_BODY_BYTES)
    let mut exchanges: Vec<WaczExchange> = Vec::new();
    let mut total_body_bytes = 0usize;
    let mut main_status = 200u16;
    let mut main_headers: Vec<(String, String)> = Vec::new();
    let mut found_main = false;

    let order = cdp.request_order.clone();
    for req_id in order.into_iter().take(MAX_WACZ_EXCHANGES) {
        if Instant::now() >= deadline {
            warnings.push("Reached capture time limit while reading subresources; archive may be partial.".into());
            break;
        }
        let Some(tr) = cdp.requests.get(&req_id).cloned() else { continue };
        if !tr.finished || tr.failed || tr.status == 0 {
            continue;
        }
        if validate_capture_url_with_policy(&tr.url, opts.allow_loopback_for_tests).is_err() {
            continue;
        }
        if tr.encoded_len > MAX_SINGLE_RESOURCE_BYTES {
            warnings.push(format!("Skipped oversized subresource (>10 MB): {}", clean_single_line(&tr.url, 80)));
            continue;
        }
        if !found_main && (tr.url == final_url || tr.url == url) {
            main_status = tr.status;
            main_headers = tr
                .response_headers
                .iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("set-cookie") && !k.eq_ignore_ascii_case("set-cookie2"))
                .cloned()
                .collect();
            found_main = true;
        }
        let body_bytes = match cdp.call("Network.getResponseBody", json!({ "requestId": req_id }), deadline) {
            Ok(res) => {
                let raw = res.get("body").and_then(Value::as_str).unwrap_or("");
                if raw.len() as u64 > (MAX_SINGLE_RESOURCE_BYTES * 4) / 3 + 1024 {
                    warnings.push(format!("Skipped oversized response body (>10 MB): {}", clean_single_line(&tr.url, 80)));
                    continue;
                }
                let is_b64 = res.get("base64Encoded").and_then(Value::as_bool).unwrap_or(false);
                if is_b64 {
                    base64::engine::general_purpose::STANDARD.decode(raw).unwrap_or_default()
                } else {
                    raw.as_bytes().to_vec()
                }
            }
            Err(_) => continue,
        };
        if body_bytes.len() as u64 > MAX_SINGLE_RESOURCE_BYTES {
            warnings.push(format!("Skipped oversized decoded asset (>10 MB): {}", clean_single_line(&tr.url, 80)));
            continue;
        }
        if total_body_bytes.saturating_add(body_bytes.len()) > MAX_WACZ_BODY_BYTES {
            warnings.push("Archive hit the 40 MB subresource cap; remaining assets were skipped.".into());
            break;
        }
        total_body_bytes += body_bytes.len();
        exchanges.push(WaczExchange {
            url: tr.url,
            method: tr.method,
            request_headers: tr.request_headers,
            status: tr.status,
            status_text: tr.status_text,
            response_headers: tr.response_headers,
            mime_type: tr.mime_type,
            body: body_bytes,
            timestamp: tr.timestamp.unwrap_or(captured_at),
        });
    }

    // Fallback: if CDP couldn't retrieve the main response body (e.g. cached/service-worker),
    // synthesize a main document exchange from the rendered DOM so ReplayWeb.page always renders.
    if exchanges.is_empty() {
        if let Some(dom) = &rendered_dom {
            exchanges.push(WaczExchange {
                url: final_url.clone(),
                method: "GET".into(),
                request_headers: Vec::new(),
                status: main_status,
                status_text: "OK".into(),
                response_headers: vec![("Content-Type".into(), "text/html; charset=utf-8".into())],
                mime_type: "text/html".into(),
                body: dom.as_bytes().to_vec(),
                timestamp: captured_at,
            });
        }
    }

    // Capture full-page PNG screenshot (clamped at 16,000px height to stay safe on infinite scroll)
    let mut screenshot_png: Option<Vec<u8>> = None;
    if opts.take_screenshot && Instant::now() < deadline {
        let mut shot_params = json!({
            "format": "png",
            "fromSurface": true,
            "captureBeyondViewport": true,
        });
        if let Ok(metrics) = cdp.call("Page.getLayoutMetrics", json!({}), deadline) {
            let content = metrics.get("cssContentSize").or_else(|| metrics.get("contentSize"));
            if let Some(cs) = content {
                let w = cs.get("width").and_then(Value::as_f64).unwrap_or(1440.0).clamp(320.0, 2400.0);
                let h = cs.get("height").and_then(Value::as_f64).unwrap_or(900.0).clamp(200.0, MAX_SCREENSHOT_HEIGHT_PX);
                shot_params = json!({
                    "format": "png",
                    "fromSurface": true,
                    "captureBeyondViewport": true,
                    "clip": {
                        "x": 0.0,
                        "y": 0.0,
                        "width": w,
                        "height": h,
                        "scale": 1.0,
                    }
                });
            }
        }
        match cdp.call("Page.captureScreenshot", shot_params, deadline) {
            Ok(res) => {
                if let Some(b64) = res.get("data").and_then(Value::as_str) {
                    match base64::engine::general_purpose::STANDARD.decode(b64) {
                        Ok(png_bytes) if !png_bytes.is_empty() => screenshot_png = Some(png_bytes),
                        Ok(_) => warnings.push("Screenshot was empty.".into()),
                        Err(e) => warnings.push(format!("Could not decode screenshot: {e}")),
                    }
                }
            }
            Err(e) => warnings.push(format!("Full-page screenshot failed: {e}")),
        }
    }

    // Close browser early before CPU-bound WACZ zipping & C2PA signing
    drop(cdp);
    drop(_guard);

    // Format clean searchable text document with provenance header
    let mut text_doc = format!(
        "URL: {url}\nFinal URL: {final_url}\nTitle: {}\nCaptured: {}\n",
        if page_title.is_empty() { "(untitled)" } else { &page_title },
        crate::util::rfc3339(&captured_at)
    );
    if let Some(bv) = &browser_version {
        text_doc.push_str(&format!("Browser: {bv}\n"));
    }
    text_doc.push_str("\n---\n\n");
    text_doc.push_str(extracted_text.trim());
    text_doc.push('\n');

    // Build WACZ 1.1.1 archive
    let built_wacz = build_wacz(&WaczInput {
        main_url: url.clone(),
        final_url: final_url.clone(),
        title: page_title.clone(),
        captured_at,
        analyst: opts.analyst.clone(),
        browser_version: browser_version.clone(),
        rendered_dom,
        exchanges,
    })?;

    // Optionally embed outbound C2PA Content Credentials into the captured PNG screenshot
    let mut screenshot_c2pa_signed = false;
    if let (Some(png), Some(creds)) = (screenshot_png.as_ref(), opts.c2pa_signer.as_ref()) {
        let meta = crate::c2pa_check::CaptureC2paMetadata {
            role: crate::c2pa_check::C2paSignRole::FirstHandBrowserScreenshot,
            title: if page_title.is_empty() {
                format!("Screenshot of {final_url}")
            } else {
                format!("Screenshot: {page_title}")
            },
            url: Some(url.clone()),
            final_url: Some(final_url.clone()),
            captured_at: crate::util::rfc3339(&captured_at),
            companion_wacz_sha256: Some(built_wacz.sha256.clone()),
            companion_text_sha256: Some(crate::util::sha256_hex(text_doc.as_bytes())),
            source_sha256: None,
            analyst_key_fingerprint: Some(creds.key_fingerprint.clone()),
        };
        match crate::c2pa_check::sign_asset_bytes(png, "image/png", creds, &meta) {
            Ok(signed_png) => {
                screenshot_png = Some(signed_png);
                screenshot_c2pa_signed = true;
            }
            Err(e) => warnings.push(format!("C2PA signing skipped: {e}")),
        }
    }

    // Optional RFC 3161 time-stamps over each artifact's SHA-256
    let mut wacz_timestamp = None;
    let mut screenshot_timestamp = None;
    let mut text_timestamp = None;
    if let Some(tsa) = &ticket.tsa_url {
        match request_timestamp(net, tsa, &sha256_raw(&built_wacz.bytes)) {
            Ok(t) => wacz_timestamp = Some(t),
            Err(e) => warnings.push(format!("WACZ time-stamp failed: {e}")),
        }
        if let Some(png) = &screenshot_png {
            match request_timestamp(net, tsa, &sha256_raw(png)) {
                Ok(t) => screenshot_timestamp = Some(t),
                Err(e) => warnings.push(format!("Screenshot time-stamp failed: {e}")),
            }
        }
        match request_timestamp(net, tsa, &sha256_raw(text_doc.as_bytes())) {
            Ok(t) => text_timestamp = Some(t),
            Err(e) => warnings.push(format!("Text snapshot time-stamp failed: {e}")),
        }
    }

    Ok(RenderedCaptureOutput {
        url,
        final_url,
        title: page_title,
        main_status,
        main_headers,
        browser_version,
        captured_at,
        wacz_bytes: built_wacz.bytes,
        wacz_records: built_wacz.records_written,
        wacz_timestamp,
        screenshot_png,
        screenshot_c2pa_signed,
        screenshot_timestamp,
        extracted_text: text_doc,
        text_timestamp,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_blocks_non_http_schemes_ssrf_and_ip_encoding_tricks() {
        assert!(validate_capture_url("https://example.com/path?x=1").is_ok());
        assert!(validate_capture_url("http://93.184.216.34:8080/test").is_ok());

        // Non-HTTP schemes & control chars
        assert!(validate_capture_url("file:///etc/passwd").is_err());
        assert!(validate_capture_url("chrome://settings").is_err());
        assert!(validate_capture_url("javascript:alert(1)").is_err());
        assert!(validate_capture_url("data:text/html,<h1>x</h1>").is_err());
        assert!(validate_capture_url("https://example.com/\r\nInjected").is_err());
        assert!(validate_capture_url("https://user:pass@example.com/").is_err());
        assert!(validate_capture_url("https://").is_err());

        // Loopback, private LAN, link-local / cloud metadata, CGNAT, and IP encoding tricks (H-1)
        for forbidden in [
            "http://127.0.0.1:11434/api/tags",
            "http://127.0.0.53/",
            "http://localhost:8080/",
            "http://sub.localhost/",
            "http://printer.local/",
            "http://metadata.google.internal/",
            "http://0.0.0.0/",
            "http://10.0.0.1/",
            "http://172.16.5.4/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/",
            "http://[::1]:8080/",
            "http://[::ffff:127.0.0.1]/",
            "http://[fe80::1]/",
            "http://[fd00::1]/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://127.1/",
        ] {
            assert!(
                validate_capture_url(forbidden).is_err(),
                "expected SSRF/local target to be rejected: {forbidden}"
            );
        }
    }

    #[test]
    fn socks5h_proxy_enforces_webrtc_and_remote_dns_and_blocks_failover_injection() {
        let dir = Path::new("/tmp/test-cdp-prof");
        let tor_args = build_browser_args(dir, Some("socks5h://127.0.0.1:9050")).unwrap();
        assert!(tor_args.iter().any(|a| a == "--proxy-server=socks5://127.0.0.1:9050"));
        assert!(tor_args.iter().any(|a| a == "--host-resolver-rules=MAP * ~NOTFOUND"));
        assert!(tor_args.iter().any(|a| a == "--remote-debugging-address=127.0.0.1"));
        assert!(tor_args.iter().any(|a| a == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(tor_args.iter().any(|a| a == "--enforce-webrtc-ip-permission-check"));

        let named_tor = build_browser_args(dir, Some("socks5h://tor-gw.corp:9050")).unwrap();
        assert!(named_tor.iter().any(|a| a == "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE tor-gw.corp"));

        let http_args = build_browser_args(dir, Some("http://127.0.0.1:8080")).unwrap();
        assert!(http_args.iter().any(|a| a == "--proxy-server=http://127.0.0.1:8080"));
        assert!(!http_args.iter().any(|a| a.starts_with("--host-resolver-rules")));

        // Credentials must never be passed on CLI argv
        let err = build_browser_args(dir, Some("http://alice:supersecret@127.0.0.1:8080")).unwrap_err();
        assert!(!err.contains("supersecret"), "proxy password must be redacted in errors");

        // Failover lists (`,direct://` / `;direct://`) and flag-like hosts must be rejected (M-2)
        for bad_proxy in [
            "socks5h://127.0.0.1:9050,direct://",
            "http://127.0.0.1:8080;direct://",
            "http://--gpu-launcher=evil:8080",
            "http://127.0.0.1:8080/pac.js",
            "socks5://127.0.0.1:0",
        ] {
            assert!(
                build_browser_args(dir, Some(bad_proxy)).is_err(),
                "expected malformed/failover proxy to be rejected: {bad_proxy}"
            );
        }
    }

    #[test]
    fn non_executable_custom_browser_path_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("not-a-browser.txt");
        std::fs::write(&fake, b"plain text").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(resolve_browser(Some(&fake)).is_none());
        }
    }

    #[test]
    fn parses_loopback_devtools_port_only() {
        assert_eq!(parse_devtools_port("DevTools listening on ws://127.0.0.1:51234/devtools/browser/abc"), Some(51234));
        assert_eq!(parse_devtools_port("DevTools listening on ws://0.0.0.0:51234/devtools/browser/abc"), None);
        assert_eq!(
            parse_ws_path("ws://127.0.0.1:51234/devtools/page/123", 51234).as_deref(),
            Some("/devtools/page/123")
        );
        assert_eq!(parse_ws_path("ws://evil.com:51234/devtools/page/123", 51234), None);
    }

    #[test]
    #[ignore = "launches a local Chromium/Brave browser against an ephemeral 127.0.0.1 HTTP server"]
    fn live_headless_browser_captures_js_dom_wacz_and_c2pa_screenshot() {
        use std::net::TcpListener;

        let browser = resolve_browser(None).expect("no local Chromium/Brave/Chrome found");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local test server");
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten().take(4) {
                let mut s = stream;
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let body = r#"<!doctype html><html><head><title>Bananalyst CDP Test</title></head>
                <body><div id="app">loading...</div>
                <script>document.getElementById('app').innerText = 'JS_RENDERED_OK_42';</script>
                </body></html>"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let mut case = crate::case::Case::new("CDP Test", "Test Analyst");
        let url = format!("http://127.0.0.1:{port}/index.html");
        let ticket = crate::capture::begin_web_capture(&mut case, &url).expect("ticket");
        let (seed, _) = crate::signing::generate_keypair("Test Analyst");
        let creds = C2paSigningCredentials::from_ed25519_seed(&seed, "Test Analyst");
        let opts = RenderedCaptureOptions {
            browser_path: browser.path,
            proxy_url: None,
            user_agent: None,
            analyst: "Test Analyst".into(),
            take_screenshot: true,
            c2pa_signer: Some(creds),
            settle_secs: 1,
            timeout_secs: 30,
            allow_loopback_for_tests: true,
        };
        let net = Net::offline();
        let out = fetch_rendered_web_capture(&net, &ticket, &opts).expect("rendered capture");
        assert_eq!(out.title, "Bananalyst CDP Test");
        assert!(out.extracted_text.contains("JS_RENDERED_OK_42"), "got: {}", out.extracted_text);
        assert!(out.wacz_records >= 3);
        let png = out.screenshot_png.as_ref().expect("screenshot png");
        assert!(png.starts_with(&[0x89, b'P', b'N', b'G']));
        assert!(out.screenshot_c2pa_signed);
        let c2pa = crate::c2pa_check::inspect_bytes(png, Some("image/png")).expect("c2pa manifest on screenshot");
        assert_eq!(c2pa.validation_status, "untrusted_signer");
    }
}
