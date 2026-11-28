//! Pure-Rust WACZ 1.1.1 (Web Archive Collection Zipped) writer.
//!
//! Produces standards-compliant `.wacz` files containing:
//! - `archive/data.warc.gz`: multi-member gzipped ISO 28500 WARC/1.1 records
//!   (each record compressed as its own gzip member so CDXJ offsets seek
//!   directly to individual records),
//! - `indexes/index.cdx.gz`: SURT-sorted CDXJ index pointing at exact byte
//!   offsets and compressed lengths inside `archive/data.warc.gz`,
//! - `pages/pages.jsonl`: WACZ `json-pages-1.0` page index,
//! - `datapackage.json` and `datapackage-digest.json`: Frictionless Data
//!   Package manifest and SHA-256 digest.
//!
//! Output archives open directly in ReplayWeb.page without Bananalyst.

use std::io::{Cursor, Write};

use chrono::{DateTime, Utc};
use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::json;
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::util::{rfc3339, sha256_hex};

/// One captured HTTP request/response exchange recorded during a web capture.
#[derive(Clone, Debug)]
pub struct WaczExchange {
    pub url: String,
    pub method: String,
    pub request_headers: Vec<(String, String)>,
    pub status: u16,
    pub status_text: String,
    pub response_headers: Vec<(String, String)>,
    pub mime_type: String,
    pub body: Vec<u8>,
    pub timestamp: DateTime<Utc>,
}

/// Inputs for building a WACZ 1.1.1 web archive.
#[derive(Clone, Debug)]
pub struct WaczInput {
    pub main_url: String,
    pub final_url: String,
    pub title: String,
    pub captured_at: DateTime<Utc>,
    pub analyst: String,
    pub browser_version: Option<String>,
    pub rendered_dom: Option<String>,
    pub exchanges: Vec<WaczExchange>,
}

/// Built WACZ archive bytes plus summary metadata.
#[derive(Clone, Debug)]
pub struct BuiltWacz {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub records_written: usize,
}

/// Compute the Sort-friendly URI Reordering Transform (SURT) key used in CDXJ
/// indexes (e.g. `https://www.Example.com/a/b?x=1` -> `com,example,www)/a/b?x=1`).
pub fn surt_key(url: &str) -> String {
    let trimmed = url.trim();
    let rest = trimmed
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(trimmed);
    let (authority, path_and_query) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let path_only = path_and_query.split('#').next().unwrap_or("/");
    let path_clean = if path_only.is_empty() { "/" } else { path_only };
    let hostport = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(authority);

    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        match stripped.split_once(']') {
            Some((h, tail)) => (format!("[{}]", h.to_ascii_lowercase()), tail.strip_prefix(':')),
            None => (hostport.to_ascii_lowercase(), None),
        }
    } else if let Some((h, p)) = hostport.rsplit_once(':') {
        if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
            (h.to_ascii_lowercase(), Some(p))
        } else {
            (hostport.to_ascii_lowercase(), None)
        }
    } else {
        (hostport.to_ascii_lowercase(), None)
    };

    let surt_host = if host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok() {
        host
    } else {
        let mut labels: Vec<&str> = host.trim_end_matches('.').split('.').filter(|s| !s.is_empty()).collect();
        labels.reverse();
        labels.join(",")
    };

    let port_suffix = match port {
        Some("80") | Some("443") | None => String::new(),
        Some(p) => format!(":{p}"),
    };
    format!("{surt_host}{port_suffix}){path_clean}")
}

fn gzip_member(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).map_err(|e| format!("gzip write error: {e}"))?;
    enc.finish().map_err(|e| format!("gzip finish error: {e}"))
}

fn clean_header_value(v: &str) -> String {
    crate::util::sanitize_display(v)
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string()
}

fn clean_header_name(k: &str) -> String {
    k.chars()
        .filter(|c| c.is_ascii_graphic() && *c != ':')
        .collect()
}

fn format_warc_record(headers: &[(&str, String)], block: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + block.len());
    out.extend_from_slice(b"WARC/1.1\r\n");
    for (k, v) in headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(clean_header_value(v).as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", block.len()).as_bytes());
    out.extend_from_slice(block);
    out.extend_from_slice(b"\r\n\r\n");
    out
}

fn url_host_and_target(url: &str) -> (String, String) {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let (authority, tail) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let host = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let target = tail.split('#').next().unwrap_or("/");
    let target = if target.is_empty() { "/" } else { target };
    (clean_header_value(host), clean_header_value(target))
}

fn reason_phrase(status: u16, fallback: &str) -> String {
    let clean = clean_header_value(fallback);
    if !clean.is_empty() {
        return clean;
    }
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Response",
    }
    .to_string()
}

/// Build a complete WACZ 1.1.1 archive in memory.
pub fn build_wacz(input: &WaczInput) -> Result<BuiltWacz, String> {
    let mut warc_gz: Vec<u8> = Vec::new();
    let mut cdxj_lines: Vec<String> = Vec::new();
    let mut records_written = 0usize;

    let warc_filename = "data.warc.gz";
    let software = format!("Bananalyst/{}", env!("CARGO_PKG_VERSION"));
    let captured_iso = rfc3339(&input.captured_at);

    // 1. warcinfo record
    let mut warcinfo_body = format!(
        "software: {software}\r\nformat: WARC File Format 1.1\r\nconformsTo: http://bibnum.bnf.fr/WARC/WARC_ISO_28500_version1-1_latestdraft.pdf\r\noperator: {}\r\n",
        clean_header_value(&input.analyst)
    );
    if let Some(bv) = &input.browser_version {
        warcinfo_body.push_str(&format!("user-agent: {}\r\n", clean_header_value(bv)));
    }
    let warcinfo_id = format!("<urn:uuid:{}>", Uuid::new_v4());
    let warcinfo_rec = format_warc_record(
        &[
            ("WARC-Type", "warcinfo".into()),
            ("WARC-Date", captured_iso.clone()),
            ("WARC-Filename", warc_filename.into()),
            ("WARC-Record-ID", warcinfo_id.clone()),
            ("Content-Type", "application/warc-fields".into()),
        ],
        warcinfo_body.as_bytes(),
    );
    let warcinfo_member = gzip_member(&warcinfo_rec)?;
    warc_gz.extend_from_slice(&warcinfo_member);
    records_written += 1;

    // 2. Paired HTTP request + response WARC records + CDXJ entries
    for ex in &input.exchanges {
        let lower = ex.url.trim().to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            continue;
        }
        let ts_iso = rfc3339(&ex.timestamp);
        let ts_cdx = ex.timestamp.format("%Y%m%d%H%M%S").to_string();
        let req_id = format!("<urn:uuid:{}>", Uuid::new_v4());
        let resp_id = format!("<urn:uuid:{}>", Uuid::new_v4());

        // Request record
        let (host, target) = url_host_and_target(&ex.url);
        let method = if ex.method.trim().is_empty() { "GET" } else { ex.method.trim() };
        let mut http_req = format!("{} {} HTTP/1.1\r\n", clean_header_name(method), target);
        let mut saw_host = false;
        for (k, v) in &ex.request_headers {
            let nk = clean_header_name(k);
            if nk.is_empty() || nk.starts_with(':') {
                continue;
            }
            // Strip sensitive auth and session cookie headers from archived requests.
            if nk.eq_ignore_ascii_case("authorization")
                || nk.eq_ignore_ascii_case("proxy-authorization")
                || nk.eq_ignore_ascii_case("cookie")
                || nk.eq_ignore_ascii_case("cookie2")
            {
                continue;
            }
            if nk.eq_ignore_ascii_case("host") {
                saw_host = true;
            }
            http_req.push_str(&format!("{nk}: {}\r\n", clean_header_value(v)));
        }
        if !saw_host && !host.is_empty() {
            http_req.push_str(&format!("Host: {host}\r\n"));
        }
        http_req.push_str("\r\n");

        let req_block_digest = format!("sha256:{}", sha256_hex(http_req.as_bytes()));
        let req_rec = format_warc_record(
            &[
                ("WARC-Type", "request".into()),
                ("WARC-Target-URI", ex.url.clone()),
                ("WARC-Date", ts_iso.clone()),
                ("WARC-Record-ID", req_id.clone()),
                ("WARC-Warcinfo-ID", warcinfo_id.clone()),
                ("WARC-Block-Digest", req_block_digest),
                ("Content-Type", "application/http;msgtype=request".into()),
            ],
            http_req.as_bytes(),
        );
        let req_member = gzip_member(&req_rec)?;
        warc_gz.extend_from_slice(&req_member);
        records_written += 1;

        // Response record (decoded payload -> strip transfer/content-encoding & rewrite Content-Length)
        let status = if ex.status == 0 { 200 } else { ex.status };
        let reason = reason_phrase(status, &ex.status_text);
        let mut http_resp_head = format!("HTTP/1.1 {status} {reason}\r\n");
        let mut saw_ct = false;
        for (k, v) in &ex.response_headers {
            let nk = clean_header_name(k);
            if nk.is_empty() || nk.starts_with(':') {
                continue;
            }
            if nk.eq_ignore_ascii_case("content-encoding")
                || nk.eq_ignore_ascii_case("transfer-encoding")
                || nk.eq_ignore_ascii_case("content-length")
                || nk.eq_ignore_ascii_case("set-cookie")
                || nk.eq_ignore_ascii_case("set-cookie2")
            {
                continue;
            }
            if nk.eq_ignore_ascii_case("content-type") {
                saw_ct = true;
            }
            http_resp_head.push_str(&format!("{nk}: {}\r\n", clean_header_value(v)));
        }
        let mime_clean = ex
            .mime_type
            .split(';')
            .next()
            .unwrap_or("application/octet-stream")
            .trim()
            .to_string();
        let mime_final = if mime_clean.is_empty() { "application/octet-stream".to_string() } else { mime_clean };
        if !saw_ct {
            http_resp_head.push_str(&format!("Content-Type: {mime_final}\r\n"));
        }
        http_resp_head.push_str(&format!("Content-Length: {}\r\n\r\n", ex.body.len()));

        let mut http_resp = Vec::with_capacity(http_resp_head.len() + ex.body.len());
        http_resp.extend_from_slice(http_resp_head.as_bytes());
        http_resp.extend_from_slice(&ex.body);

        let payload_digest = format!("sha256:{}", sha256_hex(&ex.body));
        let block_digest = format!("sha256:{}", sha256_hex(&http_resp));
        let resp_rec = format_warc_record(
            &[
                ("WARC-Type", "response".into()),
                ("WARC-Target-URI", ex.url.clone()),
                ("WARC-Date", ts_iso),
                ("WARC-Record-ID", resp_id),
                ("WARC-Concurrent-To", req_id),
                ("WARC-Warcinfo-ID", warcinfo_id.clone()),
                ("WARC-Block-Digest", block_digest),
                ("WARC-Payload-Digest", payload_digest.clone()),
                ("Content-Type", "application/http;msgtype=response".into()),
            ],
            &http_resp,
        );
        let offset = warc_gz.len();
        let resp_member = gzip_member(&resp_rec)?;
        let member_len = resp_member.len();
        warc_gz.extend_from_slice(&resp_member);
        records_written += 1;

        let cdx_json = json!({
            "url": ex.url,
            "mime": mime_final,
            "status": status.to_string(),
            "digest": payload_digest,
            "length": member_len.to_string(),
            "offset": offset.to_string(),
            "filename": warc_filename,
        });
        cdxj_lines.push(format!("{} {} {}", surt_key(&ex.url), ts_cdx, cdx_json));
    }

    // 3. Optional rendered DOM snapshot as a WARC resource record
    if let Some(dom) = input.rendered_dom.as_deref().filter(|d| !d.is_empty()) {
        let dom_bytes = dom.as_bytes();
        let dom_uri = "urn:bananalyst:rendered-dom";
        let dom_digest = format!("sha256:{}", sha256_hex(dom_bytes));
        let dom_rec = format_warc_record(
            &[
                ("WARC-Type", "resource".into()),
                ("WARC-Target-URI", dom_uri.into()),
                ("WARC-Date", captured_iso.clone()),
                ("WARC-Record-ID", format!("<urn:uuid:{}>", Uuid::new_v4())),
                ("WARC-Warcinfo-ID", warcinfo_id),
                ("WARC-Block-Digest", dom_digest),
                ("Content-Type", "text/html; charset=utf-8".into()),
            ],
            dom_bytes,
        );
        let dom_member = gzip_member(&dom_rec)?;
        warc_gz.extend_from_slice(&dom_member);
        records_written += 1;
    }

    // 4. Sort CDXJ and gzip into indexes/index.cdx.gz
    cdxj_lines.sort();
    let mut cdxj_raw = cdxj_lines.join("\n");
    if !cdxj_raw.is_empty() {
        cdxj_raw.push('\n');
    }
    let cdxj_gz = gzip_member(cdxj_raw.as_bytes())?;

    // 5. pages/pages.jsonl (WACZ json-pages-1.0)
    let page_url = if input.final_url.trim().is_empty() { &input.main_url } else { &input.final_url };
    let page_title = if input.title.trim().is_empty() { page_url } else { input.title.trim() };
    let pages_header = json!({
        "format": "json-pages-1.0",
        "id": "pages",
        "title": "All Pages",
    });
    let page_row = json!({
        "id": Uuid::new_v4().to_string(),
        "url": page_url,
        "title": page_title,
        "ts": captured_iso,
    });
    let pages_jsonl = format!("{pages_header}\n{page_row}\n");
    let pages_bytes = pages_jsonl.into_bytes();

    // 6. datapackage.json
    let resources = vec![
        json!({
            "name": "data.warc.gz",
            "path": "archive/data.warc.gz",
            "hash": format!("sha256:{}", sha256_hex(&warc_gz)),
            "bytes": warc_gz.len(),
        }),
        json!({
            "name": "index.cdx.gz",
            "path": "indexes/index.cdx.gz",
            "hash": format!("sha256:{}", sha256_hex(&cdxj_gz)),
            "bytes": cdxj_gz.len(),
        }),
        json!({
            "name": "pages.jsonl",
            "path": "pages/pages.jsonl",
            "hash": format!("sha256:{}", sha256_hex(&pages_bytes)),
            "bytes": pages_bytes.len(),
        }),
    ];
    let datapackage = json!({
        "profile": "data-package",
        "wacz_version": "1.1.1",
        "title": page_title,
        "description": format!("Captured by Bananalyst from {}", input.main_url),
        "mainPageUrl": page_url,
        "mainPageDate": captured_iso,
        "software": software,
        "created": captured_iso,
        "resources": resources,
    });
    let datapackage_bytes = serde_json::to_vec_pretty(&datapackage).map_err(|e| format!("datapackage json: {e}"))?;

    // 7. datapackage-digest.json
    let digest_obj = json!({
        "path": "datapackage.json",
        "hash": format!("sha256:{}", sha256_hex(&datapackage_bytes)),
    });
    let digest_bytes = serde_json::to_vec_pretty(&digest_obj).map_err(|e| format!("datapackage digest json: {e}"))?;

    // 8. Package into ZIP (Stored for pre-compressed .gz so ReplayWeb.page can range-seek)
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        zip.start_file("archive/data.warc.gz", stored).map_err(|e| e.to_string())?;
        zip.write_all(&warc_gz).map_err(|e| e.to_string())?;

        zip.start_file("indexes/index.cdx.gz", stored).map_err(|e| e.to_string())?;
        zip.write_all(&cdxj_gz).map_err(|e| e.to_string())?;

        zip.start_file("pages/pages.jsonl", deflated).map_err(|e| e.to_string())?;
        zip.write_all(&pages_bytes).map_err(|e| e.to_string())?;

        zip.start_file("datapackage.json", deflated).map_err(|e| e.to_string())?;
        zip.write_all(&datapackage_bytes).map_err(|e| e.to_string())?;

        zip.start_file("datapackage-digest.json", deflated).map_err(|e| e.to_string())?;
        zip.write_all(&digest_bytes).map_err(|e| e.to_string())?;

        zip.finish().map_err(|e| e.to_string())?;
    }

    let bytes = cursor.into_inner();
    let sha256 = sha256_hex(&bytes);
    Ok(BuiltWacz { bytes, sha256, records_written })
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use flate2::read::GzDecoder;
    use zip::ZipArchive;

    use super::*;

    #[test]
    fn surt_canonicalizes_hosts_ports_and_paths() {
        assert_eq!(surt_key("https://www.Example.COM/page?a=1#frag"), "com,example,www)/page?a=1");
        assert_eq!(surt_key("http://sub.site.org:8080/a/b"), "org,site,sub:8080)/a/b");
        assert_eq!(surt_key("https://example.com:443/"), "com,example)/");
        assert_eq!(surt_key("http://127.0.0.1:9000/test"), "127.0.0.1:9000)/test");
    }

    #[test]
    fn wacz_archive_self_verifies_digests_and_cdxj_byte_offsets() {
        let now = Utc::now();
        let input = WaczInput {
            main_url: "https://example.test/start".into(),
            final_url: "https://example.test/profile".into(),
            title: "Example Profile".into(),
            captured_at: now,
            analyst: "Test Analyst".into(),
            browser_version: Some("HeadlessChrome/130.0".into()),
            rendered_dom: Some("<html><body><h1>Rendered</h1></body></html>".into()),
            exchanges: vec![
                WaczExchange {
                    url: "https://example.test/profile".into(),
                    method: "GET".into(),
                    request_headers: vec![
                        ("Accept".into(), "text/html".into()),
                        ("Authorization".into(), "Bearer secret-should-be-stripped".into()),
                        ("Cookie".into(), "session_token=cookie-secret-123".into()),
                    ],
                    status: 200,
                    status_text: "OK\u{202E}SPOOF".into(),
                    response_headers: vec![
                        ("Content-Type".into(), "text/html; charset=utf-8".into()),
                        ("Content-Encoding".into(), "gzip".into()),
                        ("Set-Cookie".into(), "cf_clearance=resp-cookie-456; HttpOnly".into()),
                    ],
                    mime_type: "text/html".into(),
                    body: b"<html><body>Hello WACZ</body></html>".to_vec(),
                    timestamp: now,
                },
                WaczExchange {
                    url: "https://cdn.example.test/app.js".into(),
                    method: "GET".into(),
                    request_headers: vec![],
                    status: 200,
                    status_text: "OK".into(),
                    response_headers: vec![("Content-Type".into(), "application/javascript".into())],
                    mime_type: "application/javascript".into(),
                    body: b"console.log('ok');".to_vec(),
                    timestamp: now,
                },
            ],
        };

        let built = build_wacz(&input).expect("build wacz");
        assert_eq!(built.records_written, 6); // warcinfo + 2*(req+resp) + dom resource

        let mut zip = ZipArchive::new(Cursor::new(&built.bytes)).expect("valid zip");
        let mut read_entry = |name: &str| -> Vec<u8> {
            let mut f = zip.by_name(name).unwrap_or_else(|_| panic!("missing {name}"));
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            buf
        };

        let dp_bytes = read_entry("datapackage.json");
        let digest_bytes = read_entry("datapackage-digest.json");
        let warc_gz = read_entry("archive/data.warc.gz");
        let cdx_gz = read_entry("indexes/index.cdx.gz");
        let pages_bytes = read_entry("pages/pages.jsonl");

        // 1. datapackage-digest.json matches datapackage.json
        let digest_v: serde_json::Value = serde_json::from_slice(&digest_bytes).unwrap();
        assert_eq!(digest_v["path"], "datapackage.json");
        assert_eq!(digest_v["hash"], format!("sha256:{}", sha256_hex(&dp_bytes)));

        // 2. datapackage.json lists every resource with exact hash & size
        let dp: serde_json::Value = serde_json::from_slice(&dp_bytes).unwrap();
        assert_eq!(dp["wacz_version"], "1.1.1");
        assert_eq!(dp["mainPageUrl"], "https://example.test/profile");
        for res in dp["resources"].as_array().unwrap() {
            let path = res["path"].as_str().unwrap();
            let actual = match path {
                "archive/data.warc.gz" => &warc_gz,
                "indexes/index.cdx.gz" => &cdx_gz,
                "pages/pages.jsonl" => &pages_bytes,
                other => panic!("unexpected resource {other}"),
            };
            assert_eq!(res["bytes"].as_u64().unwrap() as usize, actual.len());
            assert_eq!(res["hash"].as_str().unwrap(), format!("sha256:{}", sha256_hex(actual)));
        }

        // 3. Every CDXJ offset+length decompresses cleanly to the matching WARC response
        let mut cdx_text = String::new();
        GzDecoder::new(Cursor::new(&cdx_gz)).read_to_string(&mut cdx_text).unwrap();
        let lines: Vec<&str> = cdx_text.lines().collect();
        assert_eq!(lines.len(), 2);
        // Sorted by SURT: cdn.example.test comes after example.test? Wait: "test,example)/..." vs "test,example,cdn)/..."
        assert!(lines[0] < lines[1]);
        for line in lines {
            let mut parts = line.splitn(3, ' ');
            let _surt = parts.next().unwrap();
            let _ts = parts.next().unwrap();
            let meta: serde_json::Value = serde_json::from_str(parts.next().unwrap()).unwrap();
            let offset: usize = meta["offset"].as_str().unwrap().parse().unwrap();
            let len: usize = meta["length"].as_str().unwrap().parse().unwrap();
            let slice = &warc_gz[offset..offset + len];
            let mut rec = String::new();
            GzDecoder::new(Cursor::new(slice)).read_to_string(&mut rec).unwrap();
            assert!(rec.starts_with("WARC/1.1\r\n"));
            assert!(rec.contains(&format!("WARC-Target-URI: {}", meta["url"].as_str().unwrap())));
            // Content-Encoding was stripped because CDP gave decoded bytes
            assert!(!rec.to_ascii_lowercase().contains("content-encoding: gzip"));
        }

        // 4. Authorization, Cookie, Set-Cookie, and bidi overrides were stripped from archived WARC records
        let mut full_warc = String::new();
        flate2::read::MultiGzDecoder::new(Cursor::new(&warc_gz)).read_to_string(&mut full_warc).unwrap();
        assert!(!full_warc.contains("secret-should-be-stripped"));
        assert!(!full_warc.contains("cookie-secret-123"));
        assert!(!full_warc.contains("resp-cookie-456"));
        assert!(!full_warc.contains('\u{202E}'));

        // 5. pages.jsonl is valid JSONL
        let pages_str = String::from_utf8(pages_bytes).unwrap();
        let page_lines: Vec<&str> = pages_str.lines().collect();
        assert_eq!(page_lines.len(), 2);
        let p0: serde_json::Value = serde_json::from_str(page_lines[0]).unwrap();
        let p1: serde_json::Value = serde_json::from_str(page_lines[1]).unwrap();
        assert_eq!(p0["format"], "json-pages-1.0");
        assert_eq!(p1["url"], "https://example.test/profile");
    }
}
