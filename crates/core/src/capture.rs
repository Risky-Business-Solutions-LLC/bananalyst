//! Capture: save a web page or a file into the case as evidence, with its
//! URL, retrieval time, HTTP headers, SHA-256 hash and, when a time-stamp
//! authority is configured, an RFC 3161 time-stamp token.
//!
//! A web capture fetches the page itself (no scripts run, nothing is
//! rendered) and therefore contacts the target: Quiet mode blocks it.
//! Captured content is stored as bytes and only ever shown as plain text.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::json;

use crate::case::{Case, CaseError};
use crate::model::*;
use crate::net::{Net, MAX_CAPTURE_BYTES};
use crate::tsp;
use crate::util::{sha256_hex, sha256_raw};

pub const MAX_FILE_CAPTURE_BYTES: u64 = 512 * 1024 * 1024;

/// Proof that Quiet mode allowed this capture.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CaptureTicket {
    pub url: String,
    pub tsa_url: Option<String>,
}

pub struct CaptureOutput {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
    pub retrieved_at: DateTime<Utc>,
    pub timestamp: Option<(TimestampToken, Vec<u8>)>,
    pub timestamp_error: Option<String>,
}

/// Check that a URL can be captured and that Quiet mode allows it.
pub fn begin_web_capture(case: &mut Case, url: &str) -> Result<CaptureTicket, CaseError> {
    let url = url.trim();
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(CaseError::Invalid("enter a web address starting with http:// or https://".into()));
    }
    case.check_quiet(&format!("Capture of {url}"), true)?;
    case.log("capture_started", json!({"url": url}));
    Ok(CaptureTicket { url: url.to_string(), tsa_url: case.settings.tsa_url.clone() })
}

/// Fetch the page (call on a worker thread).
pub fn fetch_web_capture(net: &Arc<Net>, ticket: &CaptureTicket) -> Result<CaptureOutput, String> {
    let host = ticket.url.split('/').nth(2).unwrap_or("capture").to_string();
    let r = net
        .fetch(&format!("capture:{host}"), &ticket.url, "text/html,application/xhtml+xml,*/*;q=0.8", Duration::from_millis(500), MAX_CAPTURE_BYTES)
        .map_err(|e| e.to_string())?;
    let mut out = CaptureOutput {
        url: r.url,
        final_url: r.final_url,
        status: r.status,
        headers: r.headers,
        body: r.body,
        truncated: r.truncated,
        retrieved_at: r.retrieved_at,
        timestamp: None,
        timestamp_error: None,
    };
    if let Some(tsa) = &ticket.tsa_url {
        match request_timestamp(net, tsa, &sha256_raw(&out.body)) {
            Ok(t) => out.timestamp = Some(t),
            Err(e) => out.timestamp_error = Some(e),
        }
    }
    Ok(out)
}

/// Ask a time-stamp authority to time-stamp a hash.
pub fn request_timestamp(net: &Net, tsa_url: &str, hash: &[u8; 32]) -> Result<(TimestampToken, Vec<u8>), String> {
    let nonce = tsp::random_nonce();
    let req = tsp::build_request(hash, &nonce);
    let requested_at = Utc::now();
    let (status, body) =
        net.post("tsa", tsa_url, "application/timestamp-query", &req, Duration::from_millis(1000)).map_err(|e| e.to_string())?;
    if status != 200 {
        return Err(format!("the time-stamp server answered HTTP {status}"));
    }
    let info = tsp::parse_response(&body, Some(&nonce))?;
    if !(0..=1).contains(&info.status) {
        return Err(format!("the time-stamp server refused the request (status {})", info.status));
    }
    if info.hashed.as_deref() != Some(hash.as_slice()) {
        return Err("the time-stamp token is for a different hash".into());
    }
    if info.nonce_matches != Some(true) {
        return Err("the time-stamp token is missing or does not match the request nonce".into());
    }
    Ok((
        TimestampToken {
            tsa_url: tsa_url.to_string(),
            response_sha256: sha256_hex(&body),
            hashed_sha256: hex::encode(hash),
            gen_time: info.gen_time,
            serial_hex: info.serial_hex,
            requested_at,
        },
        body,
    ))
}

/// Request an RFC 3161 time-stamp for an existing evidence item's hex SHA-256.
/// Only the 32-byte digest is sent to the configured time-stamp authority.
pub fn timestamp_evidence_hash(net: &Net, tsa_url: &str, sha256_hex: &str) -> Result<(TimestampToken, Vec<u8>), String> {
    let raw = hex::decode(sha256_hex.trim()).map_err(|_| "invalid SHA-256 hex".to_string())?;
    let hash: [u8; 32] = raw.try_into().map_err(|_| "SHA-256 must be 32 bytes".to_string())?;
    request_timestamp(net, tsa_url, &hash)
}

/// Store a finished web capture as evidence and add the URL to the case.
pub fn finish_web_capture(case: &mut Case, out: CaptureOutput) -> Id {
    let host = out.url.split('/').nth(2).unwrap_or("").to_string();
    let source_id = case.source_for(SourceKind::Website, &host, &host);
    let mut prov = Provenance::human(&case.analyst);
    prov.obtained_at = out.retrieved_at;
    let media_type = out.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone());
    let c2pa = crate::c2pa_check::inspect_bytes(&out.body, media_type.as_deref());
    let c2pa_detected = c2pa.is_some();
    let mut notes = String::new();
    if out.truncated {
        notes.push_str(&format!("Capture stopped at the {} MB limit; the stored copy is incomplete. ", MAX_CAPTURE_BYTES / 1024 / 1024));
    }
    if let Some(e) = &out.timestamp_error {
        notes.push_str(&format!("No trusted time-stamp: {e}. "));
    }
    let ev = Evidence {
        id: new_id(),
        kind: EvidenceKind::WebCapture,
        title: format!("Capture of {}", out.url),
        source_id: Some(source_id),
        sha256: String::new(),
        size: 0,
        media_type,
        url: Some(out.url.clone()),
        final_url: Some(out.final_url.clone()),
        retrieved_at: out.retrieved_at,
        http_status: Some(out.status),
        http_headers: out.headers,
        request: Some(format!("GET {}", out.url)),
        timestamp: None,
        c2pa,
        provenance: prov,
        grading: Grading::default(),
        suggested_grading: None,
        graded_by: None,
        graded_at: None,
        notes: notes.trim().to_string(),
        from_cache: false,
    };
    let id = case.add_evidence(ev, out.body);
    if let Some((token, der)) = out.timestamp {
        case.attach_timestamp(id, token, der);
    }
    case.log("capture_finished", json!({"evidence_id": id, "url": out.url, "status": out.status, "c2pa_detected": c2pa_detected}));
    link_url_entity(case, &out.url, id);
    id
}

/// Summary of the linked evidence records created by a rendered headless web capture.
#[derive(Clone, Debug)]
pub struct FinishedRenderedCapture {
    pub wacz_id: Id,
    pub screenshot_id: Option<Id>,
    pub text_id: Id,
    pub screenshot_c2pa_signed: bool,
    pub warnings: Vec<String>,
}

/// Store a finished rendered web capture (`.wacz` archive + optional full-page
/// PNG screenshot + extracted visible text) as linked, independently hashed
/// evidence records attached to the URL entity.
pub fn finish_rendered_web_capture(
    case: &mut Case,
    out: crate::web_capture::RenderedCaptureOutput,
) -> FinishedRenderedCapture {
    let host = out.final_url.split('/').nth(2).or_else(|| out.url.split('/').nth(2)).unwrap_or("").to_string();
    let source_id = case.source_for(SourceKind::Website, &host, &host);
    let mut base_prov = Provenance::human(&case.analyst);
    base_prov.obtained_at = out.captured_at;

    let clean_title: String = crate::util::sanitize_display(&out.title)
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string();
    let clean_browser = out.browser_version.as_deref().map(|b| {
        crate::util::shorten(
            crate::util::sanitize_display(b)
                .chars()
                .map(|c| if c.is_whitespace() { ' ' } else { c })
                .collect::<String>()
                .trim(),
            80,
        )
    });
    let display_title = if clean_title.is_empty() {
        crate::util::sanitize_display(&out.final_url)
    } else {
        format!("{} ({})", crate::util::shorten(&clean_title, 60), crate::util::sanitize_display(&host))
    };
    let browser_note = clean_browser
        .as_deref()
        .map(|b| format!("Rendered via {b}. "))
        .unwrap_or_default();
    let clean_warnings: Vec<String> = out
        .warnings
        .iter()
        .map(|w| crate::util::shorten(&crate::util::sanitize_display(w), 160))
        .collect();
    let warn_note = if clean_warnings.is_empty() {
        String::new()
    } else {
        format!("Notes: {}", clean_warnings.join(" "))
    };
    let sanitized_headers: Vec<(String, String)> = out
        .main_headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("set-cookie") && !k.eq_ignore_ascii_case("set-cookie2"))
        .map(|(k, v)| (crate::util::sanitize_display(k), crate::util::sanitize_display(v)))
        .collect();

    // 1. WACZ 1.1.1 archive
    let wacz_ev = Evidence {
        id: new_id(),
        kind: EvidenceKind::WebCapture,
        title: format!("Web archive (WACZ): {display_title}"),
        source_id: Some(source_id),
        sha256: String::new(),
        size: 0,
        media_type: Some("application/wacz".into()),
        url: Some(out.url.clone()),
        final_url: Some(out.final_url.clone()),
        retrieved_at: out.captured_at,
        http_status: Some(out.main_status),
        http_headers: sanitized_headers,
        request: Some(format!("RENDERED WACZ {}", out.url)),
        timestamp: None,
        c2pa: None,
        provenance: base_prov.clone(),
        grading: Grading::default(),
        suggested_grading: None,
        graded_by: None,
        graded_at: None,
        notes: format!(
            "ReplayWeb.page-compatible WACZ 1.1.1 archive ({} WARC records). {}{}",
            out.wacz_records, browser_note, warn_note
        )
        .trim()
        .to_string(),
        from_cache: false,
    };
    let wacz_id = case.add_evidence(wacz_ev, out.wacz_bytes);
    if let Some((token, der)) = out.wacz_timestamp {
        case.attach_timestamp(wacz_id, token, der);
    }
    link_url_entity(case, &out.url, wacz_id);
    if out.final_url != out.url {
        link_url_entity(case, &out.final_url, wacz_id);
    }

    // 2. Full-page PNG screenshot (with inbound/self-signed C2PA metadata parsed immediately)
    let screenshot_id = out.screenshot_png.map(|png_bytes| {
        let c2pa = crate::c2pa_check::inspect_bytes(&png_bytes, Some("image/png"));
        let shot_ev = Evidence {
            id: new_id(),
            kind: EvidenceKind::WebCapture,
            title: format!("Screenshot: {display_title}"),
            source_id: Some(source_id),
            sha256: String::new(),
            size: 0,
            media_type: Some("image/png".into()),
            url: Some(out.url.clone()),
            final_url: Some(out.final_url.clone()),
            retrieved_at: out.captured_at,
            http_status: Some(out.main_status),
            http_headers: Vec::new(),
            request: Some(format!("RENDERED SCREENSHOT {}", out.url)),
            timestamp: None,
            c2pa,
            provenance: base_prov.clone(),
            grading: Grading::default(),
            suggested_grading: None,
            graded_by: None,
            graded_at: None,
            notes: format!(
                "Full-page PNG screenshot captured alongside WACZ archive. {}{}",
                browser_note,
                if out.screenshot_c2pa_signed {
                    "Signed with outbound C2PA Content Credentials."
                } else {
                    ""
                }
            )
            .trim()
            .to_string(),
            from_cache: false,
        };
        let sid = case.add_evidence(shot_ev, png_bytes);
        if let Some((token, der)) = out.screenshot_timestamp {
            case.attach_timestamp(sid, token, der);
        }
        link_url_entity(case, &out.url, sid);
        if out.final_url != out.url {
            link_url_entity(case, &out.final_url, sid);
        }
        sid
    });

    // 3. Extracted rendered plain text (searchable & quotable by AI / SIFT)
    let text_ev = Evidence {
        id: new_id(),
        kind: EvidenceKind::WebCapture,
        title: format!("Page text: {display_title}"),
        source_id: Some(source_id),
        sha256: String::new(),
        size: 0,
        media_type: Some("text/plain".into()),
        url: Some(out.url.clone()),
        final_url: Some(out.final_url.clone()),
        retrieved_at: out.captured_at,
        http_status: Some(out.main_status),
        http_headers: Vec::new(),
        request: Some(format!("RENDERED TEXT {}", out.url)),
        timestamp: None,
        c2pa: None,
        provenance: base_prov,
        grading: Grading::default(),
        suggested_grading: None,
        graded_by: None,
        graded_at: None,
        notes: format!("Visible text extracted from rendered DOM alongside WACZ archive. {browser_note}").trim().to_string(),
        from_cache: false,
    };
    let text_id = case.add_evidence(text_ev, out.extracted_text.into_bytes());
    if let Some((token, der)) = out.text_timestamp {
        case.attach_timestamp(text_id, token, der);
    }
    link_url_entity(case, &out.url, text_id);
    if out.final_url != out.url {
        link_url_entity(case, &out.final_url, text_id);
    }

    case.log(
        "rendered_capture_finished",
        json!({
            "url": out.url,
            "final_url": out.final_url,
            "wacz_evidence_id": wacz_id,
            "screenshot_evidence_id": screenshot_id,
            "text_evidence_id": text_id,
            "wacz_records": out.wacz_records,
            "c2pa_signed": out.screenshot_c2pa_signed,
            "browser": out.browser_version,
        }),
    );

    FinishedRenderedCapture {
        wacz_id,
        screenshot_id,
        text_id,
        screenshot_c2pa_signed: out.screenshot_c2pa_signed,
        warnings: out.warnings,
    }
}

fn link_url_entity(case: &mut Case, url: &str, evidence_id: Id) {
    if let Ok(eid) = case.add_entity_manual(EntityKind::Url, url, None) {
        if let Some(e) = case.entity_mut(eid) {
            if let Some(p) = e.provenance.first_mut() {
                if !p.evidence_ids.contains(&evidence_id) {
                    p.evidence_ids.push(evidence_id);
                }
            }
        }
    }
}

/// Guess a media type from a file name (only used as a label).
pub fn media_type_for(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "txt" | "log" => "text/plain",
        "csv" => "text/csv",
        "json" => "application/json",
        "html" | "htm" => "text/html",
        "eml" => "message/rfc822",
        "mp4" => "video/mp4",
        "zip" => "application/zip",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        _ => "application/octet-stream",
    }
}

/// Capture a local file into the case. No network is used.
/// Honors `case.settings.max_file_capture_mb` (default 50 MB, configurable up to 2048 MB).
pub fn capture_file(case: &mut Case, path: &Path) -> Result<Id, CaseError> {
    capture_file_with_options(case, path, None, None)
}

/// Capture a local file (screenshot, `.eml`, `.pdf`, `.json`, `.txt`, etc.) with an
/// optional analyst description/caption and initial Admiralty grade.
pub fn capture_file_with_options(
    case: &mut Case,
    path: &Path,
    description: Option<&str>,
    grading: Option<Grading>,
) -> Result<Id, CaseError> {
    let meta = std::fs::metadata(path).map_err(|e| CaseError::Invalid(format!("cannot read the file: {e}")))?;
    if !meta.is_file() {
        return Err(CaseError::Invalid("that is not a file".into()));
    }
    let max_mb = case.settings.max_file_capture_mb.clamp(1, HARD_MAX_FILE_CAPTURE_MB) as u64;
    let max_bytes = max_mb * 1024 * 1024;
    if meta.len() > max_bytes {
        let size_mb = meta.len() as f64 / (1024.0 * 1024.0);
        return Err(CaseError::Invalid(format!(
            "This file is {size_mb:.1} MB, which exceeds this case's {max_mb} MB attachment limit. You can raise the limit in Settings > This case."
        )));
    }
    let bytes = std::fs::read(path).map_err(|e| CaseError::Invalid(format!("cannot read the file: {e}")))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_string();
    let modified: Option<DateTime<Utc>> = meta.modified().ok().map(DateTime::<Utc>::from);
    let source_id = case.source_for(SourceKind::File, &name, &name);
    let mt = media_type_for(&name);
    let c2pa = if bytes.len() <= crate::c2pa_check::MAX_AUTO_C2PA_BYTES {
        crate::c2pa_check::inspect_bytes(&bytes, Some(mt))
    } else {
        None
    };
    let c2pa_detected = c2pa.is_some();
    let mut notes_parts = Vec::new();
    if let Some(desc) = description.map(str::trim).filter(|s| !s.is_empty()) {
        notes_parts.push(desc.to_string());
    }
    if let Some(m) = modified {
        notes_parts.push(format!("File last modified {}", crate::util::rfc3339(&m)));
    }
    let (grade, graded_by, graded_at) = match grading {
        Some(g) if g != Grading::default() => (g, Some(case.analyst.clone()), Some(Utc::now())),
        _ => (Grading::default(), None, None),
    };
    let ev = Evidence {
        id: new_id(),
        kind: EvidenceKind::FileCapture,
        title: name.clone(),
        source_id: Some(source_id),
        sha256: String::new(),
        size: 0,
        media_type: Some(mt.to_string()),
        url: None,
        final_url: None,
        retrieved_at: Utc::now(),
        http_status: None,
        http_headers: Vec::new(),
        request: None,
        timestamp: None,
        c2pa,
        provenance: Provenance::human(&case.analyst),
        grading: grade,
        suggested_grading: None,
        graded_by,
        graded_at,
        notes: notes_parts.join("\n"),
        from_cache: false,
    };
    let id = case.add_evidence(ev, bytes);
    case.log(
        "file_captured",
        json!({"evidence_id": id, "file_name": name, "grading": grade.code(), "c2pa_detected": c2pa_detected}),
    );
    Ok(id)
}

/// Run text extraction on a piece of evidence and send the results to the
/// Review Queue. Returns the run id.
pub fn extract_from_evidence(case: &mut Case, evidence_id: Id) -> Result<Id, CaseError> {
    let ev = case.evidence_item(evidence_id).ok_or(CaseError::NotFound("evidence".into()))?;
    let bytes = case.blobs.get(&ev.sha256).ok_or(CaseError::NotFound("evidence bytes".into()))?;
    let text = String::from_utf8_lossy(bytes).into_owned();
    let title = ev.title.clone();
    let spec = crate::extract::spec();
    let ticket = case.begin_run(&spec, vec![RunInput::new(None, EntityKind::Document, title)])?;
    let opts = crate::extract::ExtractOptions { default_country: case.settings.default_country.clone() };
    let found = crate::extract::extract_with(&text, &opts);
    let output = crate::extract::to_output(&found, evidence_id);
    case.complete_run(ticket.run_id, output)?;
    Ok(ticket.run_id)
}
