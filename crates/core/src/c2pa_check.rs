//! Inbound C2PA Content Credentials verification (pure Rust, offline, in-memory).
//!
//! Uses the official `c2pa` crate with `rust_native_crypto` (zero OpenSSL / C
//! crypto dependencies) to inspect captured images, video, audio, and PDFs
//! directly from memory buffers (`std::io::Cursor`) without writing temporary
//! files to disk.

use std::io::Cursor;

use serde_json::Value;

use crate::model::C2paInfo;
use crate::util::sha256_hex;

/// Maximum file size automatically inspected synchronously during `capture_file`
/// (larger media files can still be checked on demand in the Inspector).
pub const MAX_AUTO_C2PA_BYTES: usize = 100 * 1024 * 1024;

/// Detect a C2PA-supported format, prioritizing unambiguous magic bytes over
/// untrusted HTTP `Content-Type` headers so spoofed headers cannot hide manifests.
pub fn detect_format(bytes: &[u8], media_type: Option<&str>) -> Option<&'static str> {
    if bytes.len() >= 3 && bytes[0..3] == [0xFF, 0xD8, 0xFF] {
        return Some("image/jpeg");
    }
    if bytes.len() >= 8 && bytes[0..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some("image/png");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return Some("audio/wav");
    }
    if bytes.len() >= 5 && &bytes[0..5] == b"%PDF-" {
        return Some("application/pdf");
    }
    if bytes.len() >= 4 && (&bytes[0..4] == b"II*\x00" || &bytes[0..4] == b"MM\x00*") {
        return Some("image/tiff");
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        match &bytes[8..12] {
            b"avif" | b"avis" => return Some("image/avif"),
            b"heic" | b"heix" | b"hevc" | b"mif1" | b"msf1" => return Some("image/heic"),
            b"qt  " => return Some("video/quicktime"),
            b"M4A " => return Some("audio/mp4"),
            b"isom" | b"iso2" | b"mp41" | b"mp42" | b"avc1" | b"dash" => return Some("video/mp4"),
            _ => {}
        }
    }
    if let Some(mt) = media_type {
        let base = mt.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        return match base.as_str() {
            "image/jpeg" | "image/jpg" => Some("image/jpeg"),
            "image/png" => Some("image/png"),
            "image/webp" => Some("image/webp"),
            "image/avif" => Some("image/avif"),
            "image/tiff" => Some("image/tiff"),
            "image/heic" | "image/heif" => Some("image/heic"),
            "video/mp4" => Some("video/mp4"),
            "video/quicktime" => Some("video/quicktime"),
            "audio/mp4" => Some("audio/mp4"),
            "audio/mpeg" => Some("audio/mpeg"),
            "audio/wav" | "audio/x-wav" => Some("audio/wav"),
            "application/pdf" => Some("application/pdf"),
            _ => None,
        };
    }
    None
}

/// Returns true if the bytes or media type belong to a format that can carry
/// C2PA Content Credentials.
pub fn is_supported(bytes: &[u8], media_type: Option<&str>) -> bool {
    detect_format(bytes, media_type).is_some()
}

fn invalid_c2pa_info(bytes: &[u8], reason: String) -> C2paInfo {
    C2paInfo {
        manifest_sha256: sha256_hex(bytes),
        claim_generator: "Unreadable C2PA manifest".into(),
        title: None,
        signer: None,
        signed_at: None,
        validation_status: "invalid".into(),
        validation_notes: vec![reason],
        actions: Vec::new(),
        ai_generated: false,
        digital_source_type: None,
        ingredients_count: 0,
    }
}

/// Inspect in-memory bytes for embedded C2PA Content Credentials.
///
/// Returns `None` when the asset is not a C2PA-capable format or contains no
/// C2PA manifest. Returns `Some(C2paInfo)` whenever a C2PA manifest (`trusted`,
/// `untrusted_signer`, or tampered `invalid`) is present.
pub fn inspect_bytes(bytes: &[u8], media_type: Option<&str>) -> Option<C2paInfo> {
    let format = detect_format(bytes, media_type)?;
    let reader = match c2pa::Reader::from_stream(format, Cursor::new(bytes)) {
        Ok(r) => r,
        Err(c2pa::Error::JumbfNotFound) | Err(c2pa::Error::UnsupportedType) | Err(c2pa::Error::NotFound) => return None,
        Err(e) => {
            let msg = e.to_string();
            // Some container parsers return a generic message when no JUMBF box exists.
            let lower = msg.to_ascii_lowercase();
            if lower.contains("jumbf not found") || lower.contains("no jumbf") {
                return None;
            }
            return Some(invalid_c2pa_info(bytes, msg));
        }
    };

    let raw_json = reader.json();
    let manifest_sha256 = sha256_hex(raw_json.as_bytes());
    let root: Value = match serde_json::from_str(&raw_json) {
        Ok(v) => v,
        Err(e) => return Some(invalid_c2pa_info(bytes, format!("malformed C2PA manifest JSON: {e}"))),
    };
    let active_id = root.get("active_manifest").and_then(Value::as_str);
    let manifests_map = root.get("manifests").and_then(Value::as_object);
    let active = active_id
        .and_then(|id| manifests_map.and_then(|m| m.get(id)))
        .or_else(|| manifests_map.and_then(|m| m.values().next()));

    let claim_generator = active
        .and_then(|a| {
            a.get("claim_generator")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| {
                    a.get("claim_generator_info")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(|g| g.get("name"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
        })
        .unwrap_or_else(|| "Unknown generator".into());

    let title = active.and_then(|a| a.get("title")).and_then(Value::as_str).map(str::to_string);

    let sig_info = active.and_then(|a| a.get("signature_info"));
    let signer = sig_info.and_then(|s| {
        let issuer = s.get("issuer").and_then(Value::as_str).unwrap_or("").trim();
        let cn = s.get("common_name").and_then(Value::as_str).unwrap_or("").trim();
        match (issuer.is_empty(), cn.is_empty()) {
            (false, false) if issuer != cn => Some(format!("{cn} ({issuer})")),
            (false, _) => Some(issuer.to_string()),
            (true, false) => Some(cn.to_string()),
            (true, true) => None,
        }
    });
    let signed_at = sig_info.and_then(|s| s.get("time")).and_then(Value::as_str).map(str::to_string);

    let ingredients_count = active
        .and_then(|a| a.get("ingredients"))
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);

    let mut actions = Vec::new();
    let mut ai_generated = false;
    let mut digital_source_type: Option<String> = None;

    if let Some(active_manifest) = active {
        scan_manifest_assertions(active_manifest, true, &mut actions, &mut ai_generated, &mut digital_source_type);
    }
    // Also inspect embedded ingredient manifests so editing an AI-generated image
    // cannot launder away its AI digitalSourceType provenance.
    if let Some(map) = manifests_map {
        for (id, m) in map {
            if Some(id.as_str()) != active_id {
                scan_manifest_assertions(m, false, &mut actions, &mut ai_generated, &mut digital_source_type);
            }
        }
    }

    let mut validation_notes = Vec::new();
    let mut has_hard_error = false;
    let mut has_untrusted = false;

    if let Some(statuses) = root.get("validation_status").and_then(Value::as_array) {
        for st in statuses {
            let code = st.get("code").and_then(Value::as_str).unwrap_or("");
            let explanation = st.get("explanation").and_then(Value::as_str).unwrap_or("");
            let note = if explanation.is_empty() { code.to_string() } else { format!("{code}: {explanation}") };
            if !note.is_empty() && validation_notes.len() < 8 && !validation_notes.contains(&note) {
                validation_notes.push(note);
            }
            if code.contains("untrusted") || code.contains("signingCredential.untrusted") {
                has_untrusted = true;
            } else if !code.is_empty() && !code.ends_with(".validated") && !code.ends_with(".trusted") && !code.ends_with(".match") {
                has_hard_error = true;
            }
        }
    }

    // Also inspect per-ingredient validation_status arrays if present.
    if let Some(ings) = active.and_then(|a| a.get("ingredients")).and_then(Value::as_array) {
        for ing in ings {
            if let Some(statuses) = ing.get("validation_status").and_then(Value::as_array) {
                for st in statuses {
                    let code = st.get("code").and_then(Value::as_str).unwrap_or("");
                    if !code.is_empty()
                        && !code.contains("untrusted")
                        && !code.ends_with(".validated")
                        && !code.ends_with(".trusted")
                        && !code.ends_with(".match")
                    {
                        has_hard_error = true;
                    }
                }
            }
        }
    }

    let state_str = root.get("validation_state").and_then(Value::as_str).unwrap_or("");
    // Strictly distinguish cryptographic trust against a configured C2PA trust anchor
    // ("Trusted" -> "trusted") from an intact signature whose certificate has NOT been
    // verified against any trust list ("Valid" -> "untrusted_signer").
    let validation_status = if has_hard_error || state_str.eq_ignore_ascii_case("Invalid") {
        "invalid".to_string()
    } else if state_str.eq_ignore_ascii_case("Trusted") && !has_untrusted {
        "trusted".to_string()
    } else if has_untrusted || state_str.eq_ignore_ascii_case("Valid") || validation_notes.is_empty() {
        "untrusted_signer".to_string()
    } else {
        "unknown".to_string()
    };

    Some(C2paInfo {
        manifest_sha256,
        claim_generator,
        title,
        signer,
        signed_at,
        validation_status,
        validation_notes,
        actions,
        ai_generated,
        digital_source_type,
        ingredients_count,
    })
}

fn scan_manifest_assertions(
    manifest: &Value,
    is_active: bool,
    actions: &mut Vec<String>,
    ai_generated: &mut bool,
    digital_source_type: &mut Option<String>,
) {
    let Some(assertions) = manifest.get("assertions").and_then(Value::as_array) else { return };
    for assertion in assertions {
        let label = assertion.get("label").and_then(Value::as_str).unwrap_or("");
        if label.starts_with("c2pa.actions") {
            if let Some(list) = assertion.get("data").and_then(|d| d.get("actions")).and_then(Value::as_array) {
                for act in list {
                    if is_active {
                        if let Some(name) = act.get("action").and_then(Value::as_str) {
                            if !actions.iter().any(|x| x == name) {
                                actions.push(name.to_string());
                            }
                        }
                    }
                    if let Some(dst) = act.get("digitalSourceType").and_then(Value::as_str) {
                        record_source_type(dst, is_active, ai_generated, digital_source_type);
                    }
                }
            }
        }
        if let Some(data) = assertion.get("data") {
            scan_value_for_source_type(data, is_active, ai_generated, digital_source_type);
        }
    }
}

fn scan_value_for_source_type(
    v: &Value,
    is_active: bool,
    ai_generated: &mut bool,
    digital_source_type: &mut Option<String>,
) {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                if k.eq_ignore_ascii_case("digitalsourcetype") {
                    if let Some(s) = val.as_str() {
                        record_source_type(s, is_active, ai_generated, digital_source_type);
                    }
                } else {
                    scan_value_for_source_type(val, is_active, ai_generated, digital_source_type);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                scan_value_for_source_type(item, is_active, ai_generated, digital_source_type);
            }
        }
        _ => {}
    }
}

fn record_source_type(
    dst: &str,
    is_active: bool,
    ai_generated: &mut bool,
    digital_source_type: &mut Option<String>,
) {
    let is_ai = is_ai_digital_source(dst);
    if is_ai {
        *ai_generated = true;
    }
    if digital_source_type.is_none() || (is_ai && !digital_source_type.as_deref().is_some_and(is_ai_digital_source)) {
        let short = short_source_type(dst);
        *digital_source_type = Some(if is_active { short } else { format!("{short} (ingredient)") });
    }
}

fn is_ai_digital_source(uri: &str) -> bool {
    let lower = uri.to_ascii_lowercase();
    lower.contains("trainedalgorithmicmedia")
        || lower.contains("compositewithtrainedalgorithmicmedia")
        || lower.contains("algorithmicmedia")
        || lower.contains("trainedalgorithmicdata")
}

fn short_source_type(uri: &str) -> String {
    uri.rsplit('/').next().unwrap_or(uri).to_string()
}

// ----- Outbound C2PA Content Credentials signing -----------------------------

/// Credentials used to sign outbound C2PA Content Credentials manifests.
#[derive(Clone)]
pub struct C2paSigningCredentials {
    pub cert_chain_pem: String,
    pub private_key_pem: crate::signing::Zeroizing<String>,
    pub key_fingerprint: String,
    pub label: String,
}

impl C2paSigningCredentials {
    /// Build local C2PA signing credentials directly from the analyst's Keychain
    /// Ed25519 signing seed.
    pub fn from_ed25519_seed(seed: &[u8; 32], analyst_label: &str) -> Self {
        let id = crate::signing::identity_from_seed(seed, analyst_label, chrono::Utc::now());
        let cert_chain_pem = crate::signing::build_local_c2pa_cert_chain_pem(seed, analyst_label);
        let private_key_pem = crate::signing::encode_pkcs8_pem(seed);
        Self {
            cert_chain_pem,
            private_key_pem,
            key_fingerprint: id.fingerprint,
            label: analyst_label.to_string(),
        }
    }
}

/// Distinguishes first-hand screenshots rendered by Bananalyst from exported
/// copies of pre-existing evidence blobs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum C2paSignRole {
    /// Rendered directly by Bananalyst's headless browser (`c2pa.created` + `screenCapture`).
    FirstHandBrowserScreenshot,
    /// Exported copy of an existing evidence item (`c2pa.published`; preserves any
    /// prior C2PA manifest and AI provenance as a parent ingredient).
    ExportedEvidenceCopy,
}

/// Investigative metadata embedded into outbound C2PA manifests.
#[derive(Clone, Debug)]
pub struct CaptureC2paMetadata {
    pub role: C2paSignRole,
    pub title: String,
    pub url: Option<String>,
    pub final_url: Option<String>,
    pub captured_at: String,
    pub companion_wacz_sha256: Option<String>,
    pub companion_text_sha256: Option<String>,
    pub source_sha256: Option<String>,
    pub analyst_key_fingerprint: Option<String>,
}

/// Embed a signed C2PA Content Credentials manifest into an in-memory image or
/// supported asset (`image/png`, `image/jpeg`, `image/webp`, etc.).
///
/// Runs strictly offline in memory (never contacts external servers directly, so
/// Tor/proxy and Quiet Mode invariants cannot be bypassed). When signing an
/// `ExportedEvidenceCopy`, any pre-existing C2PA manifest on the source bytes is
/// attached as a parent ingredient and any AI-generation provenance is preserved.
pub fn sign_asset_bytes(
    bytes: &[u8],
    format: &str,
    creds: &C2paSigningCredentials,
    meta: &CaptureC2paMetadata,
) -> Result<Vec<u8>, String> {
    let clean_title = crate::util::sanitize_display(&meta.title);
    let existing_c2pa = if meta.role == C2paSignRole::ExportedEvidenceCopy {
        inspect_bytes(bytes, Some(format))
    } else {
        None
    };

    let mut custom_capture = serde_json::Map::new();
    custom_capture.insert("captured_at".into(), Value::String(meta.captured_at.clone()));
    custom_capture.insert(
        "role".into(),
        Value::String(match meta.role {
            C2paSignRole::FirstHandBrowserScreenshot => "first_hand_browser_screenshot".into(),
            C2paSignRole::ExportedEvidenceCopy => "exported_evidence_copy".into(),
        }),
    );
    if let Some(u) = &meta.url {
        custom_capture.insert("url".into(), Value::String(crate::util::sanitize_display(u)));
    }
    if let Some(fu) = &meta.final_url {
        custom_capture.insert("final_url".into(), Value::String(crate::util::sanitize_display(fu)));
    }
    if let Some(w) = &meta.companion_wacz_sha256 {
        custom_capture.insert("companion_wacz_sha256".into(), Value::String(w.clone()));
    }
    if let Some(t) = &meta.companion_text_sha256 {
        custom_capture.insert("companion_text_sha256".into(), Value::String(t.clone()));
    }
    if let Some(s) = &meta.source_sha256 {
        custom_capture.insert("source_evidence_sha256".into(), Value::String(s.clone()));
    }
    if let Some(fp) = &meta.analyst_key_fingerprint {
        custom_capture.insert("analyst_key_fingerprint".into(), Value::String(fp.clone()));
    }
    if let Some(prior) = &existing_c2pa {
        custom_capture.insert("prior_c2pa_status".into(), Value::String(prior.validation_status.clone()));
        custom_capture.insert("prior_c2pa_ai_generated".into(), Value::Bool(prior.ai_generated));
    }

    let mut action_obj = serde_json::Map::new();
    match meta.role {
        C2paSignRole::FirstHandBrowserScreenshot => {
            action_obj.insert("action".into(), Value::String("c2pa.created".into()));
            action_obj.insert("when".into(), Value::String(meta.captured_at.clone()));
            action_obj.insert(
                "digitalSourceType".into(),
                Value::String("http://cv.iptc.org/newscodes/digitalsourcetype/screenCapture".into()),
            );
        }
        C2paSignRole::ExportedEvidenceCopy => {
            action_obj.insert("action".into(), Value::String("c2pa.published".into()));
            action_obj.insert("when".into(), Value::String(meta.captured_at.clone()));
            // Never claim digitalCapture on external media; if the source was flagged AI-generated,
            // carry forward the IPTC algorithmic-media source type explicitly so nothing is laundered.
            if existing_c2pa.as_ref().is_some_and(|c| c.ai_generated) {
                action_obj.insert(
                    "digitalSourceType".into(),
                    Value::String("http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia".into()),
                );
            }
        }
    }

    let manifest_json = serde_json::json!({
        "claim_generator": format!("Bananalyst/{}", env!("CARGO_PKG_VERSION")),
        "claim_generator_info": [{
            "name": "Bananalyst",
            "version": env!("CARGO_PKG_VERSION"),
        }],
        "title": clean_title,
        "format": format,
        "assertions": [
            {
                "label": "c2pa.actions",
                "data": {
                    "actions": [Value::Object(action_obj)]
                }
            },
            {
                "label": "org.bananalyst.capture",
                "data": Value::Object(custom_capture),
            }
        ]
    });

    let mut builder = c2pa::Builder::from_json(&manifest_json.to_string())
        .map_err(|e| format!("could not initialize C2PA builder: {e}"))?;

    if meta.role == C2paSignRole::ExportedEvidenceCopy {
        let ing_json = serde_json::json!({
            "title": clean_title,
            "relationship": "parentOf",
        })
        .to_string();
        let mut ing_stream = Cursor::new(bytes);
        builder
            .add_ingredient_from_stream(ing_json, format, &mut ing_stream)
            .map_err(|e| format!("could not attach parent C2PA ingredient: {e}"))?;
    }

    // Pass `None` for tsa_url so `c2pa` never performs direct unproxied HTTP calls.
    let signer = c2pa::create_signer::from_keys(
        creds.cert_chain_pem.as_bytes(),
        creds.private_key_pem.as_bytes(),
        c2pa::SigningAlg::Ed25519,
        None,
    )
    .map_err(|e| format!("could not initialize C2PA signer: {e}"))?;

    let mut source = Cursor::new(bytes);
    let mut dest = Cursor::new(Vec::with_capacity(bytes.len() + 16 * 1024));
    builder
        .sign(signer.as_ref(), format, &mut source, &mut dest)
        .map_err(|e| format!("C2PA signing failed: {e}"))?;
    Ok(dest.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny_valid_png() -> Vec<u8> {
        // Minimal valid 2x2 RGBA PNG generated cleanly via standard CRC/zlib
        // (1x1 red pixel PNG, 69 bytes).
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
            .expect("valid base64 png")
    }

    #[test]
    fn outbound_c2pa_signing_round_trips_and_detects_tampering() {
        let (seed, id) = crate::signing::generate_keypair("Test Investigator");
        let creds = C2paSigningCredentials::from_ed25519_seed(&seed, "Test Investigator");
        let raw_png = tiny_valid_png();
        assert!(inspect_bytes(&raw_png, Some("image/png")).is_none());

        let meta = CaptureC2paMetadata {
            role: C2paSignRole::FirstHandBrowserScreenshot,
            title: "Captured evidence screenshot".into(),
            url: Some("https://example.test/page".into()),
            final_url: Some("https://example.test/page".into()),
            captured_at: crate::util::rfc3339(&chrono::Utc::now()),
            companion_wacz_sha256: Some("a".repeat(64)),
            companion_text_sha256: Some("b".repeat(64)),
            source_sha256: None,
            analyst_key_fingerprint: Some(id.fingerprint.clone()),
        };

        let signed = sign_asset_bytes(&raw_png, "image/png", &creds, &meta).expect("sign png");
        assert!(signed.len() > raw_png.len());

        let info = inspect_bytes(&signed, Some("image/png")).expect("c2pa manifest present");
        assert_eq!(info.validation_status, "untrusted_signer", "notes: {:?}", info.validation_notes);
        assert!(info.claim_generator.contains("Bananalyst"));
        assert!(!info.ai_generated);
        assert_eq!(info.digital_source_type.as_deref(), Some("screenCapture"));
        assert!(info.actions.iter().any(|a| a == "c2pa.created"));

        // Negative control: flip a byte near the end of the PNG IDAT/image payload
        let mut tampered = signed.clone();
        let len = tampered.len();
        tampered[len - 16] ^= 0xff;
        let bad = inspect_bytes(&tampered, Some("image/png")).expect("tampered manifest still parsed");
        assert_eq!(bad.validation_status, "invalid", "1-byte tampering must invalidate C2PA");
    }

    #[test]
    fn exported_c2pa_copy_preserves_ai_ingredient_and_never_claims_screen_capture() {
        let (ai_seed, _) = crate::signing::generate_keypair("External Generator");
        let ai_creds = C2paSigningCredentials::from_ed25519_seed(&ai_seed, "External Generator");
        let raw_png = tiny_valid_png();

        // Step 1: Create an external AI-generated image carrying `trainedAlgorithmicMedia`.
        let ai_manifest = serde_json::json!({
            "claim_generator": "SyntheticGen/1.0",
            "title": "Synthetic portrait",
            "format": "image/png",
            "assertions": [{
                "label": "c2pa.actions",
                "data": {
                    "actions": [{
                        "action": "c2pa.created",
                        "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"
                    }]
                }
            }]
        });
        let mut b1 = c2pa::Builder::from_json(&ai_manifest.to_string()).unwrap();
        let s1 = c2pa::create_signer::from_keys(
            ai_creds.cert_chain_pem.as_bytes(),
            ai_creds.private_key_pem.as_bytes(),
            c2pa::SigningAlg::Ed25519,
            None,
        )
        .unwrap();
        let mut src1 = Cursor::new(&raw_png);
        let mut ai_png = Vec::new();
        b1.sign(s1.as_ref(), "image/png", &mut src1, &mut Cursor::new(&mut ai_png)).unwrap();

        let pre = inspect_bytes(&ai_png, Some("image/png")).expect("ai manifest");
        assert!(pre.ai_generated);

        // Step 2: Analyst exports a C2PA-signed copy via `ExportedEvidenceCopy`.
        let (analyst_seed, analyst_id) = crate::signing::generate_keypair("Analyst B");
        let analyst_creds = C2paSigningCredentials::from_ed25519_seed(&analyst_seed, "Analyst B");
        let export_meta = CaptureC2paMetadata {
            role: C2paSignRole::ExportedEvidenceCopy,
            title: "Exported evidence\u{202E}evil".into(),
            url: None,
            final_url: None,
            captured_at: crate::util::rfc3339(&chrono::Utc::now()),
            companion_wacz_sha256: None,
            companion_text_sha256: None,
            source_sha256: Some(crate::util::sha256_hex(&ai_png)),
            analyst_key_fingerprint: Some(analyst_id.fingerprint),
        };
        let exported = sign_asset_bytes(&ai_png, "image/png", &analyst_creds, &export_meta).expect("export sign");

        let post = inspect_bytes(&exported, Some("image/png")).expect("exported manifest");
        assert_eq!(post.ingredients_count, 1, "original asset must be preserved as a parent ingredient");
        assert!(post.ai_generated, "AI provenance must NEVER be laundered away by exporting a C2PA copy");
        assert!(post.actions.iter().any(|a| a == "c2pa.published"));
        assert!(!post.actions.iter().any(|a| a == "c2pa.created"));
        assert_ne!(post.digital_source_type.as_deref(), Some("screenCapture"));
        assert!(!post.title.unwrap_or_default().contains('\u{202E}'));
    }
}
