//! Evidence Bundle export: a folder or zip with the report, every piece of
//! evidence, per-asset metadata, time-stamp tokens, the case data, the
//! hash-chained audit log, a SHA-256 manifest, a README and a verifier.
//! The layout is described in EVIDENCE_BUNDLE.md.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::Utc;
use md5::Md5;
use serde_json::json;
use sha2::Digest;

use crate::audit;
use crate::capture;
use crate::case::Case;
use crate::cid;
use crate::net::Net;
use crate::report::{asset_name, build_markdown};
use crate::signing::{self, BundleSignature};
use crate::tsp;
use crate::util::{rfc3339, safe_file_name, sha256_hex, sha256_raw};

pub const BUNDLE_FORMAT: &str = "bananalyst-evidence-bundle/1";
pub const VERIFY_PY: &str = include_str!("verify_bundle.py");

/// Callback producing an RFC 3161 time-stamp token and DER response for a 32-byte digest.
pub type TsaCallback<'a> = Box<dyn FnOnce(&[u8; 32]) -> Result<(crate::model::TimestampToken, Vec<u8>), String> + 'a>;

/// How to obtain an RFC 3161 time-stamp for `manifest/sha256sums.txt`.
pub enum BundleTsa<'a> {
    /// Request a live time-stamp from an HTTP/HTTPS TSA server.
    Http(&'a Net, String),
    /// Custom/offline time-stamp provider (for tests or pre-fetched tokens).
    Custom(TsaCallback<'a>),
}

/// Optional integrity upgrades applied when building an Evidence Bundle.
#[derive(Default)]
pub struct BundleOptions<'a> {
    /// 32-byte Ed25519 signing seed (zeroized on drop) to produce `manifest/bundle-signature.json`.
    pub signing_seed: Option<signing::Zeroizing<[u8; 32]>>,
    /// Optional RFC 3161 time-stamp source for `manifest/sha256sums.txt`.
    pub tsa: Option<BundleTsa<'a>>,
}

/// Output of [`build_with_options`], including any non-fatal time-stamp error.
pub struct BundleBuild {
    pub bundle: Bundle,
    pub signed_fingerprint: Option<String>,
    pub manifest_timestamped: bool,
    pub timestamp_error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct BundleFile {
    /// Path inside the bundle, with forward slashes.
    pub path: String,
    pub bytes: Vec<u8>,
    pub role: &'static str,
}

#[derive(Clone, Debug)]
pub struct Bundle {
    pub name: String,
    pub files: Vec<BundleFile>,
}

impl Bundle {
    pub fn file(&self, path: &str) -> Option<&BundleFile> {
        self.files.iter().find(|f| f.path == path)
    }
    pub fn manifest_sha256(&self) -> String {
        self.file("manifest/sha256sums.txt").map(|f| sha256_hex(&f.bytes)).unwrap_or_default()
    }
    pub fn signature_fingerprint(&self) -> Option<String> {
        let f = self.file("manifest/bundle-signature.json")?;
        let sig: BundleSignature = serde_json::from_slice(&f.bytes).ok()?;
        Some(sig.key_fingerprint)
    }
    pub fn has_manifest_timestamp(&self) -> bool {
        self.file("manifest/sha256sums.tsr").is_some()
    }
}

fn readme(case: &Case, name: &str, created: &str, files: usize, head: &str, entries: usize) -> String {
    format!(
        r#"# Evidence Bundle: {case_name}

Exported by Bananalyst {version} on {created}.
Bundle format: `{format}`. Case id: `{case_id}`. Analyst: {analyst}.

This folder is self-describing. Nothing in it needs Bananalyst to read or check.

## What is here

| Path | What it is |
| --- | --- |
| `report/report.md` | Draft report built from confirmed claims and entities, footnoted to evidence. |
| `assets/` | Every piece of evidence, named `<sha256>.<ext>`, byte for byte as collected. |
| `metadata/assets/<sha256>.json` | One metadata file per asset: SHA-256, MD5, BLAKE3, IPFS CIDv1, URL, retrieval time, HTTP headers, provenance, grading, and C2PA Content Credentials (where present). |
| `metadata/timestamps/<sha256>.tsr` | RFC 3161 time-stamp responses (DER), where a time-stamp server was configured. |
| `rejected/` | Raw responses behind results the analyst rejected (kept for the record), with their metadata, up to the case's size cap; `rejected/omitted.json` lists any left out. |
| `case/case.json` | The case data: entities, relationships, questions, hypotheses, claims, sources, review decisions. |
| `audit/audit-log.jsonl` | The case's append-only, hash-chained audit log, one JSON object per line. |
| `audit/audit-head.txt` | The log's entry count and last hash. |
| `manifest/sha256sums.txt` | SHA-256 of every other file in the bundle. |
| `manifest/manifest.json` | The same, with sizes and roles. |
| `manifest/bundle-signature.json` | Optional Ed25519 signature over `manifest/sha256sums.txt`, `manifest/sha256sums.tsr` (if present), and the audit log head, with the analyst's public key in hex and PEM. |
| `manifest/sha256sums.tsr` | Optional RFC 3161 time-stamp token over `manifest/sha256sums.txt` (with summary in `manifest/bundle-timestamp.json`). |
| `verify.py` | A checker that needs only Python 3 (plus `openssl` when verifying Ed25519 signatures). |

It holds {files} files. The audit log has {entries} entries ending in hash `{head}`.

## How to verify

> **Important for adversarial / courtroom verification:** Because `verify.py` travels inside the
> bundle folder, someone who alters an untrusted bundle could also alter its bundled `verify.py`.
> Either run `shasum -a 256 -c manifest/sha256sums.txt` first, inspect `verify.py`, or run a known-good
> copy of `verify.py` from the Bananalyst repository with `--expect-key <analyst-key-fingerprint>`.

1. **Everything at once.** Run `python3 verify.py --expect-key <fingerprint> .` (or `python3 verify.py`).
   It rejects symlinks and unsafe paths, checks every hash in the manifest, confirms no file was added
   or removed, checks each asset against its metadata (SHA-256, IPFS CIDv1, and `.tsr` DER structure),
   verifies the audit log's hash chain, and verifies `manifest/bundle-signature.json` (failing closed
   if `openssl` is missing unless `--skip-signature` is passed). It prints `BUNDLE OK` or the first
   problem it finds.

2. **File hashes by hand.** From this folder run `shasum -a 256 -c manifest/sha256sums.txt`
   (macOS) or `sha256sum -c manifest/sha256sums.txt` (Linux). Every line must say `OK`.
   Record the SHA-256 of `manifest/sha256sums.txt` itself in your own notes or filing: it pins the
   whole bundle.

3. **The audit log by hand.** For each line of `audit/audit-log.jsonl`, take the JSON object,
   remove its `hash` field, serialise it with keys sorted and no spaces (canonical JSON, as
   `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` does), prefix the
   text `bananalyst-audit-v1` and a newline, and take the SHA-256 of the UTF-8 bytes. It must equal
   the entry's `hash`, and each entry's `prev_hash` must equal the previous entry's `hash` (the
   first entry's is 64 zeros). `seq` counts up from 0.

4. **Trusted time-stamps.** Each `.tsr` file is an RFC 3161 `TimeStampResp` over the SHA-256 of
   the asset with the same name (or `manifest/sha256sums.txt` for `manifest/sha256sums.tsr`). Show
   it with `openssl ts -reply -in metadata/timestamps/<sha256>.tsr -text`, and check it with
   `openssl ts -verify -digest <sha256> -in metadata/timestamps/<sha256>.tsr -CAfile <the TSA's CA certificate>`.

5. **Ed25519 signature (if `manifest/bundle-signature.json` is present).** `verify.py` verifies the
   Ed25519 signature automatically when `openssl` is available. Compare `key_fingerprint` against
   the analyst's published public key fingerprint to confirm who signed the bundle.

## Notes for reviewers

- Lookup responses and raw HTTP captures are stored exactly as received without running scripts.
  Where the investigator explicitly chose Rendered Web Archive capture, the bundle includes the
  ReplayWeb.page-compatible `.wacz` archive, full-page PNG screenshot, and extracted page text
  (each independently hashed and recorded in the audit log).
- Every entity and relationship in `case/case.json` lists how it was obtained (which lookup or
  person, when, with which inputs), the SHA-256 of the raw data, its review status and who set it,
  and its source reliability / information credibility grade (A–F / 1–6).
- Claims carry a confidence in standard estimative language with its numeric range.
- The audit entry `bundle_export_started` (the last in the log) records this export.
"#,
        case_name = case.name,
        version = env!("CARGO_PKG_VERSION"),
        created = created,
        format = BUNDLE_FORMAT,
        case_id = case.id,
        analyst = case.analyst,
        files = files,
        entries = entries,
        head = head,
    ) + &format!("\nBundle folder name: `{name}`\n")
}

/// Build the bundle in memory with default options (no signature or manifest
/// time-stamp). Writes a `bundle_export_started` audit entry first, so the
/// exported log records the export itself.
pub fn build(case: &mut Case) -> Bundle {
    build_with_options(case, BundleOptions::default()).bundle
}

/// Build the bundle in memory with optional Ed25519 signing and RFC 3161
/// manifest time-stamping. Writes a `bundle_export_started` audit entry first.
pub fn build_with_options(case: &mut Case, opts: BundleOptions<'_>) -> BundleBuild {
    let created = Utc::now();
    let name = format!("{}-evidence-bundle-{}", safe_file_name(&case.name), created.format("%Y%m%dT%H%M%SZ"));
    case.log(
        "bundle_export_started",
        json!({
            "bundle": name,
            "format": BUNDLE_FORMAT,
            "evidence_items": case.evidence.len(),
            "signed": opts.signing_seed.is_some(),
            "timestamp_requested": opts.tsa.is_some(),
        }),
    );

    let mut files: Vec<BundleFile> = Vec::new();
    files.push(BundleFile { path: "report/report.md".into(), bytes: build_markdown(case).into_bytes(), role: "report" });

    // Raw responses that only back rejected results go under rejected/,
    // up to the case's size cap; anything over the cap is listed instead.
    let rejected = case.rejected_only_evidence();
    let cap = case.settings.rejected_bundle_cap_mb as u64 * 1024 * 1024;
    let mut rejected_bytes: u64 = 0;
    let mut omitted: Vec<serde_json::Value> = Vec::new();
    let mut seen_assets = BTreeSet::new();
    for ev in &case.evidence {
        let Some(bytes) = case.blobs.get(&ev.sha256) else { continue };
        let is_rejected = rejected.contains(&ev.id);
        if is_rejected {
            if rejected_bytes + bytes.len() as u64 > cap {
                omitted.push(json!({"evidence_id": ev.id, "sha256": ev.sha256, "size": bytes.len(), "title": ev.title}));
                continue;
            }
            rejected_bytes += bytes.len() as u64;
        }
        let (asset_dir, meta_dir, role) =
            if is_rejected { ("rejected/assets", "rejected/metadata", "rejected-asset") } else { ("assets", "metadata/assets", "asset") };
        let asset = asset_name(ev);
        if seen_assets.insert(format!("{asset_dir}/{asset}")) {
            files.push(BundleFile { path: format!("{asset_dir}/{asset}"), bytes: bytes.to_vec(), role });
        }
        let tsr_path = ev.timestamp.as_ref().and_then(|t| {
            let der = case.blobs.get(&t.response_sha256)?;
            let p = format!("metadata/timestamps/{}.tsr", ev.sha256);
            if !files.iter().any(|f| f.path == p) {
                files.push(BundleFile { path: p.clone(), bytes: der.to_vec(), role: "timestamp" });
            }
            Some(p)
        });
        let source = ev.source_id.and_then(|s| case.source(s)).map(|s| json!({"name": s.name, "kind": s.kind, "reference": s.reference}));
        // Attribute names follow Starling Lab integrity-v2 (docs/attributes.md);
        // Bananalyst's own record sits under "bananalyst".
        let meta = json!({
            "sha256": ev.sha256,
            "md5": hex::encode(Md5::digest(bytes)),
            "blake3": blake3::hash(bytes).to_hex().to_string(),
            "cid_v1": cid::cid_v1_raw_sha256(bytes),
            "file_name": asset,
            "file_size": bytes.len(),
            "time_created": rfc3339(&ev.retrieved_at),
            "name": ev.title,
            "description": format!("{} collected with Bananalyst", ev.kind.label()),
            "asset_origin_id": format!("{asset_dir}/{asset}"),
            "asset_origin_type": ["bananalyst"],
            "author": {"@type": "Person", "name": case.analyst},
            "project_id": safe_file_name(&case.name),
            "bananalyst": {
                "evidence_id": ev.id,
                "kind": ev.kind,
                "media_type": ev.media_type,
                "url": ev.url,
                "final_url": ev.final_url,
                "request": ev.request,
                "retrieved_at": rfc3339(&ev.retrieved_at),
                "http_status": ev.http_status,
                "http_headers": ev.http_headers,
                "from_cache": ev.from_cache,
                "source": source,
                "provenance": ev.provenance,
                "grading": ev.grading.code(),
                "grading_set_by": ev.graded_by,
                "suggested_grading": ev.suggested_grading.map(|g| g.code()),
                "rejected_only": is_rejected,
                "notes": ev.notes,
                "timestamp": ev.timestamp,
                "timestamp_file": tsr_path,
                "c2pa": ev.c2pa,
            }
        });
        files.push(BundleFile {
            path: format!("{meta_dir}/{}.json", ev.sha256),
            bytes: serde_json::to_vec_pretty(&meta).expect("json"),
            role: "asset-metadata",
        });
    }
    if !omitted.is_empty() {
        files.push(BundleFile {
            path: "rejected/omitted.json".into(),
            bytes: serde_json::to_vec_pretty(&json!({
                "note": "Raw responses behind rejected results that were left out because they passed the case's size cap. They are still in the case file.",
                "cap_megabytes": case.settings.rejected_bundle_cap_mb,
                "omitted": omitted,
            }))
            .expect("json"),
            role: "rejected-omitted",
        });
    }
    // Several evidence records can share bytes; keep one metadata file each.
    let mut seen = BTreeSet::new();
    files.retain(|f| seen.insert(f.path.clone()));

    files.push(BundleFile { path: "case/case.json".into(), bytes: serde_json::to_vec_pretty(&*case).expect("json"), role: "case" });
    let entries = case.audit.len();
    let head = case.audit.head_hash().to_string();
    files.push(BundleFile { path: "audit/audit-log.jsonl".into(), bytes: case.audit.to_jsonl().into_bytes(), role: "audit-log" });
    files.push(BundleFile {
        path: "audit/audit-head.txt".into(),
        bytes: format!("entries: {entries}\nhead: {head}\nalgorithm: SHA-256(\"bananalyst-audit-v1\\n\" || canonical_json(entry - hash))\n").into_bytes(),
        role: "audit-head",
    });
    files.push(BundleFile { path: "verify.py".into(), bytes: VERIFY_PY.as_bytes().to_vec(), role: "verifier" });
    let readme_text = readme(case, &name, &rfc3339(&created), files.len() + 3, &head, entries);
    files.push(BundleFile { path: "README.md".into(), bytes: readme_text.into_bytes(), role: "readme" });

    files.sort_by(|a, b| a.path.cmp(&b.path));
    let listing: Vec<serde_json::Value> =
        files.iter().map(|f| json!({"path": f.path, "sha256": sha256_hex(&f.bytes), "size": f.bytes.len(), "role": f.role})).collect();
    let manifest = json!({
        "format": BUNDLE_FORMAT,
        "created": rfc3339(&created),
        "case_id": case.id,
        "case_name": case.name,
        "analyst": case.analyst,
        "generator": format!("Bananalyst {}", env!("CARGO_PKG_VERSION")),
        "audit_head": head,
        "audit_entries": entries,
        "files": listing,
    });
    let mut sums = String::new();
    for f in &files {
        sums.push_str(&format!("{}  {}\n", sha256_hex(&f.bytes), f.path));
    }
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).expect("json");
    sums.push_str(&format!("{}  manifest/manifest.json\n", sha256_hex(&manifest_bytes)));
    files.push(BundleFile { path: "manifest/manifest.json".into(), bytes: manifest_bytes, role: "manifest" });
    let sums_bytes = sums.into_bytes();
    files.push(BundleFile { path: "manifest/sha256sums.txt".into(), bytes: sums_bytes.clone(), role: "manifest" });

    let mut manifest_timestamped = false;
    let mut timestamp_error = None;
    let mut manifest_tsr_bytes: Option<Vec<u8>> = None;
    if let Some(tsa) = opts.tsa {
        let digest = sha256_raw(&sums_bytes);
        let res = match tsa {
            BundleTsa::Http(net, tsa_url) => capture::request_timestamp(net, &tsa_url, &digest),
            BundleTsa::Custom(f) => f(&digest),
        };
        match res {
            Ok((token, der)) => {
                manifest_timestamped = true;
                manifest_tsr_bytes = Some(der.clone());
                files.push(BundleFile { path: "manifest/sha256sums.tsr".into(), bytes: der, role: "bundle-timestamp" });
                files.push(BundleFile {
                    path: "manifest/bundle-timestamp.json".into(),
                    bytes: serde_json::to_vec_pretty(&token).expect("json"),
                    role: "bundle-timestamp-meta",
                });
            }
            Err(e) => {
                timestamp_error = Some(e);
            }
        }
    }

    let mut signed_fingerprint = None;
    if let Some(seed) = opts.signing_seed {
        let sig = signing::sign_bundle_manifest(
            &seed,
            &case.analyst,
            &case.id.to_string(),
            &sums_bytes,
            manifest_tsr_bytes.as_deref(),
            &head,
            entries,
        );
        signed_fingerprint = Some(sig.key_fingerprint.clone());
        files.push(BundleFile {
            path: "manifest/bundle-signature.json".into(),
            bytes: serde_json::to_vec_pretty(&sig).expect("json"),
            role: "signature",
        });
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));
    BundleBuild {
        bundle: Bundle { name, files },
        signed_fingerprint,
        manifest_timestamped,
        timestamp_error,
    }
}

/// Record a finished export in the audit log.
pub fn record_export(case: &mut Case, bundle: &Bundle, as_zip: bool) {
    let fp = bundle.signature_fingerprint();
    case.log(
        "bundle_exported",
        json!({
            "bundle": bundle.name,
            "zip": as_zip,
            "files": bundle.files.len(),
            "manifest_sha256": bundle.manifest_sha256(),
            "signed": fp.is_some(),
            "key_fingerprint": fp,
            "manifest_timestamped": bundle.has_manifest_timestamp(),
        }),
    );
}

/// Write the bundle as a new folder inside `parent`. Returns its path.
pub fn write_folder(bundle: &Bundle, parent: &Path) -> std::io::Result<PathBuf> {
    let root = parent.join(&bundle.name);
    if root.exists() {
        return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, format!("{} already exists", root.display())));
    }
    for f in &bundle.files {
        let p = root.join(safe_relative(&f.path)?);
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(p, &f.bytes)?;
    }
    Ok(root)
}

/// Write the bundle as a zip file (files under a top-level folder).
pub fn write_zip(bundle: &Bundle, path: &Path) -> std::io::Result<()> {
    let file = std::fs::File::create(path)?;
    let mut zip = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for f in &bundle.files {
        safe_relative(&f.path)?;
        zip.start_file(format!("{}/{}", bundle.name, f.path), opts).map_err(std::io::Error::other)?;
        zip.write_all(&f.bytes)?;
    }
    zip.finish().map_err(std::io::Error::other)?;
    Ok(())
}

fn safe_relative(p: &str) -> std::io::Result<PathBuf> {
    let path = PathBuf::from(p);
    if p.is_empty()
        || path.is_absolute()
        || p.contains('\\')
        || p.contains(':')
        || p.chars().any(char::is_control)
        || p.split('/').any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("unsafe path in bundle: {p}")));
    }
    Ok(path)
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn verify_tsr_and_meta(der: &[u8], expected_raw: &[u8; 32], meta: &serde_json::Value, label: &str) -> Result<(), String> {
    let info = tsp::parse_response(der, None).map_err(|e| format!("bad {label}: {e}"))?;
    if !(0..=1).contains(&info.status) {
        return Err(format!("{label} has non-granted status {}", info.status));
    }
    if info.hashed.as_deref() != Some(expected_raw.as_slice()) {
        return Err(format!("{label} digest does not match expected SHA-256"));
    }
    let expected_hex = hex::encode(expected_raw);
    if meta["hashed_sha256"].as_str() != Some(expected_hex.as_str()) {
        return Err(format!("{label} metadata hashed_sha256 mismatch"));
    }
    let resp_hex = sha256_hex(der);
    if meta["response_sha256"].as_str() != Some(resp_hex.as_str()) {
        return Err(format!("{label} metadata response_sha256 does not match .tsr bytes"));
    }
    if meta["gen_time"].as_str() != info.gen_time.as_deref() {
        return Err(format!("{label} metadata gen_time does not match .tsr TSTInfo"));
    }
    if meta["serial_hex"].as_str() != info.serial_hex.as_deref() {
        return Err(format!("{label} metadata serial_hex does not match .tsr TSTInfo"));
    }
    if meta["tsa_url"].as_str().map(str::trim).unwrap_or("").is_empty() {
        return Err(format!("{label} metadata missing tsa_url"));
    }
    Ok(())
}

/// What a bundle check found.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifyReport {
    pub files_checked: usize,
    pub audit_entries: usize,
    pub assets: usize,
    pub signature_fingerprint: Option<String>,
    pub manifest_timestamped: bool,
}

/// Check an exported bundle folder the same way `verify.py` does.
pub fn verify_folder(root: &Path) -> Result<VerifyReport, String> {
    verify_folder_with_key(root, None)
}

/// Check an exported bundle folder, optionally pinning an expected analyst key
/// (32/64-hex fingerprint, raw `public_key_hex`, or SPKI PEM).
pub fn verify_folder_with_key(root: &Path, expected_key: Option<&str>) -> Result<VerifyReport, String> {
    let root_meta = std::fs::symlink_metadata(root).map_err(|e| format!("cannot inspect bundle folder: {e}"))?;
    if root_meta.file_type().is_symlink() {
        return Err("bundle root may not be a symlink".into());
    }
    let mut present = BTreeSet::new();
    collect_files(root, root, &mut present).map_err(|e| e.to_string())?;

    let sums_bytes = std::fs::read(root.join("manifest/sha256sums.txt")).map_err(|e| format!("manifest missing: {e}"))?;
    let sums = String::from_utf8(sums_bytes.clone()).map_err(|_| "manifest/sha256sums.txt is not UTF-8".to_string())?;
    let mut listed = BTreeSet::new();
    for line in sums.lines().filter(|l| !l.trim().is_empty()) {
        let (hash, path) = line.split_once("  ").ok_or_else(|| format!("bad manifest line: {line}"))?;
        if !is_lower_hex(hash, 64) {
            return Err(format!("invalid SHA-256 digest in manifest for: {path}"));
        }
        if !listed.insert(path.to_string()) {
            return Err(format!("duplicate path in manifest: {path}"));
        }
        let rel = safe_relative(path).map_err(|e| e.to_string())?;
        let bytes = std::fs::read(root.join(&rel)).map_err(|_| format!("missing file: {path}"))?;
        if sha256_hex(&bytes) != hash {
            return Err(format!("hash mismatch: {path}"));
        }
    }

    for req in [
        "README.md",
        "verify.py",
        "report/report.md",
        "case/case.json",
        "audit/audit-log.jsonl",
        "audit/audit-head.txt",
        "manifest/manifest.json",
    ] {
        if !listed.contains(req) {
            return Err(format!("required bundle file missing from manifest: {req}"));
        }
    }

    present.remove("manifest/sha256sums.txt");
    for post_manifest in ["manifest/bundle-signature.json", "manifest/sha256sums.tsr", "manifest/bundle-timestamp.json"] {
        present.remove(post_manifest);
    }
    if let Some(extra) = present.difference(&listed).next() {
        return Err(format!("file not in manifest: {extra}"));
    }

    let log = std::fs::read_to_string(root.join("audit/audit-log.jsonl")).map_err(|e| format!("audit log missing: {e}"))?;
    let audit_entries = audit::verify_jsonl(&log)?;
    if audit_entries == 0 {
        return Err("audit log is empty".into());
    }
    let last_line = log.lines().rev().find(|l| !l.trim().is_empty()).ok_or("audit log is empty")?;
    let last_json: serde_json::Value = serde_json::from_str(last_line).map_err(|e| e.to_string())?;
    let audit_head = last_json["hash"].as_str().ok_or("audit head missing hash")?.to_string();
    let expected_signed = last_json["action"].as_str() == Some("bundle_export_started")
        && last_json["details"]["signed"].as_bool() == Some(true);

    let manifest_raw = std::fs::read_to_string(root.join("manifest/manifest.json")).map_err(|e| e.to_string())?;
    crate::util::reject_duplicate_json_keys(&manifest_raw).map_err(|e| format!("bad manifest/manifest.json: {e}"))?;
    let manifest_doc: serde_json::Value = serde_json::from_str(&manifest_raw).map_err(|e| e.to_string())?;
    if manifest_doc["audit_head"].as_str() != Some(audit_head.as_str())
        || manifest_doc["audit_entries"].as_u64() != Some(audit_entries as u64)
    {
        return Err("manifest/manifest.json audit_head does not match audit-log.jsonl".into());
    }
    let mut manifest_paths: BTreeSet<String> = manifest_doc["files"]
        .as_array()
        .ok_or("manifest/manifest.json missing files array")?
        .iter()
        .filter_map(|v| v["path"].as_str().map(str::to_string))
        .collect();
    manifest_paths.insert("manifest/manifest.json".into());
    if manifest_paths != listed {
        return Err("manifest/manifest.json file list does not match manifest/sha256sums.txt".into());
    }

    let mut assets = 0;
    for p in listed.iter().filter(|p| (p.starts_with("metadata/assets/") || p.starts_with("rejected/metadata/")) && p.ends_with(".json")) {
        let meta_raw = std::fs::read_to_string(root.join(p)).map_err(|e| e.to_string())?;
        crate::util::reject_duplicate_json_keys(&meta_raw).map_err(|e| format!("bad {p}: {e}"))?;
        let meta: serde_json::Value = serde_json::from_str(&meta_raw).map_err(|e| e.to_string())?;
        let file = meta["asset_origin_id"].as_str().ok_or("asset metadata without asset_origin_id")?;
        if !listed.contains(file) {
            return Err(format!("asset {file} not listed in manifest"));
        }
        let bytes = std::fs::read(root.join(safe_relative(file).map_err(|e| e.to_string())?)).map_err(|_| format!("missing asset {file}"))?;
        let actual_sha = sha256_hex(&bytes);
        if meta["sha256"].as_str() != Some(actual_sha.as_str()) {
            return Err(format!("asset {file} does not match its metadata"));
        }
        let expected_cid = meta["cid_v1"].as_str().ok_or_else(|| format!("asset {file} metadata missing cid_v1"))?;
        let actual_cid = cid::cid_v1_raw_sha256(&bytes);
        if expected_cid != actual_cid {
            return Err(format!("asset {file} CIDv1 mismatch (expected {expected_cid}, got {actual_cid})"));
        }
        let ts_meta = &meta["bananalyst"]["timestamp"];
        let ts_file = &meta["bananalyst"]["timestamp_file"];
        if !ts_meta.is_null() || !ts_file.is_null() {
            let ts_rel = ts_file.as_str().ok_or_else(|| format!("asset {file} has incomplete time-stamp metadata"))?;
            if ts_meta.is_null() || !listed.contains(ts_rel) {
                return Err(format!("asset {file} has incomplete time-stamp metadata"));
            }
            let asset_tsr = std::fs::read(root.join(safe_relative(ts_rel).map_err(|e| e.to_string())?))
                .map_err(|_| format!("missing time-stamp {ts_rel}"))?;
            let raw_digest = sha256_raw(&bytes);
            verify_tsr_and_meta(&asset_tsr, &raw_digest, ts_meta, ts_rel)?;
        }
        assets += 1;
    }

    let mut manifest_timestamped = false;
    let mut manifest_tsr_bytes: Option<Vec<u8>> = None;
    let tsr_path = root.join("manifest/sha256sums.tsr");
    let ts_meta_path = root.join("manifest/bundle-timestamp.json");
    if tsr_path.is_file() || ts_meta_path.is_file() {
        if !tsr_path.is_file() || !ts_meta_path.is_file() {
            return Err("incomplete bundle time-stamp (both sha256sums.tsr and bundle-timestamp.json are required)".into());
        }
        let der = std::fs::read(&tsr_path).map_err(|e| format!("cannot read manifest/sha256sums.tsr: {e}"))?;
        let ts_meta_raw = std::fs::read_to_string(&ts_meta_path).map_err(|e| e.to_string())?;
        crate::util::reject_duplicate_json_keys(&ts_meta_raw).map_err(|e| format!("bad manifest/bundle-timestamp.json: {e}"))?;
        let meta: serde_json::Value = serde_json::from_str(&ts_meta_raw).map_err(|e| e.to_string())?;
        let expected_raw = sha256_raw(&sums_bytes);
        verify_tsr_and_meta(&der, &expected_raw, &meta, "manifest/sha256sums.tsr")?;
        manifest_tsr_bytes = Some(der);
        manifest_timestamped = true;
    }

    let mut signature_fingerprint = None;
    let sig_path = root.join("manifest/bundle-signature.json");
    if sig_path.is_file() {
        let raw_str = std::fs::read_to_string(&sig_path).map_err(|e| format!("cannot read bundle signature: {e}"))?;
        crate::util::reject_duplicate_json_keys(&raw_str).map_err(|e| format!("bad bundle signature JSON: {e}"))?;
        let sig: BundleSignature = serde_json::from_str(&raw_str).map_err(|e| format!("bad bundle signature JSON: {e}"))?;
        signing::verify_bundle_signature(&sig, &sums_bytes, manifest_tsr_bytes.as_deref(), &audit_head, audit_entries)?;
        if let Some(expected) = expected_key {
            if !signing::matches_expected_key(&sig, expected)? {
                return Err(format!("bundle was signed by key {}, which does not match expected key", sig.key_fingerprint));
            }
        }
        signature_fingerprint = Some(sig.key_fingerprint);
    } else {
        if expected_signed {
            return Err("bundle signature missing (audit log records a signed export)".into());
        }
        if expected_key.is_some() {
            return Err("bundle is unsigned, but an expected signing key was required".into());
        }
    }

    Ok(VerifyReport {
        files_checked: listed.len(),
        audit_entries,
        assets,
        signature_fingerprint,
        manifest_timestamped,
    })
}

fn collect_files(root: &Path, dir: &Path, out: &mut BTreeSet<String>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("symlink not allowed in bundle: {}", p.strip_prefix(root).unwrap_or(&p).display()),
            ));
        }
        if ft.is_dir() {
            collect_files(root, &p, out)?;
        } else if ft.is_file() {
            let rel = p.strip_prefix(root).expect("inside root").to_string_lossy().replace('\\', "/");
            out.insert(rel);
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("special file not allowed in bundle: {}", p.strip_prefix(root).unwrap_or(&p).display()),
            ));
        }
    }
    Ok(())
}
