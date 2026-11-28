//! Evidence Bundle export and adversarial tamper-resistance tests.

use std::io::Read;
use std::path::Path;

use bananalyst_core::bundle;
use bananalyst_core::model::TimestampToken;
use bananalyst_core::sample;
use bananalyst_core::util::{canonical_json, sha256_hex, sha256_raw};

/// Build a structurally valid RFC 3161 DER `TimeStampResp` for testing.
fn build_mock_tsr_custom(digest: &[u8; 32], serial: &[u8], gen_time: &[u8], nonce: Option<&[u8]>) -> Vec<u8> {
    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else {
            let len_bytes: Vec<u8> = body.len().to_be_bytes().into_iter().skip_while(|&b| b == 0).collect();
            out.push(0x80 | len_bytes.len() as u8);
            out.extend(len_bytes);
        }
        out.extend_from_slice(body);
        out
    }
    fn der_uint(bytes: &[u8]) -> Vec<u8> {
        let trimmed: Vec<u8> = bytes.iter().copied().skip_while(|&b| b == 0).collect();
        let mut c = if trimmed.is_empty() { vec![0] } else { trimmed };
        if c[0] & 0x80 != 0 {
            c.insert(0, 0);
        }
        der_tlv(0x02, &c)
    }
    let mut mi = der_tlv(0x30, &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00]);
    mi.extend(der_tlv(0x04, digest));
    let mut tst = Vec::new();
    tst.extend(der_uint(&[1])); // version 1
    tst.extend(der_tlv(0x06, &[0x2a, 0x03, 0x04])); // policy OID
    tst.extend(der_tlv(0x30, &mi)); // messageImprint
    tst.extend(der_uint(serial)); // serialNumber
    tst.extend(der_tlv(0x18, gen_time)); // genTime
    if let Some(n) = nonce {
        tst.extend(der_uint(n));
    }
    let tst_der = der_tlv(0x30, &tst);
    let mut encap = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04]);
    encap.extend(der_tlv(0xa0, &der_tlv(0x04, &tst_der)));
    let mut sd = Vec::new();
    sd.extend(der_uint(&[3])); // CMS version
    sd.extend(der_tlv(0x31, &[])); // digestAlgorithms
    sd.extend(der_tlv(0x30, &encap)); // encapContentInfo
    let mut ci = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
    ci.extend(der_tlv(0xa0, &der_tlv(0x30, &sd)));
    let mut resp = der_tlv(0x30, &der_uint(&[0])); // PKIStatusInfo: granted (0)
    resp.extend(der_tlv(0x30, &ci));
    der_tlv(0x30, &resp)
}

fn build_mock_tsr(digest: &[u8; 32], nonce: Option<&[u8]>) -> Vec<u8> {
    build_mock_tsr_custom(digest, &[0x01, 0x23], b"20261124000000Z", nonce)
}

fn python3_exe() -> Option<String> {
    let out = std::process::Command::new("python3")
        .args(["-c", "import sys; print(sys.executable)"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn run_verify_py(root: &Path, extra_args: &[&str]) -> (bool, String) {
    let mut cmd = std::process::Command::new("python3");
    cmd.arg("-I").arg(root.join("verify.py"));
    for a in extra_args {
        cmd.arg(a);
    }
    cmd.arg(root);
    let out = cmd.output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
fn folder_bundle_verifies_and_contains_everything() {
    let mut case = sample::harbor_lane("S.A.");
    let ev_id = case.evidence[0].id;
    let sha = case.evidence[0].sha256.clone();
    let sha_bytes: [u8; 32] = hex::decode(&sha).unwrap().try_into().unwrap();
    let mock_tsr = build_mock_tsr_custom(&sha_bytes, &[0x01], b"20261106120000Z", None);
    case.attach_timestamp(
        ev_id,
        TimestampToken {
            tsa_url: "https://tsa.test/".into(),
            response_sha256: sha256_hex(&mock_tsr),
            hashed_sha256: sha.clone(),
            gen_time: Some("20261106120000Z".into()),
            serial_hex: Some("01".into()),
            requested_at: chrono::Utc::now(),
        },
        mock_tsr.clone(),
    );
    let b = bundle::build(&mut case);
    let dir = tempfile::tempdir().unwrap();
    let root = bundle::write_folder(&b, dir.path()).unwrap();
    bundle::record_export(&mut case, &b, false);

    let report = bundle::verify_folder(&root).unwrap();
    assert_eq!(report.assets, case.evidence.iter().map(|e| e.sha256.clone()).collect::<std::collections::BTreeSet<_>>().len());
    assert!(report.audit_entries > 10);

    for p in ["README.md", "report/report.md", "case/case.json", "audit/audit-log.jsonl", "audit/audit-head.txt", "manifest/manifest.json", "manifest/sha256sums.txt", "verify.py"] {
        assert!(root.join(p).is_file(), "{p} missing");
    }
    let readme = std::fs::read_to_string(root.join("README.md")).unwrap();
    assert!(readme.contains("--expect-key"), "README should warn reviewers to pin expected key");

    for ev in &case.evidence {
        let asset = root.join("assets").join(bananalyst_core::report::asset_name(ev));
        assert_eq!(sha256_hex(&std::fs::read(asset).unwrap()), ev.sha256);
        assert!(root.join(format!("metadata/assets/{}.json", ev.sha256)).is_file());
    }
    assert_eq!(std::fs::read(root.join(format!("metadata/timestamps/{sha}.tsr"))).unwrap(), mock_tsr);

    // Integrity-v2 style attributes (including IPFS CIDv1) are present.
    let meta: serde_json::Value = serde_json::from_slice(&std::fs::read(root.join(format!("metadata/assets/{sha}.json"))).unwrap()).unwrap();
    for key in ["sha256", "md5", "blake3", "cid_v1", "file_name", "file_size", "time_created", "asset_origin_id", "asset_origin_type", "author", "project_id"] {
        assert!(!meta[key].is_null(), "metadata lacks {key}");
    }
    assert_eq!(meta["md5"].as_str().unwrap().len(), 32);
    assert!(meta["cid_v1"].as_str().unwrap().starts_with("bafkrei"));

    if python3_exe().is_some() {
        let (ok, stdout) = run_verify_py(&root, &[]);
        assert!(ok && stdout.contains("BUNDLE OK"), "verify.py failed on per-asset TSR: {stdout}");
    }

    // Exported log records the export itself and verifies on its own.
    let log = std::fs::read_to_string(root.join("audit/audit-log.jsonl")).unwrap();
    assert!(log.lines().last().unwrap().contains("bundle_export_started"));
    assert!(bananalyst_core::audit::verify_jsonl(&log).is_ok());
    assert_eq!(case.audit.entries().last().unwrap().action, "bundle_exported");
    assert!(case.audit.verify().is_ok());
}

#[test]
fn report_uses_only_confirmed_claims_with_footnotes() {
    let mut case = sample::harbor_lane("S.A.");
    let b = bundle::build(&mut case);
    let report = String::from_utf8(b.file("report/report.md").unwrap().bytes.clone()).unwrap();
    assert!(report.contains("sent 4.2 BTC"));
    assert!(report.contains("**likely (55\u{2013}80%)**"));
    assert!(report.contains("[^E1]:"));
    assert!(!report.contains("only listed director"));
    assert!(!report.contains("possible alias"));
}

#[test]
fn tampering_is_detected() {
    let mut case = sample::harbor_lane("S.A.");
    let b = bundle::build(&mut case);
    let dir = tempfile::tempdir().unwrap();

    let root = bundle::write_folder(&b, dir.path()).unwrap();
    let asset = std::fs::read_dir(root.join("assets")).unwrap().next().unwrap().unwrap().path();
    let mut bytes = std::fs::read(&asset).unwrap();
    bytes.push(b'!');
    std::fs::write(&asset, bytes).unwrap();
    assert!(bundle::verify_folder(&root).unwrap_err().contains("hash mismatch"));

    let other = tempfile::tempdir().unwrap();
    let root = bundle::write_folder(&b, other.path()).unwrap();
    std::fs::write(root.join("assets/extra.txt"), b"planted").unwrap();
    assert!(bundle::verify_folder(&root).unwrap_err().contains("not in manifest"));
}

#[test]
fn zip_bundle_holds_the_same_files() {
    let mut case = sample::harbor_lane("S.A.");
    let b = bundle::build(&mut case);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bundle.zip");
    bundle::write_zip(&b, &path).unwrap();
    let mut zip = zip::ZipArchive::new(std::fs::File::open(&path).unwrap()).unwrap();
    assert_eq!(zip.len(), b.files.len());
    let mut sums = String::new();
    zip.by_name(&format!("{}/manifest/sha256sums.txt", b.name)).unwrap().read_to_string(&mut sums).unwrap();
    for line in sums.lines() {
        let (hash, p) = line.split_once("  ").unwrap();
        let mut data = Vec::new();
        zip.by_name(&format!("{}/{p}", b.name)).unwrap().read_to_end(&mut data).unwrap();
        assert_eq!(sha256_hex(&data), hash, "{p}");
    }
}

#[test]
fn python_verifier_agrees() {
    if python3_exe().is_none() {
        return;
    }
    let mut case = sample::harbor_lane("S.A.");
    let b = bundle::build(&mut case);
    let dir = tempfile::tempdir().unwrap();
    let root = bundle::write_folder(&b, dir.path()).unwrap();
    let (ok, stdout) = run_verify_py(&root, &[]);
    assert!(ok && stdout.contains("BUNDLE OK"), "verify.py said: {stdout}");

    let log_path = root.join("audit/audit-log.jsonl");
    let log = std::fs::read_to_string(&log_path).unwrap().replacen("case_created", "case_createX", 1);
    std::fs::write(&log_path, log).unwrap();
    let (ok, _) = run_verify_py(&root, &[]);
    assert!(!ok);
}

#[test]
fn signed_bundle_defeats_pem_split_brain_stripping_key_pinning_and_missing_openssl() {
    use ed25519_dalek::{Signer, SigningKey};

    let mut case = sample::harbor_lane("S.A.");
    let (seed_a, id_a) = bananalyst_core::signing::generate_keypair("S.A.");
    assert_eq!(id_a.fingerprint.len(), 32);
    let built = bundle::build_with_options(
        &mut case,
        bundle::BundleOptions {
            signing_seed: Some(seed_a),
            tsa: None,
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let root = bundle::write_folder(&built.bundle, dir.path()).unwrap();
    bundle::record_export(&mut case, &built.bundle, false);

    // 1. Valid signed bundle verifies with and without key pinning.
    let report = bundle::verify_folder(&root).unwrap();
    assert_eq!(report.signature_fingerprint.as_deref(), Some(id_a.fingerprint.as_str()));
    assert!(bundle::verify_folder_with_key(&root, Some(&id_a.fingerprint)).is_ok());
    assert!(bundle::verify_folder_with_key(&root, Some(&id_a.public_key_hex)).is_ok());
    assert!(bundle::verify_folder_with_key(&root, Some(&id_a.public_key_pem)).is_ok());

    let py_exe = python3_exe();
    if py_exe.is_some() {
        let (ok, stdout) = run_verify_py(&root, &["--expect-key", &id_a.fingerprint]);
        assert!(ok && stdout.contains("pinned key"), "verify.py said: {stdout}");
    }

    // 2. Wrong pinned key must fail BOTH Rust and Python verifiers (H-4).
    let (_, id_b) = bananalyst_core::signing::generate_keypair("Attacker");
    assert!(bundle::verify_folder_with_key(&root, Some(&id_b.fingerprint)).is_err());
    if py_exe.is_some() {
        let (ok, _) = run_verify_py(&root, &["--expect-key", &id_b.fingerprint]);
        assert!(!ok, "verify.py must reject wrong --expect-key");
    }

    // 3. CRITICAL C-1 regression: PEM-vs-Hex public-key split-brain attack!
    // Attacker keeps Analyst A's public_key_hex and key_fingerprint, swaps public_key_pem
    // to Attacker Key B, and validly signs that hybrid JSON object with Key B's private key.
    let sig_path = root.join("manifest/bundle-signature.json");
    let orig_sig = std::fs::read_to_string(&sig_path).unwrap();
    let (seed_b, id_b2) = bananalyst_core::signing::generate_keypair("Attacker");
    let mut hybrid: serde_json::Value = serde_json::from_str(&orig_sig).unwrap();
    hybrid["public_key_pem"] = serde_json::Value::String(id_b2.public_key_pem.clone());
    let mut body = hybrid.clone();
    body.as_object_mut().unwrap().remove("signature_hex");
    let mut msg = bananalyst_core::signing::BUNDLE_SIG_DOMAIN.as_bytes().to_vec();
    msg.extend_from_slice(canonical_json(&body).as_bytes());
    let sk_b = SigningKey::from_bytes(&seed_b);
    hybrid["signature_hex"] = serde_json::Value::String(hex::encode(sk_b.sign(&msg).to_bytes()));
    std::fs::write(&sig_path, serde_json::to_vec_pretty(&hybrid).unwrap()).unwrap();

    assert!(bundle::verify_folder(&root).unwrap_err().contains("public_key_pem"));
    if py_exe.is_some() {
        let (ok, stdout) = run_verify_py(&root, &[]);
        assert!(!ok && stdout.contains("public_key_pem"), "verify.py must defeat C-1 PEM split-brain: {stdout}");
    }

    // 4. M-2 regression: injecting unknown JSON fields or duplicate keys into bundle-signature.json must fail BOTH!
    let mut extra_field: serde_json::Value = serde_json::from_str(&orig_sig).unwrap();
    extra_field["court_note"] = serde_json::Value::String("forged".into());
    std::fs::write(&sig_path, serde_json::to_vec_pretty(&extra_field).unwrap()).unwrap();
    assert!(bundle::verify_folder(&root).is_err(), "Rust verifier must reject unknown fields in BundleSignature");
    if py_exe.is_some() {
        let (ok, _) = run_verify_py(&root, &[]);
        assert!(!ok, "verify.py must reject unknown fields in bundle-signature.json");
    }

    let dup_json = orig_sig.replacen("\"signed_by\":", "\"signed_by\": \"Evil\", \"signed_by\":", 1);
    std::fs::write(&sig_path, dup_json).unwrap();
    assert!(bundle::verify_folder(&root).is_err(), "Rust verifier must reject duplicate JSON keys");
    if py_exe.is_some() {
        let (ok, stdout) = run_verify_py(&root, &[]);
        assert!(!ok && stdout.contains("duplicate JSON key"), "verify.py must reject duplicate JSON keys: {stdout}");
    }

    // Restore valid signature and test H-1: missing openssl MUST fail closed unless --skip-signature is given.
    std::fs::write(&sig_path, &orig_sig).unwrap();
    if let Some(ref py) = py_exe {
        let out = std::process::Command::new(py)
            .arg("-I")
            .arg(root.join("verify.py"))
            .arg(&root)
            .env("PATH", "/nonexistent")
            .output()
            .unwrap();
        assert!(!out.status.success(), "verify.py must fail closed when openssl is missing on PATH");

        let out_skip = std::process::Command::new(py)
            .arg("-I")
            .arg(root.join("verify.py"))
            .arg("--skip-signature")
            .arg(&root)
            .env("PATH", "/nonexistent")
            .output()
            .unwrap();
        assert!(out_skip.status.success(), "--skip-signature should allow hash-only check without openssl");
    }

    // 5. H-4 regression: deleting bundle-signature.json from a signed export is caught via audit-log.jsonl!
    std::fs::remove_file(&sig_path).unwrap();
    assert!(bundle::verify_folder(&root).unwrap_err().contains("signature missing"));
    if py_exe.is_some() {
        let (ok, stdout) = run_verify_py(&root, &[]);
        assert!(!ok && stdout.contains("signature missing"), "verify.py must catch stripped signature: {stdout}");
    }
}

#[test]
fn signed_and_timestamped_bundle_pins_tsr_and_catches_metadata_and_raw_substring_spoofs() {
    let mut case = sample::harbor_lane("S.A.");
    let (seed, _) = bananalyst_core::signing::generate_keypair("S.A.");
    let built = bundle::build_with_options(
        &mut case,
        bundle::BundleOptions {
            signing_seed: Some(seed),
            tsa: Some(bundle::BundleTsa::Custom(Box::new(|digest| {
                let nonce = bananalyst_core::tsp::random_nonce();
                let req = bananalyst_core::tsp::build_request(digest, &nonce);
                let pos = req.windows(2).position(|w| w == [0x04, 0x20]).expect("digest in TimeStampReq");
                let mut req_digest = [0u8; 32];
                req_digest.copy_from_slice(&req[pos + 2..pos + 34]);
                let tsr = build_mock_tsr(&req_digest, Some(&nonce));
                let info = bananalyst_core::tsp::parse_response(&tsr, Some(&nonce))?;
                assert_eq!(info.nonce_matches, Some(true));
                Ok((
                    TimestampToken {
                        tsa_url: "https://tsa.example/tsr".into(),
                        response_sha256: sha256_hex(&tsr),
                        hashed_sha256: hex::encode(digest),
                        gen_time: info.gen_time,
                        serial_hex: info.serial_hex,
                        requested_at: chrono::Utc::now(),
                    },
                    tsr,
                ))
            }))),
        },
    );
    assert!(built.manifest_timestamped);
    let dir = tempfile::tempdir().unwrap();
    let root = bundle::write_folder(&built.bundle, dir.path()).unwrap();

    let report = bundle::verify_folder(&root).unwrap();
    assert!(report.manifest_timestamped && report.signature_fingerprint.is_some());
    let has_py = python3_exe().is_some();
    if has_py {
        let (ok, stdout) = run_verify_py(&root, &[]);
        assert!(ok && stdout.contains("imprint matched"), "verify.py said: {stdout}");
    }

    let orig_ts_meta = std::fs::read_to_string(root.join("manifest/bundle-timestamp.json")).unwrap();
    let orig_tsr = std::fs::read(root.join("manifest/sha256sums.tsr")).unwrap();

    // 1. H-3 regression: spoofing gen_time in manifest/bundle-timestamp.json must fail BOTH verifiers!
    let mut spoof_meta: serde_json::Value = serde_json::from_str(&orig_ts_meta).unwrap();
    spoof_meta["gen_time"] = serde_json::Value::String("20200101000000Z".into());
    std::fs::write(root.join("manifest/bundle-timestamp.json"), serde_json::to_vec_pretty(&spoof_meta).unwrap()).unwrap();
    assert!(bundle::verify_folder(&root).unwrap_err().contains("gen_time"));
    if has_py {
        let (ok, stdout) = run_verify_py(&root, &[]);
        assert!(!ok && stdout.contains("gen_time"), "verify.py said: {stdout}");
    }

    // 2. H-3 regression: replacing sha256sums.tsr with a DIFFERENT token (even over the exact same sha256sums.txt!)
    // on a signed bundle must fail because BundleSignature.manifest_tsr_sha256 pins the exact TSR bytes!
    let sums_digest = sha256_raw(&std::fs::read(root.join("manifest/sha256sums.txt")).unwrap());
    let backdated_tsr = build_mock_tsr_custom(&sums_digest, &[0x09, 0x99], b"20190101000000Z", None);
    let mut backdated_meta: serde_json::Value = serde_json::from_str(&orig_ts_meta).unwrap();
    backdated_meta["response_sha256"] = serde_json::Value::String(sha256_hex(&backdated_tsr));
    backdated_meta["gen_time"] = serde_json::Value::String("20190101000000Z".into());
    backdated_meta["serial_hex"] = serde_json::Value::String("0999".into());
    std::fs::write(root.join("manifest/sha256sums.tsr"), &backdated_tsr).unwrap();
    std::fs::write(root.join("manifest/bundle-timestamp.json"), serde_json::to_vec_pretty(&backdated_meta).unwrap()).unwrap();
    assert!(bundle::verify_folder(&root).unwrap_err().contains("manifest/sha256sums.tsr"));
    if has_py {
        let (ok, stdout) = run_verify_py(&root, &[]);
        assert!(!ok && stdout.contains("manifest/sha256sums.tsr"), "verify.py said: {stdout}");
    }

    // 3. H-3 regression: raw 32-byte digest stuffed into sha256sums.tsr (not valid DER TSTInfo) must fail verify.py!
    std::fs::write(root.join("manifest/bundle-timestamp.json"), &orig_ts_meta).unwrap();
    std::fs::write(root.join("manifest/sha256sums.tsr"), sums_digest).unwrap();
    assert!(bundle::verify_folder(&root).is_err());
    if has_py {
        let (ok, _) = run_verify_py(&root, &[]);
        assert!(!ok, "verify.py must parse DER TSTInfo and reject raw digest bytes");
    }

    // Restore and confirm clean pass.
    std::fs::write(root.join("manifest/sha256sums.tsr"), orig_tsr).unwrap();
    assert!(bundle::verify_folder(&root).is_ok());
}

#[test]
fn filesystem_and_manifest_edge_cases_are_rejected_by_both_verifiers() {
    let mut case = sample::harbor_lane("S.A.");
    let b = bundle::build(&mut case);
    let dir = tempfile::tempdir().unwrap();
    let root = bundle::write_folder(&b, dir.path()).unwrap();
    let has_py = python3_exe().is_some();

    // 1. CIDv1 mismatch in asset metadata (even if sha256sums.txt & manifest.json hashes are updated).
    let sha = case.evidence[0].sha256.clone();
    let meta_rel = format!("metadata/assets/{sha}.json");
    let meta_path = root.join(&meta_rel);
    let orig_meta = std::fs::read(&meta_path).unwrap();
    let orig_sums = std::fs::read_to_string(root.join("manifest/sha256sums.txt")).unwrap();
    let mut meta: serde_json::Value = serde_json::from_slice(&orig_meta).unwrap();
    meta["cid_v1"] = serde_json::Value::String("bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into());
    let new_meta_bytes = serde_json::to_vec_pretty(&meta).unwrap();
    std::fs::write(&meta_path, &new_meta_bytes).unwrap();
    let new_meta_hash = sha256_hex(&new_meta_bytes);
    let new_sums = orig_sums
        .lines()
        .map(|l| if l.ends_with(&format!("  {meta_rel}")) { format!("{new_meta_hash}  {meta_rel}") } else { l.to_string() })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(root.join("manifest/sha256sums.txt"), new_sums).unwrap();
    assert!(bundle::verify_folder(&root).unwrap_err().contains("CIDv1 mismatch"));
    if has_py {
        let (ok, stdout) = run_verify_py(&root, &[]);
        assert!(!ok && stdout.contains("CIDv1"), "verify.py said: {stdout}");
    }
    std::fs::write(&meta_path, &orig_meta).unwrap();
    std::fs::write(root.join("manifest/sha256sums.txt"), &orig_sums).unwrap();

    // 2. Duplicate path in sha256sums.txt -> rejected!
    let first_line = orig_sums.lines().next().unwrap();
    std::fs::write(root.join("manifest/sha256sums.txt"), format!("{orig_sums}{first_line}\n")).unwrap();
    assert!(bundle::verify_folder(&root).unwrap_err().contains("duplicate path"));
    if has_py {
        let (ok, stdout) = run_verify_py(&root, &[]);
        assert!(!ok && stdout.contains("duplicate path"), "verify.py said: {stdout}");
    }

    // 3. Windows backslash traversal in sha256sums.txt -> rejected!
    let evil_line = format!("{}  assets\\..\\outside.txt\n", "0".repeat(64));
    std::fs::write(root.join("manifest/sha256sums.txt"), format!("{orig_sums}{evil_line}")).unwrap();
    assert!(bundle::verify_folder(&root).unwrap_err().contains("unsafe path"));
    if has_py {
        let (ok, stdout) = run_verify_py(&root, &[]);
        assert!(!ok && stdout.contains("unsafe path"), "verify.py said: {stdout}");
    }
    std::fs::write(root.join("manifest/sha256sums.txt"), &orig_sums).unwrap();

    // 4. Empty audit-log.jsonl (even with updated sha256sums.txt) -> rejected!
    let orig_log = std::fs::read(root.join("audit/audit-log.jsonl")).unwrap();
    std::fs::write(root.join("audit/audit-log.jsonl"), b"").unwrap();
    let empty_hash = sha256_hex(b"");
    let empty_log_sums = orig_sums
        .lines()
        .map(|l| if l.ends_with("  audit/audit-log.jsonl") { format!("{empty_hash}  audit/audit-log.jsonl") } else { l.to_string() })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(root.join("manifest/sha256sums.txt"), empty_log_sums).unwrap();
    assert!(bundle::verify_folder(&root).unwrap_err().contains("audit log is empty"));
    if has_py {
        let (ok, stdout) = run_verify_py(&root, &[]);
        assert!(!ok && stdout.contains("audit log is empty"), "verify.py said: {stdout}");
    }
    std::fs::write(root.join("audit/audit-log.jsonl"), orig_log).unwrap();
    std::fs::write(root.join("manifest/sha256sums.txt"), &orig_sums).unwrap();

    // 5. Symlink inside bundle folder -> rejected!
    #[cfg(unix)]
    {
        let link_path = root.join("assets/evil_link");
        std::os::unix::fs::symlink(root.join("README.md"), &link_path).unwrap();
        assert!(bundle::verify_folder(&root).unwrap_err().contains("symlink"));
        if has_py {
            let (ok, stdout) = run_verify_py(&root, &[]);
            assert!(!ok && stdout.contains("symlink"), "verify.py said: {stdout}");
        }
        std::fs::remove_file(&link_path).unwrap();
    }

    assert!(bundle::verify_folder(&root).is_ok());
}
