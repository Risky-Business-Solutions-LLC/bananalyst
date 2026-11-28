//! Ed25519 cryptographic signing for Bananalyst Evidence Bundles and audit log
//! heads.
//!
//! Private signing seeds live in the operating system's Keychain / Credential
//! Manager (managed by `crates/app/src/prefs.rs`) and are never written to case
//! files or bundles. Bundles carry `manifest/bundle-signature.json` with the
//! public key in both raw hex and standard SPKI PEM (RFC 8410) so outside
//! reviewers can verify signatures with `verify.py` or `openssl pkeyutl`.

use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
pub use zeroize::Zeroizing;

use crate::util::{canonical_json, rfc3339, sha256_hex};

/// Domain-separation prefix for Ed25519 bundle signatures.
pub const BUNDLE_SIG_DOMAIN: &str = "bananalyst-bundle-sig-v1\n";

/// RFC 8410 SubjectPublicKeyInfo DER header for Ed25519 (12 bytes + 32-byte key).
const ED25519_SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
/// RFC 8410 PKCS#8 PrivateKeyInfo DER header for Ed25519 (16 bytes + 32-byte seed).
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
/// RFC 8410 AlgorithmIdentifier for id-Ed25519 (1.3.101.112, no NULL parameter).
const ED25519_ALGID_DER: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

/// Public identity metadata for an analyst's Ed25519 signing key.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SigningIdentity {
    pub algorithm: String,
    pub public_key_hex: String,
    pub public_key_pem: String,
    /// First 32 lowercase hex chars (128 bits) of SHA-256(raw 32-byte public key).
    pub fingerprint: String,
    #[serde(default)]
    pub label: String,
    pub created_at: DateTime<Utc>,
}

/// Detached Ed25519 signature over a bundle's `manifest/sha256sums.txt`,
/// `audit/audit-log.jsonl` head hash, and optional `manifest/sha256sums.tsr`,
/// written to `manifest/bundle-signature.json`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct BundleSignature {
    pub algorithm: String,
    pub domain: String,
    pub public_key_hex: String,
    pub public_key_pem: String,
    pub key_fingerprint: String,
    pub signed_by: String,
    pub signed_at: String,
    pub case_id: String,
    pub sha256sums_sha256: String,
    pub manifest_tsr_sha256: Option<String>,
    pub audit_head: String,
    pub audit_entries: usize,
    pub signature_hex: String,
}

/// Encode a 32-byte Ed25519 public key as standard RFC 8410 SPKI PEM.
pub fn encode_spki_pem(pub_bytes: &[u8; 32]) -> String {
    let mut der = Vec::with_capacity(44);
    der.extend_from_slice(&ED25519_SPKI_PREFIX);
    der.extend_from_slice(pub_bytes);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
    format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n")
}

/// 128-bit human-readable fingerprint: first 32 hex chars of SHA-256(public key).
pub fn key_fingerprint(pub_bytes: &[u8; 32]) -> String {
    sha256_hex(pub_bytes)[..32].to_string()
}

/// Check whether a verified `BundleSignature` matches a pinned expected key
/// (accepts a 32-char hex fingerprint, full 64-char SHA-256 fingerprint, raw
/// 64-char `public_key_hex`, or RFC 8410 SPKI PEM).
pub fn matches_expected_key(sig: &BundleSignature, expected: &str) -> Result<bool, String> {
    let trimmed = expected.trim();
    if trimmed.starts_with("-----BEGIN PUBLIC KEY-----") {
        return Ok(sig.public_key_pem.trim() == trimmed);
    }
    let norm = trimmed.to_ascii_lowercase();
    if !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected key must be 32/64 hex chars or SPKI PEM".into());
    }
    let pub_raw = hex::decode(&sig.public_key_hex).map_err(|_| "invalid public_key_hex".to_string())?;
    let full_fp = sha256_hex(&pub_raw);
    match norm.len() {
        32 => Ok(sig.key_fingerprint == norm),
        64 => Ok(sig.public_key_hex == norm || full_fp == norm),
        _ => Err("expected hex key/fingerprint must be 32 or 64 hex characters".into()),
    }
}

/// Derive public identity metadata from a 32-byte Ed25519 private seed.
pub fn identity_from_seed(seed: &[u8; 32], label: &str, created_at: DateTime<Utc>) -> SigningIdentity {
    let sk = SigningKey::from_bytes(seed);
    let pub_bytes = sk.verifying_key().to_bytes();
    SigningIdentity {
        algorithm: "ed25519".into(),
        public_key_hex: hex::encode(pub_bytes),
        public_key_pem: encode_spki_pem(&pub_bytes),
        fingerprint: key_fingerprint(&pub_bytes),
        label: label.to_string(),
        created_at,
    }
}

/// Generate a fresh Ed25519 signing keypair using the OS CSPRNG.
pub fn generate_keypair(label: &str) -> (Zeroizing<[u8; 32]>, SigningIdentity) {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut *seed);
    let id = identity_from_seed(&seed, label, Utc::now());
    (seed, id)
}

/// Encode a 32-byte Ed25519 private seed as lowercase hex inside a zeroizing buffer.
pub fn encode_seed_hex(seed: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(hex::encode(seed))
}

/// Decode a 64-character lowercase/uppercase hex Ed25519 seed.
pub fn decode_seed_hex(s: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let bytes = hex::decode(s.trim()).map_err(|_| "signing key is not valid hex".to_string())?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| "signing key must be 32 bytes".to_string())?;
    Ok(Zeroizing::new(arr))
}

/// The exact byte message signed by Ed25519: `domain || canonical_json(sig without signature_hex)`.
pub fn signed_message_bytes(sig: &BundleSignature) -> Vec<u8> {
    let mut v = serde_json::to_value(sig).expect("bundle signature json");
    if let Some(obj) = v.as_object_mut() {
        obj.remove("signature_hex");
    }
    let mut msg = sig.domain.as_bytes().to_vec();
    msg.extend_from_slice(canonical_json(&v).as_bytes());
    msg
}

/// Sign a bundle's `manifest/sha256sums.txt`, optional `manifest/sha256sums.tsr`,
/// and audit log head.
pub fn sign_bundle_manifest(
    seed: &[u8; 32],
    signed_by: &str,
    case_id: &str,
    sha256sums_bytes: &[u8],
    manifest_tsr_bytes: Option<&[u8]>,
    audit_head: &str,
    audit_entries: usize,
) -> BundleSignature {
    let sk = SigningKey::from_bytes(seed);
    let pub_bytes = sk.verifying_key().to_bytes();
    let mut sig = BundleSignature {
        algorithm: "ed25519".into(),
        domain: BUNDLE_SIG_DOMAIN.into(),
        public_key_hex: hex::encode(pub_bytes),
        public_key_pem: encode_spki_pem(&pub_bytes),
        key_fingerprint: key_fingerprint(&pub_bytes),
        signed_by: signed_by.to_string(),
        signed_at: rfc3339(&Utc::now()),
        case_id: case_id.to_string(),
        sha256sums_sha256: sha256_hex(sha256sums_bytes),
        manifest_tsr_sha256: manifest_tsr_bytes.map(sha256_hex),
        audit_head: audit_head.to_string(),
        audit_entries,
        signature_hex: String::new(),
    };
    let msg = signed_message_bytes(&sig);
    let raw_sig: Signature = sk.sign(&msg);
    sig.signature_hex = hex::encode(raw_sig.to_bytes());
    sig
}

/// Cryptographically verify a `BundleSignature` against the actual
/// `manifest/sha256sums.txt` bytes, optional `manifest/sha256sums.tsr` bytes,
/// and audit log head/entry count using strict Ed25519 verification.
pub fn verify_bundle_signature(
    sig: &BundleSignature,
    sha256sums_bytes: &[u8],
    manifest_tsr_bytes: Option<&[u8]>,
    audit_head: &str,
    audit_entries: usize,
) -> Result<(), String> {
    if sig.algorithm != "ed25519" {
        return Err(format!("unsupported signature algorithm: {}", sig.algorithm));
    }
    if sig.domain != BUNDLE_SIG_DOMAIN {
        return Err("unexpected signature domain tag".into());
    }
    let actual_sums = sha256_hex(sha256sums_bytes);
    if sig.sha256sums_sha256 != actual_sums {
        return Err("bundle signature does not match manifest/sha256sums.txt".into());
    }
    let actual_tsr = manifest_tsr_bytes.map(sha256_hex);
    if sig.manifest_tsr_sha256 != actual_tsr {
        return Err("bundle signature does not match manifest/sha256sums.tsr".into());
    }
    if sig.audit_head != audit_head || sig.audit_entries != audit_entries {
        return Err("bundle signature does not match audit log head".into());
    }
    if sig.public_key_hex != sig.public_key_hex.to_ascii_lowercase() || sig.signature_hex != sig.signature_hex.to_ascii_lowercase() {
        return Err("bundle signature hex fields must be canonical lowercase".into());
    }
    let pub_raw = hex::decode(&sig.public_key_hex).map_err(|_| "invalid public_key_hex".to_string())?;
    let pub_arr: [u8; 32] = pub_raw.try_into().map_err(|_| "public key must be 32 bytes".to_string())?;
    let expected_fp = key_fingerprint(&pub_arr);
    if sig.key_fingerprint != expected_fp {
        return Err("bundle signature key_fingerprint does not match public key".into());
    }
    if sig.public_key_pem.trim() != encode_spki_pem(&pub_arr).trim() {
        return Err("bundle signature public_key_pem does not match public_key_hex".into());
    }
    let sig_raw = hex::decode(&sig.signature_hex).map_err(|_| "invalid signature_hex".to_string())?;
    let sig_arr: [u8; 64] = sig_raw.try_into().map_err(|_| "Ed25519 signature must be 64 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&pub_arr).map_err(|_| "invalid Ed25519 public key".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);
    let msg = signed_message_bytes(sig);
    vk.verify_strict(&msg, &signature).map_err(|_| "Ed25519 signature verification failed".to_string())
}

// ----- RFC 8410 PKCS#8 + C2PA X.509 v3 certificate chain builder -------------

/// Encode a 32-byte Ed25519 private seed as RFC 8410 PKCS#8 PEM inside a
/// zeroize-on-drop buffer.
pub fn encode_pkcs8_pem(seed: &[u8; 32]) -> Zeroizing<String> {
    let mut der = Zeroizing::new(Vec::with_capacity(48));
    der.extend_from_slice(&ED25519_PKCS8_PREFIX);
    der.extend_from_slice(seed);
    let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&*der));
    Zeroizing::new(format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", *b64))
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    out.push(tag);
    der_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

fn der_uint(bytes: &[u8]) -> Vec<u8> {
    let trimmed: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
    let mut c = if trimmed.is_empty() { vec![0] } else { trimmed };
    if c[0] & 0x80 != 0 {
        c.insert(0, 0);
    }
    der_tlv(0x02, &c)
}

fn der_bit_string(unused_bits: u8, data: &[u8]) -> Vec<u8> {
    let mut c = Vec::with_capacity(1 + data.len());
    c.push(unused_bits);
    c.extend_from_slice(data);
    der_tlv(0x03, &c)
}

fn der_name(cn: &str, org: &str) -> Vec<u8> {
    let cn_clean: String = cn.chars().filter(|c| !c.is_control()).take(64).collect();
    let cn_val = if cn_clean.trim().is_empty() { "Bananalyst Analyst" } else { cn_clean.trim() };
    let rdn_cn = der_set(&[der_seq(&[der_tlv(0x06, &[0x55, 0x04, 0x03]), der_tlv(0x0c, cn_val.as_bytes())])]);
    let rdn_org = der_set(&[der_seq(&[der_tlv(0x06, &[0x55, 0x04, 0x0a]), der_tlv(0x0c, org.as_bytes())])]);
    der_seq(&[rdn_cn, rdn_org])
}

fn der_time(dt: DateTime<Utc>) -> Vec<u8> {
    use chrono::Datelike;
    if dt.year() < 2050 {
        der_tlv(0x17, dt.format("%y%m%d%H%M%SZ").to_string().as_bytes())
    } else {
        der_tlv(0x18, dt.format("%Y%m%d%H%M%SZ").to_string().as_bytes())
    }
}

fn der_ext(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_tlv(0x06, oid)];
    if critical {
        parts.push(der_tlv(0x01, &[0xff]));
    }
    parts.push(der_tlv(0x04, value_der));
    der_seq(&parts)
}

fn der_spki_ed25519(pub_bytes: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(44);
    out.extend_from_slice(&ED25519_SPKI_PREFIX);
    out.extend_from_slice(pub_bytes);
    out
}

fn encode_cert_pem(der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn sign_x509_v3(
    serial_bytes: &[u8; 16],
    issuer: Vec<u8>,
    subject: Vec<u8>,
    validity_window: (DateTime<Utc>, DateTime<Utc>),
    subject_pub: &[u8; 32],
    extensions: Vec<Vec<u8>>,
    signer_key: &SigningKey,
) -> Vec<u8> {
    let (not_before, not_after) = validity_window;
    let mut serial = *serial_bytes;
    serial[0] &= 0x7f;
    if serial.iter().all(|&b| b == 0) {
        serial[15] = 1;
    }
    let version = der_tlv(0xa0, &der_uint(&[2])); // v3
    let validity = der_seq(&[der_time(not_before), der_time(not_after)]);
    let exts_wrapped = der_tlv(0xa3, &der_seq(&extensions));
    let tbs = der_seq(&[
        version,
        der_uint(&serial),
        ED25519_ALGID_DER.to_vec(),
        issuer,
        validity,
        subject,
        der_spki_ed25519(subject_pub),
        exts_wrapped,
    ]);
    let sig: Signature = signer_key.sign(&tbs);
    der_seq(&[tbs, ED25519_ALGID_DER.to_vec(), der_bit_string(0, &sig.to_bytes())])
}

/// Build a C2PA-compliant 2-certificate X.509 v3 Ed25519 chain (leaf + local
/// root CA) bound to the analyst's Ed25519 signing seed.
///
/// The leaf certificate carries the analyst's exact Ed25519 public key (matching
/// their Evidence Bundle key fingerprint), `CA:FALSE`, `digitalSignature`, and
/// `id-kp-emailProtection` EKU. Because the local CA is not on a public C2PA
/// trust list, verifiers report the signature as cryptographically intact with
/// an unverified local signer.
pub fn build_local_c2pa_cert_chain_pem(seed: &[u8; 32], common_name: &str) -> String {
    let leaf_sk = SigningKey::from_bytes(seed);
    let leaf_pub = leaf_sk.verifying_key().to_bytes();

    // Deterministically derive a local CA key from the analyst seed (zeroized on drop).
    let mut ca_input = Zeroizing::new(Vec::with_capacity(64));
    ca_input.extend_from_slice(b"bananalyst-local-c2pa-ca-v1\n");
    ca_input.extend_from_slice(seed);
    let ca_seed = Zeroizing::new(crate::util::sha256_raw(&ca_input));
    let ca_sk = SigningKey::from_bytes(&ca_seed);
    let ca_pub = ca_sk.verifying_key().to_bytes();

    let ca_ski_full = crate::util::sha256_raw(&ca_pub);
    let leaf_ski_full = crate::util::sha256_raw(&leaf_pub);
    let ca_ski = &ca_ski_full[..20];
    let leaf_ski = &leaf_ski_full[..20];

    let now = Utc::now();
    let not_before = now - chrono::Duration::minutes(10);
    let not_after = now + chrono::Duration::days(3650);

    let cn_clean = if common_name.trim().is_empty() { "Bananalyst Analyst" } else { common_name.trim() };
    let ca_cn = format!("{cn_clean} Local CA");
    let ca_name = der_name(&ca_cn, "Bananalyst Local Identity");
    let leaf_name = der_name(cn_clean, "Bananalyst Local Identity");

    let mut ca_serial = [0u8; 16];
    ca_serial.copy_from_slice(&ca_ski_full[..16]);
    let ca_exts = vec![
        // basicConstraints: critical, CA=TRUE
        der_ext(&[0x55, 0x1d, 0x13], true, &der_seq(&[der_tlv(0x01, &[0xff])])),
        // keyUsage: critical, keyCertSign | cRLSign
        der_ext(&[0x55, 0x1d, 0x0f], true, &der_bit_string(1, &[0x06])),
        // subjectKeyIdentifier
        der_ext(&[0x55, 0x1d, 0x0e], false, &der_tlv(0x04, ca_ski)),
    ];
    let ca_der = sign_x509_v3(&ca_serial, ca_name.clone(), ca_name.clone(), (not_before, not_after), &ca_pub, ca_exts, &ca_sk);

    let mut leaf_serial = [0u8; 16];
    leaf_serial.copy_from_slice(&leaf_ski_full[..16]);
    let leaf_exts = vec![
        // basicConstraints: critical, CA=FALSE
        der_ext(&[0x55, 0x1d, 0x13], true, &der_seq(&[])),
        // keyUsage: critical, digitalSignature
        der_ext(&[0x55, 0x1d, 0x0f], true, &der_bit_string(7, &[0x80])),
        // extKeyUsage: id-kp-emailProtection (1.3.6.1.5.5.7.3.4)
        der_ext(&[0x55, 0x1d, 0x25], false, &der_seq(&[der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04])])),
        // subjectKeyIdentifier
        der_ext(&[0x55, 0x1d, 0x0e], false, &der_tlv(0x04, leaf_ski)),
        // authorityKeyIdentifier: [0] keyIdentifier
        der_ext(&[0x55, 0x1d, 0x23], false, &der_seq(&[der_tlv(0x80, ca_ski)])),
    ];
    let leaf_der = sign_x509_v3(&leaf_serial, ca_name, leaf_name, (not_before, not_after), &leaf_pub, leaf_exts, &ca_sk);

    format!("{}{}", encode_cert_pem(&leaf_der), encode_cert_pem(&ca_der))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_round_trip_and_catches_tampering() {
        let (seed, id) = generate_keypair("Analyst A");
        let sums = b"aaaa  report/report.md\n";
        let tsr = b"mock-tsr-bytes";
        let head = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sig = sign_bundle_manifest(&seed, "Analyst A", "case-1", sums, Some(tsr), head, 42);
        assert_eq!(sig.key_fingerprint.len(), 32);
        assert_eq!(sig.key_fingerprint, id.fingerprint);
        assert!(verify_bundle_signature(&sig, sums, Some(tsr), head, 42).is_ok());
        assert!(matches_expected_key(&sig, &id.fingerprint).unwrap());
        assert!(matches_expected_key(&sig, &id.public_key_hex).unwrap());
        assert!(matches_expected_key(&sig, &id.public_key_pem).unwrap());

        // Negative control 1: tampered sha256sums.txt
        assert!(verify_bundle_signature(&sig, b"bbbb  report/report.md\n", Some(tsr), head, 42).is_err());

        // Negative control 2: stripped or tampered manifest TSR
        assert!(verify_bundle_signature(&sig, sums, None, head, 42).is_err());
        assert!(verify_bundle_signature(&sig, sums, Some(b"other-tsr"), head, 42).is_err());

        // Negative control 3: tampered audit head
        assert!(verify_bundle_signature(&sig, sums, Some(tsr), "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 42).is_err());

        // Negative control 4: flipped byte in signature_hex
        let mut bad_sig = sig.clone();
        let mut raw = hex::decode(&bad_sig.signature_hex).unwrap();
        raw[0] ^= 0xff;
        bad_sig.signature_hex = hex::encode(raw);
        assert!(verify_bundle_signature(&bad_sig, sums, Some(tsr), head, 42).is_err());

        // Negative control 5: tampered signed_by metadata
        let mut bad_meta = sig.clone();
        bad_meta.signed_by = "Someone Else".into();
        assert!(verify_bundle_signature(&bad_meta, sums, Some(tsr), head, 42).is_err());
    }
}
