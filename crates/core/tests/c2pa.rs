//! Inbound C2PA Content Credentials verification tests (pure Rust, offline).

use std::io::Cursor;

use bananalyst_core::{bundle, c2pa_check, capture, sample};

/// Minimal valid 1×1 greyscale JPEG (no C2PA metadata).
const TINY_JPEG: &[u8] = &[
    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
    0x00, 0x01, 0x00, 0x00, 0xFF, 0xDB, 0x00, 0x43, 0x00, 0x08, 0x06, 0x06, 0x07, 0x06, 0x05, 0x08,
    0x07, 0x07, 0x07, 0x09, 0x09, 0x08, 0x0A, 0x0C, 0x14, 0x0D, 0x0C, 0x0B, 0x0B, 0x0C, 0x19, 0x12,
    0x13, 0x0F, 0x14, 0x1D, 0x1A, 0x1F, 0x1E, 0x1D, 0x1A, 0x1C, 0x1C, 0x20, 0x24, 0x2E, 0x27, 0x20,
    0x22, 0x2C, 0x23, 0x1C, 0x1C, 0x28, 0x37, 0x29, 0x2C, 0x30, 0x31, 0x34, 0x34, 0x34, 0x1F, 0x27,
    0x39, 0x3D, 0x38, 0x32, 0x3C, 0x2E, 0x33, 0x34, 0x32, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01,
    0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xC4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0xFF, 0xC4, 0x00, 0x14,
    0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0xD2, 0xCF, 0x20, 0xFF,
    0xD9,
];

/// Test-only 2-cert ES256 chain (Bananalyst Test CA -> Bananalyst Test Signer)
/// used solely to generate an in-memory C2PA-signed JPEG fixture for unit tests.
const TEST_CERT_PEM: &str = concat!(
    "-----BEGIN CERTIFICATE-----\n",
    "MIIB6jCCAZGgAwIBAgIUdwsDiRRWe4zRtZ9drReYhpZMXUwwCgYIKoZIzj0EAwIw\n",
    "ODEbMBkGA1UEAwwSQmFuYW5hbHlzdCBUZXN0IENBMRkwFwYDVQQKDBBCYW5hbmFs\n",
    "eXN0IFRlc3RzMB4XDTI2MTEyNDE1NTUxNVoXDTI3MTEyNDE1NTUxNVowPDEfMB0G\n",
    "A1UEAwwWQmFuYW5hbHlzdCBUZXN0IFNpZ25lcjEZMBcGA1UECgwQQmFuYW5hbHlz\n",
    "dCBUZXN0czBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABK4ZWCWuFqUG07sXf/R2\n",
    "yn+pCcOS+zz/Jt2M0zXep2ITW1I+cS9TkiIed13DDw95FypVMJ+DWJrumt+aJ05T\n",
    "hpijdTBzMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoG\n",
    "CCsGAQUFBwMEMB0GA1UdDgQWBBQF9QavjBMYfU9W6WmSNQmF7KhyXTAfBgNVHSME\n",
    "GDAWgBTfRhesY8tqewCVyv3Sr4hcUSozojAKBggqhkjOPQQDAgNHADBEAiBZMdBa\n",
    "OvccqikS1JxcAokmvbHOkDfar0+8CURcwNC8nAIgFnrwjBpDnfGsxX61Av9+ERGh\n",
    "ajejZJg/NA5p87YppmQ=\n",
    "-----END CERTIFICATE-----\n",
    "-----BEGIN CERTIFICATE-----\n",
    "MIIBszCCAVqgAwIBAgIUN3R2/wSaGwYH6qs9jZQh0t6n5pwwCgYIKoZIzj0EAwIw\n",
    "ODEbMBkGA1UEAwwSQmFuYW5hbHlzdCBUZXN0IENBMRkwFwYDVQQKDBBCYW5hbmFs\n",
    "eXN0IFRlc3RzMB4XDTI2MTEyNDE1NTUxNVoXDTM2MTEyMTE1NTUxNVowODEbMBkG\n",
    "A1UEAwwSQmFuYW5hbHlzdCBUZXN0IENBMRkwFwYDVQQKDBBCYW5hbmFseXN0IFRl\n",
    "c3RzMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE6DCvm0Q65dGK+ahH5CF3UBxe\n",
    "nd/QPL1974Uqqf/7vuA5p7t3+K6mzLIdv1CRfols+M24r5OBvQRTkLLzacyamqNC\n",
    "MEAwHQYDVR0OBBYEFN9GF6xjy2p7AJXK/dKviFxRKjOiMA8GA1UdEwEB/wQFMAMB\n",
    "Af8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0cAMEQCIGdKQg2m/JnR079m\n",
    "trKZppvCTuBoYzLw/snFsmBo05C7AiBk0C3mJ8XANSFyM5zlchtWj9Yn3uWycl4O\n",
    "UJdkM60ylg==\n",
    "-----END CERTIFICATE-----\n",
);

const TEST_KEY_PEM: &str = concat!(
    "-----BEGIN ",
    "PRIVATE KEY-----\n",
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgH90zXXiJLwDJDE22\n",
    "c36d8kwH6dvzbEXCJB5JUQ4SajqhRANCAASuGVglrhalBtO7F3/0dsp/qQnDkvs8\n",
    "/ybdjNM13qdiE1tSPnEvU5IiHnddww8PeRcqVTCfg1ia7prfmidOU4aY\n",
    "-----END ",
    "PRIVATE KEY-----\n",
);

fn sign_test_jpeg_with_c2pa() -> Vec<u8> {
    let manifest_json = serde_json::json!({
        "claim_generator_info": [{ "name": "BananalystTestGen", "version": "1.0" }],
        "title": "Synthetic OSINT Fixture",
        "assertions": [
            {
                "label": "c2pa.actions",
                "data": {
                    "actions": [
                        {
                            "action": "c2pa.created",
                            "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"
                        }
                    ]
                }
            }
        ]
    })
    .to_string();
    let signer = c2pa::create_signer::from_keys(TEST_CERT_PEM.as_bytes(), TEST_KEY_PEM.as_bytes(), c2pa::SigningAlg::Es256, None)
        .expect("test ES256 signer");
    let mut builder = c2pa::Builder::from_json(&manifest_json).expect("c2pa builder");
    let mut input = Cursor::new(TINY_JPEG);
    let mut output = Cursor::new(Vec::new());
    builder.sign(signer.as_ref(), "image/jpeg", &mut input, &mut output).expect("sign test jpeg");
    output.into_inner()
}

#[test]
fn plain_jpeg_has_no_c2pa_and_untrusted_ai_manifest_is_not_labeled_trusted_and_catches_tampering() {
    // 1. Plain JPEG returns None cleanly.
    assert!(c2pa_check::is_supported(TINY_JPEG, Some("image/jpeg")));
    assert_eq!(c2pa_check::inspect_bytes(TINY_JPEG, Some("image/jpeg")), None);

    // 2. Real C2PA-signed JPEG with private Test CA MUST be classified as `untrusted_signer` (H-2), NEVER `trusted` or `valid`.
    let signed_jpeg = sign_test_jpeg_with_c2pa();
    let info = c2pa_check::inspect_bytes(&signed_jpeg, Some("image/jpeg")).expect("should parse C2PA");
    assert!(info.claim_generator.contains("BananalystTestGen"), "got generator: {}", info.claim_generator);
    assert!(info.actions.iter().any(|a| a == "c2pa.created"), "actions: {:?}", info.actions);
    assert!(info.ai_generated, "expected IPTC trainedAlgorithmicMedia to flag ai_generated");
    assert_eq!(info.digital_source_type.as_deref(), Some("trainedAlgorithmicMedia"));
    assert_eq!(
        info.validation_status, "untrusted_signer",
        "self-created CA without C2PA trust list must be untrusted_signer: {info:?}"
    );

    // 3. Capturing the file populates Evidence.c2pa and exports it into bundle metadata.
    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("suspect.jpg");
    std::fs::write(&img_path, &signed_jpeg).unwrap();
    let mut case = sample::harbor_lane("S.A.");
    let ev_id = capture::capture_file(&mut case, &img_path).unwrap();
    let (ev_sha, ev_ai) = {
        let ev = case.evidence_item(ev_id).unwrap();
        (ev.sha256.clone(), ev.c2pa.as_ref().map(|c| c.ai_generated).unwrap_or(false))
    };
    assert!(ev_ai);
    let b = bundle::build(&mut case);
    let meta_file = b.file(&format!("metadata/assets/{ev_sha}.json")).unwrap();
    let meta: serde_json::Value = serde_json::from_slice(&meta_file.bytes).unwrap();
    assert_eq!(meta["bananalyst"]["c2pa"]["ai_generated"], true);
    assert_eq!(meta["bananalyst"]["c2pa"]["validation_status"], "untrusted_signer");

    // 4. Negative control: flipping a byte in the JPEG image payload must flag `invalid`...
    let mut tampered = signed_jpeg.clone();
    let idx = tampered.len() - 4;
    tampered[idx] ^= 0xFF;
    let bad_info = c2pa_check::inspect_bytes(&tampered, Some("image/jpeg")).expect("tampered C2PA should still be reported");
    assert_eq!(bad_info.validation_status, "invalid", "tampered JPEG must fail C2PA hash validation: {bad_info:?}");

    // 5. M-3 regression: spoofed HTTP Content-Type (`image/png` on JPEG bytes) cannot hide the tampered JPEG manifest!
    let spoofed_mime = c2pa_check::inspect_bytes(&tampered, Some("image/png")).expect("magic bytes must override spoofed MIME");
    assert_eq!(spoofed_mime.validation_status, "invalid");

    // 6. M-3 regression: AI provenance inside an embedded Ingredient cannot be laundered away by a plain outer `c2pa.edited` manifest!
    let signer = c2pa::create_signer::from_keys(TEST_CERT_PEM.as_bytes(), TEST_KEY_PEM.as_bytes(), c2pa::SigningAlg::Es256, None)
        .expect("test ES256 signer");
    let outer_json = serde_json::json!({
        "claim_generator_info": [{ "name": "PhotoEditor", "version": "2.0" }],
        "title": "Cropped Derivative",
        "assertions": [
            {
                "label": "c2pa.actions",
                "data": {
                    "actions": [{ "action": "c2pa.edited" }]
                }
            }
        ]
    })
    .to_string();
    let mut outer_builder = c2pa::Builder::from_json(&outer_json).expect("outer builder");
    outer_builder
        .add_ingredient_from_stream(
            serde_json::json!({"title": "original.jpg", "relationship": "parentOf"}).to_string(),
            "image/jpeg",
            &mut Cursor::new(&signed_jpeg),
        )
        .expect("add AI ingredient");
    let mut edited_out = Cursor::new(Vec::new());
    outer_builder
        .sign(signer.as_ref(), "image/jpeg", &mut Cursor::new(TINY_JPEG), &mut edited_out)
        .expect("sign derivative");
    let derivative_info = c2pa_check::inspect_bytes(&edited_out.into_inner(), Some("image/jpeg")).expect("parse derivative");
    assert_eq!(derivative_info.ingredients_count, 1);
    assert!(derivative_info.ai_generated, "AI provenance on embedded ingredient must still flag ai_generated: {derivative_info:?}");
    assert_eq!(derivative_info.digital_source_type.as_deref(), Some("trainedAlgorithmicMedia (ingredient)"));
}
