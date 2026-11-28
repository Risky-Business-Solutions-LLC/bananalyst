//! Extractors on a realistic mixed paste.

use bananalyst_core::extract::{extract, Found};

const PASTE: &str = r#"
Threat report (fictional). Actor infrastructure:
  hxxps://login-harborlane[.]example/verify?id=7 and 203.0.113[.]44
  Fallback C2 2001:db8:4::1f, contact ops[@]harborlane[.]example
Victim wired EUR 48,000 to GB82 WEST 1234 5698 7654 32 on 2026-03-02.
Ransom note asked for bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0 or
0x52908400098527886E0F7030069857D2E4169EE7. Dropper sample.exe SHA-256
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 exploits CVE-2023-4863.
Call centre: +44 20 7946 0958. Build 4.2.1.7.9 is not an IP.
"#;

fn has(found: &[bananalyst_core::extract::Extracted], f: Found, v: &str) -> bool {
    found.iter().any(|x| x.found == f && x.value == v)
}

#[test]
fn pulls_every_indicator_type_from_one_paste() {
    let x = extract(PASTE);
    assert!(has(&x, Found::Url, "https://login-harborlane.example/verify?id=7"));
    assert!(has(&x, Found::Domain, "login-harborlane.example"));
    assert!(has(&x, Found::Ipv4, "203.0.113.44"));
    assert!(has(&x, Found::Ipv6, "2001:db8:4::1f"));
    assert!(has(&x, Found::Email, "ops@harborlane.example"));
    assert!(has(&x, Found::Iban, "GB82WEST12345698765432"));
    assert!(has(&x, Found::Bitcoin, "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"));
    assert!(has(&x, Found::Ethereum, "0x52908400098527886e0f7030069857d2e4169ee7"));
    assert!(has(&x, Found::Sha256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    assert!(has(&x, Found::Cve, "CVE-2023-4863"));
    assert!(has(&x, Found::Phone, "+442079460958"));
    // No false positives from the version string, the file name or the date.
    assert!(!x.iter().any(|i| i.value.contains("4.2.1")));
    assert!(!x.iter().any(|i| i.value == "sample.exe"));
    assert!(!x.iter().any(|i| i.found == Found::Phone && i.value.contains("2026")));
}

#[test]
fn every_result_quotes_its_context() {
    for x in extract(PASTE) {
        assert!(!x.quote.is_empty());
        assert!(x.span.0 < x.span.1);
    }
}

#[test]
fn empty_and_binary_input_is_safe() {
    assert!(extract("").is_empty());
    let junk: String = (0..5000u32).map(|i| char::from_u32(0x20 + (i * 7919) % 0x2000).unwrap_or(' ')).collect();
    let _ = extract(&junk);
}
