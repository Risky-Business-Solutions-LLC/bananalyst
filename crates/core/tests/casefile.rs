//! The encrypted case file.

use bananalyst_core::casefile::{self, CaseFileError, CaseKey, KdfParams};
use bananalyst_core::sample;

fn key(pass: &str) -> CaseKey {
    CaseKey::create(pass, KdfParams::TESTING).unwrap().0
}

/// Offset of the payload nonce: 24 header bytes, then two 89-byte key slots.
const NONCE_AT: usize = 24 + 2 * 89;

#[test]
fn round_trip_keeps_everything() {
    let case = sample::harbor_lane("S.A.");
    let k = key("correct horse battery staple");
    let bytes = casefile::seal(&case, &k).unwrap();
    let (back, _) = casefile::open(&bytes, "correct horse battery staple").unwrap();
    assert_eq!(back.id, case.id);
    assert_eq!(back.entities.len(), case.entities.len());
    assert_eq!(back.relationships.len(), case.relationships.len());
    assert_eq!(back.evidence.len(), case.evidence.len());
    assert_eq!(back.runs.len(), case.runs.len());
    assert_eq!(back.audit.head_hash(), case.audit.head_hash());
    assert_eq!(back.blobs.len(), case.blobs.len());
    for ev in &back.evidence {
        assert_eq!(back.blobs.get(&ev.sha256), case.blobs.get(&ev.sha256));
    }
}

#[test]
fn file_contents_are_not_readable_without_the_passphrase() {
    let case = sample::harbor_lane("S.A.");
    let bytes = casefile::seal(&case, &key("pw")).unwrap();
    let needle = b"Harbor Lane";
    assert!(!bytes.windows(needle.len()).any(|w| w == needle));
    assert!(matches!(casefile::open(&bytes, "wrong"), Err(CaseFileError::DecryptFailed)));
}

#[test]
fn any_changed_byte_is_detected() {
    let case = sample::harbor_lane("S.A.");
    let bytes = casefile::seal(&case, &key("pw")).unwrap();
    // A byte in the passphrase slot's salt, in the recovery slot, in the
    // payload nonce, and in the ciphertext.
    for pos in [30, 24 + 89 + 50, NONCE_AT + 3, bytes.len() / 2, bytes.len() - 1] {
        let mut b = bytes.clone();
        b[pos] ^= 0x01;
        assert!(casefile::open(&b, "pw").is_err(), "change at byte {pos} went unnoticed");
    }
}

#[test]
fn saving_twice_uses_a_fresh_nonce() {
    let case = sample::harbor_lane("S.A.");
    let k = key("pw");
    let a = casefile::seal(&case, &k).unwrap();
    let b = casefile::seal(&case, &k).unwrap();
    assert_ne!(a[NONCE_AT..NONCE_AT + 24], b[NONCE_AT..NONCE_AT + 24]);
    // The key slots do not change between saves.
    assert_eq!(a[24..NONCE_AT], b[24..NONCE_AT]);
    assert_ne!(a, b);
}

#[test]
fn hostile_files_are_refused() {
    assert!(matches!(casefile::open(b"not a case", "pw"), Err(CaseFileError::NotACaseFile)));
    let case = sample::harbor_lane("S.A.");
    let bytes = casefile::seal(&case, &key("pw")).unwrap();
    // Truncated.
    assert!(casefile::open(&bytes[..bytes.len() - 10], "pw").is_err());
    // Absurd key-derivation memory request.
    let mut b = bytes.clone();
    b[11..15].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(casefile::open(&b, "pw"), Err(CaseFileError::Corrupt(_))));
    // Future container version.
    let mut b = bytes.clone();
    b[8] = 9;
    assert!(matches!(casefile::open(&b, "pw"), Err(CaseFileError::UnsupportedVersion(9))));
}

#[test]
fn a_tampered_audit_log_fails_validation_on_open() {
    let mut case = sample::harbor_lane("S.A.");
    // Rewrite history through serde (the API has no way to do it).
    let mut v = serde_json::to_value(&case).unwrap();
    v["audit"][2]["actor"] = serde_json::json!("someone else");
    let blobs = case.blobs.clone();
    case = serde_json::from_value(v).unwrap();
    case.blobs = blobs;
    let bytes = casefile::seal(&case, &key("pw")).unwrap();
    match casefile::open(&bytes, "pw") {
        Err(CaseFileError::Invalid(msg)) => assert!(msg.contains("audit")),
        other => panic!("expected an audit failure, got {other:?}"),
    }
}

#[test]
fn save_is_atomic_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("harbor.bcase");
    let case = sample::harbor_lane("S.A.");
    let k = key("pw");
    casefile::save_to_path(&case, &k, &path).unwrap();
    casefile::save_to_path(&case, &k, &path).unwrap();
    let names: Vec<String> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(names, vec!["harbor.bcase".to_string()]);
    let (back, _) = casefile::open_path(&path, "pw").unwrap();
    assert_eq!(back.name, case.name);
}

/// Whatever stops a save, there is a file to open: the old one or the new one.
#[test]
fn the_old_file_stays_until_the_new_one_takes_its_place() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("case.bcase");
    let mut case = sample::harbor_lane("S.A.");
    casefile::save_plain(&case, &path).unwrap();
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let missing = s.spawn(|| {
            let mut missing = 0;
            while !done.load(Ordering::Relaxed) {
                missing += std::fs::symlink_metadata(&path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) as usize;
                std::thread::sleep(std::time::Duration::from_millis(3));
            }
            missing
        });
        let saves: Vec<_> = (0..100).map(|_| casefile::save_plain(&case, &path)).collect();
        done.store(true, Ordering::Relaxed);
        assert_eq!(missing.join().unwrap(), 0, "times that the case file was not there");
        assert!(saves.iter().all(|s| s.is_ok()), "{:?}", saves.iter().find(|s| s.is_err()));
    });

    // Another program has the file open. Not every Windows drive can replace it then.
    let old_name = std::mem::replace(&mut case.name, "New name".into());
    let open = std::fs::File::open(&path).unwrap();
    let saved = casefile::save_plain(&case, &path).is_ok();
    drop(open);
    let on_disk = casefile::open_plain(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(on_disk.name, if saved { "New name" } else { &old_name });
    assert!(saved || cfg!(windows));
}

#[test]
fn recommended_kdf_parameters_follow_rfc_9106() {
    assert_eq!(KdfParams::RECOMMENDED.m_cost_kib, 65536);
    assert_eq!(KdfParams::RECOMMENDED.t_cost, 3);
    assert_eq!(KdfParams::RECOMMENDED.p_cost, 4);
}

#[test]
fn the_recovery_key_opens_the_case() {
    let case = sample::harbor_lane("S.A.");
    let (k, recovery) = CaseKey::create("correct horse battery staple", KdfParams::TESTING).unwrap();
    assert!(recovery.starts_with("BNNL-"));
    assert!(k.has_recovery_slot());
    let bytes = casefile::seal(&case, &k).unwrap();
    let (back, _) = casefile::open(&bytes, &recovery).unwrap();
    assert_eq!(back.id, case.id);
    // Typed in lower case, without dashes, with O for 0: still accepted.
    let sloppy = recovery.to_lowercase().replace('-', " ").replace('0', "o");
    assert!(casefile::open(&bytes, &sloppy).is_ok());
    // Another recovery key does not.
    let other = casefile::new_recovery_key();
    assert!(matches!(casefile::open(&bytes, &other), Err(CaseFileError::DecryptFailed)));
}

#[test]
fn changing_the_passphrase_keeps_the_recovery_key() {
    let case = sample::harbor_lane("S.A.");
    let (mut k, recovery) = CaseKey::create("first passphrase", KdfParams::TESTING).unwrap();
    k.change_passphrase("second passphrase").unwrap();
    let bytes = casefile::seal(&case, &k).unwrap();
    assert!(casefile::open(&bytes, "first passphrase").is_err());
    assert!(casefile::open(&bytes, "second passphrase").is_ok());
    assert!(casefile::open(&bytes, &recovery).is_ok());
}

#[test]
fn recovery_keys_are_long_and_random() {
    let a = casefile::new_recovery_key();
    let b = casefile::new_recovery_key();
    assert_ne!(a, b);
    assert_eq!(casefile::normalise_recovery_key(&a).unwrap().len(), 32);
    assert!(casefile::normalise_recovery_key("not a key").is_none());
}
