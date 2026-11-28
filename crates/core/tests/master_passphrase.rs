//! Optional encryption: plain cases by default, protection with one master
//! passphrase that opens every protected case, and the master recovery key.

use bananalyst_core::canvas::NewItem;
use bananalyst_core::case::Case;
use bananalyst_core::casefile::{self, CaseKey, KdfParams, MasterKey};
use bananalyst_core::model::EntityKind;

fn case(name: &str) -> Case {
    let mut c = Case::new(name, "S.A.");
    c.add_item(NewItem::new(EntityKind::Domain, "harborlane.example").at(10.0, 20.0)).unwrap();
    c.add_pasted_text("note", "ops@harborlane.example");
    c
}

#[test]
fn plain_cases_round_trip_and_are_checked() {
    let c = case("Plain");
    let bytes = casefile::seal_plain(&c).unwrap();
    assert!(!casefile::is_encrypted(&bytes));
    let back = casefile::open_plain(&bytes).unwrap();
    assert_eq!(back.entities.len(), 1);
    assert_eq!(back.entities[0].canvas.map(|p| p.x), Some(10.0));
    assert_eq!(back.blobs.len(), 1);
    // Any change to the data is caught by the hash.
    let mut bad = bytes.clone();
    let last = bad.len() - 5;
    bad[last] ^= 1;
    assert!(casefile::open_plain(&bad).is_err());
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("plain.bcase");
    casefile::save_plain(&c, &p).unwrap();
    assert!(casefile::open_plain(&std::fs::read(&p).unwrap()).is_ok());
}

#[test]
fn one_master_passphrase_opens_every_protected_case() {
    assert!(MasterKey::create("short", KdfParams::TESTING).is_err());
    let (mk, recovery) = MasterKey::create("correct horse battery", KdfParams::TESTING).unwrap();
    assert!(recovery.starts_with("BNNL-"));
    // The master key file holds nothing secret and unlocks with either secret.
    let block = mk.block();
    let json = serde_json::to_string(&block).unwrap();
    assert!(!json.contains("correct horse"));
    assert_eq!(MasterKey::unlock(&block, "correct horse battery").unwrap().id_hex(), mk.id_hex());
    assert_eq!(MasterKey::unlock(&block, &recovery.to_lowercase()).unwrap().id_hex(), mk.id_hex());
    assert!(MasterKey::unlock(&block, "wrong passphrase!").is_err());

    // Two cases protected later, with the session's master key.
    let a = case("A");
    let b = case("B");
    let (ka, kb) = (CaseKey::for_master(&mk), CaseKey::for_master(&mk));
    let fa = casefile::seal(&a, &ka).unwrap();
    let fb = casefile::seal(&b, &kb).unwrap();
    for f in [&fa, &fb] {
        assert!(casefile::is_encrypted(f) && casefile::uses_master_key(f));
        // No key derivation needed once the master key is unlocked.
        let (c, key) = casefile::open_with_master(f, &mk).unwrap();
        assert_eq!(c.entities.len(), 1);
        // Re-saving keeps it protected the same way.
        assert!(casefile::uses_master_key(&casefile::seal(&c, &key).unwrap()));
        // Each case opens on its own with the master passphrase or recovery key.
        assert!(casefile::open(f, "correct horse battery").is_ok());
        assert!(casefile::open(f, &recovery).is_ok());
        assert!(casefile::open(f, "wrong passphrase!").is_err());
    }
    // A different master key does not open them.
    let (other, _) = MasterKey::create("another long passphrase", KdfParams::TESTING).unwrap();
    assert!(casefile::open_with_master(&fa, &other).is_err());
    // Tampering is detected.
    let mut bad = fa.clone();
    let n = bad.len() - 3;
    bad[n] ^= 0x40;
    assert!(casefile::open_with_master(&bad, &mk).is_err());
    // Phase 1 cases with their own passphrase still open.
    let (k1, _) = CaseKey::create("phase one passphrase", KdfParams::TESTING).unwrap();
    let f1 = casefile::seal(&a, &k1).unwrap();
    assert!(casefile::is_encrypted(&f1) && !casefile::uses_master_key(&f1));
    assert!(casefile::open(&f1, "phase one passphrase").is_ok());
}
