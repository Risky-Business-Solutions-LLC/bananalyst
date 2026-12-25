//! The Ethereum-address and platform-account types: codes, detection,
//! matching items and watch-lists made before the types existed, the audit
//! log, lookups and STIX export.

use bananalyst_core::canvas::NewItem;
use bananalyst_core::case::Case;
use bananalyst_core::detect::{self, Pasted};
use bananalyst_core::extract::ExtractOptions;
use bananalyst_core::lookup::Registry;
use bananalyst_core::model::*;

const ETH: &str = "0x52908400098527886E0F7030069857D2E4169EE7";
const BTC: &str = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";
/// USDT's own contract address on Tron (public, checksummed).
const TRON: &str = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
/// The Monero project's donation address (public, checksummed).
const XMR: &str = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
/// The Solana System Program id (32 bytes of Base58).
const SOL: &str = "11111111111111111111111111111111";
/// A Solana wallet-shaped value (USDC's mint address).
const SOL2: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

#[test]
fn every_type_has_a_unique_code_that_round_trips() {
    let mut seen = std::collections::HashSet::new();
    for k in EntityKind::ALL {
        assert!(seen.insert(k.code()), "duplicate code {}", k.code());
        assert_eq!(EntityKind::from_code(k.code()), Some(k));
        // The case file uses the same names.
        assert_eq!(serde_json::to_string(&k).unwrap(), format!("\"{}\"", k.code()));
        assert!(!k.description().is_empty() && !k.label().is_empty());
    }
    // Old files still read; an unknown type from a newer version becomes Other.
    assert_eq!(serde_json::from_str::<EntityKind>("\"crypto_address\"").unwrap(), EntityKind::CryptoAddress);
    assert_eq!(serde_json::from_str::<EntityKind>("\"some_future_type\"").unwrap(), EntityKind::Other);
}

#[test]
fn profile_urls_are_accounts_and_posts_are_not() {
    let cases = [
        ("https://x.com/someone", Some(EntityKind::XAccount)),
        ("https://twitter.com/someone?lang=en", Some(EntityKind::XAccount)),
        ("https://x.com/someone/status/1790000000000000000", None),
        ("https://x.com/search?q=bananas", None),
        ("https://www.facebook.com/some.page", Some(EntityKind::FacebookAccount)),
        ("https://facebook.com/profile.php?id=100000000000001", Some(EntityKind::FacebookAccount)),
        ("https://www.facebook.com/groups/12345", None),
        ("https://www.instagram.com/someone/", Some(EntityKind::InstagramAccount)),
        ("https://www.instagram.com/p/Cx1abc/", None),
        ("https://www.tiktok.com/@someone", Some(EntityKind::TiktokAccount)),
        ("https://www.tiktok.com/@someone/video/7300000000000000000", None),
        ("https://www.youtube.com/@channel", Some(EntityKind::YoutubeAccount)),
        ("https://www.youtube.com/channel/UC1234567890abcdefghij", Some(EntityKind::YoutubeAccount)),
        ("https://www.youtube.com/watch?v=dQw4w9WgXcQ", None),
        ("https://example.com/someone", None),
    ];
    for (url, want) in cases {
        assert_eq!(platform_account(url), want, "{url}");
    }
}

#[test]
fn pasted_values_get_the_specific_type() {
    let opts = ExtractOptions::default();
    let one = |s: &str| match detect::detect(s, &opts) {
        Pasted::One(c) => c.kind,
        other => panic!("{s}: {other:?}"),
    };
    assert_eq!(one(ETH), EntityKind::EthereumAddress);
    assert_eq!(one(BTC), EntityKind::BitcoinAddress);
    assert_eq!(one("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"), EntityKind::BitcoinAddress);
    assert_eq!(one(TRON), EntityKind::TronAddress);
    assert_eq!(one(XMR), EntityKind::MoneroAddress);
    assert_eq!(one(SOL2), EntityKind::SolanaAddress);
    assert_eq!(one("https://x.com/someone"), EntityKind::XAccount);
    assert_eq!(one("https://www.tiktok.com/@someone"), EntityKind::TiktokAccount);
    assert_eq!(one("https://x.com/someone/status/1"), EntityKind::Url);
}

#[test]
fn items_stored_under_the_older_types_are_matched_not_duplicated() {
    let mut c = Case::new("T", "S.A.");
    // A case made before the new types: written straight into the file shape.
    let old_eth = c.add_entity_manual(EntityKind::Other, "placeholder", None).unwrap();
    let e = c.entity_mut(old_eth).unwrap();
    e.kind = EntityKind::CryptoAddress;
    e.value = ETH.to_ascii_lowercase();
    c.rebuild_index();
    // Adding the same address (any case) finds the existing item.
    let again = c.add_entity_manual(EntityKind::EthereumAddress, ETH, None).unwrap();
    assert_eq!(again, old_eth);
    assert_eq!(c.entities.len(), 1);
    // Same for a profile stored as an online account.
    let old_acct = c.add_entity_manual(EntityKind::Other, "placeholder2", None).unwrap();
    let e = c.entity_mut(old_acct).unwrap();
    e.kind = EntityKind::OnlineAccount;
    e.value = "https://x.com/someone".into();
    c.rebuild_index();
    assert_eq!(c.find_entity(EntityKind::XAccount, "https://x.com/someone").map(|e| e.id), Some(old_acct));
    assert_eq!(c.add_entity_manual(EntityKind::Url, "https://x.com/someone", None).unwrap(), old_acct);
}

#[test]
fn watch_lists_made_before_the_new_types_still_match() {
    let mut c = Case::new("T", "S.A.");
    c.add_watchlist(
        "old list",
        vec![
            WatchEntry { kind: EntityKind::CryptoAddress, value: ETH.into(), note: String::new() },
            WatchEntry { kind: EntityKind::OnlineAccount, value: "https://x.com/someone".into(), note: String::new() },
        ],
    );
    let eth = c.add_entity_manual(EntityKind::EthereumAddress, ETH, None).unwrap();
    let x = c.add_entity_manual(EntityKind::XAccount, "https://x.com/someone", None).unwrap();
    let idx = c.watch_index();
    for id in [eth, x] {
        let e = c.entity(id).unwrap();
        assert_eq!(idx.get(&(e.kind, e.value.clone())).map(String::as_str), Some("old list"), "{:?}", e.kind);
    }
}

#[test]
fn the_audit_log_records_the_type_that_is_stored() {
    let mut c = Case::new("T", "S.A.");
    let id = c.add_item(NewItem::new(EntityKind::CryptoAddress, ETH)).unwrap();
    assert_eq!(c.entity(id).unwrap().kind, EntityKind::EthereumAddress);
    let added = c.audit.entries().iter().rev().find(|a| a.action == "entity_added").expect("logged");
    assert_eq!(added.details["kind"], "ethereum_address");
}

#[test]
fn chain_lookups_take_their_own_chain_and_old_crypto_items() {
    let reg = Registry::builtin();
    let takes = |id: &str, kind: EntityKind, value: &str| accepts_item(&reg.get(id).unwrap().spec().accepts, kind, value);
    // Ethereum lookups: Ethereum addresses, and old "crypto address" items holding one.
    for id in ["eth-address", "eth-trace-forward", "eth-trace-backward"] {
        assert!(takes(id, EntityKind::EthereumAddress, ETH), "{id}");
        assert!(takes(id, EntityKind::CryptoAddress, ETH), "{id}: legacy item");
        assert!(!takes(id, EntityKind::TronAddress, TRON), "{id}: not Tron");
    }
    // Bitcoin lookups: Bitcoin, old crypto items holding one; never another chain.
    for id in ["btc-address", "btc-trace-forward", "btc-trace-backward"] {
        assert!(takes(id, EntityKind::BitcoinAddress, BTC), "{id}");
        assert!(takes(id, EntityKind::CryptoAddress, BTC), "{id}: legacy item");
        assert!(!takes(id, EntityKind::EthereumAddress, ETH) && !takes(id, EntityKind::TronAddress, TRON), "{id}: other chains");
    }
    // A tool description that says "crypto address" means any chain.
    let any = [EntityKind::CryptoAddress];
    for (k, v) in [(EntityKind::BitcoinAddress, BTC), (EntityKind::MoneroAddress, XMR), (EntityKind::TetherAddress, TRON)] {
        assert!(accepts_item(&any, k, v), "{k:?}");
    }
}

#[test]
fn stix_names_the_platform_of_an_account() {
    let mut c = Case::new("T", "S.A.");
    c.add_entity_manual(EntityKind::XAccount, "https://x.com/someone", None).unwrap();
    c.add_entity_manual(EntityKind::WechatAccount, "wxid_example", None).unwrap();
    let json: serde_json::Value = serde_json::from_str(&bananalyst_core::export::export_stix_21(&c, false).unwrap()).unwrap();
    let types: Vec<String> = json["objects"].as_array().unwrap().iter().filter(|o| o["type"] == "user-account").map(|o| o["account_type"].as_str().unwrap_or("").to_string()).collect();
    assert!(types.contains(&"twitter".to_string()) && types.contains(&"wechat".to_string()), "{types:?}");
}

#[test]
fn chains_are_told_apart_by_format_and_checksum() {
    assert_eq!(crypto_chain(BTC), Some(EntityKind::BitcoinAddress));
    assert_eq!(crypto_chain(ETH), Some(EntityKind::EthereumAddress));
    assert_eq!(crypto_chain(TRON), Some(EntityKind::TronAddress));
    assert_eq!(crypto_chain(XMR), Some(EntityKind::MoneroAddress));
    assert_eq!(crypto_chain(SOL), Some(EntityKind::SolanaAddress));
    // One character changed breaks the checksums (Solana has none).
    let bad_tron = TRON.replacen("7", "8", 1);
    let bad_xmr = XMR.replacen("Fq5", "Fq6", 1);
    assert_ne!(crypto_chain(&bad_tron), Some(EntityKind::TronAddress));
    assert_ne!(crypto_chain(&bad_xmr), Some(EntityKind::MoneroAddress));
    // Tether is a token, never inferred from a format.
    for v in [ETH, TRON, SOL2] {
        assert_ne!(crypto_chain(v), Some(EntityKind::TetherAddress));
    }
    // An address typed as "Other crypto address" becomes its chain's type.
    assert_eq!(EntityKind::CryptoAddress.refined(XMR), EntityKind::MoneroAddress);
    assert_eq!(EntityKind::CryptoAddress.refined("LTC1qsomething"), EntityKind::CryptoAddress);
}

#[test]
fn solana_from_pasted_text_is_offered_as_a_guess() {
    let opts = ExtractOptions::default();
    let Pasted::One(c) = detect::detect(SOL2, &opts) else { panic!() };
    assert_eq!(c.kind, EntityKind::SolanaAddress);
    assert!(!c.sure, "no checksum: the type chip lets the analyst correct it");
    let Pasted::One(c) = detect::detect(TRON, &opts) else { panic!() };
    assert!(c.sure);
}

#[test]
fn old_bitcoin_items_and_watch_lists_still_match() {
    let mut c = Case::new("T", "S.A.");
    c.add_watchlist("old", vec![WatchEntry { kind: EntityKind::CryptoAddress, value: BTC.into(), note: String::new() }]);
    let id = c.add_entity_manual(EntityKind::Other, "placeholder", None).unwrap();
    let e = c.entity_mut(id).unwrap();
    e.kind = EntityKind::CryptoAddress;
    e.value = BTC.into();
    c.rebuild_index();
    assert_eq!(c.add_entity_manual(EntityKind::BitcoinAddress, BTC, None).unwrap(), id, "no duplicate");
    let fresh = c.add_entity_manual(EntityKind::MoneroAddress, XMR, None).unwrap();
    assert_eq!(c.entity(fresh).unwrap().kind, EntityKind::MoneroAddress);
    let idx = c.watch_index();
    assert_eq!(idx.get(&(EntityKind::BitcoinAddress, BTC.to_string())).map(String::as_str), Some("old"));
}

fn many(text: &str) -> Vec<detect::Candidate> {
    match detect::detect(text, &ExtractOptions::default()) {
        Pasted::Many(c) => c,
        Pasted::One(c) => vec![c],
        Pasted::Nothing => vec![],
    }
}

fn has(cands: &[detect::Candidate], kind: EntityKind, value: &str) -> bool {
    cands.iter().any(|c| c.kind == kind && c.value == value)
}

#[test]
fn financial_identifiers_with_check_digits_are_recognised_alone() {
    let opts = ExtractOptions::default();
    let one = |s: &str| match detect::detect(s, &opts) {
        Pasted::One(c) => (c.kind, c.sure, c.properties.clone()),
        other => panic!("{s}: {other:?}"),
    };
    let (k, sure, props) = one("4111 1111 1111 1111");
    assert_eq!((k, sure), (EntityKind::PaymentCard, true));
    assert!(props.contains(&("card.brand".into(), "Visa".into())));
    assert_eq!(one("5493001KJTIIGC8Y1R12").0, EntityKind::Lei, "an LEI is now its own type");
    assert_eq!(one("US0378331005").0, EntityKind::Security);
    assert_eq!(one("IMO 9074729").0, EntityKind::Vessel);
    assert_eq!(one("HDFC0000001").0, EntityKind::BankCode);
    let (k, sure, _) = one("1HGCM82633A004352");
    assert_eq!((k, sure), (EntityKind::Vehicle, false), "a VIN has no universal check digit: a guess");
    let (k, _, props) = one("https://paypal.me/someone");
    assert_eq!(k, EntityKind::PaymentAccount);
    assert!(props.contains(&("service".into(), "PayPal".into())));
}

#[test]
fn labelled_identifiers_are_read_from_text() {
    let text = "Beneficiary bank SWIFT: DEUTDEFF, routing number 021000021, sort code 12-34-56, BSB 062-000. \
                Company no. 01234567, VAT GB123456789. Vessel MMSI 366123456, aircraft tail number N12345. Pay $someone.";
    let c = many(text);
    assert!(has(&c, EntityKind::SwiftBic, "DEUTDEFF"), "{c:#?}");
    assert!(has(&c, EntityKind::BankCode, "021000021"));
    assert!(has(&c, EntityKind::BankCode, "123456"), "sort code, digits only");
    assert!(has(&c, EntityKind::BankCode, "062000"));
    assert!(has(&c, EntityKind::CompanyNumber, "01234567"));
    assert!(has(&c, EntityKind::TaxId, "GB123456789"));
    assert!(has(&c, EntityKind::Vessel, "366123456"));
    assert!(has(&c, EntityKind::Aircraft, "N12345"));
    let cash = c.iter().find(|x| x.kind == EntityKind::PaymentAccount).expect("cashtag");
    assert!(!cash.sure, "a $cashtag could be a ticker: a guess");
    // Without their labels, these are not claimed.
    assert!(!many("DEUTDEFF 021000021").iter().any(|x| x.kind == EntityKind::SwiftBic || x.kind == EntityKind::BankCode));
    // A wrong check digit is not a routing number.
    assert!(!has(&many("routing number 021000022"), EntityKind::BankCode, "021000022"));
}

#[test]
fn card_numbers_are_masked_for_reports_and_nothing_else() {
    use bananalyst_core::extract::{mask_card, mask_cards_in};
    assert_eq!(mask_card("4111 1111 1111 1111"), "411111XXXXXX1111");
    assert_eq!(mask_card("378282246310005"), "378282XXXXX0005");
    // The mask must not be Markdown syntax: "******" vanished in the rendered report.
    assert!(!mask_card("4111111111111111").contains(['*', '_', '`']));
    let text = "Card 4111-1111-1111-1111, Amex 378282246310005; phone +44 20 7946 0958; IMEI 490154203237518; IBAN GB82WEST12345698765432; order 1234567890123456.";
    let out = mask_cards_in(text);
    assert!(out.contains("411111XXXXXX1111") && out.contains("378282XXXXX0005"));
    assert!(!out.contains("4111-1111-1111-1111") && !out.contains("378282246310005"));
    for untouched in ["+44 20 7946 0958", "490154203237518", "GB82WEST12345698765432", "1234567890123456"] {
        assert!(out.contains(untouched), "{untouched} must not be masked (not a card): {out}");
    }
}

/// One in ten German mobile numbers has the length and the check digit of a
/// Visa card. The "+" tells them apart.
#[test]
fn a_phone_number_with_a_plus_is_no_card() {
    use bananalyst_core::extract::{extract, mask_cards_in};
    for (text, phone) in [
        ("Call +4915123456787 tonight", "+4915123456787"),
        ("Call +49 151 2345 6787 tonight", "+4915123456787"),
        ("(+49-1512-3456787)", "+4915123456787"),
        ("tel:+4366412345671", "+4366412345671"),
        ("+4917012345675", "+4917012345675"),
    ] {
        let found: Vec<(EntityKind, String)> = extract(text).into_iter().map(|f| (f.found.entity_kind(), f.value)).collect();
        assert_eq!(found, [(EntityKind::PhoneNumber, phone.to_string())], "{text}");
        assert_eq!(mask_cards_in(text), text);
    }
    // Without the plus it could be a card, and it is masked to be safe. So is a
    // number too long for a phone, and one after a "+" that stands for a space.
    for (text, masked) in [
        ("Paid with 4915123456787.", "Paid with 491512XXX6787."),
        ("Paid with +4111 1111 1111 1111.", "Paid with +411111XXXXXX1111."),
        ("https://shop.example/?q=amex+378282246310005&x=1", "https://shop.example/?q=amex+378282XXXXX0005&x=1"),
        ("4111111111111111, 5555 5555 5555 4444", "411111XXXXXX1111, 555555XXXXXX4444"),
    ] {
        assert_eq!(mask_cards_in(text), masked);
    }
}

#[test]
fn the_case_keeps_the_full_card_number() {
    let mut c = Case::new("T", "S.A.");
    let id = c.add_entity_manual(EntityKind::PaymentCard, "4111 1111 1111 1111", None).unwrap();
    assert_eq!(c.entity(id).unwrap().value, "4111111111111111");
}
