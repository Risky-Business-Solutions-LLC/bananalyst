//! TronScan and Solscan lookups: parsers on saved real TronScan responses
//! (tests/fixtures/lookups) and on Solscan's documented response format.

use bananalyst_core::lookup::tron_sol::*;
use bananalyst_core::lookup::Registry;
use bananalyst_core::model::*;
use serde_json::json;

fn fixture(name: &str) -> serde_json::Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lookups").join(name);
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn entities(ds: &[bananalyst_core::lookup::Draft]) -> Vec<(EntityKind, String, Option<String>)> {
    ds.iter()
        .filter_map(|d| match &d.item {
            ProposedItem::Entity { kind, value, label, .. } => Some((*kind, value.clone(), label.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn amounts_are_scaled_by_token_decimals() {
    assert_eq!(scaled("2000000", 6), "2");
    assert_eq!(scaled("5461630546", 6), "5461.630546");
    assert_eq!(scaled("1500", 6), "0.0015");
    assert_eq!(scaled("0", 9), "0");
    assert_eq!(scaled("1000000000", 9), "1");
}

#[test]
fn tronscan_account_gives_balance_tag_and_token_balances() {
    let p = tron_account_props(&fixture("tronscan_account.json"));
    let get = |k: &str| p.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone()).unwrap_or_default();
    assert!(get("tron.balance").ends_with(" TRX"));
    assert!(get("tron.tag").starts_with("Binance-Hot 4"), "exchange attribution kept: {p:?}");
    assert!(get("tron.trc20_balances").contains("USDT"));
    assert!(!get("tron.created").is_empty());
}

#[test]
fn trc20_transfers_link_both_sides_with_amounts_and_tags() {
    let ds = tron_trc20_drafts(&fixture("tronscan_trc20_transfers.json"));
    let ents = entities(&ds);
    assert_eq!(ents.iter().filter(|e| e.0 == EntityKind::Transaction).count(), 3);
    assert_eq!(ents.iter().filter(|e| e.0 == EntityKind::TronAddress).count(), 6, "sender and receiver of each");
    // USDT, 6 decimals: quant 2000000 is 2 USDT.
    let first_tx = ds.iter().find_map(|d| match &d.item {
        ProposedItem::Entity { kind: EntityKind::Transaction, properties, .. } => properties.iter().find(|(k, _)| k == "value").map(|(_, v)| v.clone()),
        _ => None,
    });
    assert_eq!(first_tx.as_deref(), Some("2 USDT"));
    // The tagged exchange address is labelled with its tag.
    assert!(ents.iter().any(|e| e.0 == EntityKind::TronAddress && e.2.as_deref().map(|l| l.starts_with("Binance-Hot 4")).unwrap_or(false)));
}

#[test]
fn only_trx_transfers_count_as_trx_flows() {
    let v = json!({"data": [
        {"hash": "aa", "contractType": 1, "amount": "1500000", "ownerAddress": "TA", "toAddress": "TB", "timestamp": 1700000000000u64, "contractRet": "SUCCESS"},
        {"hash": "bb", "contractType": 58, "amount": "0", "ownerAddress": "TA", "toAddress": "TB", "timestamp": 1700000000000u64}
    ]});
    let ds = tron_trx_drafts(&v);
    let ents = entities(&ds);
    assert_eq!(ents.iter().filter(|e| e.0 == EntityKind::Transaction).count(), 1, "resource delegation (type 58) moves no TRX");
}

#[test]
fn solscan_transfers_in_the_documented_format() {
    // Shape from Solscan Pro API v2.0 documentation (no key here to fetch a live one).
    let v = json!({"success": true, "data": [
        {"block_id": 1, "trans_id": "5abcSig", "block_time": 1700000000, "activity_type": "ACTIVITY_SPL_TRANSFER",
         "from_address": "FromAddr1111111111111111111111111111111111", "to_address": "ToAddr22222222222222222222222222222222222222",
         "token_address": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", "token_decimals": 6, "amount": 2500000, "flow": "out"}
    ]});
    let ds = sol_transfer_drafts(&v);
    let ents = entities(&ds);
    assert_eq!(ents.iter().filter(|e| e.0 == EntityKind::SolanaAddress).count(), 2);
    let tx = ds.iter().find_map(|d| match &d.item {
        ProposedItem::Entity { kind: EntityKind::Transaction, properties, .. } => properties.iter().find(|(k, _)| k == "value").map(|(_, v)| v.clone()),
        _ => None,
    });
    assert_eq!(tx.as_deref(), Some("2.5 USDT"));
    let acct = sol_account_props(&json!({"success": true, "data": {"lamports": 1500000000u64, "type": "system_account", "executable": false}}));
    assert!(acct.contains(&("sol.balance".into(), "1.5 SOL".into())));
}

#[test]
fn the_lookups_take_their_chain_and_tether_on_it() {
    let reg = Registry::builtin();
    let accepts = |id: &str| reg.get(id).unwrap().spec().accepts.clone();
    let tron = accepts("tron-address");
    assert!(accepts_item(&tron, EntityKind::TronAddress, "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"));
    assert!(accepts_item(&tron, EntityKind::TetherAddress, "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"), "USDT held on Tron");
    assert!(!accepts_item(&tron, EntityKind::BitcoinAddress, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"));
    assert!(accepts_item(&accepts("solana-address"), EntityKind::SolanaAddress, "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"));
}
