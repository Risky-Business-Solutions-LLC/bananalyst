//! Amounts on links have to be right: they end up in the Money Flow view and
//! in reports. Every test runs lookups on saved answers and looks at the links
//! that the case then has. All addresses and payments are made up.

mod common;

use bananalyst_core::case::{Case, ItemRef};
use bananalyst_core::lookup::{Draft, LookupOutput, Registry};
use bananalyst_core::model::*;
use common::look_up;
use serde_json::{json, Value};

const ANNA: &str = "0x1111111111111111111111111111111111111111";
const BORIS: &str = "0x2222222222222222222222222222222222222222";
const CLARA: &str = "0x3333333333333333333333333333333333333333";
const DARIA: &str = "0x4444444444444444444444444444444444444444";
const USDC: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const USDT: &str = "0xdAC17F958D2ee523a2206206994597C13D831ec7";
const FAKE: &str = "0xfa4e00000000000000000000000000000000fa4e";
const DAY: &str = "2026-03-01T12:00:00.000000Z";

/// Transaction number `n`.
fn tx(n: u8) -> String {
    format!("0x{}", format!("{n:02x}").repeat(32))
}

/// A transaction as a Blockscout list shows it.
fn sent(n: u8, from: &str, to: &str, wei: &str) -> Value {
    let contract = [USDC, USDT, FAKE].contains(&to);
    json!({"hash": tx(n), "timestamp": DAY, "status": "ok", "value": wei, "token_transfers": null,
           "from": {"hash": from}, "to": {"hash": to, "is_contract": contract}})
}

/// One row of a Blockscout list of token transfers, with a token of 6 decimals.
fn token(n: u8, from: &str, to: &str, millionths: u64, (contract, symbol): (&str, &str)) -> Value {
    json!({"transaction_hash": tx(n), "timestamp": DAY, "method": "transfer", "type": "token_transfer",
           "from": {"hash": from}, "to": {"hash": to},
           "token": {"address_hash": contract, "symbol": symbol, "decimals": "6", "type": "ERC-20"},
           "total": {"value": millionths.to_string(), "decimals": "6"}})
}

fn blockscout(path: &str) -> String {
    format!("https://eth.blockscout.com/api/v2/{path}")
}

fn list(rows: &[Value]) -> Value {
    json!({"items": rows, "next_page_params": null})
}

/// What the explorer knows about an address: its transactions and token transfers.
fn address(who: &str, txs: &[Value], tokens: &[Value]) -> Vec<(String, Value)> {
    vec![
        (blockscout(&format!("addresses/{who}")), json!({"hash": who, "coin_balance": "0"})),
        (blockscout(&format!("addresses/{who}/transactions")), list(txs)),
        (blockscout(&format!("addresses/{who}/token-transfers?type=ERC-20")), list(tokens)),
    ]
}

/// The links of a case as "from > to: kind, amount", in order.
fn links(case: &Case) -> Vec<String> {
    let name = |id: Id| {
        let e = case.entity(id).unwrap();
        let known = [(ANNA, "Anna"), (BORIS, "Boris"), (CLARA, "Clara"), (DARIA, "Daria"), (USDC, "USDC contract"), (USDT, "USDT contract"), (FAKE, "fake contract")];
        match known.iter().find(|(a, _)| a.eq_ignore_ascii_case(&e.value)) {
            Some((_, name)) => name.to_string(),
            None if e.kind == EntityKind::Transaction => format!("tx{}", u8::from_str_radix(&e.value[2..4], 16).unwrap_or(0)),
            None => e.value.clone(),
        }
    };
    let mut all: Vec<String> = case
        .relationships
        .iter()
        .map(|r| {
            let amount = r.amount.as_ref().map(|a| format!(" {} {}", a.value, a.asset)).unwrap_or_default();
            format!("{} > {}: {}{amount}", name(r.from), name(r.to), r.kind)
        })
        .collect();
    all.sort();
    all
}

fn transaction(case: &Case, n: u8) -> Vec<(&str, &str)> {
    case.find_entity(EntityKind::Transaction, &tx(n)).unwrap().properties.iter().map(|p| (p.key.as_str(), p.value.as_str())).collect()
}

#[test]
fn transfers_of_one_transaction_add_up() {
    let row = |amount: u64| json!({
        "trans_id": "5sig1111111111111111111111111111111111111111111111111111", "block_time": 1_700_000_000, "activity_type": "ACTIVITY_SPL_TRANSFER",
        "from_address": "So1Anna1111111111111111111111111111111111111", "to_address": "So1Boris111111111111111111111111111111111111",
        "token_address": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "token_decimals": 6, "amount": amount,
    });
    let results = bananalyst_core::lookup::tron_sol::sol_transfer_drafts(&json!({"data": [row(1_000_000_000), row(500_000_000), row(25_000_000)]}));
    let mut case = Case::new("Money", "S.A.");
    let id = case.add_entity_manual(EntityKind::SolanaAddress, "So1Anna1111111111111111111111111111111111111", None).unwrap();
    let solscan = Registry::builtin().get("solana-address").unwrap();
    let input = RunInput::new(Some(id), EntityKind::SolanaAddress, "So1Anna1111111111111111111111111111111111111");
    common::take_in(&mut case, &*solscan, input, LookupOutput { results, ..Default::default() });
    let amounts: Vec<_> = case.relationships.iter().map(|r| r.amount.as_ref().unwrap().value.as_str()).collect();
    assert_eq!(amounts, ["1525", "1525"], "what was sent and what was received");
}

#[test]
fn the_lists_of_all_sides_of_a_payment_give_its_amounts_once() {
    // Anna pays Boris twice and Clara once in one transaction. Each side's
    // list shows only that side's transfers.
    let usdc = (USDC, "USDC");
    let rows = [token(1, ANNA, BORIS, 100_000_000, usdc), token(1, ANNA, BORIS, 50_000_000, usdc), token(1, ANNA, CLARA, 200_000_000, usdc)];
    let answers = [(ANNA, address(ANNA, &[], &rows)), (BORIS, address(BORIS, &[], &rows[..2])), (CLARA, address(CLARA, &[], &rows[2..]))];
    let expected = ["Anna > tx1: sent_funds 350 USDC", "tx1 > Boris: sent_funds 150 USDC", "tx1 > Clara: sent_funds 200 USDC"];
    for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2]] {
        let mut case = Case::new("Money", "S.A.");
        for i in order.into_iter().chain(order) {
            let (who, answers) = &answers[i];
            look_up(&mut case, "eth-address", EntityKind::EthereumAddress, who, answers).unwrap();
        }
        assert_eq!(links(&case), expected, "looked up in the order {order:?}, twice");
    }
}

#[test]
fn a_payment_in_ether_and_tokens_keeps_both() {
    let mut whole = sent(1, ANNA, BORIS, "1500000000000000000");
    whole["token_transfers"] = json!([token(1, ANNA, BORIS, 20_000_000, (USDC, "USDC")), token(1, BORIS, ANNA, 3_000_000, (USDT, "USDT"))]);
    let mut case = Case::new("Money", "S.A.");
    look_up(&mut case, "eth-tx", EntityKind::Transaction, &tx(1), &[(blockscout(&format!("transactions/{}", tx(1))), whole)]).unwrap();
    assert_eq!(links(&case), [
        "Anna > tx1: sent_funds 1.5 ETH", "Anna > tx1: sent_funds 20 USDC", "Boris > tx1: sent_funds 3 USDT",
        "tx1 > Anna: sent_funds 3 USDT", "tx1 > Boris: sent_funds 1.5 ETH", "tx1 > Boris: sent_funds 20 USDC",
    ]);
    let listed: Vec<&str> = transaction(&case, 1).into_iter().filter(|(k, _)| *k == "transfer").map(|(_, v)| v).collect();
    assert_eq!(listed[0], format!("1.5 ETH from {ANNA} to {BORIS}"));
    assert_eq!(listed.len(), 3);
}

#[test]
fn a_failed_payment_moves_no_money() {
    let mut failed = sent(1, ANNA, BORIS, "5000000000000000000");
    failed["status"] = json!("error");
    failed["result"] = json!("Reverted");
    let mut case = Case::new("Money", "S.A.");
    look_up(&mut case, "eth-address", EntityKind::EthereumAddress, ANNA, &address(ANNA, &[failed], &[])).unwrap();
    assert_eq!(links(&case), ["Anna > tx1: attempted_payment", "tx1 > Boris: attempted_payment"]);
    let told = transaction(&case, 1);
    assert!(told.contains(&("attempted_value", "5 ETH")) && told.contains(&("result", "Reverted")), "{told:?}");
    assert!(told.iter().all(|(k, _)| *k != "value"), "{told:?}");

    // The same on Tron.
    let (from, to) = ("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8");
    let row = |hash: &str, result: &str| json!({"transaction_id": hash.repeat(64), "from_address": from, "to_address": to, "quant": "7000000", "finalResult": result,
        "contract_address": from, "block_ts": 1_700_000_000_000i64, "tokenInfo": {"tokenAbbr": "USDT", "tokenDecimal": 6}});
    let tronscan = |path: String| format!("https://apilist.tronscanapi.com/api/{path}");
    let answers = [
        (tronscan(format!("account?address={from}")), json!({"balance": 0})),
        (tronscan(format!("token_trc20/transfers?limit=50&start=0&relatedAddress={from}")), json!({"total": 2, "token_transfers": [row("a", "SUCCESS"), row("b", "REVERT")]})),
        (tronscan(format!("transaction?sort=-timestamp&limit=50&start=0&address={from}")), json!({"data": [
            {"hash": "c".repeat(64), "contractType": 1, "ownerAddress": from, "toAddress": to, "amount": "9000000", "contractRet": "OUT_OF_ENERGY", "timestamp": 1_700_000_000_000i64}]})),
    ];
    let mut case = Case::new("Money", "S.A.");
    look_up(&mut case, "tron-address", EntityKind::TronAddress, from, &answers).unwrap();
    let paid: Vec<_> = case.relationships.iter().filter_map(|r| r.amount.as_ref()).map(|a| (a.value.as_str(), a.asset.as_str())).collect();
    assert_eq!(paid, [("7", "USDT"), ("7", "USDT")], "both sides of the one payment that worked");
    assert_eq!(case.relationships.iter().filter(|r| r.kind == rel::ATTEMPTED_PAYMENT).count(), 4);
}

#[test]
fn a_token_payment_shows_the_token_and_who_got_it() {
    // The transaction itself goes to the token's contract and carries nothing.
    let answers = address(ANNA, &[sent(1, ANNA, USDT, "0")], &[token(1, ANNA, BORIS, 2_500_000, (USDT, "USDT"))]);
    let mut case = Case::new("Money", "S.A.");
    look_up(&mut case, "eth-address", EntityKind::EthereumAddress, ANNA, &answers).unwrap();
    assert_eq!(links(&case), [
        "Anna > tx1: contract_call", "Anna > tx1: sent_funds 2.5 USDT", "tx1 > Boris: sent_funds 2.5 USDT", "tx1 > USDT contract: contract_call",
    ]);
    assert!(case.relationships.iter().all(|r| r.occurred_at.is_some()), "every link has its time");
    assert!(transaction(&case, 1).contains(&("value", "2.5 USDT")));

    // When the token transfers cannot be read, the rest is still there.
    let mut case = Case::new("Money", "S.A.");
    let notes = look_up(&mut case, "eth-address", EntityKind::EthereumAddress, ANNA, &answers[..2]).unwrap();
    assert_eq!(links(&case), ["Anna > tx1: contract_call", "tx1 > USDT contract: contract_call"]);
    assert!(notes.starts_with("Token transfers (USDT, USDC and others) are missing"), "{notes}");
}

#[test]
fn a_token_that_only_calls_itself_usdt_shows_its_contract() {
    let rows = [token(1, BORIS, ANNA, 9_000_000_000, (FAKE, "USDT")), token(2, BORIS, ANNA, 1_000_000, (USDT, "USDT"))];
    let mut case = Case::new("Money", "S.A.");
    look_up(&mut case, "eth-address", EntityKind::EthereumAddress, ANNA, &address(ANNA, &[], &rows)).unwrap();
    assert_eq!(links(&case), [
        "Boris > tx1: sent_funds 9000 USDT (0xfa4e00\u{2026}fa4e)", "Boris > tx2: sent_funds 1 USDT",
        "tx1 > Anna: sent_funds 9000 USDT (0xfa4e00\u{2026}fa4e)", "tx2 > Anna: sent_funds 1 USDT",
    ]);
}

#[test]
fn a_transfer_of_nothing_is_not_a_payment() {
    let rows = [(USDT, "USDT"), (USDC, "USDC")].map(|t| token(1, ANNA, CLARA, 0, t));
    let mut case = Case::new("Money", "S.A.");
    look_up(&mut case, "eth-address", EntityKind::EthereumAddress, ANNA, &address(ANNA, &[sent(2, DARIA, ANNA, "0")], &rows)).unwrap();
    assert_eq!(links(&case), [
        "Anna > tx1: zero_value_transfer", "Daria > tx2: zero_value_transfer", "tx1 > Clara: zero_value_transfer", "tx2 > Anna: zero_value_transfer",
    ]);
    let anna = case.find_entity(EntityKind::EthereumAddress, ANNA).unwrap().id;
    let link = case.relationships.iter().find(|r| r.from == anna).unwrap();
    let parts: Vec<&str> = link.properties.iter().map(|p| p.value.as_str()).collect();
    assert_eq!(parts, [format!("0 USDT to {CLARA}"), format!("0 USDC to {CLARA}")], "the link names both tokens");
}

#[test]
fn new_and_destroyed_tokens_have_one_side() {
    let nobody = "0x0000000000000000000000000000000000000000";
    let rows = [token(1, nobody, ANNA, 5_000_000, (USDC, "USDC")), token(2, ANNA, nobody, 1_000_000, (USDC, "USDC"))];
    let mut case = Case::new("Money", "S.A.");
    look_up(&mut case, "eth-address", EntityKind::EthereumAddress, ANNA, &address(ANNA, &[], &rows)).unwrap();
    assert_eq!(links(&case), ["Anna > tx2: sent_funds 1 USDC", "tx1 > Anna: sent_funds 5 USDC"]);
}

#[test]
fn a_transaction_with_many_transfers_is_read_to_the_end() {
    let rows: Vec<Value> = (0..12).map(|_| token(1, ANNA, BORIS, 10_000_000, (USDC, "USDC"))).collect();
    let mut whole = sent(1, ANNA, USDC, "0");
    whole["token_transfers"] = json!(rows[..10]);
    whole["token_transfers_overflow"] = json!(true);
    let page = |rest: &str| blockscout(&format!("transactions/{}/token-transfers?type=ERC-20{rest}", tx(1)));
    let answers = [
        (blockscout(&format!("transactions/{}", tx(1))), whole),
        (page(""), json!({"items": rows[..8], "next_page_params": {"index": 8}})),
        (page("&index=8"), list(&rows[8..])),
    ];
    let mut case = Case::new("Money", "S.A.");
    look_up(&mut case, "eth-tx", EntityKind::Transaction, &tx(1), &answers).unwrap();
    assert!(links(&case).contains(&"tx1 > Boris: sent_funds 120 USDC".to_string()), "{:?}", links(&case));
}

#[test]
fn a_transaction_that_a_list_cuts_off_is_left_out() {
    // A case reads 50 rows unless told otherwise. The second transaction has
    // two transfers, and only the first of them is among those.
    let payments = |n: u8, count: usize| vec![token(n, ANNA, BORIS, 1_000_000, (USDC, "USDC")); count];
    let rows = [payments(1, 49), payments(2, 2)].concat();
    let mut case = Case::new("Money", "S.A.");
    let notes = look_up(&mut case, "eth-address", EntityKind::EthereumAddress, ANNA, &address(ANNA, &[], &rows)).unwrap();
    assert_eq!(links(&case), ["Anna > tx1: sent_funds 49 USDC", "tx1 > Boris: sent_funds 49 USDC"]);
    assert_eq!(notes, "");

    // When it is the only one, its amounts come with a warning.
    let mut case = Case::new("Money", "S.A.");
    let notes = look_up(&mut case, "eth-address", EntityKind::EthereumAddress, ANNA, &address(ANNA, &[], &payments(1, 51))).unwrap();
    assert!(notes.contains("more transfers than the 50 that were read, so its amounts are too low"), "{notes}");
}

#[test]
fn a_trace_follows_ether_and_tokens_but_no_failed_payments() {
    let mut failed = sent(3, ANNA, DARIA, "9000000000000000000");
    failed["status"] = json!("error");
    let usdc = (USDC, "USDC");
    let answers: Vec<_> = [
        address(ANNA, &[sent(1, ANNA, USDC, "0"), sent(2, ANNA, CLARA, "2000000000000000000"), failed], &[token(1, ANNA, BORIS, 700_000_000, usdc), token(4, DARIA, ANNA, 1_000_000, usdc)]),
        address(BORIS, &[], &[token(1, ANNA, BORIS, 700_000_000, usdc), token(5, BORIS, DARIA, 650_000_000, usdc)]),
        address(CLARA, &[sent(2, ANNA, CLARA, "2000000000000000000")], &[]),
    ]
    .concat();
    let mut case = Case::new("Money", "S.A.");
    look_up(&mut case, "eth-trace-forward", EntityKind::EthereumAddress, ANNA, &answers).unwrap();
    assert_eq!(links(&case), [
        "Anna > tx1: sent_funds 700 USDC", "Anna > tx2: sent_funds 2 ETH", "Boris > tx5: sent_funds 650 USDC",
        "tx1 > Boris: sent_funds 700 USDC", "tx2 > Clara: sent_funds 2 ETH", "tx5 > Daria: sent_funds 650 USDC",
    ]);

    // Backward from Daria, over Boris, to Anna.
    let answers = [address(DARIA, &[], &[token(5, BORIS, DARIA, 650_000_000, usdc)]), answers[3..6].to_vec()].concat();
    let mut case = Case::new("Money", "S.A.");
    look_up(&mut case, "eth-trace-backward", EntityKind::EthereumAddress, DARIA, &answers).unwrap();
    assert_eq!(links(&case), ["Anna > tx1: sent_funds 700 USDC", "Boris > tx5: sent_funds 650 USDC", "tx1 > Boris: sent_funds 700 USDC", "tx5 > Daria: sent_funds 650 USDC"]);
}

/// Take in a donation as a register gives it, without any transaction.
fn donation(case: &mut Case, donor: &str, amount: Option<&str>, day: Option<&str>) {
    let person = EntityRef::Key { kind: EntityKind::Person, value: donor.into() };
    let mut d = Draft::entity(EntityKind::Organisation, "Harbor Party").link("donated_to", Direction::Incoming, person);
    let ProposedItem::Entity { links, .. } = &mut d.item else { unreachable!() };
    let given = [("amount.value", amount.map(str::to_string)), ("amount.asset", amount.map(|_| "USD".to_string())), ("occurred_at", day.map(|d| format!("{d}T00:00:00Z")))];
    links[0].properties = given.into_iter().filter_map(|(k, v)| Some((k.to_string(), v?))).collect();
    let id = case.add_entity_manual(EntityKind::Person, donor, None).unwrap();
    let register = Registry::builtin().get("openfec").unwrap();
    common::take_in(case, &*register, RunInput::new(Some(id), EntityKind::Person, donor), LookupOutput { results: vec![d], ..Default::default() });
}

fn donations(case: &Case) -> Vec<String> {
    let mut all: Vec<String> = case
        .relationships
        .iter()
        .map(|r| format!("{} on {}", r.amount.as_ref().map_or("?", |a| a.value.as_str()), r.occurred_at.map_or("?".into(), |t| t.format("%Y-%m-%d").to_string())))
        .collect();
    all.sort();
    all
}

#[test]
fn donations_of_other_amounts_or_days_stay_apart() {
    let mut case = Case::new("Money", "S.A.");
    for (amount, day) in [("1000", "2026-01-05"), ("250000", "2026-01-05"), ("1000", "2026-02-05"), ("1000", "2026-01-05")] {
        donation(&mut case, "Anna Donor", Some(amount), Some(day));
    }
    assert_eq!(donations(&case), ["1000 on 2026-01-05", "1000 on 2026-02-05", "250000 on 2026-01-05"]);
}

#[test]
fn a_link_without_an_amount_gets_it_from_the_next_source() {
    let mut case = Case::new("Money", "S.A.");
    donation(&mut case, "Anna Donor", None, None);
    donation(&mut case, "Anna Donor", Some("1000"), Some("2026-01-05"));
    donation(&mut case, "Anna Donor", None, None);
    assert_eq!(donations(&case), ["1000 on 2026-01-05"]);
}

#[test]
fn merging_two_cases_counts_every_payment_once() {
    let usdc = (USDC, "USDC");
    let rows = [token(1, ANNA, BORIS, 100_000_000, usdc), token(1, ANNA, CLARA, 200_000_000, usdc)];
    // One analyst looked at Boris, the other at Clara; both know the first donation.
    let mut mine = Case::new("Mine", "S.A.");
    look_up(&mut mine, "eth-address", EntityKind::EthereumAddress, BORIS, &address(BORIS, &[], &rows[..1])).unwrap();
    let mut theirs = Case::new("Theirs", "T.E.");
    look_up(&mut theirs, "eth-address", EntityKind::EthereumAddress, CLARA, &address(CLARA, &[], &rows[1..])).unwrap();
    mine.merge_case(&theirs, "theirs.bcase").unwrap();
    assert_eq!(links(&mine), ["Anna > tx1: sent_funds 300 USDC", "tx1 > Boris: sent_funds 100 USDC", "tx1 > Clara: sent_funds 200 USDC"]);

    let mut mine = Case::new("Mine", "S.A.");
    donation(&mut mine, "Anna Donor", Some("1000"), Some("2026-01-05"));
    let mut theirs = Case::new("Theirs", "T.E.");
    donation(&mut theirs, "Anna Donor", Some("1000"), Some("2026-01-05"));
    donation(&mut theirs, "Anna Donor", Some("250000"), Some("2026-02-05"));
    mine.merge_case(&theirs, "theirs.bcase").unwrap();
    assert_eq!(donations(&mine), ["1000 on 2026-01-05", "250000 on 2026-02-05"]);
}

#[test]
fn merging_two_items_keeps_every_payment() {
    let mut case = Case::new("Money", "S.A.");
    donation(&mut case, "Anna Donor", Some("1000"), Some("2026-01-05"));
    donation(&mut case, "A. Donor", Some("250000"), Some("2026-03-09"));
    donation(&mut case, "A. Donor", Some("1000"), Some("2026-01-05"));
    donation(&mut case, "Somebody Else", Some("50"), Some("2026-01-05"));
    // The analyst has worked on the second record of the first donation.
    let twice = case.relationships[2].id;
    case.set_notes(ItemRef::Relationship(twice), "Seen on the bank statement").unwrap();
    case.set_review(ItemRef::Relationship(twice), ReviewStatus::Confirmed).unwrap();
    case.set_grading(ItemRef::Relationship(twice), Grading::new(Reliability::A, Credibility::Confirmed)).unwrap();

    let person = |name: &str| case.find_entity(EntityKind::Person, name).unwrap().id;
    let (keep, other) = (person("Anna Donor"), person("A. Donor"));
    case.merge_entities(keep, &[other]).unwrap();
    assert_eq!(donations(&case), ["1000 on 2026-01-05", "250000 on 2026-03-09", "50 on 2026-01-05"]);
    let first = &case.relationships[0];
    assert_eq!(first.notes, "Seen on the bank statement");
    assert!(first.review.status.is_confirmed());
    assert_eq!((first.grading.reliability, first.graded_by.as_deref()), (Reliability::A, Some("S.A.")));
    assert_eq!(first.provenance.len(), 2, "both records are kept as sources");
}

#[test]
fn a_rejected_link_does_not_hide_a_good_one_when_items_are_merged() {
    let mut case = Case::new("Money", "S.A.");
    donation(&mut case, "Anna Donor", Some("1000"), Some("2026-01-05"));
    donation(&mut case, "A. Donor", Some("1000"), Some("2026-01-05"));
    case.set_review(ItemRef::Relationship(case.relationships[0].id), ReviewStatus::Rejected).unwrap();
    let person = |name: &str| case.find_entity(EntityKind::Person, name).unwrap().id;
    let (keep, other) = (person("Anna Donor"), person("A. Donor"));
    case.merge_entities(keep, &[other]).unwrap();
    let statuses: Vec<_> = case.relationships.iter().map(|r| r.review.status).collect();
    assert_eq!(statuses, [ReviewStatus::Rejected, ReviewStatus::Unreviewed]);
}

const COLD: &str = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
const WARM: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";

/// A Bitcoin transaction that spends from both addresses.
fn spend(cold: u64, warm: u64, confirmed: bool) -> (String, Value) {
    let txid = "ab".repeat(32);
    let from = |address: &str, value: u64| json!({"prevout": {"scriptpubkey_address": address, "value": value}});
    let status = if confirmed { json!({"confirmed": true, "block_time": 1_700_000_000, "block_height": 800_000}) } else { json!({"confirmed": false}) };
    (format!("https://mempool.space/api/tx/{txid}"), json!({"txid": txid, "vin": [from(COLD, cold), from(WARM, warm)], "vout": [], "status": status}))
}

fn paid_in_bitcoin(case: &Case) -> Vec<&str> {
    case.relationships.iter().filter(|r| r.kind == rel::SENT_FUNDS).map(|r| r.amount.as_ref().unwrap().value.as_str()).collect()
}

#[test]
fn a_payment_that_gets_confirmed_stays_one_payment() {
    let mut case = Case::new("Money", "S.A.");
    for confirmed in [false, true, true] {
        look_up(&mut case, "btc-tx", EntityKind::Transaction, &"ab".repeat(32), &[spend(50_000_000, 30_000_000, confirmed)]).unwrap();
    }
    assert_eq!(paid_in_bitcoin(&case), ["0.5", "0.3"]);
    assert!(case.relationships.iter().filter(|r| r.kind == rel::SENT_FUNDS).all(|r| r.occurred_at.is_some()));
}

#[test]
fn two_addresses_that_become_one_item_keep_what_each_paid() {
    for (cold, warm, expected) in [(50_000_000, 30_000_000, ["0.5", "0.3"]), (50_000_000, 50_000_000, ["0.5", "0.5"])] {
        let mut case = Case::new("Money", "S.A.");
        let payment = spend(cold, warm, true);
        look_up(&mut case, "btc-tx", EntityKind::Transaction, &"ab".repeat(32), std::slice::from_ref(&payment)).unwrap();
        let address = |a: &str| case.find_entity(EntityKind::BitcoinAddress, a).unwrap().id;
        let (keep, other) = (address(COLD), address(WARM));
        case.merge_entities(keep, &[other]).unwrap();
        assert_eq!(paid_in_bitcoin(&case), expected);

        // Also when the case is then merged into another one, twice.
        let mut mine = Case::new("Mine", "T.E.");
        mine.merge_case(&case, "money.bcase").unwrap();
        assert_eq!(paid_in_bitcoin(&mine), expected);
        case.name = "Money, later".into();
        mine.merge_case(&case, "money2.bcase").unwrap();
        assert_eq!(paid_in_bitcoin(&mine), expected);
    }
}

#[test]
fn looking_again_at_a_transaction_of_merged_addresses_changes_no_amount() {
    let mut whole = sent(1, DARIA, USDC, "0");
    whole["token_transfers"] = json!([token(1, BORIS, ANNA, 50_000_000, (USDC, "USDC")), token(1, CLARA, ANNA, 100_000_000, (USDC, "USDC"))]);
    let answer = [(blockscout(&format!("transactions/{}", tx(1))), whole)];
    let mut case = Case::new("Money", "S.A.");
    look_up(&mut case, "eth-tx", EntityKind::Transaction, &tx(1), &answer).unwrap();
    let address = |a: &str| case.find_entity(EntityKind::EthereumAddress, a).unwrap().id;
    let (keep, other) = (address(CLARA), address(BORIS));
    case.merge_entities(keep, &[other]).unwrap();
    look_up(&mut case, "eth-tx", EntityKind::Transaction, &tx(1), &answer).unwrap();
    let from_clara: Vec<String> = links(&case).into_iter().filter(|l| l.starts_with("Clara")).collect();
    assert_eq!(from_clara, ["Clara > tx1: sent_funds 100 USDC", "Clara > tx1: sent_funds 50 USDC"]);
}
