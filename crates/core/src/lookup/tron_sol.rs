//! Tron (TronScan) and Solana (Solscan) address lookups.
//!
//! * **TronScan**: the account (TRX balance, transaction count, creation date,
//!   TronScan's public address tag such as "Binance-Hot 4", TRC-20 token
//!   balances), its TRC-20 token transfers (USDT and others) and native TRX
//!   transfers. Works without a key; a TronScan API key, if set, is sent in
//!   the `TRON-PRO-API-KEY` header for higher limits.
//! * **Solscan**: the account's SOL balance and its transfers (SOL and SPL
//!   tokens). Solscan's API needs a key (sent in the `token` header).
//!
//! Each transaction becomes an item linked to the addresses on both sides
//! with the amounts it moved, so it appears in Money Flow like Bitcoin and
//! Ethereum flows. The lists have one row for each transfer; the transfers of
//! one transaction are added up (see [`super::transfers`]).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

use super::chain::{rfc3339_from_unix, short};
use super::transfers::{by_transaction, leave_out_cut_transaction, token_amount, token_name, Moved, Transfer};
use super::{input_ref, parse_json, result_limit, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::*;
use crate::net::Net;

const TRONSCAN: &str = "https://apilist.tronscanapi.com/api";
const SOLSCAN: &str = "https://pro-api.solscan.io/v2.0";

/// TRC-20 contracts that go by their plain name.
const TRON_TOKENS: [(&str, &str); 3] = [
    ("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "USDT"),
    ("TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8", "USDC"),
    ("TNUC9Qb1rRpS5CbWLmNMxXBjyFoydXjWFR", "WTRX"),
];

/// An integer amount in a token's smallest unit, as a decimal string.
pub fn scaled(raw: &str, decimals: u32) -> String {
    let raw = raw.trim().trim_start_matches('0');
    if raw.is_empty() {
        return "0".into();
    }
    if !raw.chars().all(|c| c.is_ascii_digit()) {
        return raw.to_string();
    }
    let d = decimals as usize;
    let (int, frac) = if raw.len() > d { (raw[..raw.len() - d].to_string(), raw[raw.len() - d..].to_string()) } else { ("0".to_string(), format!("{raw:0>d$}")) };
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() { int } else { format!("{int}.{frac}") }
}

fn ms_to_rfc3339(ms: i64) -> Option<String> {
    rfc3339_from_unix(ms / 1000)
}

pub(crate) fn json_str(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string())).or_else(|| v.as_i64().map(|n| n.to_string()))
}

fn tag(v: &Value, key: &str) -> Option<String> {
    let t = v[key][key].as_str().or_else(|| v[key].as_str())?;
    (!t.trim().is_empty()).then(|| t.trim().to_string())
}

/// Properties of a TronScan account (`/api/account`).
pub fn tron_account_props(a: &Value) -> Vec<(String, String)> {
    let mut p = vec![("chain".to_string(), "tron".to_string())];
    if let Some(b) = a["balance"].as_u64() {
        p.push(("tron.balance".into(), format!("{} TRX", scaled(&b.to_string(), 6))));
    }
    if let Some(n) = a["totalTransactionCount"].as_u64() {
        p.push(("tron.tx_count".into(), n.to_string()));
    }
    if let Some(t) = a["date_created"].as_i64().and_then(ms_to_rfc3339) {
        p.push(("tron.created".into(), t));
    }
    if let Some(t) = a["addressTag"].as_str().filter(|t| !t.trim().is_empty()) {
        p.push(("tron.tag".into(), format!("{t} (TronScan public tag)")));
    }
    let tokens: Vec<String> = a["trc20token_balances"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|b| {
            let (amount, token) = tron_token(b, &b["balance"], b["tokenId"].as_str())?;
            Some(format!("{amount} {token}"))
        })
        .collect();
    if !tokens.is_empty() {
        p.push(("tron.trc20_balances".into(), tokens.join(", ")));
    }
    p
}

/// An amount of a TRC-20 token (described by `info`) and the token's name.
fn tron_token(info: &Value, raw: &Value, contract: Option<&str>) -> Option<(String, String)> {
    let decimals = info["tokenDecimal"].as_u64().and_then(|d| d.try_into().ok());
    token_amount(raw, decimals, token_name(info["tokenAbbr"].as_str(), contract.unwrap_or_default(), &TRON_TOKENS))
}

/// Whether a transaction failed, so that nothing moved. Transfers of TRX have
/// said "DEFAULT" too, and Tron itself writes "SUCESS" in places.
fn tron_failed(x: &Value) -> bool {
    let failed = |key: &str| x[key].as_str().is_some_and(|s| !matches!(s, "" | "SUCCESS" | "SUCESS" | "DEFAULT"));
    failed("finalResult") || failed("contractRet") || x["revert"].as_bool() == Some(true)
}

/// One Tron transaction as drafts: the transaction and the addresses on both
/// sides, linked with the amounts. `names` holds TronScan's public tags
/// (exchanges and others) for some of the addresses.
fn tron_tx_drafts(hash: &str, moved: &Moved, when: Option<&str>, status: Option<&str>, names: &[(String, String)]) -> Vec<Draft> {
    let asset = moved.only_asset().map(|a| format!("{a} ")).unwrap_or_default();
    let mut t = moved.describe(Draft::entity(EntityKind::Transaction, hash).label(&format!("TRON {asset}tx {}", short(hash))).prop("chain", "tron"));
    if let Some(w) = when {
        t = t.prop("time", w);
    }
    if let Some(s) = status {
        t = t.prop("status", s);
    }
    let sides = moved.sides(EntityKind::TronAddress, "tron", hash, when).into_iter().map(|d| {
        let ProposedItem::Entity { value, .. } = &d.item else { return d };
        match names.iter().find(|(address, _)| address == value).cloned() {
            Some((address, name)) => d.label(&format!("{name} ({})", short(&address))).prop("tron.tag", &format!("{name} (TronScan public tag)")),
            None => d,
        }
    });
    std::iter::once(t).chain(sides).collect()
}

/// TRC-20 token transfers (`/api/token_trc20/transfers`).
pub fn tron_trc20_drafts(v: &Value) -> Vec<Draft> {
    let mut out = Vec::new();
    let rows = v["token_transfers"].as_array().into_iter().flatten();
    for (hash, rows) in by_transaction(rows, |x| x["transaction_id"].as_str().map(str::to_string)) {
        let transfers = rows.iter().filter_map(|x| {
            let contract = x["contract_address"].as_str().or_else(|| x["tokenInfo"]["tokenId"].as_str());
            let (amount, asset) = tron_token(&x["tokenInfo"], &x["quant"], contract)?;
            Some(Transfer { from: x["from_address"].as_str()?.into(), to: x["to_address"].as_str()?.into(), amount, asset })
        });
        let moved = Moved::new(transfers, tron_failed(rows[0]));
        let mut names = Vec::new();
        for x in &rows {
            for (address, key) in [("from_address", "from_address_tag"), ("to_address", "to_address_tag")] {
                names.extend(x[address].as_str().map(str::to_string).zip(tag(x, key)));
            }
        }
        let when = rows[0]["block_ts"].as_i64().and_then(ms_to_rfc3339);
        out.extend(tron_tx_drafts(&hash, &moved, when.as_deref(), rows[0]["finalResult"].as_str(), &names));
    }
    out
}

/// Native TRX transfers from `/api/transaction` (contract type 1 only:
/// other types, such as resource delegation, move no TRX).
pub fn tron_trx_drafts(v: &Value) -> Vec<Draft> {
    let mut out = Vec::new();
    for x in v["data"].as_array().into_iter().flatten() {
        if x["contractType"].as_u64() != Some(1) {
            continue;
        }
        let (Some(hash), Some(from), Some(to)) = (x["hash"].as_str(), x["ownerAddress"].as_str(), x["toAddress"].as_str()) else { continue };
        let Some((amount, asset)) = token_amount(&x["amount"], Some(6), "TRX".into()) else { continue };
        let moved = Moved::new([Transfer { from: from.into(), to: to.into(), amount, asset }], tron_failed(x));
        let when = x["timestamp"].as_i64().and_then(ms_to_rfc3339);
        let names: Vec<(String, String)> = x["toAddressTag"].as_str().filter(|t| !t.is_empty()).map(|t| (to.to_string(), t.to_string())).into_iter().collect();
        out.extend(tron_tx_drafts(hash, &moved, when.as_deref(), x["contractRet"].as_str(), &names));
    }
    out
}

pub struct TronScan {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl TronScan {
    pub fn new() -> TronScan {
        TronScan {
            spec: LookupSpec {
                id: "tron-address".into(),
                name: "Tron address (TronScan)".into(),
                version: "1".into(),
                description: "TRX balance, TronScan's public address tag (exchanges and others), TRC-20 balances, and USDT and other TRC-20 and TRX transfers with the addresses on both sides.".into(),
                // Tether addresses on Tron are Tron addresses.
                accepts: vec![EntityKind::TronAddress, EntityKind::TetherAddress],
                contacts_target: false,
                contact_note: "Contacts the public TronScan API, not the target.".into(),
                source: "tronscan".into(),
                min_interval: Duration::from_millis(400),
                docs: "https://docs.tronscan.org/".into(),
                suggested_grade: Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            },
            key: Mutex::new(None),
        }
    }

    fn get(&self, net: &Net, url: &str, out: &mut LookupOutput, title: &str) -> Result<(Value, usize), String> {
        let key = self.key.lock().expect("key lock").clone();
        let headers: Vec<(&str, &str)> = key.as_deref().map(|k| vec![("TRON-PRO-API-KEY", k)]).unwrap_or_default();
        let r = net.get_with(&self.spec.source, url, "application/json", &headers, self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status == 401 || r.status == 403 {
            return Err("TronScan refused the request: add a TronScan API key in Settings, Sources".into());
        }
        let v = parse_json(&r, "TronScan")?;
        let ev = out.add_evidence(RawEvidence::from_http(title, &r));
        Ok((v, ev))
    }
}

impl Default for TronScan {
    fn default() -> Self {
        Self::new()
    }
}

impl Lookup for TronScan {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }
    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = keys.get("tronscan").cloned();
    }
    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let v = input.value.trim();
        if !crate::extract::tron_valid(v) {
            return Err("this is not a Tron address (T…, 34 characters, with a valid checksum)".into());
        }
        let limit = result_limit().clamp(1, 50);
        let mut out = LookupOutput::default();
        let (a, ev) = self.get(net, &format!("{TRONSCAN}/account?address={v}"), &mut out, &format!("Tron account {v}"))?;
        out.results.push(Draft::properties(input_ref(input), tron_account_props(&a)).evidence(ev));
        let (mut t, ev) = self.get(net, &format!("{TRONSCAN}/token_trc20/transfers?limit={limit}&start=0&relatedAddress={v}"), &mut out, &format!("TRC-20 transfers of {v}"))?;
        let total = t["total"].as_u64();
        if let Some(rows) = t["token_transfers"].as_array_mut().filter(|r| total.is_none_or(|n| n > r.len() as u64)) {
            out.notes.extend(leave_out_cut_transaction(rows, |x| x["transaction_id"].as_str().map(str::to_string)));
        }
        out.results.extend(tron_trc20_drafts(&t).into_iter().map(|d| d.evidence(ev)));
        let (x, ev) = self.get(net, &format!("{TRONSCAN}/transaction?sort=-timestamp&limit={limit}&start=0&address={v}"), &mut out, &format!("TRX transactions of {v}"))?;
        out.results.extend(tron_trx_drafts(&x).into_iter().map(|d| d.evidence(ev)));
        Ok(out)
    }
}

/// The symbol for well-known Solana token mints; otherwise a shortened mint.
pub fn sol_asset(mint: &str) -> String {
    match mint {
        "So11111111111111111111111111111111111111111" => "SOL".into(),
        "So11111111111111111111111111111111111111112" => "WSOL".into(),
        "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB" => "USDT".into(),
        "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" => "USDC".into(),
        m => format!("token {}", short(m)),
    }
}

/// Properties of a Solscan account (`/v2.0/account/detail`).
pub fn sol_account_props(v: &Value) -> Vec<(String, String)> {
    let d = &v["data"];
    let mut p = vec![("chain".to_string(), "solana".to_string())];
    if let Some(l) = json_str(&d["lamports"]) {
        p.push(("sol.balance".into(), format!("{} SOL", scaled(&l, 9))));
    }
    if let Some(t) = d["type"].as_str() {
        p.push(("sol.account_type".into(), t.to_string()));
    }
    if d["executable"].as_bool() == Some(true) {
        p.push(("sol.program".into(), "yes (executable)".into()));
    }
    p
}

/// Transfers of a Solana address (`/v2.0/account/transfer`).
pub fn sol_transfer_drafts(v: &Value) -> Vec<Draft> {
    let mut out = Vec::new();
    let rows = v["data"].as_array().into_iter().flatten();
    for (sig, rows) in by_transaction(rows, |x| x["trans_id"].as_str().map(str::to_string)) {
        let transfers = rows.iter().filter_map(|x| {
            let decimals = x["token_decimals"].as_u64().unwrap_or(9).try_into().ok();
            let (amount, asset) = token_amount(&x["amount"], decimals, sol_asset(x["token_address"].as_str().unwrap_or("")))?;
            Some(Transfer { from: x["from_address"].as_str()?.into(), to: x["to_address"].as_str()?.into(), amount, asset })
        });
        let moved = Moved::new(transfers, false);
        let asset = moved.only_asset().map(|a| format!("{a} ")).unwrap_or_default();
        let mut t = moved.describe(Draft::entity(EntityKind::Transaction, &sig).label(&format!("SOL {asset}tx {}", short(&sig))).prop("chain", "solana"));
        let when = rows[0]["block_time"].as_i64().and_then(rfc3339_from_unix);
        if let Some(w) = &when {
            t = t.prop("time", w);
        }
        let mut activities: Vec<&str> = rows.iter().filter_map(|x| x["activity_type"].as_str()).collect();
        activities.sort();
        activities.dedup();
        for a in activities {
            t = t.prop("sol.activity", a);
        }
        out.push(t);
        out.extend(moved.sides(EntityKind::SolanaAddress, "solana", &sig, when.as_deref()));
    }
    out
}

pub struct Solscan {
    spec: LookupSpec,
    key: Mutex<Option<String>>,
}

impl Solscan {
    pub fn new() -> Solscan {
        Solscan {
            spec: LookupSpec {
                id: "solana-address".into(),
                name: "Solana address (Solscan)".into(),
                version: "1".into(),
                description: "SOL balance and SOL and SPL-token transfers (USDT, USDC and others) with the addresses on both sides. Needs a Solscan API key.".into(),
                accepts: vec![EntityKind::SolanaAddress, EntityKind::TetherAddress],
                contacts_target: false,
                contact_note: "Contacts the Solscan API, not the target.".into(),
                source: "solscan".into(),
                min_interval: Duration::from_millis(500),
                docs: "https://pro-api.solscan.io/pro-api-docs/v2.0".into(),
                suggested_grade: Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            },
            key: Mutex::new(None),
        }
    }

    fn get(&self, net: &Net, key: &str, url: &str, out: &mut LookupOutput, title: &str) -> Result<(Value, usize), String> {
        let r = net.get_with(&self.spec.source, url, "application/json", &[("token", key)], self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status == 401 || r.status == 403 {
            return Err("Solscan refused the API key".into());
        }
        let v = parse_json(&r, "Solscan")?;
        if v["success"].as_bool() == Some(false) {
            return Err(format!("Solscan: {}", v["errors"]["message"].as_str().unwrap_or("request failed")));
        }
        let ev = out.add_evidence(RawEvidence::from_http(title, &r));
        Ok((v, ev))
    }
}

impl Default for Solscan {
    fn default() -> Self {
        Self::new()
    }
}

impl Lookup for Solscan {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }
    fn set_api_keys(&self, keys: &HashMap<String, String>) {
        *self.key.lock().expect("key lock") = keys.get("solscan").cloned();
    }
    fn needs_api_key(&self) -> bool {
        self.key.lock().expect("key lock").is_none()
    }
    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let key = self.key.lock().expect("key lock").clone().ok_or("Solscan needs an API key: add it in Settings, Sources")?;
        let v = input.value.trim();
        if !crate::extract::solana_shaped(v) {
            return Err("this is not a Solana address (Base58, 32 bytes)".into());
        }
        // Solscan accepts page sizes 10, 20, 30, 40, 60 and 100.
        let size = [10usize, 20, 30, 40, 60, 100].into_iter().find(|s| *s >= result_limit()).unwrap_or(100);
        let mut out = LookupOutput::default();
        let (a, ev) = self.get(net, &key, &format!("{SOLSCAN}/account/detail?address={v}"), &mut out, &format!("Solana account {v}"))?;
        out.results.push(Draft::properties(input_ref(input), sol_account_props(&a)).evidence(ev));
        let (mut t, ev) = self.get(net, &key, &format!("{SOLSCAN}/account/transfer?address={v}&page=1&page_size={size}"), &mut out, &format!("Solana transfers of {v}"))?;
        if let Some(rows) = t["data"].as_array_mut().filter(|r| r.len() >= size) {
            out.notes.extend(leave_out_cut_transaction(rows, |x| x["trans_id"].as_str().map(str::to_string)));
        }
        out.results.extend(sol_transfer_drafts(&t).into_iter().map(|d| d.evidence(ev)));
        Ok(out)
    }
}
