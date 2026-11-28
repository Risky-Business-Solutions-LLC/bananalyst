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
//! Each transfer becomes a Transaction item linked to the addresses on both
//! sides with its amount, so it appears in Money Flow like Bitcoin and
//! Ethereum flows.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

use super::chain::{flow, rfc3339_from_unix, short, with_props};
use super::{input_ref, parse_json, result_limit, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::*;
use crate::net::Net;

const TRONSCAN: &str = "https://apilist.tronscanapi.com/api";
const SOLSCAN: &str = "https://pro-api.solscan.io/v2.0";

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

fn json_str(v: &Value) -> Option<String> {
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
            let abbr = b["tokenAbbr"].as_str()?;
            let dec = b["tokenDecimal"].as_u64().unwrap_or(0) as u32;
            Some(format!("{} {abbr}", scaled(&json_str(&b["balance"])?, dec)))
        })
        .collect();
    if !tokens.is_empty() {
        p.push(("tron.trc20_balances".into(), tokens.join(", ")));
    }
    p
}

/// One Tron transfer as drafts: the transaction and both addresses, linked
/// with the amount. `from_tag` / `to_tag` label exchange and other tagged
/// addresses.
#[allow(clippy::too_many_arguments)]
fn tron_transfer(hash: &str, from: &str, to: &str, amount: &str, asset: &str, when: Option<String>, status: Option<&str>, from_tag: Option<String>, to_tag: Option<String>) -> Vec<Draft> {
    let mut t = Draft::entity(EntityKind::Transaction, hash).label(&format!("TRON {asset} tx {}", short(hash))).prop("chain", "tron").prop("value", &format!("{amount} {asset}"));
    if let Some(w) = &when {
        t = t.prop("time", w);
    }
    if let Some(s) = status {
        t = t.prop("status", s);
    }
    let tref = EntityRef::Key { kind: EntityKind::Transaction, value: hash.to_string() };
    let side = |addr: &str, dir: Direction, label: Option<String>| {
        let mut d = Draft::entity(EntityKind::TronAddress, addr).prop("chain", "tron");
        if let Some(l) = &label {
            d = d.label(&format!("{l} ({})", short(addr))).prop("tron.tag", &format!("{l} (TronScan public tag)"));
        }
        with_props(d.link(rel::SENT_FUNDS, dir, tref.clone()), flow(asset, amount, when.as_deref()))
    };
    vec![t, side(from, Direction::Outgoing, from_tag), side(to, Direction::Incoming, to_tag)]
}

/// TRC-20 token transfers (`/api/token_trc20/transfers`).
pub fn tron_trc20_drafts(v: &Value) -> Vec<Draft> {
    let mut out = Vec::new();
    for x in v["token_transfers"].as_array().into_iter().flatten() {
        let (Some(hash), Some(from), Some(to)) = (x["transaction_id"].as_str(), x["from_address"].as_str(), x["to_address"].as_str()) else { continue };
        let info = &x["tokenInfo"];
        let asset = info["tokenAbbr"].as_str().unwrap_or("TRC20").to_string();
        let dec = info["tokenDecimal"].as_u64().unwrap_or(0) as u32;
        let amount = scaled(&json_str(&x["quant"]).unwrap_or_default(), dec);
        let when = x["block_ts"].as_i64().and_then(ms_to_rfc3339);
        out.extend(tron_transfer(hash, from, to, &amount, &asset, when, x["finalResult"].as_str(), tag(x, "from_address_tag"), tag(x, "to_address_tag")));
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
        let amount = scaled(&json_str(&x["amount"]).unwrap_or_default(), 6);
        let when = x["timestamp"].as_i64().and_then(ms_to_rfc3339);
        let to_tag = x["toAddressTag"].as_str().filter(|t| !t.is_empty()).map(str::to_string);
        out.extend(tron_transfer(hash, from, to, &amount, "TRX", when, x["contractRet"].as_str(), None, to_tag));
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
        let (t, ev) = self.get(net, &format!("{TRONSCAN}/token_trc20/transfers?limit={limit}&start=0&relatedAddress={v}"), &mut out, &format!("TRC-20 transfers of {v}"))?;
        out.results.extend(tron_trc20_drafts(&t).into_iter().map(|d| d.evidence(ev)));
        let (x, ev) = self.get(net, &format!("{TRONSCAN}/transaction?sort=-timestamp&limit={limit}&start=0&address={v}"), &mut out, &format!("TRX transactions of {v}"))?;
        out.results.extend(tron_trx_drafts(&x).into_iter().map(|d| d.evidence(ev)));
        Ok(out)
    }
}

/// The symbol for well-known Solana token mints; otherwise a shortened mint.
pub fn sol_asset(mint: &str) -> String {
    match mint {
        "So11111111111111111111111111111111111111111" | "So11111111111111111111111111111111111111112" => "SOL".into(),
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
    for x in v["data"].as_array().into_iter().flatten() {
        let (Some(sig), Some(from), Some(to)) = (x["trans_id"].as_str(), x["from_address"].as_str(), x["to_address"].as_str()) else { continue };
        let asset = sol_asset(x["token_address"].as_str().unwrap_or(""));
        let dec = x["token_decimals"].as_u64().unwrap_or(9) as u32;
        let amount = scaled(&json_str(&x["amount"]).unwrap_or_default(), dec);
        let when = x["block_time"].as_i64().and_then(rfc3339_from_unix);
        let mut t = Draft::entity(EntityKind::Transaction, sig).label(&format!("SOL {asset} tx {}", short(sig))).prop("chain", "solana").prop("value", &format!("{amount} {asset}"));
        if let Some(w) = &when {
            t = t.prop("time", w);
        }
        if let Some(a) = x["activity_type"].as_str() {
            t = t.prop("sol.activity", a);
        }
        let tref = EntityRef::Key { kind: EntityKind::Transaction, value: sig.to_string() };
        out.push(t);
        for (addr, dir) in [(from, Direction::Outgoing), (to, Direction::Incoming)] {
            let d = Draft::entity(EntityKind::SolanaAddress, addr).prop("chain", "solana").link(rel::SENT_FUNDS, dir, tref.clone());
            out.push(with_props(d, flow(&asset, &amount, when.as_deref())));
        }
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
        let (t, ev) = self.get(net, &key, &format!("{SOLSCAN}/account/transfer?address={v}&page=1&page_size={size}"), &mut out, &format!("Solana transfers of {v}"))?;
        out.results.extend(sol_transfer_drafts(&t).into_iter().map(|d| d.evidence(ev)));
        Ok(out)
    }
}
