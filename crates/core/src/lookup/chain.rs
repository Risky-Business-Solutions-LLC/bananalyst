//! Blockchain lookups through public, documented APIs (see REFERENCES.md):
//!
//! * Bitcoin, mempool.space REST API: `GET /api/address/<address>`,
//!   `GET /api/address/<address>/txs` (newest first; older pages with
//!   `/txs/chain/<last txid>`), and `GET /api/tx/<txid>`, whose `vin[].prevout`
//!   and `vout[]` carry `scriptpubkey_address` and `value` (satoshis), and
//!   `status.block_time` (Unix time).
//! * Ethereum, Blockscout API v2 (eth.blockscout.com):
//!   `GET /api/v2/addresses/<address>`, `GET /api/v2/addresses/<address>/transactions`
//!   and `/token-transfers` (both page through `next_page_params`), and
//!   `GET /api/v2/transactions/<hash>`, with `from.hash`, `to.hash`, `value`
//!   (wei), `status` and `timestamp`. The list of transactions does not show
//!   the tokens they moved. A single transaction does, up to its first few
//!   (`token_transfers_overflow`); `/transactions/<hash>/token-transfers` has all.
//!
//! A transaction is an item of its own: funds go from each sending address
//! to the transaction and from it to each receiving address, with the amount
//! (a decimal string, never a float) and the time on the link. A failed
//! transaction, or one that only calls a contract, moved nothing and gets
//! links that say so, without an amount. Tracing follows the funds forward
//! (where they went) or backward (where they came from) for up to two hops,
//! ether as well as ERC-20 tokens. For Bitcoin, the addresses spent
//! together as inputs of one transaction are linked as "common input": the
//! common-input-ownership heuristic, which suggests (does not prove) one
//! owner. The services are contacted, never the target.

use std::collections::HashSet;
use std::time::Duration;

use serde_json::Value;

use super::transfers::{by_transaction, is_nobody, leave_out_cut_transaction, token_amount, token_name, Moved, Transfer};
use super::{input_ref, parse_json, result_limit, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::*;
use crate::net::Net;

const MEMPOOL: &str = "https://mempool.space/api";
const BLOCKSCOUT: &str = "https://eth.blockscout.com/api/v2";

/// ERC-20 contracts that go by their plain name.
const ETH_TOKENS: [(&str, &str); 5] = [
    ("0xdac17f958d2ee523a2206206994597c13d831ec7", "USDT"),
    ("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", "USDC"),
    ("0x6b175474e89094c44da98b954eedeac495271d0f", "DAI"),
    ("0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", "WETH"),
    ("0x2260fac5e5542a773aa44fbcfedf7c193bc2c599", "WBTC"),
];

/// How many of the addresses found in the first hop are followed further.
const FOLLOWED: usize = 5;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    BtcAddress,
    BtcTransaction,
    BtcForward,
    BtcBackward,
    EthAddress,
    EthTransaction,
    EthForward,
    EthBackward,
}

pub struct Chain {
    op: Op,
    spec: LookupSpec,
}

impl Chain {
    pub fn new(op: Op) -> Chain {
        let (id, name, desc, kind, eth) = match op {
            Op::BtcAddress => ("btc-address", "Bitcoin address transactions", "Balance and transactions of a Bitcoin address, with the addresses on both sides.", EntityKind::BitcoinAddress, false),
            Op::BtcTransaction => ("btc-tx", "Bitcoin transaction", "Inputs and outputs of a Bitcoin transaction, with amounts; inputs spent together are linked (common-input heuristic).", EntityKind::Transaction, false),
            Op::BtcForward => ("btc-trace-forward", "Trace Bitcoin forward (2 hops)", "Where funds from this Bitcoin address went, two hops deep.", EntityKind::BitcoinAddress, false),
            Op::BtcBackward => ("btc-trace-backward", "Trace Bitcoin backward (2 hops)", "Where this Bitcoin address's funds came from, two hops back.", EntityKind::BitcoinAddress, false),
            Op::EthAddress => ("eth-address", "Ethereum address transactions", "Balance, transactions and token transfers (USDT, USDC and others) of an Ethereum address.", EntityKind::EthereumAddress, true),
            Op::EthTransaction => ("eth-tx", "Ethereum transaction", "Sender, receiver and value of an Ethereum transaction, and the tokens it moved.", EntityKind::Transaction, true),
            Op::EthForward => ("eth-trace-forward", "Trace Ethereum forward (2 hops)", "Where ether and tokens (USDT, USDC and others) from this Ethereum address went, two hops deep.", EntityKind::EthereumAddress, true),
            Op::EthBackward => ("eth-trace-backward", "Trace Ethereum backward (2 hops)", "Where this Ethereum address's ether and tokens (USDT, USDC and others) came from, two hops back.", EntityKind::EthereumAddress, true),
        };
        let (source, note, docs) = if eth {
            ("blockscout", "Contacts the public Blockscout explorer API, not the target.", "https://docs.blockscout.com/devs/apis/rest")
        } else {
            ("mempool", "Contacts the public mempool.space API, not the target.", "https://mempool.space/docs/api/rest")
        };
        Chain {
            op,
            spec: LookupSpec {
                id: id.into(),
                name: name.into(),
                version: "1".into(),
                description: desc.into(),
                // Only this chain. Addresses that older cases stored as crypto
                // addresses still qualify through `model::accepts_item`.
                accepts: vec![kind],
                contacts_target: false,
                contact_note: note.into(),
                source: source.into(),
                min_interval: Duration::from_millis(if eth { 300 } else { 500 }),
                docs: docs.into(),
                suggested_grade: Some(Grading::new(Reliability::A, Credibility::Confirmed)),
            },
        }
    }

    fn eth(&self) -> bool {
        matches!(self.op, Op::EthAddress | Op::EthTransaction | Op::EthForward | Op::EthBackward)
    }
}

/// Satoshis as a decimal BTC string ("0.12345678").
pub fn sats_to_btc(sats: u64) -> String {
    let s = format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000);
    trim_decimal(&s)
}

/// Wei (a decimal string of any length) as a decimal ETH string.
pub fn wei_to_eth(wei: &str) -> String {
    let w = wei.trim();
    if w.is_empty() || !w.chars().all(|c| c.is_ascii_digit()) {
        return "0".into();
    }
    let w = w.trim_start_matches('0');
    if w.is_empty() {
        return "0".into();
    }
    let padded = format!("{w:0>19}");
    let (int, frac) = padded.split_at(padded.len() - 18);
    let int = int.trim_start_matches('0');
    trim_decimal(&format!("{}.{frac}", if int.is_empty() { "0" } else { int }))
}

fn trim_decimal(s: &str) -> String {
    if !s.contains('.') {
        return s.to_string();
    }
    let t = s.trim_end_matches('0').trim_end_matches('.');
    if t.is_empty() { "0".into() } else { t.to_string() }
}

pub(crate) fn rfc3339_from_unix(t: i64) -> Option<String> {
    chrono::DateTime::from_timestamp(t, 0).map(|d| crate::util::rfc3339(&d))
}

pub fn short(txid: &str) -> String {
    let chars: Vec<char> = txid.chars().collect();
    if chars.len() > 14 {
        let head: String = chars[..8].iter().collect();
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("{head}\u{2026}{tail}")
    } else {
        txid.to_string()
    }
}

pub(crate) fn flow(asset: &str, amount: &str, when: Option<&str>) -> Vec<(String, String)> {
    let mut p = vec![("amount.value".to_string(), amount.to_string()), ("amount.asset".to_string(), asset.to_string())];
    if let Some(w) = when {
        p.push(("occurred_at".to_string(), w.to_string()));
    }
    p
}

pub(crate) fn with_props(mut d: Draft, props: Vec<(String, String)>) -> Draft {
    if let ProposedItem::Entity { links, .. } = &mut d.item {
        if let Some(l) = links.last_mut() {
            l.properties = props;
        }
    }
    d
}

/// Drafts for one Bitcoin transaction (mempool.space `tx` object): the
/// transaction, its input and output addresses with amounts, and
/// common-input links between inputs spent together.
pub fn btc_tx_drafts(tx: &Value) -> Vec<Draft> {
    let mut out = Vec::new();
    let Some(txid) = tx["txid"].as_str() else { return out };
    let when = tx["status"]["block_time"].as_i64().and_then(rfc3339_from_unix);
    let mut t = Draft::entity(EntityKind::Transaction, txid).label(&format!("BTC tx {}", short(txid))).prop("chain", "bitcoin").prop("txid", txid);
    if let Some(w) = &when {
        t = t.prop("time", w);
    }
    if let Some(f) = tx["fee"].as_u64() {
        t = t.prop("fee", &format!("{} BTC", sats_to_btc(f)));
    }
    if let Some(h) = tx["status"]["block_height"].as_u64() {
        t = t.prop("block_height", &h.to_string());
    }
    t = t.prop("confirmed", if tx["status"]["confirmed"].as_bool().unwrap_or(false) { "yes" } else { "no (in mempool)" });
    out.push(t);
    let tref = EntityRef::Key { kind: EntityKind::Transaction, value: txid.to_string() };
    // Sum per address (an address may appear in several inputs or outputs).
    let mut ins: Vec<(String, u64)> = Vec::new();
    for v in tx["vin"].as_array().into_iter().flatten() {
        if let (Some(a), Some(val)) = (v["prevout"]["scriptpubkey_address"].as_str(), v["prevout"]["value"].as_u64()) {
            match ins.iter_mut().find(|(x, _)| x == a) {
                Some(e) => e.1 += val,
                None => ins.push((a.to_string(), val)),
            }
        }
    }
    let mut outs: Vec<(String, u64)> = Vec::new();
    for v in tx["vout"].as_array().into_iter().flatten() {
        if let (Some(a), Some(val)) = (v["scriptpubkey_address"].as_str(), v["value"].as_u64()) {
            match outs.iter_mut().find(|(x, _)| x == a) {
                Some(e) => e.1 += val,
                None => outs.push((a.to_string(), val)),
            }
        }
    }
    for (a, v) in &ins {
        let d = Draft::entity(EntityKind::BitcoinAddress, a).prop("chain", "bitcoin").link(rel::SENT_FUNDS, Direction::Outgoing, tref.clone());
        out.push(with_props(d, flow("BTC", &sats_to_btc(*v), when.as_deref())));
    }
    for (a, v) in &outs {
        let d = Draft::entity(EntityKind::BitcoinAddress, a).prop("chain", "bitcoin").link(rel::SENT_FUNDS, Direction::Incoming, tref.clone());
        out.push(with_props(d, flow("BTC", &sats_to_btc(*v), when.as_deref())));
    }
    // Common-input heuristic: inputs spent together likely share an owner.
    if ins.len() > 1 {
        let first = EntityRef::Key { kind: EntityKind::BitcoinAddress, value: ins[0].0.clone() };
        for (a, _) in ins.iter().skip(1) {
            let d = Draft::entity(EntityKind::BitcoinAddress, a).link("common_input", Direction::Outgoing, first.clone());
            out.push(with_props(d, vec![("heuristic".into(), "common-input ownership: spent together in one transaction (suggests, does not prove, one owner)".into()), ("txid".into(), txid.to_string())]));
        }
    }
    out
}

/// One ERC-20 transfer (a Blockscout token transfer object). None for an NFT,
/// which has a number instead of an amount.
fn eth_transfer(x: &Value) -> Option<Transfer> {
    let (token, total) = (&x["token"], &x["total"]);
    if !total["token_id"].is_null() {
        return None;
    }
    let address = |side: &str| x[side]["hash"].as_str().map(str::to_ascii_lowercase);
    let contract = token["address_hash"].as_str().or_else(|| token["address"].as_str())?.to_ascii_lowercase();
    let decimals = total["decimals"].as_str().or_else(|| token["decimals"].as_str()).and_then(|d| d.parse().ok());
    let (amount, asset) = token_amount(&total["value"], decimals, token_name(token["symbol"].as_str(), &contract, &ETH_TOKENS))?;
    Some(Transfer { from: address("from")?, to: address("to")?, amount, asset })
}

fn eth_tx_item(hash: &str, when: Option<&str>, moved: &Moved) -> Draft {
    let t = moved.describe(Draft::entity(EntityKind::Transaction, hash).label(&format!("ETH tx {}", short(hash))).prop("chain", "ethereum"));
    match when {
        Some(w) => t.prop("time", w),
        None => t,
    }
}

/// Drafts for one Ethereum transaction (Blockscout v2 transaction object):
/// the ether it carried and, where the object lists them, the tokens it moved.
pub fn eth_tx_drafts(tx: &Value) -> Vec<Draft> {
    let Some(hash) = tx["hash"].as_str().map(str::to_ascii_lowercase) else { return Vec::new() };
    let when = tx["timestamp"].as_str();
    let failed = tx["status"].as_str() == Some("error");
    let value = wei_to_eth(tx["value"].as_str().unwrap_or("0"));
    // Without a receiver it creates a contract, which then gets the ether.
    let receiver = if tx["to"].is_object() { &tx["to"] } else { &tx["created_contract"] };
    let address = |party: &Value| party["hash"].as_str().map(str::to_ascii_lowercase);
    let (from, to) = (address(&tx["from"]), address(receiver));

    let ether = from.clone().filter(|_| value != "0").map(|from| Transfer { from, to: to.clone().unwrap_or_default(), amount: value.clone(), asset: "ETH".into() });
    let tokens = tx["token_transfers"].as_array().into_iter().flatten().filter_map(eth_transfer);
    let moved = Moved::new(ether.into_iter().chain(tokens), failed);

    let mut t = eth_tx_item(&hash, when, &moved);
    for k in ["status", "method", "block_number", "block"] {
        if let Some(s) = tx[k].as_str() {
            t = t.prop(k, s);
        } else if let Some(n) = tx[k].as_u64() {
            t = t.prop(k, &n.to_string());
        }
    }
    if let Some(reason) = tx["result"].as_str().filter(|_| failed) {
        t = t.prop("result", reason);
    }
    let mut out = vec![t];
    out.extend(moved.sides(EntityKind::EthereumAddress, "ethereum", &hash, when));
    if value == "0" {
        // It carried no ether. Every token transfer is such a call of the token's contract.
        let kind = if receiver["is_contract"].as_bool() == Some(false) { rel::ZERO_VALUE_TRANSFER } else { rel::CONTRACT_CALL };
        let time = when.map(|w| ("occurred_at".to_string(), w.to_string()));
        for (who, direction) in [(from, Direction::Outgoing), (to, Direction::Incoming)] {
            let Some(who) = who else { continue };
            let tref = EntityRef::Key { kind: EntityKind::Transaction, value: hash.clone() };
            let d = Draft::entity(EntityKind::EthereumAddress, &who).prop("chain", "ethereum").link(kind, direction, tref);
            out.push(with_props(d, time.clone().into_iter().collect()));
        }
    }
    out
}

/// One transaction as drafts, with the addresses on its other side.
struct Move {
    when: String,
    drafts: Vec<Draft>,
    others: Vec<String>,
}

/// The ERC-20 transfers in rows of a Blockscout list, transaction by
/// transaction. Each row comes with the evidence it was read from. `other` is
/// the side ("from" or "to") that a trace goes on to.
fn eth_token_moves(rows: &[(Value, usize)], other: &str) -> Vec<Move> {
    let mut moves = Vec::new();
    for (hash, rows) in by_transaction(rows, |(x, _)| x["transaction_hash"].as_str().map(str::to_ascii_lowercase)) {
        let (first, _) = rows[0];
        let when = first["timestamp"].as_str();
        let moved = Moved::new(rows.iter().filter_map(|(x, _)| eth_transfer(x)), false);
        let mut t = eth_tx_item(&hash, when, &moved);
        if let Some(m) = first["method"].as_str() {
            t = t.prop("method", m);
        }
        let mut evidence: Vec<usize> = rows.iter().map(|(_, ev)| *ev).collect();
        evidence.dedup();
        let sides = moved.sides(EntityKind::EthereumAddress, "ethereum", &hash, when);
        moves.push(Move {
            when: when.unwrap_or_default().to_string(),
            drafts: std::iter::once(t).chain(sides).map(|d| evidence.iter().fold(d, |d, ev| d.evidence(*ev))).collect(),
            others: rows.iter().filter_map(|(x, _)| x[other]["hash"].as_str().map(str::to_ascii_lowercase)).collect(),
        });
    }
    moves
}

fn is_eth_address(s: &str) -> bool {
    s.len() == 42 && s.starts_with("0x") && s[2..].chars().all(|c| c.is_ascii_hexdigit())
}

impl Chain {
    fn get(&self, net: &Net, url: &str, out: &mut LookupOutput, title: &str) -> Result<(Value, usize), String> {
        let r = net.get(&self.spec.source, url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status == 404 || r.status == 400 {
            return Err(format!("{} does not know this {}", if self.eth() { "Blockscout" } else { "mempool.space" }, if title.contains("tx") { "transaction" } else { "address" }));
        }
        let v = parse_json(&r, &self.spec.name)?;
        let ev = out.add_evidence(RawEvidence::from_http(title, &r));
        Ok((v, ev))
    }

    /// Up to `limit` transactions of a Bitcoin address, newest first.
    fn btc_txs(&self, net: &Net, addr: &str, limit: usize, out: &mut LookupOutput) -> Result<Vec<(Value, usize)>, String> {
        let mut txs = Vec::new();
        let (first, ev) = self.get(net, &format!("{MEMPOOL}/address/{addr}/txs"), out, &format!("Transactions of {addr}"))?;
        let mut page: Vec<Value> = first.as_array().cloned().unwrap_or_default();
        let mut ev = ev;
        for _ in 0..20 {
            let last = page.last().and_then(|t| t["txid"].as_str()).map(str::to_string);
            let n = page.len();
            txs.extend(page.drain(..).map(|t| (t, ev)));
            if txs.len() >= limit || n < 25 {
                break;
            }
            let Some(last) = last else { break };
            let (next, e2) = self.get(net, &format!("{MEMPOOL}/address/{addr}/txs/chain/{last}"), out, &format!("Older transactions of {addr}"))?;
            page = next.as_array().cloned().unwrap_or_default();
            ev = e2;
            if page.is_empty() {
                break;
            }
        }
        txs.truncate(limit);
        Ok(txs)
    }

    /// Up to `limit` rows of a Blockscout list, newest first, each with its
    /// evidence, and whether the list goes on.
    fn eth_rows(&self, net: &Net, base: &str, title: &str, limit: usize, out: &mut LookupOutput) -> Result<(Vec<(Value, usize)>, bool), String> {
        let mut rows = Vec::new();
        let mut url = base.to_string();
        let mut more = false;
        for _ in 0..20 {
            let (v, ev) = self.get(net, &url, out, title)?;
            let items = v["items"].as_array().cloned().unwrap_or_default();
            let next = v["next_page_params"].as_object().filter(|_| !items.is_empty());
            rows.extend(items.into_iter().map(|t| (t, ev)));
            more = next.is_some();
            let Some(next) = next.filter(|_| rows.len() < limit) else { break };
            let q: Vec<String> = next.iter().map(|(k, v)| format!("{}={}", crate::net::encode_component(k), crate::net::encode_component(&v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())))).collect();
            url = format!("{base}{}{}", if base.contains('?') { "&" } else { "?" }, q.join("&"));
        }
        more |= rows.len() > limit;
        rows.truncate(limit);
        Ok((rows, more))
    }

    fn eth_txs(&self, net: &Net, addr: &str, limit: usize, out: &mut LookupOutput) -> Result<Vec<(Value, usize)>, String> {
        let base = format!("{BLOCKSCOUT}/addresses/{addr}/transactions");
        Ok(self.eth_rows(net, &base, &format!("Transactions of {addr}"), limit, out)?.0)
    }

    /// The newest ERC-20 transfers of an address or a transaction (`of` is its
    /// path). When they cannot be read, what the lookup has read before is
    /// still good, so that becomes a note.
    fn eth_tokens(&self, net: &Net, of: &str, title: &str, limit: usize, out: &mut LookupOutput) -> Vec<(Value, usize)> {
        let base = format!("{BLOCKSCOUT}/{of}/token-transfers?type=ERC-20");
        match self.eth_rows(net, &base, title, limit, out) {
            Ok((mut rows, more)) => {
                if more {
                    out.notes.extend(leave_out_cut_transaction(&mut rows, |(x, _)| x["transaction_hash"].as_str().map(str::to_string)));
                }
                rows
            }
            Err(e) => {
                out.notes.push(format!("Token transfers (USDT, USDC and others) are missing, because they could not be read: {e}"));
                Vec::new()
            }
        }
    }

    /// What an address sent (`forward`) or received, newest first.
    fn btc_moves(&self, net: &Net, addr: &str, forward: bool, limit: usize, out: &mut LookupOutput) -> Result<Vec<Move>, String> {
        let mut moves = Vec::new();
        for (tx, ev) in self.btc_txs(net, addr, limit, out)? {
            let sent: Vec<String> = tx["vin"].as_array().into_iter().flatten().filter_map(|v| v["prevout"]["scriptpubkey_address"].as_str().map(str::to_string)).collect();
            let received: Vec<String> = tx["vout"].as_array().into_iter().flatten().filter_map(|v| v["scriptpubkey_address"].as_str().map(str::to_string)).collect();
            let (own, others) = if forward { (sent, received) } else { (received, sent) };
            if own.iter().any(|a| a == addr) {
                moves.push(Move { when: String::new(), drafts: btc_tx_drafts(&tx).into_iter().map(|d| d.evidence(ev)).collect(), others });
            }
        }
        Ok(moves)
    }

    /// The same for ether and ERC-20 tokens. Only what really moved counts.
    fn eth_moves(&self, net: &Net, addr: &str, forward: bool, limit: usize, out: &mut LookupOutput) -> Result<Vec<Move>, String> {
        let (own, other) = if forward { ("from", "to") } else { ("to", "from") };
        let is_own = |x: &Value| x[own]["hash"].as_str().is_some_and(|a| a.eq_ignore_ascii_case(addr));
        let mut moves = Vec::new();
        for (tx, ev) in self.eth_txs(net, addr, limit, out)? {
            if is_own(&tx) && tx["status"].as_str() != Some("error") && wei_to_eth(tx["value"].as_str().unwrap_or("0")) != "0" {
                moves.push(Move {
                    when: tx["timestamp"].as_str().unwrap_or_default().to_string(),
                    drafts: eth_tx_drafts(&tx).into_iter().map(|d| d.evidence(ev)).collect(),
                    others: tx[other]["hash"].as_str().map(str::to_ascii_lowercase).into_iter().collect(),
                });
            }
        }
        let mut tokens = self.eth_tokens(net, &format!("addresses/{addr}"), &format!("Token transfers of {addr}"), limit, out);
        tokens.retain(|(x, _)| is_own(x) && eth_transfer(x).is_some_and(|t| t.amount != "0"));
        moves.extend(eth_token_moves(&tokens, other));
        moves.sort_by(|a, b| b.when.cmp(&a.when));
        Ok(moves)
    }

    fn trace(&self, net: &Net, start: &str, forward: bool, out: &mut LookupOutput) -> Result<(), String> {
        let per_hop = result_limit().clamp(5, 50);
        let start = if self.eth() { start.to_ascii_lowercase() } else { start.to_string() };
        let mut seen = HashSet::from([start.clone()]);
        let mut frontier = vec![start];
        for hop in 1..=2 {
            let mut next = Vec::new();
            if frontier.len() > FOLLOWED {
                out.notes.push(format!("The first hop led to {} addresses. The newest {FOLLOWED} were followed further; run the trace on another one to follow it too.", frontier.len()));
            }
            for addr in frontier.iter().take(FOLLOWED) {
                let moves = if self.eth() { self.eth_moves(net, addr, forward, per_hop, out)? } else { self.btc_moves(net, addr, forward, per_hop, out)? };
                for m in moves {
                    let (hop, direction) = (hop.to_string(), if forward { "forward" } else { "backward" });
                    out.results.extend(m.drafts.into_iter().map(|d| d.prop("trace.hop", &hop).prop("trace.direction", direction)));
                    for other in m.others {
                        if !is_nobody(&other) && seen.insert(other.clone()) {
                            next.push(other);
                        }
                    }
                }
            }
            frontier = next;
            if frontier.is_empty() {
                break;
            }
        }
        Ok(())
    }
}

impl Lookup for Chain {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let v = input.value.trim();
        let mut out = LookupOutput::default();
        let eth = self.eth();
        match self.op {
            Op::BtcAddress | Op::BtcForward | Op::BtcBackward | Op::EthAddress | Op::EthForward | Op::EthBackward => {
                let ok = if eth { is_eth_address(v) } else { crate::extract::btc_bech32_valid(v) || crate::extract::btc_base58_valid(v) };
                if !ok {
                    return Err(format!("this is not {} address", if eth { "an Ethereum" } else { "a Bitcoin" }));
                }
            }
            Op::BtcTransaction if v.len() != 64 || !v.chars().all(|c| c.is_ascii_hexdigit()) => return Err("a Bitcoin transaction id is 64 hexadecimal characters".into()),
            Op::EthTransaction if !(v.len() == 66 && v.starts_with("0x")) => return Err("an Ethereum transaction hash is 0x followed by 64 hexadecimal characters".into()),
            _ => {}
        }
        match self.op {
            Op::BtcAddress => {
                let (a, ev) = self.get(net, &format!("{MEMPOOL}/address/{v}"), &mut out, &format!("Bitcoin address {v}"))?;
                let cs = &a["chain_stats"];
                let funded = cs["funded_txo_sum"].as_u64().unwrap_or(0);
                let spent = cs["spent_txo_sum"].as_u64().unwrap_or(0);
                out.results.push(
                    Draft::properties(input_ref(input), vec![
                        ("chain".into(), "bitcoin".into()),
                        ("btc.balance".into(), format!("{} BTC", sats_to_btc(funded.saturating_sub(spent)))),
                        ("btc.received".into(), format!("{} BTC", sats_to_btc(funded))),
                        ("btc.tx_count".into(), cs["tx_count"].as_u64().unwrap_or(0).to_string()),
                    ])
                    .evidence(ev),
                );
                for (tx, ev) in self.btc_txs(net, v, result_limit(), &mut out)? {
                    out.results.extend(btc_tx_drafts(&tx).into_iter().map(|d| d.evidence(ev)));
                }
            }
            Op::BtcTransaction => {
                let (tx, ev) = self.get(net, &format!("{MEMPOOL}/tx/{v}"), &mut out, &format!("Bitcoin tx {v}"))?;
                out.results.extend(btc_tx_drafts(&tx).into_iter().map(|d| d.evidence(ev)));
            }
            Op::EthAddress => {
                let (a, ev) = self.get(net, &format!("{BLOCKSCOUT}/addresses/{v}"), &mut out, &format!("Ethereum address {v}"))?;
                let mut props = vec![("chain".to_string(), "ethereum".to_string())];
                if let Some(b) = a["coin_balance"].as_str() {
                    props.push(("eth.balance".into(), format!("{} ETH", wei_to_eth(b))));
                }
                if a["is_contract"].as_bool() == Some(true) {
                    props.push(("eth.contract".into(), "yes".into()));
                }
                if let Some(n) = a["name"].as_str() {
                    props.push(("eth.name".into(), n.to_string()));
                }
                out.results.push(Draft::properties(input_ref(input), props).evidence(ev));
                for (tx, ev) in self.eth_txs(net, v, result_limit(), &mut out)? {
                    out.results.extend(eth_tx_drafts(&tx).into_iter().map(|d| d.evidence(ev)));
                }
                let tokens = self.eth_tokens(net, &format!("addresses/{v}"), &format!("Token transfers of {v}"), result_limit(), &mut out);
                out.results.extend(eth_token_moves(&tokens, "to").into_iter().flat_map(|m| m.drafts));
            }
            Op::EthTransaction => {
                let (mut tx, ev) = self.get(net, &format!("{BLOCKSCOUT}/transactions/{v}"), &mut out, &format!("Ethereum tx {v}"))?;
                let mut evidence = vec![ev];
                // It lists only its first few token transfers.
                if tx["token_transfers_overflow"].as_bool() == Some(true) {
                    let rows = self.eth_tokens(net, &format!("transactions/{v}"), &format!("Token transfers in Ethereum tx {v}"), result_limit(), &mut out);
                    evidence.extend(rows.iter().map(|(_, ev)| *ev));
                    evidence.dedup();
                    tx["token_transfers"] = rows.into_iter().map(|(x, _)| x).collect();
                }
                out.results.extend(eth_tx_drafts(&tx).into_iter().map(|d| evidence.iter().fold(d, |d, ev| d.evidence(*ev))));
            }
            Op::BtcForward | Op::EthForward => self.trace(net, v, true, &mut out)?,
            Op::BtcBackward | Op::EthBackward => self.trace(net, v, false, &mut out)?,
        }
        Ok(out)
    }
}

/// Bitcoin addresses grouped by the common-input heuristic (union of
/// "common input" links), largest group first. Each group likely has one owner.
pub fn common_input_clusters(case: &crate::case::Case) -> Vec<Vec<Id>> {
    let mut parent: std::collections::HashMap<Id, Id> = std::collections::HashMap::new();
    fn find(p: &mut std::collections::HashMap<Id, Id>, x: Id) -> Id {
        let mut r = x;
        while let Some(&n) = p.get(&r) {
            if n == r {
                break;
            }
            r = n;
        }
        p.insert(x, r);
        r
    }
    for r in case.relationships.iter().filter(|r| r.kind == "common_input") {
        parent.entry(r.from).or_insert(r.from);
        parent.entry(r.to).or_insert(r.to);
        let (a, b) = (find(&mut parent, r.from), find(&mut parent, r.to));
        if a != b {
            parent.insert(a, b);
        }
    }
    let keys: Vec<Id> = parent.keys().copied().collect();
    let mut groups: std::collections::HashMap<Id, Vec<Id>> = std::collections::HashMap::new();
    for k in keys {
        let root = find(&mut parent, k);
        groups.entry(root).or_default().push(k);
    }
    let mut out: Vec<Vec<Id>> = groups.into_values().filter(|g| g.len() > 1).collect();
    out.iter_mut().for_each(|g| g.sort());
    out.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn amounts_are_exact_decimal_strings() {
        assert_eq!(sats_to_btc(123_456_789), "1.23456789");
        assert_eq!(sats_to_btc(50_000), "0.0005");
        assert_eq!(sats_to_btc(100_000_000), "1");
        assert_eq!(wei_to_eth("1500000000000000000"), "1.5");
        assert_eq!(wei_to_eth("1"), "0.000000000000000001");
        assert_eq!(wei_to_eth("0"), "0");
        assert_eq!(wei_to_eth("123456789000000000000000"), "123456.789");
    }

    #[test]
    fn bitcoin_transaction_with_common_inputs() {
        let tx = json!({"txid": "a".repeat(64), "fee": 1000, "status": {"confirmed": true, "block_height": 800000, "block_time": 1700000000},
            "vin": [{"prevout": {"scriptpubkey_address": "bc1qin1", "value": 60000}}, {"prevout": {"scriptpubkey_address": "bc1qin2", "value": 50000}}],
            "vout": [{"scriptpubkey_address": "bc1qout", "value": 100000}, {"scriptpubkey_address": "bc1qin1", "value": 9000}]});
        let d = btc_tx_drafts(&tx);
        // tx + 2 inputs + 2 outputs + 1 common-input link
        assert_eq!(d.len(), 6);
        let ProposedItem::Entity { links, .. } = &d[1].item else { panic!() };
        assert_eq!(links[0].kind, rel::SENT_FUNDS);
        assert!(links[0].properties.contains(&("amount.value".into(), "0.0006".into())));
        assert!(links[0].properties.iter().any(|(k, v)| k == "occurred_at" && v.starts_with("2023-11-14")));
        let ProposedItem::Entity { links, .. } = &d[5].item else { panic!() };
        assert_eq!(links[0].kind, "common_input");
    }

    #[test]
    fn ethereum_transaction() {
        let tx = json!({"hash": format!("0x{}", "b".repeat(64)), "from": {"hash": "0x1111111111111111111111111111111111111111"}, "to": {"hash": "0x2222222222222222222222222222222222222222"}, "value": "2000000000000000000", "timestamp": "2024-05-01T10:00:00.000000Z", "status": "ok"});
        let d = eth_tx_drafts(&tx);
        assert_eq!(d.len(), 3);
        let ProposedItem::Entity { links, .. } = &d[2].item else { panic!() };
        assert!(links[0].properties.contains(&("amount.value".into(), "2".into())));
    }
}
