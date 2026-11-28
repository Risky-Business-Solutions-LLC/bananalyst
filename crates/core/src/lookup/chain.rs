//! Blockchain lookups through public, documented APIs (see REFERENCES.md):
//!
//! * Bitcoin, mempool.space REST API: `GET /api/address/<address>`,
//!   `GET /api/address/<address>/txs` (newest first; older pages with
//!   `/txs/chain/<last txid>`), and `GET /api/tx/<txid>`, whose `vin[].prevout`
//!   and `vout[]` carry `scriptpubkey_address` and `value` (satoshis), and
//!   `status.block_time` (Unix time).
//! * Ethereum, Blockscout API v2 (eth.blockscout.com):
//!   `GET /api/v2/addresses/<address>`, `GET /api/v2/addresses/<address>/transactions`
//!   (pages through `next_page_params`), and `GET /api/v2/transactions/<hash>`,
//!   with `from.hash`, `to.hash`, `value` (wei) and `timestamp`.
//!
//! A transaction is an item of its own: funds go from each sending address
//! to the transaction and from it to each receiving address, with the amount
//! (a decimal string, never a float) and the time on the link. Tracing
//! follows those links forward (where the funds went) or backward (where
//! they came from) for up to two hops. For Bitcoin, the addresses spent
//! together as inputs of one transaction are linked as "common input": the
//! common-input-ownership heuristic, which suggests (does not prove) one
//! owner. The services are contacted, never the target.

use std::collections::HashSet;
use std::time::Duration;

use serde_json::Value;

use super::{input_ref, parse_json, result_limit, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::*;
use crate::net::Net;

const MEMPOOL: &str = "https://mempool.space/api";
const BLOCKSCOUT: &str = "https://eth.blockscout.com/api/v2";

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
            Op::EthAddress => ("eth-address", "Ethereum address transactions", "Balance and transactions of an Ethereum address.", EntityKind::EthereumAddress, true),
            Op::EthTransaction => ("eth-tx", "Ethereum transaction", "Sender, receiver and value of an Ethereum transaction.", EntityKind::Transaction, true),
            Op::EthForward => ("eth-trace-forward", "Trace Ethereum forward (2 hops)", "Where funds from this Ethereum address went, two hops deep.", EntityKind::EthereumAddress, true),
            Op::EthBackward => ("eth-trace-backward", "Trace Ethereum backward (2 hops)", "Where this Ethereum address's funds came from, two hops back.", EntityKind::EthereumAddress, true),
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

/// Drafts for one Ethereum transaction (Blockscout v2 transaction object).
pub fn eth_tx_drafts(tx: &Value) -> Vec<Draft> {
    let mut out = Vec::new();
    let Some(hash) = tx["hash"].as_str() else { return out };
    let when = tx["timestamp"].as_str().map(str::to_string);
    let value = wei_to_eth(tx["value"].as_str().unwrap_or("0"));
    let mut t = Draft::entity(EntityKind::Transaction, hash).label(&format!("ETH tx {}", short(hash))).prop("chain", "ethereum").prop("value", &format!("{value} ETH"));
    if let Some(w) = &when {
        t = t.prop("time", w);
    }
    for k in ["status", "method", "block_number", "block"] {
        if let Some(s) = tx[k].as_str() {
            t = t.prop(k, s);
        } else if let Some(n) = tx[k].as_u64() {
            t = t.prop(k, &n.to_string());
        }
    }
    out.push(t);
    let tref = EntityRef::Key { kind: EntityKind::Transaction, value: hash.to_ascii_lowercase() };
    if let Some(from) = tx["from"]["hash"].as_str() {
        let d = Draft::entity(EntityKind::EthereumAddress, from).prop("chain", "ethereum").link(rel::SENT_FUNDS, Direction::Outgoing, tref.clone());
        out.push(with_props(d, flow("ETH", &value, when.as_deref())));
    }
    if let Some(to) = tx["to"]["hash"].as_str() {
        let d = Draft::entity(EntityKind::EthereumAddress, to).prop("chain", "ethereum").link(rel::SENT_FUNDS, Direction::Incoming, tref);
        out.push(with_props(d, flow("ETH", &value, when.as_deref())));
    }
    out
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

    fn eth_txs(&self, net: &Net, addr: &str, limit: usize, out: &mut LookupOutput) -> Result<Vec<(Value, usize)>, String> {
        let mut txs = Vec::new();
        let base = format!("{BLOCKSCOUT}/addresses/{addr}/transactions");
        let mut url = base.clone();
        for _ in 0..20 {
            let (v, ev) = self.get(net, &url, out, &format!("Transactions of {addr}"))?;
            let items = v["items"].as_array().cloned().unwrap_or_default();
            let n = items.len();
            txs.extend(items.into_iter().map(|t| (t, ev)));
            if txs.len() >= limit || n == 0 {
                break;
            }
            let Some(next) = v["next_page_params"].as_object() else { break };
            let q: Vec<String> = next.iter().map(|(k, v)| format!("{}={}", crate::net::encode_component(k), crate::net::encode_component(&v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())))).collect();
            url = format!("{base}?{}", q.join("&"));
        }
        txs.truncate(limit);
        Ok(txs)
    }

    fn trace(&self, net: &Net, start: &str, forward: bool, out: &mut LookupOutput) -> Result<(), String> {
        let per_hop = result_limit().clamp(5, 50);
        let mut frontier = vec![start.to_string()];
        let mut seen: HashSet<String> = HashSet::new();
        seen.insert(start.to_string());
        for hop in 1..=2 {
            let mut next = Vec::new();
            for addr in frontier.iter().take(if hop == 1 { 1 } else { 5 }) {
                let txs = if self.eth() { self.eth_txs(net, addr, per_hop, out)? } else { self.btc_txs(net, addr, per_hop, out)? };
                for (tx, ev) in txs {
                    let (sides_in, sides_out): (Vec<String>, Vec<String>) = if self.eth() {
                        (tx["from"]["hash"].as_str().into_iter().map(|s| s.to_ascii_lowercase()).collect(), tx["to"]["hash"].as_str().into_iter().map(|s| s.to_ascii_lowercase()).collect())
                    } else {
                        (
                            tx["vin"].as_array().into_iter().flatten().filter_map(|v| v["prevout"]["scriptpubkey_address"].as_str().map(str::to_string)).collect(),
                            tx["vout"].as_array().into_iter().flatten().filter_map(|v| v["scriptpubkey_address"].as_str().map(str::to_string)).collect(),
                        )
                    };
                    let a = if self.eth() { addr.to_ascii_lowercase() } else { addr.clone() };
                    let relevant = if forward { sides_in.contains(&a) } else { sides_out.contains(&a) };
                    if !relevant {
                        continue;
                    }
                    let drafts = if self.eth() { eth_tx_drafts(&tx) } else { btc_tx_drafts(&tx) };
                    for mut d in drafts {
                        d = d.prop("trace.hop", &hop.to_string()).prop("trace.direction", if forward { "forward" } else { "backward" }).evidence(ev);
                        out.results.push(d);
                    }
                    for other in if forward { sides_out } else { sides_in } {
                        if seen.insert(other.clone()) {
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
            }
            Op::EthTransaction => {
                let (tx, ev) = self.get(net, &format!("{BLOCKSCOUT}/transactions/{v}"), &mut out, &format!("Ethereum tx {v}"))?;
                out.results.extend(eth_tx_drafts(&tx).into_iter().map(|d| d.evidence(ev)));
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
