//! Zero-key blockchain extensions:
//!
//! * **Smart contract (Blockscout & Sourcify)** (`smart-contract`): Inspects
//!   EVM smart contracts and ERC-20/721/1155 tokens on Ethereum mainnet via
//!   Blockscout API v2 (`addresses`, `smart-contracts`, `tokens`) and Sourcify
//!   v2 source verification. Links deployer address, creation transaction and
//!   proxy implementation contracts.
//! * **Solana address (Public RPC)** (`solana-rpc`): Zero-key Solana mainnet
//!   lookup via official Solana JSON-RPC (`getAccountInfo`,
//!   `getTokenAccountsByOwner`, `getSignaturesForAddress`).

use std::time::Duration;

use serde_json::{json, Value};

use super::chain::{rfc3339_from_unix, short};
use super::tron_sol::{scaled, sol_asset};
use super::{input_ref, parse_json, result_limit, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::extract;
use crate::model::*;
use crate::net::Net;

const BLOCKSCOUT: &str = "https://eth.blockscout.com/api/v2";
const SOURCIFY: &str = "https://sourcify.dev/server/v2/contract/1";
const SOLANA_RPC: &str = "https://api.mainnet-beta.solana.com";

// ---------------------------------------------------------------------------
// 1. Smart Contract (Blockscout & Sourcify)
// ---------------------------------------------------------------------------

pub struct SmartContractLookup {
    spec: LookupSpec,
}

impl SmartContractLookup {
    pub fn new() -> SmartContractLookup {
        SmartContractLookup {
            spec: LookupSpec {
                id: "smart-contract".into(),
                name: "Smart contract (Blockscout & Sourcify)".into(),
                version: "1".into(),
                description: "Inspects an Ethereum smart contract or token (compiler, verification status on Blockscout & Sourcify, deployer address, creation transaction, proxy implementations and ERC-20 token stats).".into(),
                accepts: vec![EntityKind::SmartContract, EntityKind::TetherAddress],
                contacts_target: false,
                contact_note: "Contacts the public Blockscout and Sourcify APIs, not the target.".into(),
                source: "smart-contract".into(),
                min_interval: Duration::from_millis(500),
                docs: "https://docs.blockscout.com/devs/apis/rest, https://docs.sourcify.dev/".into(),
                suggested_grade: Some(Grading::new(Reliability::A, Credibility::ProbablyTrue)),
            },
        }
    }
}

impl Default for SmartContractLookup {
    fn default() -> Self {
        Self::new()
    }
}

pub fn blockscout_contract_parse(addr_v: Option<&Value>, sc_v: Option<&Value>, tok_v: Option<&Value>, sourcify_v: Option<&Value>, input: &RunInput) -> Vec<Draft> {
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = vec![("chain".to_string(), "ethereum".to_string())];

    if let Some(a) = addr_v {
        if let Some(is_c) = a["is_contract"].as_bool() {
            props.push(("contract.is_contract".into(), if is_c { "yes".into() } else { "no (EOA)".into() }));
        }
        if let Some(n) = a["name"].as_str().filter(|s| !s.is_empty()) {
            props.push(("contract.name".into(), n.to_string()));
        }
        if let Some(ver) = a["is_verified"].as_bool() {
            props.push(("contract.blockscout_verified".into(), if ver { "yes".into() } else { "no".into() }));
        }
        if a["is_scam"].as_bool() == Some(true) {
            props.push(("contract.blockscout_scam_flag".into(), "true".into()));
        }
        if let Some(rep) = a["reputation"].as_str().filter(|s| !s.is_empty()) {
            props.push(("contract.reputation".into(), rep.to_string()));
        }
        if let Some(pt) = a["proxy_type"].as_str().filter(|s| !s.is_empty()) {
            props.push(("contract.proxy_type".into(), pt.to_string()));
        }
        if let Some(creator) = a["creator_address_hash"].as_str().filter(|s| !s.is_empty()) {
            props.push(("contract.creator".into(), creator.to_ascii_lowercase()));
            out.push(
                Draft::entity(EntityKind::EthereumAddress, creator)
                    .link("deployed_contract", Direction::Outgoing, me.clone())
                    .prop("chain", "ethereum")
                    .prop("source", "Blockscout")
                    .quote(&format!("Deployer of {}: {creator}", input.value)),
            );
        }
        if let Some(tx) = a["creation_transaction_hash"].as_str().filter(|s| !s.is_empty()) {
            out.push(
                Draft::entity(EntityKind::Transaction, tx)
                    .label(&format!("Deploy tx {}", short(tx)))
                    .link("created_in_tx", Direction::Incoming, me.clone())
                    .prop("chain", "ethereum")
                    .prop("source", "Blockscout")
                    .quote(&format!("Creation transaction of {}: {tx}", input.value)),
            );
        }
        for imp in a["implementations"].as_array().into_iter().flatten() {
            if let Some(ih) = imp["address"].as_str().or_else(|| imp["address_hash"].as_str()) {
                let mut d = Draft::entity(EntityKind::SmartContract, ih)
                    .link("proxy_implementation", Direction::Incoming, me.clone())
                    .prop("chain", "ethereum")
                    .prop("source", "Blockscout");
                if let Some(inm) = imp["name"].as_str().filter(|s| !s.is_empty()) {
                    d = d.label(&format!("{inm} ({})", short(ih))).prop("contract.name", inm);
                }
                out.push(d);
            }
        }
    }

    if let Some(sc) = sc_v {
        for (k, pk) in [
            ("name", "contract.name"),
            ("language", "contract.language"),
            ("compiler_version", "contract.compiler"),
            ("evm_version", "contract.evm_version"),
            ("license_type", "contract.license"),
            ("verified_at", "contract.verified_at"),
            ("proxy_type", "contract.proxy_type"),
        ] {
            if let Some(s) = sc[k].as_str().filter(|s| !s.is_empty() && *s != "none") {
                if !props.iter().any(|(ek, _)| ek == pk) {
                    props.push((pk.to_string(), s.to_string()));
                }
            }
        }
        if let Some(opt) = sc["optimization_enabled"].as_bool() {
            props.push(("contract.optimization".into(), if opt { "enabled".into() } else { "disabled".into() }));
        }
    }

    let tok = tok_v.or_else(|| addr_v.and_then(|a| a["token"].is_object().then_some(&a["token"])));
    if let Some(t) = tok {
        for (k, pk) in [
            ("name", "token.name"),
            ("symbol", "token.symbol"),
            ("type", "token.standard"),
            ("decimals", "token.decimals"),
            ("holders_count", "token.holders"),
            ("exchange_rate", "token.usd_price"),
            ("circulating_market_cap", "token.market_cap_usd"),
        ] {
            if let Some(s) = t[k].as_str().filter(|s| !s.is_empty()) {
                props.push((pk.to_string(), s.to_string()));
            }
        }
        if let Some(raw_sup) = t["total_supply"].as_str().filter(|s| !s.is_empty()) {
            let dec = t["decimals"].as_str().and_then(|d| d.parse::<u32>().ok()).unwrap_or(0);
            let sym = t["symbol"].as_str().unwrap_or("");
            let pretty = if dec > 0 { scaled(raw_sup, dec) } else { raw_sup.to_string() };
            props.push(("token.total_supply".into(), if sym.is_empty() { pretty } else { format!("{pretty} {sym}") }));
        }
    }

    if let Some(s) = sourcify_v {
        if let Some(m) = s["match"].as_str().or_else(|| s["runtimeMatch"].as_str()) {
            props.push(("sourcify.match".into(), m.to_string()));
        }
        if let Some(va) = s["verifiedAt"].as_str() {
            props.push(("sourcify.verified_at".into(), va.to_string()));
        }
    }

    if props.len() > 1 {
        let name = props.iter().find(|(k, _)| k == "contract.name" || k == "token.name").map(|(_, v)| v.clone()).unwrap_or_else(|| input.value.clone());
        out.insert(0, Draft::properties(me, props).quote(&format!("Smart contract {name} ({})", input.value)));
    }
    out
}

impl Lookup for SmartContractLookup {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let addr = input.value.trim();
        if !crate::model::is_ethereum_hex(addr) {
            return Err("smart-contract lookup requires an Ethereum 0x address (42 characters)".into());
        }
        let mut out = LookupOutput::default();
        let mut ev_ids: Vec<usize> = Vec::new();

        // 1. Blockscout address summary (creator, creation tx, embedded token)
        let r_addr = net.get("smart-contract:blockscout", &format!("{BLOCKSCOUT}/addresses/{addr}"), "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        if r_addr.status == 404 {
            out.notes.push("Blockscout has no record for this contract address.".into());
            return Ok(out);
        }
        if r_addr.status != 200 {
            return Err(format!("Blockscout returned HTTP {}", r_addr.status));
        }
        let addr_v = parse_json(&r_addr, "Blockscout address")?;
        let ev_addr = out.add_evidence(RawEvidence::from_http(&format!("Blockscout address {addr}"), &r_addr));
        ev_ids.push(ev_addr);

        // 2. Blockscout smart-contract metadata (optional — 404 if unverified)
        let mut sc_v = None;
        if let Ok(r_sc) = net.get("smart-contract:blockscout", &format!("{BLOCKSCOUT}/smart-contracts/{addr}"), "application/json", self.spec.min_interval) {
            if r_sc.status == 200 {
                if let Ok(v) = parse_json(&r_sc, "Blockscout smart-contract") {
                    ev_ids.push(out.add_evidence(RawEvidence::from_http(&format!("Blockscout smart contract {addr}"), &r_sc)));
                    sc_v = Some(v);
                }
            }
        }

        // 3. Blockscout token endpoint (only if embedded token was absent)
        let mut tok_v = None;
        if !addr_v["token"].is_object() {
            if let Ok(r_tok) = net.get("smart-contract:blockscout", &format!("{BLOCKSCOUT}/tokens/{addr}"), "application/json", self.spec.min_interval) {
                if r_tok.status == 200 {
                    if let Ok(v) = parse_json(&r_tok, "Blockscout token") {
                        ev_ids.push(out.add_evidence(RawEvidence::from_http(&format!("Blockscout token {addr}"), &r_tok)));
                        tok_v = Some(v);
                    }
                }
            }
        }

        // 4. Sourcify v2 source verification
        let mut sourcify_v = None;
        if let Ok(r_src) = net.get("smart-contract:sourcify", &format!("{SOURCIFY}/{addr}"), "application/json", Duration::from_millis(500)) {
            if r_src.status == 200 {
                if let Ok(v) = parse_json(&r_src, "Sourcify") {
                    ev_ids.push(out.add_evidence(RawEvidence::from_http(&format!("Sourcify verification for {addr}"), &r_src)));
                    sourcify_v = Some(v);
                }
            }
        }

        for mut d in blockscout_contract_parse(Some(&addr_v), sc_v.as_ref(), tok_v.as_ref(), sourcify_v.as_ref(), input) {
            match &d.item {
                ProposedItem::Properties { .. } => {
                    for &ev in &ev_ids {
                        d = d.evidence(ev);
                    }
                }
                ProposedItem::Entity { .. } => {
                    d = d.evidence(ev_addr);
                }
            }
            out.results.push(d);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 2. Solana Public JSON-RPC (Zero-key)
// ---------------------------------------------------------------------------

pub struct SolanaRpc {
    spec: LookupSpec,
}

impl SolanaRpc {
    pub fn new() -> SolanaRpc {
        SolanaRpc {
            spec: LookupSpec {
                id: "solana-rpc".into(),
                name: "Solana address (Public RPC)".into(),
                version: "1".into(),
                description: "Zero-key Solana mainnet lookup: SOL balance, owner program, SPL token holdings (USDT, USDC and others) and recent transaction signatures with timestamps.".into(),
                accepts: vec![EntityKind::SolanaAddress, EntityKind::TetherAddress],
                contacts_target: false,
                contact_note: "Contacts the official public Solana mainnet JSON-RPC endpoint, not the target.".into(),
                source: "solana-rpc".into(),
                min_interval: Duration::from_millis(1000),
                docs: "https://solana.com/docs/rpc/http".into(),
                suggested_grade: Some(Grading::new(Reliability::A, Credibility::Confirmed)),
            },
        }
    }

    fn rpc(&self, net: &Net, method: &str, params: Value, out: &mut LookupOutput, title: &str) -> Result<(Value, usize), String> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let r = net.post_with(&self.spec.source, SOLANA_RPC, "application/json", &[], body.as_bytes(), self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status != 200 {
            return Err(format!("Solana RPC returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "Solana RPC")?;
        if let Some(err) = v.get("error") {
            return Err(format!("Solana RPC error: {}", err["message"].as_str().unwrap_or("request failed")));
        }
        let ev = out.add_evidence(RawEvidence::from_http(title, &r));
        Ok((v, ev))
    }
}

impl Default for SolanaRpc {
    fn default() -> Self {
        Self::new()
    }
}

pub fn solana_rpc_account_props(v: &Value) -> Vec<(String, String)> {
    let mut props = vec![("chain".to_string(), "solana".to_string())];
    let val = &v["result"]["value"];
    if val.is_null() {
        props.push(("sol.balance".into(), "0 SOL (unfunded / closed account)".into()));
        return props;
    }
    if let Some(lamports) = val["lamports"].as_u64() {
        props.push(("sol.balance".into(), format!("{} SOL", scaled(&lamports.to_string(), 9))));
    }
    if let Some(owner) = val["owner"].as_str() {
        let owner_label = match owner {
            "11111111111111111111111111111111" => "System Program (1111…1111)".to_string(),
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA" => "SPL Token Program".to_string(),
            other => other.to_string(),
        };
        props.push(("sol.owner_program".into(), owner_label));
    }
    if val["executable"].as_bool() == Some(true) {
        props.push(("sol.program".into(), "yes (executable)".into()));
    }
    if let Some(space) = val["space"].as_u64() {
        if space > 0 {
            props.push(("sol.data_bytes".into(), space.to_string()));
        }
    }
    props
}

pub fn solana_rpc_tokens_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut balances = Vec::new();
    for entry in v["result"]["value"].as_array().into_iter().flatten() {
        let info = &entry["account"]["data"]["parsed"]["info"];
        let Some(mint) = info["mint"].as_str() else { continue };
        let amt_str = info["tokenAmount"]["uiAmountString"].as_str().unwrap_or("0");
        if amt_str == "0" || amt_str == "0.0" {
            continue;
        }
        let asset = sol_asset(mint);
        balances.push(format!("{amt_str} {asset}"));
        out.push(
            Draft::entity(EntityKind::SmartContract, mint)
                .label(&format!("SPL {asset} ({})", short(mint)))
                .link("holds_token", Direction::Incoming, me.clone())
                .prop("chain", "solana")
                .prop("token.balance", &format!("{amt_str} {asset}"))
                .prop("source", "Solana Public RPC")
                .quote(&format!("Holds {amt_str} {asset} (mint {mint})")),
        );
    }
    if !balances.is_empty() {
        out.insert(0, Draft::properties(me, vec![("sol.spl_balances".into(), balances.join(", "))]).quote(&format!("SPL tokens: {}", balances.join(", "))));
    }
    out
}

pub fn solana_rpc_sigs_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let me = input_ref(input);
    let mut out = Vec::new();
    for s in v["result"].as_array().into_iter().flatten() {
        let Some(sig) = s["signature"].as_str() else { continue };
        let when = s["blockTime"].as_i64().and_then(rfc3339_from_unix);
        let status = if s["err"].is_null() { "ok" } else { "failed" };
        let mut d = Draft::entity(EntityKind::Transaction, sig)
            .label(&format!("SOL tx {}", short(sig)))
            .prop("chain", "solana")
            .prop("status", status)
            .prop("source", "Solana Public RPC")
            .link("involved_in_tx", Direction::Incoming, me.clone())
            .quote(&format!("Solana tx {} ({status})", short(sig)));
        if let Some(slot) = s["slot"].as_u64() {
            d = d.prop("slot", &slot.to_string());
        }
        if let Some(w) = &when {
            d = d.prop("time", w);
            if let ProposedItem::Entity { links, .. } = &mut d.item {
                if let Some(l) = links.last_mut() {
                    l.properties.push(("occurred_at".into(), w.clone()));
                }
            }
        }
        out.push(d);
    }
    out
}

impl Lookup for SolanaRpc {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let addr = input.value.trim();
        if !extract::solana_shaped(addr) {
            return Err("this is not a Solana address (Base58, 32 bytes)".into());
        }
        let mut out = LookupOutput::default();
        // 1. Account info & SOL balance
        let (acct, ev1) = self.rpc(net, "getAccountInfo", json!([addr, {"encoding": "jsonParsed"}]), &mut out, &format!("Solana account {addr}"))?;
        out.results.push(Draft::properties(input_ref(input), solana_rpc_account_props(&acct)).evidence(ev1).quote(&format!("Solana RPC account {addr}")));

        // 2. SPL token balances
        if let Ok((toks, ev2)) = self.rpc(
            net,
            "getTokenAccountsByOwner",
            json!([addr, {"programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"}, {"encoding": "jsonParsed"}]),
            &mut out,
            &format!("Solana SPL tokens of {addr}"),
        ) {
            out.results.extend(solana_rpc_tokens_parse(&toks, input).into_iter().map(|d| d.evidence(ev2)));
        }

        // 3. Recent signatures (capped to keep public RPC fast & polite)
        let lim = result_limit().clamp(1, 25);
        if let Ok((sigs, ev3)) = self.rpc(net, "getSignaturesForAddress", json!([addr, {"limit": lim}]), &mut out, &format!("Solana recent signatures of {addr}")) {
            out.results.extend(solana_rpc_sigs_parse(&sigs, input).into_iter().map(|d| d.evidence(ev3)));
        }
        Ok(out)
    }
}
