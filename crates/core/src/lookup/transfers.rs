//! What a blockchain transaction moved, as items and links.
//!
//! One transaction can pay several addresses, or one address several times,
//! in several assets. Each address gets one link for each direction and
//! asset, with the total. The link also names the parts ("500 USDC to
//! <address>"): the lists of two addresses show different parts of the same
//! transaction, and with their names a part that both show counts once
//! ([`Relationship::learn`]).

use serde_json::Value;

use super::chain::{flow, short, with_props};
use super::tron_sol::{json_str, scaled};
use super::{clean_single_line, Draft};
use crate::model::*;
use crate::util::{add_decimals, compare_decimals, shorten};

/// Addresses that belong to nobody: tokens "from" them are newly issued, and
/// tokens "to" them destroyed.
const NOBODY: [&str; 3] = ["", "0x0000000000000000000000000000000000000000", "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"];

pub(crate) fn is_nobody(address: &str) -> bool {
    NOBODY.contains(&address)
}

/// How many transfers a transaction's own item lists.
const LISTED: usize = 10;

/// One movement of an asset from one address to another.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Transfer {
    pub from: String,
    pub to: String,
    /// A decimal string, never a float.
    pub amount: String,
    pub asset: String,
}

/// Everything one transaction moved, or tried to move.
pub(crate) struct Moved {
    /// One entry for each sender, receiver and asset.
    pairs: Vec<Transfer>,
    failed: bool,
}

impl Moved {
    pub fn new(transfers: impl IntoIterator<Item = Transfer>, failed: bool) -> Moved {
        let mut pairs: Vec<Transfer> = Vec::new();
        for t in transfers {
            match pairs.iter_mut().find(|p| p.from == t.from && p.to == t.to && p.asset == t.asset) {
                Some(p) => p.amount = add_decimals(&p.amount, &t.amount).unwrap_or(t.amount),
                None => pairs.push(t),
            }
        }
        Moved { pairs, failed }
    }

    /// The asset, when the transaction moved only one.
    pub fn only_asset(&self) -> Option<&str> {
        let first = self.pairs.first()?.asset.as_str();
        self.pairs.iter().all(|p| p.asset == first).then_some(first)
    }

    /// Say on the transaction's own item what it moved.
    pub fn describe(&self, mut tx: Draft) -> Draft {
        let (value, transfer) = if self.failed { ("attempted_value", "attempted_transfer") } else { ("value", "transfer") };
        if let [only] = self.pairs.as_slice() {
            return tx.prop(value, &format!("{} {}", only.amount, only.asset));
        }
        for p in self.pairs.iter().take(LISTED) {
            tx = tx.prop(transfer, &format!("{} {} from {} to {}", p.amount, p.asset, party(&p.from), party(&p.to)));
        }
        if self.pairs.len() > LISTED {
            tx = tx.prop("transfers", &format!("{} in all, {LISTED} listed here", self.pairs.len()));
        }
        tx
    }

    /// The addresses on both sides, with what each sent and received.
    pub fn sides(&self, kind: EntityKind, chain: &str, txid: &str, when: Option<&str>) -> Vec<Draft> {
        struct Side<'a> {
            who: &'a str,
            direction: Direction,
            link: &'static str,
            asset: &'a str,
            total: String,
            parts: Vec<(String, String)>,
        }
        let mut sides: Vec<Side> = Vec::new();
        for p in &self.pairs {
            // Nothing was sent when the transaction failed, nor by a transfer of nothing.
            let (link, part) = match compare_decimals(&p.amount, "0") {
                _ if self.failed => (rel::ATTEMPTED_PAYMENT, "attempted"),
                Some(std::cmp::Ordering::Equal) => (rel::ZERO_VALUE_TRANSFER, AMOUNT_PART),
                _ => (rel::SENT_FUNDS, AMOUNT_PART),
            };
            for (who, direction, word, other) in [(&p.from, Direction::Outgoing, "to", &p.to), (&p.to, Direction::Incoming, "from", &p.from)] {
                if is_nobody(who) {
                    continue;
                }
                let part = (part.to_string(), format!("{} {} {word} {}", p.amount, p.asset, party(other)));
                match sides.iter_mut().find(|s| s.who == who && s.direction == direction && s.link == link && s.asset == p.asset) {
                    Some(s) => {
                        s.total = add_decimals(&s.total, &p.amount).unwrap_or_else(|| p.amount.clone());
                        s.parts.push(part);
                    }
                    None => sides.push(Side { who, direction, link, asset: &p.asset, total: p.amount.clone(), parts: vec![part] }),
                }
            }
        }
        let tx = EntityRef::Key { kind: EntityKind::Transaction, value: txid.to_string() };
        sides
            .into_iter()
            .map(|s| {
                let mut props = s.parts;
                if s.link == rel::SENT_FUNDS {
                    props.extend(flow(s.asset, &s.total, when));
                } else if let Some(w) = when {
                    props.push(("occurred_at".into(), w.to_string()));
                }
                with_props(Draft::entity(kind, s.who).prop("chain", chain).link(s.link, s.direction, tx.clone()), props)
            })
            .collect()
    }
}

fn party(address: &str) -> &str {
    if address.is_empty() { "nobody" } else { address }
}

/// How a token is called next to an amount. Anybody can issue a token called
/// USDT, so only the contracts in `known` go by a plain name.
pub(crate) fn token_name(symbol: Option<&str>, contract: &str, known: &[(&str, &str)]) -> String {
    if let Some((_, name)) = known.iter().find(|(c, _)| *c == contract) {
        return name.to_string();
    }
    match symbol.map(clean_single_line).filter(|s| !s.is_empty()) {
        Some(s) if contract.is_empty() => shorten(&s, 20),
        Some(s) => format!("{} ({})", shorten(&s, 20), short(contract)),
        None => format!("token {}", short(contract)),
    }
}

/// An amount given in a token's smallest unit, and what it counts. When the
/// answer does not say how many decimals the token has, it stays in that unit.
pub(crate) fn token_amount(raw: &Value, decimals: Option<u8>, name: String) -> Option<(String, String)> {
    let raw = json_str(raw).filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))?;
    Some(match decimals {
        Some(d) => (scaled(&raw, d.into()), name),
        None => (scaled(&raw, 0), format!("smallest units of {name}")),
    })
}

/// Rows of an answer grouped by their transaction, in the order they came.
pub(crate) fn by_transaction<R>(rows: impl IntoIterator<Item = R>, id: impl Fn(&R) -> Option<String>) -> Vec<(String, Vec<R>)> {
    let mut groups: Vec<(String, Vec<R>)> = Vec::new();
    for row in rows {
        let Some(id) = id(&row) else { continue };
        match groups.iter_mut().find(|(known, _)| *known == id) {
            Some((_, rows)) => rows.push(row),
            None => groups.push((id, vec![row])),
        }
    }
    groups
}

/// When a list of transfers was cut, its last transaction may have more of
/// them, and the sum of some would pass for the whole. Leave that transaction
/// out. When it is the only one it stays, and the note says what is missing.
pub(crate) fn leave_out_cut_transaction<R>(rows: &mut Vec<R>, id: impl Fn(&R) -> Option<String>) -> Option<String> {
    let last = id(rows.last()?);
    if rows.iter().any(|r| id(r) != last) {
        rows.retain(|r| id(r) != last);
        return None;
    }
    let read = rows.len();
    Some(format!("Transaction {} has more transfers than the {read} that were read, so its amounts are too low. Raise the number of results per lookup to read more.", short(&last?)))
}
