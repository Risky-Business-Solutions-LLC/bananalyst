//! DNS resolution through the system's configured resolver.
//!
//! Domains: A, AAAA, CNAME, MX, NS and TXT. IP addresses: PTR.
//! Marked as contacting the target: queries are passed on to the domain's own
//! authoritative name servers, which the target may run and log.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::Utc;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::TokioResolver;
use serde_json::{json, Value};

use super::{input_ref, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::{rel, Direction, EntityKind, RunInput};
use crate::net::Net;

struct SharedDns {
    handle: tokio::runtime::Handle,
    resolver: Arc<TokioResolver>,
}

pub struct DnsLookup {
    spec: LookupSpec,
    shared: OnceLock<Result<SharedDns, String>>,
}

impl DnsLookup {
    pub fn new() -> DnsLookup {
        DnsLookup {
            spec: LookupSpec {
                id: "dns".into(),
                name: "DNS".into(),
                version: "1".into(),
                description: "Resolve a domain's addresses, mail and name servers, aliases and text records; reverse-resolve an IP address.".into(),
                accepts: vec![EntityKind::Domain, EntityKind::IpAddress],
                contacts_target: true,
                contact_note: "Your DNS resolver forwards the query to the domain's own name servers, which the target may operate and log.".into(),
                source: "dns".into(),
                min_interval: Duration::from_millis(50),
                docs: "RFC 1034, RFC 1035".into(),
                suggested_grade: None,
            },
            shared: OnceLock::new(),
        }
    }

    fn shared(&self) -> Result<&SharedDns, String> {
        let res = self.shared.get_or_init(|| {
            let (tx, rx) = std::sync::mpsc::sync_channel::<Result<SharedDns, String>>(1);
            std::thread::Builder::new()
                .name("dns-reactor".into())
                .spawn(move || {
                    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                        Ok(rt) => rt,
                        Err(e) => {
                            let _ = tx.send(Err(e.to_string()));
                            return;
                        }
                    };
                    let resolver = rt.block_on(async {
                        TokioResolver::builder_tokio().map_err(|e| e.to_string())?.build().map_err(|e| e.to_string())
                    });
                    match resolver {
                        Ok(resolver) => {
                            let _ = tx.send(Ok(SharedDns { handle: rt.handle().clone(), resolver: Arc::new(resolver) }));
                            rt.block_on(std::future::pending::<()>());
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                        }
                    }
                })
                .map_err(|e| e.to_string())?;
            rx.recv().map_err(|e| e.to_string())?
        });
        res.as_ref().map_err(Clone::clone)
    }
}

impl Default for DnsLookup {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn trim_name(s: &str) -> String {
    s.trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn rdata_text(r: &RData) -> String {
    match r {
        RData::TXT(t) => t.txt_data.iter().map(|b| String::from_utf8_lossy(b).into_owned()).collect::<Vec<_>>().join(""),
        other => other.to_string(),
    }
}

impl Lookup for DnsLookup {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn refuses_proxy(&self, proxy: &str) -> Option<String> {
        Some(format!(
            "DNS asks this computer's own DNS server, which does not go through {}. Turn on \u{201c}{}\u{201d} in Settings > This Case and use that instead.",
            crate::net::proxy_name(proxy),
            super::doh::NAME
        ))
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        super::case_proxy(self, net)?;
        let shared = self.shared()?;
        let resolver = shared.resolver.clone();
        let input_cloned = input.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<LookupOutput, String>>(1);
        shared.handle.spawn(async move {
            let res = async move {
                let mut out = LookupOutput::default();
                let mut records: Vec<Value> = Vec::new();
                let mut errors: Vec<Value> = Vec::new();
                let retrieved_at = Utc::now();

                match input_cloned.kind {
                    EntityKind::IpAddress => {
                        let ip: IpAddr = input_cloned.value.parse().map_err(|_| format!("{} is not an IP address", input_cloned.value))?;
                        match resolver.reverse_lookup(ip).await {
                            Ok(l) => {
                                for rec in l.answers() {
                                    records.push(json!({"name": rec.name.to_string(), "type": "PTR", "ttl": rec.ttl, "data": rdata_text(&rec.data)}));
                                }
                            }
                            Err(e) => errors.push(json!({"type": "PTR", "error": e.to_string()})),
                        }
                    }
                    _ => {
                        let name = format!("{}.", input_cloned.value.trim_end_matches('.'));
                        let rts = [RecordType::A, RecordType::AAAA, RecordType::CNAME, RecordType::MX, RecordType::NS, RecordType::TXT];
                        let handles: Vec<_> = rts
                            .into_iter()
                            .map(|rt| {
                                let res = resolver.clone();
                                let n = name.clone();
                                tokio::spawn(async move { (rt, res.lookup(n.as_str(), rt).await) })
                            })
                            .collect();
                        for h in handles {
                            if let Ok((rt, res)) = h.await {
                                match res {
                                    Ok(l) => {
                                        for rec in l.answers() {
                                            records.push(json!({
                                                "name": rec.name.to_string(),
                                                "type": rec.record_type().to_string(),
                                                "ttl": rec.ttl,
                                                "data": rdata_text(&rec.data),
                                            }));
                                        }
                                    }
                                    Err(e) => errors.push(json!({"type": rt.to_string(), "error": e.to_string()})),
                                }
                            }
                        }
                    }
                }

                let raw = json!({"query": input_cloned.value, "resolver": "system", "retrieved_at": crate::util::rfc3339(&retrieved_at), "answers": records, "errors": errors});
                let ev = out.add_evidence(RawEvidence {
                    title: format!("DNS answers for {}", input_cloned.value),
                    url: None,
                    final_url: None,
                    request_key: None,
                    media_type: Some("application/json".into()),
                    bytes: serde_json::to_vec_pretty(&raw).expect("json"),
                    http_status: None,
                    headers: Vec::new(),
                    retrieved_at,
                    from_cache: false,
                });

                drafts_from_records(&input_cloned, &records, &mut out, |_| ev);
                Ok(out)
            }
            .await;
            let _ = tx.send(res);
        });
        rx.recv().map_err(|e| e.to_string())?
    }
}

/// Turn DNS answers (as JSON objects with name, type, ttl, data) into
/// proposed results. `ev_for` gives the evidence index for an answer.
pub(crate) fn drafts_from_records(input: &RunInput, records: &[Value], out: &mut LookupOutput, ev_for: impl Fn(&Value) -> usize) {
    let me = input_ref(input);
    let mut txt = Vec::new();
    for r in records {
        let (Some(t), Some(data)) = (r["type"].as_str(), r["data"].as_str()) else { continue };
        // Only answers for the queried name (CNAME chains add others).
        let quote = format!("{} {} {}", r["name"].as_str().unwrap_or(""), t, data);
        let d = match t {
            "A" | "AAAA" => Some(
                Draft::entity(EntityKind::IpAddress, data).link(rel::RESOLVES_TO, Direction::Incoming, me.clone()).prop("dns.record", t),
            ),
            "CNAME" => Some(Draft::entity(EntityKind::Domain, &trim_name(data)).link(rel::ALIAS_OF, Direction::Incoming, me.clone())),
            "MX" => {
                let host = data.split_whitespace().last().unwrap_or(data);
                Some(Draft::entity(EntityKind::Domain, &trim_name(host)).link(rel::HAS_MAIL_SERVER, Direction::Incoming, me.clone()))
            }
            "NS" => Some(Draft::entity(EntityKind::Domain, &trim_name(data)).link(rel::HAS_NAME_SERVER, Direction::Incoming, me.clone())),
            "PTR" => Some(Draft::entity(EntityKind::Domain, &trim_name(data)).link(rel::REVERSE_DNS, Direction::Incoming, me.clone())),
            "TXT" => {
                txt.push(data.to_string());
                None
            }
            _ => None,
        };
        // A "null MX" or empty target names nothing (RFC 7505).
        let d = d.filter(|d| !matches!(&d.item, crate::model::ProposedItem::Entity { value, .. } if value.is_empty()));
        if let Some(d) = d {
            let d = d.evidence(ev_for(r)).quote(&quote);
            if !out.results.iter().any(|x| x.item == d.item) {
                out.results.push(d);
            }
        }
    }
    if !txt.is_empty() {
        let mut d = Draft::properties(me.clone(), Vec::new());
        for r in records.iter().filter(|r| r["type"] == "TXT") {
            let e = ev_for(r);
            if !d.evidence.contains(&e) {
                d = d.evidence(e);
            }
        }
        for t in txt {
            d = d.prop("dns.txt", &t);
        }
        out.results.push(d);
    }
    if records.is_empty() {
        out.notes.push(format!("No DNS answers for {}", input.value));
    }
}
