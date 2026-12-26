//! DNS through a DNS-over-HTTPS resolver (RFC 8484), an opt-in for each case.
//!
//! Queries are DNS wire-format messages sent with HTTP GET
//! (`?dns=<base64url>`, `Accept: application/dns-message`) to the resolver
//! set for the case. The target's name servers never see the analyst's IP
//! address, but they may still see the query itself (sent on by the
//! resolver), so the contact note says so. Not marked as contacting the
//! target, so it is allowed in Quiet mode once the case opts in.

use std::net::IpAddr;
use std::time::Duration;

use base64::Engine as _;
use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query};
use hickory_resolver::proto::rr::{Name, RecordType};
use serde_json::{json, Value};

use super::dns::{drafts_from_records, rdata_text};
use super::{Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::{EntityKind, RunInput};
use crate::net::Net;

pub const ID: &str = "dns-doh";
pub const NAME: &str = "DNS via DNS-over-HTTPS resolver";
pub const DEFAULT_RESOLVER: &str = "https://dns.quad9.net/dns-query";
/// Shown wherever this lookup is offered (wording agreed with the analyst).
pub const NOTE: &str = "Your IP is hidden, but the target's name servers may still see the query.";

pub struct DohLookup {
    spec: LookupSpec,
}

impl DohLookup {
    pub fn new() -> DohLookup {
        DohLookup {
            spec: LookupSpec {
                id: ID.into(),
                name: NAME.into(),
                version: "1".into(),
                description: "The same records as DNS, asked through the case's DNS-over-HTTPS resolver.".into(),
                accepts: vec![EntityKind::Domain, EntityKind::IpAddress],
                contacts_target: false,
                contact_note: NOTE.into(),
                source: "doh".into(),
                min_interval: Duration::from_millis(100),
                docs: "RFC 8484, RFC 1035".into(),
                suggested_grade: None,
            },
        }
    }
}

impl Default for DohLookup {
    fn default() -> Self {
        Self::new()
    }
}

/// The DNS query message for a name and record type (id 0, as RFC 8484 §4.1 recommends).
pub fn query_message(name: &Name, rt: RecordType) -> Result<Vec<u8>, String> {
    let mut m = Message::new(0, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(name.clone(), rt));
    m.to_vec().map_err(|e| e.to_string())
}

impl Lookup for DohLookup {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let resolver = net.doh_url();
        if !resolver.starts_with("https://") {
            return Err("the DNS-over-HTTPS resolver address must start with https://".into());
        }
        let (name, types): (Name, Vec<RecordType>) = match input.kind {
            EntityKind::IpAddress => {
                let ip: IpAddr = input.value.parse().map_err(|_| format!("{} is not an IP address", input.value))?;
                (Name::from(ip), vec![RecordType::PTR])
            }
            _ => (
                Name::from_ascii(format!("{}.", input.value.trim_end_matches('.'))).map_err(|e| e.to_string())?,
                vec![RecordType::A, RecordType::AAAA, RecordType::CNAME, RecordType::MX, RecordType::NS, RecordType::TXT],
            ),
        };
        let mut out = LookupOutput::default();
        let mut records: Vec<Value> = Vec::new();
        for rt in types {
            let q = query_message(&name, rt)?;
            let url = format!("{resolver}?dns={}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&q));
            let resp = net.get(&self.spec.source, &url, "application/dns-message", self.spec.min_interval).map_err(|e| e.to_string())?;
            let ev = out.add_evidence(RawEvidence::from_http(&format!("DNS-over-HTTPS {rt} answer for {}", input.value), &resp));
            if resp.status != 200 {
                out.notes.push(format!("{rt}: the resolver answered HTTP {}", resp.status));
                continue;
            }
            let msg = Message::from_vec(&resp.body).map_err(|e| format!("the resolver's answer is not a DNS message ({e})"))?;
            for rec in &msg.answers {
                records.push(json!({
                    "name": rec.name.to_string(),
                    "type": rec.record_type().to_string(),
                    "ttl": rec.ttl,
                    "data": rdata_text(&rec.data),
                    "ev": ev,
                }));
            }
        }
        drafts_from_records(input, &records, &mut out, |r| r["ev"].as_u64().unwrap_or(0) as usize);
        out.notes.push(format!("Asked through {resolver}. {NOTE}"));
        if records.is_empty() {
            out.notes.push(format!("No DNS answers for {}", input.value));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_wire_format_query() {
        let q = query_message(&Name::from_ascii("harborlane.example.").unwrap(), RecordType::A).unwrap();
        // Header: id 0, RD set, one question.
        assert_eq!(&q[0..2], &[0, 0]);
        assert_eq!(q[2] & 0x01, 0x01);
        assert_eq!(&q[4..6], &[0, 1]);
        // The name is encoded label by label.
        assert!(q.windows(11).any(|w| w == b"\x0aharborlane"));
        let back = Message::from_vec(&q).unwrap();
        assert_eq!(back.queries[0].query_type(), RecordType::A);
    }
}
