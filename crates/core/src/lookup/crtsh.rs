//! Certificate transparency search through crt.sh's JSON output.
//!
//! `https://crt.sh/?q=%25.<domain>&output=json` returns one object per
//! logged certificate (or precertificate) with, among others, `id`,
//! `issuer_name`, `common_name`, `name_value` (newline-separated names),
//! `not_before`, `not_after` and `entry_timestamp`. Names under the domain
//! become proposed subdomains. crt.sh is contacted, not the target.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde_json::Value;

use super::{input_ref, parse_json, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::{rel, Direction, EntityKind, EntityRef, RunInput};
use crate::net::{encode_component, Net};

/// More names than this are summarised rather than proposed one by one.
pub const MAX_NAMES: usize = 1500;

pub struct CrtShLookup {
    spec: LookupSpec,
}

impl CrtShLookup {
    pub fn new() -> CrtShLookup {
        CrtShLookup {
            spec: LookupSpec {
                id: "crtsh".into(),
                name: "crt.sh".into(),
                version: "1".into(),
                description: "Names under a domain seen in certificate transparency logs, with first and last certificate dates.".into(),
                accepts: vec![EntityKind::Domain],
                contacts_target: false,
                contact_note: "Contacts crt.sh (run by Sectigo), not the target.".into(),
                source: "crt.sh".into(),
                // crt.sh is a shared, free service: be gentle.
                min_interval: Duration::from_secs(5),
                docs: "https://crt.sh (JSON output), RFC 6962".into(),
                suggested_grade: None,
            },
        }
    }
}

impl Default for CrtShLookup {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Default, Debug)]
pub struct NameSeen {
    pub certs: BTreeSet<i64>,
    pub first_not_before: Option<String>,
    pub last_not_after: Option<String>,
    pub issuers: BTreeSet<String>,
    pub wildcard: bool,
}

fn issuer_short(issuer: &str) -> String {
    issuer
        .split(',')
        .find_map(|p| p.trim().strip_prefix("O=").map(|s| s.trim_matches('"').to_string()))
        .or_else(|| issuer.split(',').find_map(|p| p.trim().strip_prefix("CN=").map(str::to_string)))
        .unwrap_or_else(|| issuer.to_string())
}

/// Group crt.sh rows by name under `domain`.
pub fn group_names(rows: &[Value], domain: &str) -> BTreeMap<String, NameSeen> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let suffix = format!(".{domain}");
    let mut names: BTreeMap<String, NameSeen> = BTreeMap::new();
    for row in rows {
        let id = row["id"].as_i64().unwrap_or(0);
        let nb = row["not_before"].as_str().map(str::to_string);
        let na = row["not_after"].as_str().map(str::to_string);
        let issuer = row["issuer_name"].as_str().map(issuer_short);
        let mut all: Vec<String> = row["name_value"].as_str().unwrap_or("").split('\n').map(str::to_string).collect();
        if let Some(cn) = row["common_name"].as_str() {
            all.push(cn.to_string());
        }
        for raw in all {
            let mut n = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            let wildcard = n.starts_with("*.");
            if wildcard {
                n = n[2..].to_string();
            }
            if n.is_empty() || n.contains(' ') || n.contains('@') || !(n == domain || n.ends_with(&suffix)) {
                continue;
            }
            let seen = names.entry(n).or_default();
            seen.certs.insert(id);
            seen.wildcard |= wildcard;
            if let Some(nb) = &nb {
                if seen.first_not_before.as_ref().map(|x| nb < x).unwrap_or(true) {
                    seen.first_not_before = Some(nb.clone());
                }
            }
            if let Some(na) = &na {
                if seen.last_not_after.as_ref().map(|x| na > x).unwrap_or(true) {
                    seen.last_not_after = Some(na.clone());
                }
            }
            if let Some(i) = &issuer {
                seen.issuers.insert(i.clone());
            }
        }
    }
    names
}

pub fn read_rows(input: &RunInput, me: &EntityRef, rows: &[Value], ev: usize) -> LookupOutput {
    let mut out = LookupOutput::default();
    let domain = input.value.trim_end_matches('.').to_ascii_lowercase();
    let names = group_names(rows, &domain);
    let own = names.get(&domain);
    let mut summary = Draft::properties(me.clone(), Vec::new())
        .prop("ct.certificates", &rows.len().to_string())
        .prop("ct.names", &names.len().to_string())
        .evidence(ev)
        .quote(&format!("{} certificates naming {} distinct names under {domain}", rows.len(), names.len()));
    if let Some(o) = own {
        if let Some(nb) = &o.first_not_before {
            summary = summary.prop("ct.first_seen", nb);
        }
    }
    out.results.push(summary);
    let mut subs: Vec<(&String, &NameSeen)> = names.iter().filter(|(n, _)| **n != domain).collect();
    // Most-certified names first, so the long tail can be cut.
    subs.sort_by(|a, b| b.1.certs.len().cmp(&a.1.certs.len()).then(a.0.cmp(b.0)));
    if subs.len() > MAX_NAMES {
        out.notes.push(format!("{} names found; the {MAX_NAMES} with the most certificates are proposed. The full list is in the evidence.", subs.len()));
        subs.truncate(MAX_NAMES);
    }
    for (name, seen) in subs {
        let mut d = Draft::entity(EntityKind::Domain, name)
            .link(rel::SUBDOMAIN_OF, Direction::Outgoing, me.clone())
            .prop("ct.certificates", &seen.certs.len().to_string())
            .evidence(ev);
        if let Some(nb) = &seen.first_not_before {
            d = d.prop("ct.first_seen", nb);
        }
        if let Some(na) = &seen.last_not_after {
            d = d.prop("ct.last_expiry", na);
        }
        if !seen.issuers.is_empty() {
            d = d.prop("ct.issuers", &seen.issuers.iter().cloned().collect::<Vec<_>>().join(", "));
        }
        if seen.wildcard {
            d = d.prop("ct.wildcard", "true");
        }
        let first_id = seen.certs.iter().next().copied().unwrap_or(0);
        d = d.quote(&format!("{name} in {} certificate(s), e.g. crt.sh id {first_id}", seen.certs.len()));
        out.results.push(d);
    }
    out
}

impl Lookup for CrtShLookup {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let domain = input.value.trim_end_matches('.').to_ascii_lowercase();
        let url = format!("https://crt.sh/?q={}&output=json", encode_component(&format!("%.{domain}")));
        let resp = net.get(&self.spec.source, &url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("crt.sh certificates for {domain}"), &resp));
        if resp.status != 200 {
            return Err(format!("crt.sh returned HTTP {} (it is often busy; try again shortly)", resp.status));
        }
        if resp.truncated {
            return Err("crt.sh returned more data than Bananalyst keeps for one lookup".into());
        }
        let v = parse_json(&resp, "crt.sh")?;
        let rows = v.as_array().cloned().unwrap_or_default();
        let mut parsed = read_rows(input, &input_ref(input), &rows, ev);
        parsed.evidence = out.evidence;
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn groups_names_and_ignores_outsiders() {
        let rows = vec![
            json!({"id": 1, "issuer_name": "C=US, O=Example CA, CN=R1", "common_name": "harborlane.example",
                   "name_value": "harborlane.example\nwww.harborlane.example", "not_before": "2024-01-01T00:00:00", "not_after": "2024-04-01T00:00:00"}),
            json!({"id": 2, "issuer_name": "C=US, O=Example CA, CN=R1", "common_name": "*.harborlane.example",
                   "name_value": "*.harborlane.example\nmail.harborlane.example\nevil-harborlane.example", "not_before": "2023-06-01T00:00:00", "not_after": "2023-09-01T00:00:00"}),
        ];
        let g = group_names(&rows, "harborlane.example");
        assert_eq!(g.keys().cloned().collect::<Vec<_>>(), vec!["harborlane.example", "mail.harborlane.example", "www.harborlane.example"]);
        let apex = &g["harborlane.example"];
        assert_eq!(apex.certs.len(), 2);
        assert!(apex.wildcard);
        assert_eq!(apex.first_not_before.as_deref(), Some("2023-06-01T00:00:00"));
        assert!(apex.issuers.contains("Example CA"));

        let input = RunInput::new(None, EntityKind::Domain, "harborlane.example");
        let out = read_rows(&input, &input_ref(&input), &rows, 0);
        assert_eq!(out.results.len(), 3); // summary + 2 subdomains
    }
}
