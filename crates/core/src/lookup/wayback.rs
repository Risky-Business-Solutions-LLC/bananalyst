//! Internet Archive Wayback Machine availability.
//!
//! `https://archive.org/wayback/available?url=<url>[&timestamp=YYYYMMDDhhmmss]`
//! returns `{"archived_snapshots": {"closest": {"available": true, "url": ...,
//! "timestamp": "20130919044612", "status": "200"}}}`, or an empty
//! `archived_snapshots` object when nothing is archived. Two requests are
//! made: the snapshot closest to now, and the one closest to 1996 (the
//! earliest). The Internet Archive is contacted, not the target.

use std::time::Duration;

use serde_json::Value;

use super::{input_ref, parse_json, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::{rel, Direction, EntityKind, EntityRef, RunInput};
use crate::net::{encode_component, Net};

pub struct WaybackLookup {
    spec: LookupSpec,
}

impl WaybackLookup {
    pub fn new() -> WaybackLookup {
        WaybackLookup {
            spec: LookupSpec {
                id: "wayback".into(),
                name: "Wayback".into(),
                version: "1".into(),
                description: "The earliest and the latest archived copies of a domain or URL in the Internet Archive.".into(),
                accepts: vec![EntityKind::Domain, EntityKind::Url],
                contacts_target: false,
                contact_note: "Contacts the Internet Archive, not the target.".into(),
                source: "wayback".into(),
                min_interval: Duration::from_millis(1500),
                docs: "https://archive.org/help/wayback_api.php".into(),
                suggested_grade: None,
            },
        }
    }
}

impl Default for WaybackLookup {
    fn default() -> Self {
        Self::new()
    }
}

/// "20130919044612" -> "2013-09-19 04:46:12 UTC"
pub fn pretty_timestamp(ts: &str) -> String {
    if ts.len() >= 14 && ts.chars().all(|c| c.is_ascii_digit()) {
        format!("{}-{}-{} {}:{}:{} UTC", &ts[0..4], &ts[4..6], &ts[6..8], &ts[8..10], &ts[10..12], &ts[12..14])
    } else {
        ts.to_string()
    }
}

/// The closest snapshot in an availability response: (url, timestamp, status).
pub fn closest(v: &Value) -> Option<(String, String, String)> {
    let c = &v["archived_snapshots"]["closest"];
    if c["available"].as_bool() != Some(true) {
        return None;
    }
    let url = c["url"].as_str()?.replacen("http://web.archive.org", "https://web.archive.org", 1);
    Some((url, c["timestamp"].as_str().unwrap_or("").to_string(), c["status"].as_str().unwrap_or("").to_string()))
}

fn snapshot_draft(me: &EntityRef, which: &str, snap: &(String, String, String), ev: usize) -> Draft {
    let (url, ts, status) = snap;
    let day: String = pretty_timestamp(ts).chars().take(10).collect();
    Draft::entity(EntityKind::Url, url)
        .label(&format!("Wayback snapshot {day}"))
        .link(rel::ARCHIVED_AS, Direction::Incoming, me.clone())
        .prop("wayback.timestamp", &pretty_timestamp(ts))
        .prop("wayback.status", status)
        .prop("wayback.which", which)
        .evidence(ev)
        .quote(&format!("{which} snapshot {ts} (HTTP {status})"))
}

impl Lookup for WaybackLookup {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let me = input_ref(input);
        let target = encode_component(&input.value);
        let mut out = LookupOutput::default();
        let mut snaps = Vec::new();
        for (which, extra) in [("latest", ""), ("earliest", "&timestamp=19960101")] {
            let url = format!("https://archive.org/wayback/available?url={target}{extra}");
            let resp = net.get(&self.spec.source, &url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
            let ev = out.add_evidence(RawEvidence::from_http(&format!("Wayback availability ({which}) for {}", input.value), &resp));
            if resp.status != 200 {
                return Err(format!("the Wayback availability service returned HTTP {}", resp.status));
            }
            let v = parse_json(&resp, "Wayback availability")?;
            if let Some(s) = closest(&v) {
                snaps.push((which, s, ev));
            }
        }
        if snaps.is_empty() {
            out.notes.push(format!("No archived copy of {} was found", input.value));
            return Ok(out);
        }
        let mut props = Draft::properties(me.clone(), Vec::new()).quote("Wayback availability");
        for (which, s, ev) in &snaps {
            props = props.prop(&format!("wayback.{which}"), &pretty_timestamp(&s.1)).evidence(*ev);
        }
        out.results.push(props);
        let mut seen = Vec::new();
        for (which, s, ev) in &snaps {
            if seen.contains(&s.0) {
                continue;
            }
            seen.push(s.0.clone());
            out.results.push(snapshot_draft(&me, which, s, *ev));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_availability() {
        let v = json!({"url": "example.com", "archived_snapshots": {"closest": {"status": "200", "available": true,
            "url": "http://web.archive.org/web/20130919044612/http://example.com/", "timestamp": "20130919044612"}}});
        let (url, ts, status) = closest(&v).unwrap();
        assert_eq!(url, "https://web.archive.org/web/20130919044612/http://example.com/");
        assert_eq!(pretty_timestamp(&ts), "2013-09-19 04:46:12 UTC");
        assert_eq!(status, "200");
        assert!(closest(&json!({"archived_snapshots": {}})).is_none());
    }
}
