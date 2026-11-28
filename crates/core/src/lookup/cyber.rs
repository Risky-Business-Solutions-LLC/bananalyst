//! Cyber, vulnerability and network-routing zero-key passive lookups:
//!
//! * **CVE Intelligence** (`cve-intel`): Combines NIST NVD API v2, FIRST EPSS
//!   exploitation probability and the CISA KEV catalog into one lookup.
//! * **CIRCL Hashlookup** (`circl-hashlookup`): Known-good NSRL/software file
//!   hash identification (MD5, SHA-1, SHA-256).
//! * **Network & BGP (RIPEstat & RDAP)** (`ripestat`): ASN holder, RIR,
//!   announced prefixes, IP-to-ASN/prefix mapping and abuse contacts.

use std::net::IpAddr;
use std::time::Duration;

use serde_json::Value;

use super::{input_ref, parse_json, result_limit, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::*;
use crate::net::{encode_component, Net};

#[allow(clippy::too_many_arguments)]
fn spec(id: &str, name: &str, desc: &str, accepts: Vec<EntityKind>, note: &str, source: &str, ms: u64, docs: &str, grade: Option<Grading>) -> LookupSpec {
    LookupSpec {
        id: id.into(),
        name: name.into(),
        version: "1".into(),
        description: desc.into(),
        accepts,
        contacts_target: false,
        contact_note: note.into(),
        source: source.into(),
        min_interval: Duration::from_millis(ms),
        docs: docs.into(),
        suggested_grade: grade,
    }
}

// ---------------------------------------------------------------------------
// 1. CVE Intelligence (NVD v2 + FIRST EPSS + CISA KEV)
// ---------------------------------------------------------------------------

pub struct CveIntel {
    spec: LookupSpec,
}

impl CveIntel {
    pub fn new() -> CveIntel {
        CveIntel {
            spec: spec(
                "cve-intel",
                "CVE intelligence (NVD, EPSS & CISA KEV)",
                "CVSS severity, CWE weaknesses, references (NIST NVD), real-world exploitation probability (FIRST EPSS) and active-exploitation status (CISA KEV).",
                vec![EntityKind::Cve],
                "Contacts NIST NVD, FIRST EPSS and CISA KEV public feeds, not the target.",
                "cve-intel",
                6500,
                "https://nvd.nist.gov/developers/vulnerabilities",
                Some(Grading::new(Reliability::A, Credibility::ProbablyTrue)),
            ),
        }
    }
}

impl Default for CveIntel {
    fn default() -> Self {
        Self::new()
    }
}

pub fn valid_cve_id(s: &str) -> bool {
    let parts: Vec<&str> = s.trim().split('-').collect();
    parts.len() == 3
        && parts[0].eq_ignore_ascii_case("CVE")
        && parts[1].len() == 4
        && parts[1].chars().all(|c| c.is_ascii_digit())
        && (4..=7).contains(&parts[2].len())
        && parts[2].chars().all(|c| c.is_ascii_digit())
}

pub fn nvd_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let Some(cve) = v["vulnerabilities"].as_array().and_then(|a| a.first()).map(|x| &x["cve"]) else { return Vec::new() };
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = Vec::new();

    if let Some(st) = cve["vulnStatus"].as_str() {
        props.push(("cve.status".into(), st.to_string()));
    }
    if let Some(p) = cve["published"].as_str() {
        props.push(("cve.published".into(), p.to_string()));
    }
    if let Some(m) = cve["lastModified"].as_str() {
        props.push(("cve.last_modified".into(), m.to_string()));
    }
    if let Some(desc) = cve["descriptions"]
        .as_array()
        .and_then(|a| a.iter().find(|d| d["lang"].as_str() == Some("en")).or_else(|| a.first()))
        .and_then(|d| d["value"].as_str())
    {
        props.push(("cve.description".into(), crate::util::shorten(desc, 500)));
    }

    // Prefer CVSS v4.0, then v3.1, then v3.0, then v2.
    let metrics = &cve["metrics"];
    let mut scored = false;
    for key in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
        if let Some(m) = metrics[key].as_array().and_then(|a| a.first()) {
            let data = &m["cvssData"];
            if let Some(score) = data["baseScore"].as_f64() {
                let sev = data["baseSeverity"].as_str().or_else(|| m["baseSeverity"].as_str()).unwrap_or("");
                let ver = data["version"].as_str().unwrap_or("");
                props.push(("cve.cvss_score".into(), format!("{score:.1} ({sev}, CVSS {ver})")));
                if let Some(vec_str) = data["vectorString"].as_str() {
                    props.push(("cve.cvss_vector".into(), vec_str.to_string()));
                }
                scored = true;
                break;
            }
        }
    }
    let _ = scored;

    // CWEs
    let mut cwes: Vec<String> = Vec::new();
    for w in cve["weaknesses"].as_array().into_iter().flatten() {
        for d in w["description"].as_array().into_iter().flatten() {
            if let Some(val) = d["value"].as_str() {
                if val.starts_with("CWE-") && !cwes.iter().any(|c| c == val) {
                    cwes.push(val.to_string());
                }
            }
        }
    }
    if !cwes.is_empty() {
        props.push(("cve.cwes".into(), cwes.join(", ")));
    }

    if !props.is_empty() {
        let id = cve["id"].as_str().unwrap_or(&input.value);
        out.push(Draft::properties(me.clone(), props).quote(&format!("NVD record for {id}")));
    }
    for r in cve["references"].as_array().into_iter().flatten().take(5) {
        if let Some(url) = r["url"].as_str() {
            if url.starts_with("http://") || url.starts_with("https://") {
                out.push(
                    Draft::entity(EntityKind::Url, url)
                        .link("referenced_by", Direction::Incoming, me.clone())
                        .prop("source", "NIST NVD")
                        .quote(&format!("NVD reference for {}", input.value)),
                );
            }
        }
    }
    out
}

pub fn epss_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let Some(row) = v["data"].as_array().and_then(|a| a.first()) else { return Vec::new() };
    let mut props = Vec::new();
    if let Some(e) = row["epss"].as_str().and_then(|s| s.parse::<f64>().ok()) {
        props.push(("cve.epss_probability".into(), format!("{:.2}% ({:.5})", e * 100.0, e)));
    }
    if let Some(p) = row["percentile"].as_str().and_then(|s| s.parse::<f64>().ok()) {
        props.push(("cve.epss_percentile".into(), format!("{:.1}%", p * 100.0)));
    }
    if let Some(d) = row["date"].as_str() {
        props.push(("cve.epss_date".into(), d.to_string()));
    }
    if props.is_empty() {
        Vec::new()
    } else {
        vec![Draft::properties(input_ref(input), props).quote(&format!("FIRST EPSS for {}", input.value))]
    }
}

pub fn cisa_kev_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let target = input.value.trim().to_ascii_uppercase();
    let Some(entry) = v["vulnerabilities"]
        .as_array()
        .and_then(|a| a.iter().find(|e| e["cveID"].as_str().map(|s| s.eq_ignore_ascii_case(&target)).unwrap_or(false)))
    else {
        return vec![Draft::properties(input_ref(input), vec![("cve.cisa_kev".into(), "not listed in CISA KEV".into())]).quote(&format!("{target} not in CISA KEV"))];
    };
    let mut props = vec![("cve.cisa_kev".into(), "YES — Actively exploited in the wild (CISA KEV)".into())];
    for (k, pk) in [
        ("vendorProject", "cve.kev_vendor"),
        ("product", "cve.kev_product"),
        ("vulnerabilityName", "cve.kev_name"),
        ("dateAdded", "cve.kev_date_added"),
        ("dueDate", "cve.kev_due_date"),
        ("knownRansomwareCampaignUse", "cve.kev_ransomware_use"),
        ("requiredAction", "cve.kev_required_action"),
    ] {
        if let Some(s) = entry[k].as_str().filter(|s| !s.trim().is_empty()) {
            props.push((pk.to_string(), s.to_string()));
        }
    }
    vec![Draft::properties(input_ref(input), props).quote(&format!(
        "CISA KEV: {} (added {}, ransomware: {})",
        entry["vulnerabilityName"].as_str().unwrap_or(&target),
        entry["dateAdded"].as_str().unwrap_or("?"),
        entry["knownRansomwareCampaignUse"].as_str().unwrap_or("Unknown")
    ))]
}

impl Lookup for CveIntel {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let cve_id = input.value.trim().to_ascii_uppercase();
        if !valid_cve_id(&cve_id) {
            return Err("not a valid CVE identifier (expected CVE-YYYY-NNNN)".into());
        }
        let mut out = LookupOutput::default();
        let mut any_ok = false;

        // 1. NIST NVD API v2
        let nvd_url = format!("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}", encode_component(&cve_id));
        match net.get("cve-intel:nvd", &nvd_url, "application/json", self.spec.min_interval) {
            Ok(r) if r.status == 200 => {
                if let Ok(v) = parse_json(&r, "NIST NVD") {
                    let ev = out.add_evidence(RawEvidence::from_http(&format!("NIST NVD record for {cve_id}"), &r));
                    for d in nvd_parse(&v, input) {
                        out.results.push(d.evidence(ev));
                    }
                    any_ok = true;
                }
            }
            Ok(r) => out.notes.push(format!("NIST NVD returned HTTP {}.", r.status)),
            Err(e) => out.notes.push(format!("NIST NVD unavailable: {e}")),
        }

        // 2. FIRST EPSS
        let epss_url = format!("https://api.first.org/data/v1/epss?cve={}", encode_component(&cve_id));
        match net.get("cve-intel:epss", &epss_url, "application/json", Duration::from_millis(500)) {
            Ok(r) if r.status == 200 => {
                if let Ok(v) = parse_json(&r, "FIRST EPSS") {
                    let ev = out.add_evidence(RawEvidence::from_http(&format!("FIRST EPSS score for {cve_id}"), &r));
                    for d in epss_parse(&v, input) {
                        out.results.push(d.evidence(ev));
                    }
                    any_ok = true;
                }
            }
            Ok(r) => out.notes.push(format!("FIRST EPSS returned HTTP {}.", r.status)),
            Err(e) => out.notes.push(format!("FIRST EPSS unavailable: {e}")),
        }

        // 3. CISA KEV (cached in Net after first fetch)
        let kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
        match net.get("cve-intel:cisa-kev", kev_url, "application/json", Duration::from_millis(1000)) {
            Ok(r) if r.status == 200 => {
                if let Ok(v) = parse_json(&r, "CISA KEV") {
                    let ev = out.add_evidence(RawEvidence::from_http("CISA KEV catalog", &r));
                    for d in cisa_kev_parse(&v, input) {
                        out.results.push(d.evidence(ev));
                    }
                    any_ok = true;
                }
            }
            Ok(r) => out.notes.push(format!("CISA KEV returned HTTP {}.", r.status)),
            Err(e) => out.notes.push(format!("CISA KEV unavailable: {e}")),
        }

        if !any_ok {
            return Err("none of the CVE intelligence feeds (NVD, EPSS, CISA KEV) could be reached".into());
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 2. CIRCL Hashlookup (Known-good NSRL / software corpus)
// ---------------------------------------------------------------------------

pub struct CirclHashlookup {
    spec: LookupSpec,
}

impl CirclHashlookup {
    pub fn new() -> CirclHashlookup {
        CirclHashlookup {
            spec: spec(
                "circl-hashlookup",
                "Known-good files (CIRCL Hashlookup)",
                "Checks MD5, SHA-1 or SHA-256 hashes against CIRCL's 6.6B+ NSRL and known-software hash database to separate benign OS/library files from unknown binaries.",
                vec![EntityKind::Hash],
                "Contacts CIRCL's public Hashlookup API (hashlookup.circl.lu), not the target.",
                "circl-hashlookup",
                1000,
                "https://hashlookup.circl.lu/",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
        }
    }
}

impl Default for CirclHashlookup {
    fn default() -> Self {
        Self::new()
    }
}

pub fn hash_algorithm(h: &str) -> Option<&'static str> {
    let s = h.trim();
    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    match s.len() {
        32 => Some("md5"),
        40 => Some("sha1"),
        64 => Some("sha256"),
        _ => None,
    }
}

pub fn circl_hashlookup_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    if !v.is_object() {
        return Vec::new();
    }
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = vec![("hashlookup.known_good".into(), "yes (matched in CIRCL Hashlookup)".into())];
    for (k, pk) in [
        ("FileName", "hashlookup.file_name"),
        ("FileSize", "hashlookup.file_size"),
        ("CRC32", "hashlookup.crc32"),
        ("source", "hashlookup.source"),
        ("db", "hashlookup.db"),
    ] {
        if let Some(s) = v[k].as_str().filter(|s| !s.trim().is_empty()) {
            props.push((pk.to_string(), s.to_string()));
        }
    }
    if let Some(trust) = v["hashlookup:trust"].as_i64() {
        props.push(("hashlookup.trust".into(), trust.to_string()));
    }
    if let Some(pname) = v["ProductCode"]["ProductName"].as_str().filter(|s| !s.is_empty()) {
        let ver = v["ProductCode"]["ProductVersion"].as_str().unwrap_or("");
        let label = if ver.is_empty() { pname.to_string() } else { format!("{pname} {ver}") };
        props.push(("hashlookup.product".into(), label));
    }
    if let Some(os) = v["OpSystemCode"]["OpSystemName"].as_str().filter(|s| !s.is_empty() && *s != "TBD") {
        props.push(("hashlookup.os".into(), os.to_string()));
    }
    let fname = v["FileName"].as_str().unwrap_or("known file");
    out.push(Draft::properties(me.clone(), props).quote(&format!("CIRCL Hashlookup match: {fname}")));

    if let Some(f) = v["FileName"].as_str().filter(|s| !s.trim().is_empty()) {
        out.push(
            Draft::entity(EntityKind::Document, f)
                .link("hash_of", Direction::Incoming, me.clone())
                .prop("source", "CIRCL Hashlookup")
                .quote(&format!("FileName: {f}")),
        );
    }
    // Link equivalent hashes (MD5, SHA-1, SHA-256) when different from input.
    let input_lower = input.value.trim().to_ascii_lowercase();
    for (k, algo) in [("MD5", "MD5"), ("SHA-1", "SHA-1"), ("SHA-256", "SHA-256")] {
        if let Some(h) = v[k].as_str().filter(|s| !s.trim().is_empty()) {
            let hl = h.to_ascii_lowercase();
            if hl != input_lower {
                out.push(
                    Draft::entity(EntityKind::Hash, &hl)
                        .link("same_file_hash", Direction::Incoming, me.clone())
                        .prop("algorithm", algo)
                        .prop("source", "CIRCL Hashlookup"),
                );
            }
        }
    }
    out
}

impl Lookup for CirclHashlookup {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let h = input.value.trim().to_ascii_lowercase();
        let Some(algo) = hash_algorithm(&h) else {
            return Err("CIRCL Hashlookup supports MD5 (32 hex), SHA-1 (40 hex) or SHA-256 (64 hex) hashes".into());
        };
        let url = format!("https://hashlookup.circl.lu/lookup/{algo}/{h}");
        let r = net.get(&self.spec.source, &url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("CIRCL Hashlookup ({algo}) for {h}"), &r));
        if r.status == 404 {
            out.results.push(
                Draft::properties(input_ref(input), vec![("hashlookup.known_good".into(), "not found in NSRL / CIRCL known-good corpus".into())])
                    .evidence(ev)
                    .quote("Not present in CIRCL Hashlookup known-good database"),
            );
            out.notes.push("Hash not found in CIRCL's known-good NSRL/software corpus (unknown or custom file).".into());
            return Ok(out);
        }
        if r.status != 200 {
            return Err(format!("CIRCL Hashlookup returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "CIRCL Hashlookup")?;
        for d in circl_hashlookup_parse(&v, input) {
            out.results.push(d.evidence(ev));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 3. Network & BGP (RIPEstat & RDAP)
// ---------------------------------------------------------------------------

pub struct RipeStat {
    spec: LookupSpec,
}

impl RipeStat {
    pub fn new() -> RipeStat {
        RipeStat {
            spec: spec(
                "ripestat",
                "Network & BGP (RIPEstat)",
                "BGP routing prefix, originating ASN, autonomous system holder, announced prefixes and authoritative abuse contacts via RIPE NCC RIPEstat.",
                vec![EntityKind::Network, EntityKind::IpAddress],
                "Contacts RIPE NCC's public RIPEstat data API (stat.ripe.net), not the target.",
                "ripestat",
                1000,
                "https://stat.ripe.net/docs/02.data-api/",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
        }
    }
}

impl Default for RipeStat {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract numeric ASN if `s` is `AS13335`, `as13335`, or digits-only `13335`.
pub fn parse_asn(s: &str) -> Option<u32> {
    let t = s.trim().to_ascii_uppercase();
    let num = t.strip_prefix("AS").unwrap_or(&t);
    if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
        num.parse::<u32>().ok().filter(|&n| n > 0)
    } else {
        None
    }
}

pub fn ripestat_network_info_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let data = &v["data"];
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = Vec::new();
    let prefix = data["prefix"].as_str().filter(|s| !s.is_empty());
    let asns: Vec<String> = data["asns"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str().map(str::to_string).or_else(|| x.as_u64().map(|n| n.to_string())))
        .collect();
    if let Some(p) = prefix {
        props.push(("bgp.prefix".into(), p.to_string()));
    }
    if !asns.is_empty() {
        props.push(("bgp.asns".into(), asns.iter().map(|a| format!("AS{a}")).collect::<Vec<_>>().join(", ")));
    }
    if !props.is_empty() {
        out.push(Draft::properties(me.clone(), props).quote(&format!("RIPEstat BGP routing for {}", input.value)));
    }
    if let Some(p) = prefix {
        if !p.eq_ignore_ascii_case(input.value.trim()) {
            out.push(
                Draft::entity(EntityKind::Network, p)
                    .link(rel::WITHIN_NETWORK, Direction::Incoming, me.clone())
                    .prop("source", "RIPEstat")
                    .quote(&format!("{} routed in prefix {p}", input.value)),
            );
        }
    }
    for asn in asns {
        let asn_val = format!("AS{asn}");
        out.push(
            Draft::entity(EntityKind::Network, &asn_val)
                .link("originated_by_asn", Direction::Incoming, me.clone())
                .prop("network.type", "ASN")
                .prop("source", "RIPEstat")
                .quote(&format!("{} originated by {asn_val}", input.value)),
        );
    }
    out
}

pub fn ripestat_as_overview_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let data = &v["data"];
    if !data.is_object() {
        return Vec::new();
    }
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = Vec::new();
    if let Some(holder) = data["holder"].as_str().filter(|s| !s.is_empty()) {
        props.push(("asn.holder".into(), holder.to_string()));
    }
    if let Some(announced) = data["announced"].as_bool() {
        props.push(("asn.announced".into(), if announced { "yes".into() } else { "no".into() }));
    }
    if let Some(desc) = data["block"]["desc"].as_str().filter(|s| !s.is_empty()) {
        props.push(("asn.rir_block".into(), desc.to_string()));
    }
    if !props.is_empty() {
        out.push(Draft::properties(me.clone(), props).quote(&format!("RIPEstat AS overview for {}", input.value)));
    }
    if let Some(holder) = data["holder"].as_str().filter(|s| !s.is_empty()) {
        out.push(
            Draft::entity(EntityKind::Organisation, holder)
                .link("holder_of", Direction::Outgoing, me)
                .prop("source", "RIPEstat")
                .quote(&format!("AS holder: {holder}")),
        );
    }
    out
}

pub fn ripestat_announced_prefixes_parse(v: &Value, input: &RunInput, limit: usize) -> Vec<Draft> {
    let me = input_ref(input);
    let mut out = Vec::new();
    let prefixes = v["data"]["prefixes"].as_array();
    let total = prefixes.map(|a| a.len()).unwrap_or(0);
    if total > 0 {
        out.push(Draft::properties(me.clone(), vec![("asn.announced_prefix_count".into(), total.to_string())]).quote(&format!("{total} announced prefixes")));
    }
    for p in prefixes.into_iter().flatten().take(limit.clamp(1, 25)) {
        if let Some(cidr) = p["prefix"].as_str().filter(|s| !s.is_empty()) {
            out.push(
                Draft::entity(EntityKind::Network, cidr)
                    .link("announces_prefix", Direction::Incoming, me.clone())
                    .prop("source", "RIPEstat")
                    .quote(&format!("{} announces {cidr}", input.value)),
            );
        }
    }
    out
}

pub fn ripestat_abuse_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let me = input_ref(input);
    let mut out = Vec::new();
    let rir = v["data"]["authoritative_rir"].as_str();
    if let Some(r) = rir {
        out.push(Draft::properties(me.clone(), vec![("network.authoritative_rir".into(), r.to_ascii_uppercase())]));
    }
    for email in v["data"]["abuse_contacts"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        if email.contains('@') {
            out.push(
                Draft::entity(EntityKind::Email, email)
                    .link("abuse_contact_of", Direction::Outgoing, me.clone())
                    .prop("source", "RIPEstat")
                    .quote(&format!("Authoritative abuse contact: {email}")),
            );
        }
    }
    out
}

impl Lookup for RipeStat {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let raw = input.value.trim();
        let mut out = LookupOutput::default();

        if let Some(asn) = parse_asn(raw) {
            let resource = format!("AS{asn}");
            // 1. AS overview
            let url1 = format!("https://stat.ripe.net/data/as-overview/data.json?resource={resource}");
            let r1 = net.get(&self.spec.source, &url1, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
            if r1.status != 200 {
                return Err(format!("RIPEstat as-overview returned HTTP {}", r1.status));
            }
            let v1 = parse_json(&r1, "RIPEstat as-overview")?;
            let ev1 = out.add_evidence(RawEvidence::from_http(&format!("RIPEstat AS overview for {resource}"), &r1));
            for d in ripestat_as_overview_parse(&v1, input) {
                out.results.push(d.evidence(ev1));
            }

            // 2. Announced prefixes
            let url2 = format!("https://stat.ripe.net/data/announced-prefixes/data.json?resource={resource}");
            if let Ok(r2) = net.get(&self.spec.source, &url2, "application/json", self.spec.min_interval) {
                if r2.status == 200 {
                    if let Ok(v2) = parse_json(&r2, "RIPEstat announced-prefixes") {
                        let ev2 = out.add_evidence(RawEvidence::from_http(&format!("RIPEstat announced prefixes for {resource}"), &r2));
                        for d in ripestat_announced_prefixes_parse(&v2, input, result_limit()) {
                            out.results.push(d.evidence(ev2));
                        }
                    }
                }
            }

            // 3. Abuse contact
            let url3 = format!("https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={resource}");
            if let Ok(r3) = net.get(&self.spec.source, &url3, "application/json", self.spec.min_interval) {
                if r3.status == 200 {
                    if let Ok(v3) = parse_json(&r3, "RIPEstat abuse-contact-finder") {
                        let ev3 = out.add_evidence(RawEvidence::from_http(&format!("RIPEstat abuse contact for {resource}"), &r3));
                        for d in ripestat_abuse_parse(&v3, input) {
                            out.results.push(d.evidence(ev3));
                        }
                    }
                }
            }
            return Ok(out);
        }

        // IP address or CIDR prefix (extract base IP for network-info).
        let base_ip = raw.split('/').next().unwrap_or(raw).trim();
        let ip: IpAddr = base_ip.parse().map_err(|_| "enter an IP address, CIDR prefix (e.g. 1.1.1.0/24) or ASN (e.g. AS13335)".to_string())?;
        let url1 = format!("https://stat.ripe.net/data/network-info/data.json?resource={ip}");
        let r1 = net.get(&self.spec.source, &url1, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        if r1.status != 200 {
            return Err(format!("RIPEstat network-info returned HTTP {}", r1.status));
        }
        let v1 = parse_json(&r1, "RIPEstat network-info")?;
        let ev1 = out.add_evidence(RawEvidence::from_http(&format!("RIPEstat network-info for {ip}"), &r1));
        for d in ripestat_network_info_parse(&v1, input) {
            out.results.push(d.evidence(ev1));
        }

        let url2 = format!("https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={}", encode_component(raw));
        if let Ok(r2) = net.get(&self.spec.source, &url2, "application/json", self.spec.min_interval) {
            if r2.status == 200 {
                if let Ok(v2) = parse_json(&r2, "RIPEstat abuse-contact-finder") {
                    let ev2 = out.add_evidence(RawEvidence::from_http(&format!("RIPEstat abuse contact for {raw}"), &r2));
                    for d in ripestat_abuse_parse(&v2, input) {
                        out.results.push(d.evidence(ev2));
                    }
                }
            }
        }
        Ok(out)
    }
}
