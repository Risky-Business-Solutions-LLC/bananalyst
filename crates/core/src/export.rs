//! Interoperability exports: STIX 2.1 JSON bundles, RFC 4180 CSV tables
//! (entities and relationships), and GraphML XML for Maltego, Gephi, yEd, and
//! Cytoscape. Rejected items are excluded by default unless `include_rejected`
//! is set.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde_json::{json, Value};

use crate::case::Case;
use crate::cid;
use crate::extract::mask_cards_in;
use crate::model::{rel, Entity, EntityKind, EvidenceKind, Id, Provenance, ReviewStatus, Stance};
use crate::theme::{Palette, Rgb};
use crate::util::{rfc3339, safe_file_name, sanitize_display, shorten};

fn first_seen(prov: &[Provenance], fallback: chrono::DateTime<Utc>) -> chrono::DateTime<Utc> {
    prov.iter().map(|p| p.obtained_at).min().unwrap_or(fallback)
}

fn last_seen(prov: &[Provenance], fallback: chrono::DateTime<Utc>) -> chrono::DateTime<Utc> {
    prov.iter().map(|p| p.obtained_at).max().unwrap_or(fallback)
}

/// Map a Bananalyst entity to a STIX 2.1 object (`type`, `id`, and fields).
fn stix_type_and_fields(e: &Entity) -> (&'static str, serde_json::Map<String, Value>) {
    let mut m = serde_json::Map::new();
    let kind_str = match e.kind {
        EntityKind::Domain => {
            m.insert("value".into(), json!(e.value));
            "domain-name"
        }
        EntityKind::IpAddress => {
            m.insert("value".into(), json!(e.value));
            if e.value.contains(':') { "ipv6-addr" } else { "ipv4-addr" }
        }
        EntityKind::Network => {
            m.insert("value".into(), json!(e.value));
            if e.value.contains(':') { "ipv6-addr" } else { "ipv4-addr" }
        }
        EntityKind::Url => {
            m.insert("value".into(), json!(e.value));
            "url"
        }
        EntityKind::Email => {
            m.insert("value".into(), json!(e.value));
            m.insert("display_name".into(), json!(e.label));
            "email-addr"
        }
        EntityKind::Hash => {
            let algo = match e.value.len() {
                32 => "MD5",
                40 => "SHA-1",
                64 => "SHA-256",
                128 => "SHA-512",
                _ => "SHA-256",
            };
            m.insert("hashes".into(), json!({ algo: e.value }));
            m.insert("name".into(), json!(e.label));
            "file"
        }
        EntityKind::Certificate => {
            m.insert("subject".into(), json!(e.label));
            m.insert("serial_number".into(), json!(e.value));
            "x509-certificate"
        }
        EntityKind::Person => {
            m.insert("name".into(), json!(e.label));
            m.insert("identity_class".into(), json!("individual"));
            "identity"
        }
        EntityKind::Organisation => {
            m.insert("name".into(), json!(e.label));
            m.insert("identity_class".into(), json!("organization"));
            "identity"
        }
        EntityKind::Cve => {
            m.insert("name".into(), json!(e.value));
            "vulnerability"
        }
        EntityKind::Location => {
            m.insert("name".into(), json!(e.label));
            m.insert("description".into(), json!(e.value));
            "location"
        }
        EntityKind::OnlineAccount
        | EntityKind::Username
        | EntityKind::FacebookAccount
        | EntityKind::InstagramAccount
        | EntityKind::TiktokAccount
        | EntityKind::YoutubeAccount
        | EntityKind::GoogleAccount
        | EntityKind::XAccount
        | EntityKind::WechatAccount
        | EntityKind::PaymentAccount
        | EntityKind::ExchangeAccount => {
            m.insert("account_login".into(), json!(e.value));
            m.insert("display_name".into(), json!(e.label));
            // STIX account-type-ov has "facebook" and "twitter"; it is an open
            // vocabulary, so the other platforms use their own names.
            let account_type = match e.kind {
                EntityKind::FacebookAccount => Some("facebook"),
                EntityKind::InstagramAccount => Some("instagram"),
                EntityKind::TiktokAccount => Some("tiktok"),
                EntityKind::YoutubeAccount => Some("youtube"),
                EntityKind::GoogleAccount => Some("google"),
                EntityKind::XAccount => Some("twitter"),
                EntityKind::WechatAccount => Some("wechat"),
                EntityKind::ExchangeAccount => Some("crypto-exchange"),
                _ => None,
            };
            if let Some(t) = account_type {
                m.insert("account_type".into(), json!(t));
            } else if e.kind == EntityKind::PaymentAccount {
                // The service (PayPal, Venmo, …) recorded on the item.
                if let Some(svc) = e.properties.iter().find(|p| p.key == "service") {
                    m.insert("account_type".into(), json!(svc.value.to_ascii_lowercase()));
                }
            }
            "user-account"
        }
        EntityKind::Document => {
            m.insert("name".into(), json!(e.label));
            m.insert("description".into(), json!(e.value));
            "artifact"
        }
        EntityKind::Service
        | EntityKind::PhoneNumber
        | EntityKind::Iban
        | EntityKind::BankAccount
        | EntityKind::CryptoAddress
        | EntityKind::BitcoinAddress
        | EntityKind::EthereumAddress
        | EntityKind::TetherAddress
        | EntityKind::SolanaAddress
        | EntityKind::TronAddress
        | EntityKind::MoneroAddress
        | EntityKind::SwiftBic
        | EntityKind::BankCode
        | EntityKind::PaymentCard
        | EntityKind::SmartContract
        | EntityKind::Security
        | EntityKind::CompanyNumber
        | EntityKind::Lei
        | EntityKind::TaxId
        | EntityKind::RealEstate
        | EntityKind::Vessel
        | EntityKind::Aircraft
        | EntityKind::Vehicle
        | EntityKind::ReferenceNumber
        | EntityKind::Transaction
        | EntityKind::Event
        | EntityKind::Other => {
            m.insert("name".into(), json!(e.label));
            m.insert("value".into(), json!(e.value));
            m.insert("entity_kind".into(), json!(e.kind));
            "x-bananalyst-entity"
        }
    };
    (kind_str, m)
}

fn stix_timestamp(dt: chrono::DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// Export the case as a STIX 2.1 JSON bundle (`spec_version: "2.1"`).
pub fn export_stix_21(case: &Case, include_rejected: bool) -> Result<String, serde_json::Error> {
    let now = stix_timestamp(Utc::now());
    let mut objects: Vec<Value> = Vec::new();
    let mut stix_id_of: HashMap<Id, String> = HashMap::new();

    for e in &case.entities {
        if !include_rejected && e.review.status == ReviewStatus::Rejected {
            continue;
        }
        let (stix_type, mut fields) = stix_type_and_fields(e);
        let sid = format!("{stix_type}--{}", e.id);
        stix_id_of.insert(e.id, sid.clone());
        fields.insert("type".into(), json!(stix_type));
        fields.insert("spec_version".into(), json!("2.1"));
        fields.insert("id".into(), json!(sid));
        fields.insert("created".into(), json!(stix_timestamp(first_seen(&e.provenance, case.created_at))));
        fields.insert("modified".into(), json!(stix_timestamp(last_seen(&e.provenance, case.created_at))));
        fields.insert("x_bananalyst_kind".into(), json!(e.kind));
        fields.insert("x_bananalyst_label".into(), json!(e.label));
        fields.insert("x_bananalyst_review".into(), json!(e.review.status));
        if e.graded_by.is_some() {
            fields.insert("x_bananalyst_grading".into(), json!(e.grading.code()));
        }
        if !e.notes.trim().is_empty() {
            fields.insert("x_bananalyst_notes".into(), json!(e.notes));
        }
        if !e.properties.is_empty() {
            let props: Vec<Value> = e.properties.iter().map(|p| json!({"key": p.key, "value": p.value})).collect();
            fields.insert("x_bananalyst_properties".into(), Value::Array(props));
        }
        objects.push(Value::Object(fields));
    }

    for r in &case.relationships {
        if !include_rejected && r.review.status == ReviewStatus::Rejected {
            continue;
        }
        let (Some(src), Some(dst)) = (stix_id_of.get(&r.from), stix_id_of.get(&r.to)) else {
            continue;
        };
        let rel_type = r
            .kind
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string();
        let rel_type = if rel_type.is_empty() { "related-to".to_string() } else { rel_type };
        let mut obj = json!({
            "type": "relationship",
            "spec_version": "2.1",
            "id": format!("relationship--{}", r.id),
            "created": stix_timestamp(first_seen(&r.provenance, case.created_at)),
            "modified": stix_timestamp(last_seen(&r.provenance, case.created_at)),
            "relationship_type": rel_type,
            "source_ref": src,
            "target_ref": dst,
            "x_bananalyst_kind": r.kind,
            "x_bananalyst_review": r.review.status,
        });
        if let Some(w) = r.weight {
            obj["x_bananalyst_weight"] = json!(w);
        }
        if !r.notes.trim().is_empty() {
            obj["description"] = json!(r.notes);
        }
        objects.push(obj);
    }

    // Add a STIX report object summarizing the case.
    let refs: Vec<String> = stix_id_of.values().cloned().collect();
    if !refs.is_empty() {
        objects.push(json!({
            "type": "report",
            "spec_version": "2.1",
            "id": format!("report--{}", case.id),
            "created": stix_timestamp(case.created_at),
            "modified": now,
            "name": case.name,
            "report_types": ["threat-report"],
            "published": now,
            "object_refs": refs,
            "x_bananalyst_analyst": case.analyst,
        }));
    }

    let bundle = json!({
        "type": "bundle",
        "id": format!("bundle--{}", case.id),
        "objects": objects,
    });
    serde_json::to_string_pretty(&bundle)
}

/// Whether a spreadsheet would calculate a cell instead of showing it, as in
/// `=HYPERLINK(...)`, `@SUM(...)` or `-2+cmd|...`. A number may have its sign.
/// See <https://owasp.org/www-community/attacks/CSV_Injection>.
fn is_formula(cell: &str) -> bool {
    let mut chars = cell.trim_start().chars();
    match chars.next() {
        Some('=' | '@' | '\u{ff1d}' | '\u{ff20}' | '\u{ff0b}' | '\u{ff0d}') => true,
        Some('+' | '-') => !chars.all(|c| c.is_ascii_digit() || matches!(c, ' ' | '.' | ',')),
        _ => false,
    }
}

/// A cell that a spreadsheet shows as it is: a formula gets an apostrophe in
/// front, because its text can come from a page that someone else wrote.
fn mark_formula(cell: &str) -> Cow<'_, str> {
    if is_formula(cell.trim_start_matches('\'')) {
        format!("'{cell}").into()
    } else {
        cell.into()
    }
}

/// Whether this or another program marked a cell in that way.
pub(crate) fn is_marked_formula(cell: &str) -> bool {
    cell.starts_with('\'') && is_formula(cell.trim_start_matches('\''))
}

fn csv_escape(s: &str) -> String {
    let s = mark_formula(s);
    // Some programs split a line at a semicolon or a tab as well.
    if s.contains([',', ';', '\t', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.into_owned()
    }
}

fn csv_row(cols: &[String]) -> String {
    cols.iter().map(|c| csv_escape(c)).collect::<Vec<_>>().join(",")
}

/// Export case entities to RFC 4180 CSV.
pub fn export_entities_csv(case: &Case, include_rejected: bool) -> String {
    let watch = case.watch_index();
    let mut out = String::from("id,kind,label,value,review_status,grading,bookmark,watch_list,first_seen,last_seen,notes,properties\n");
    for e in &case.entities {
        if !include_rejected && e.review.status == ReviewStatus::Rejected {
            continue;
        }
        let grade = if e.graded_by.is_some() { e.grading.code() } else { String::new() };
        let wl = watch.get(&(e.kind, e.value.clone())).cloned().unwrap_or_default();
        let props = e.properties.iter().map(|p| format!("{}={}", p.key, p.value)).collect::<Vec<_>>().join("; ");
        out.push_str(&csv_row(&[
            e.id.to_string(),
            e.kind.label().to_string(),
            e.label.clone(),
            e.value.clone(),
            e.review.status.label().to_string(),
            grade,
            if e.bookmark { "true".into() } else { "false".into() },
            wl,
            first_seen(&e.provenance, case.created_at).to_rfc3339(),
            last_seen(&e.provenance, case.created_at).to_rfc3339(),
            e.notes.clone(),
            props,
        ]));
        out.push('\n');
    }
    out
}

/// Export case relationships to RFC 4180 CSV.
pub fn export_relationships_csv(case: &Case, include_rejected: bool) -> String {
    let mut out = String::from("id,from_id,from_label,kind,label,to_id,to_label,weight,review_status,grading,first_seen,last_seen,notes\n");
    for r in &case.relationships {
        if !include_rejected && r.review.status == ReviewStatus::Rejected {
            continue;
        }
        let (Some(a), Some(b)) = (case.entity(r.from), case.entity(r.to)) else {
            continue;
        };
        if !include_rejected && (a.review.status == ReviewStatus::Rejected || b.review.status == ReviewStatus::Rejected) {
            continue;
        }
        out.push_str(&csv_row(&[
            r.id.to_string(),
            r.from.to_string(),
            a.label.clone(),
            r.kind.clone(),
            rel::label(&r.kind),
            r.to.to_string(),
            b.label.clone(),
            r.weight.map(|w| w.to_string()).unwrap_or_default(),
            r.review.status.label().to_string(),
            if r.graded_by.is_some() { r.grading.code() } else { String::new() },
            first_seen(&r.provenance, case.created_at).to_rfc3339(),
            last_seen(&r.provenance, case.created_at).to_rfc3339(),
            r.notes.clone(),
        ]));
        out.push('\n');
    }
    out
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\u{FFFE}' | '\u{FFFF}' => {}
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

/// Export the case graph as standard GraphML XML (compatible with Maltego,
/// Gephi, yEd, and Cytoscape), preserving node labels, types, coordinates,
/// review status, edge labels, and weights.
pub fn export_graphml(case: &Case, include_rejected: bool) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\"\n\
                  xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n\
                  xsi:schemaLocation=\"http://graphml.graphdrawing.org/xmlns http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd\">\n\
           <key id=\"d_label\" for=\"node\" attr.name=\"label\" attr.type=\"string\"/>\n\
           <key id=\"d_kind\" for=\"node\" attr.name=\"kind\" attr.type=\"string\"/>\n\
           <key id=\"d_value\" for=\"node\" attr.name=\"value\" attr.type=\"string\"/>\n\
           <key id=\"d_status\" for=\"node\" attr.name=\"review_status\" attr.type=\"string\"/>\n\
           <key id=\"d_x\" for=\"node\" attr.name=\"x\" attr.type=\"double\"/>\n\
           <key id=\"d_y\" for=\"node\" attr.name=\"y\" attr.type=\"double\"/>\n\
           <key id=\"d_notes\" for=\"node\" attr.name=\"notes\" attr.type=\"string\"/>\n\
           <key id=\"e_kind\" for=\"edge\" attr.name=\"kind\" attr.type=\"string\"/>\n\
           <key id=\"e_label\" for=\"edge\" attr.name=\"label\" attr.type=\"string\"/>\n\
           <key id=\"e_weight\" for=\"edge\" attr.name=\"weight\" attr.type=\"double\"/>\n\
           <key id=\"e_status\" for=\"edge\" attr.name=\"review_status\" attr.type=\"string\"/>\n",
    );
    out.push_str(&format!("  <graph id=\"{}\" edgedefault=\"directed\">\n", xml_escape(&case.name)));

    let mut included: std::collections::HashSet<Id> = std::collections::HashSet::new();
    for e in &case.entities {
        if !include_rejected && e.review.status == ReviewStatus::Rejected {
            continue;
        }
        included.insert(e.id);
        out.push_str(&format!("    <node id=\"{}\">\n", e.id));
        out.push_str(&format!("      <data key=\"d_label\">{}</data>\n", xml_escape(&e.label)));
        out.push_str(&format!("      <data key=\"d_kind\">{}</data>\n", xml_escape(e.kind.label())));
        out.push_str(&format!("      <data key=\"d_value\">{}</data>\n", xml_escape(&e.value)));
        out.push_str(&format!("      <data key=\"d_status\">{}</data>\n", xml_escape(e.review.status.label())));
        if let Some(pos) = e.canvas {
            if pos.x.is_finite() && pos.y.is_finite() {
                out.push_str(&format!("      <data key=\"d_x\">{:.2}</data>\n", pos.x));
                out.push_str(&format!("      <data key=\"d_y\">{:.2}</data>\n", pos.y));
            }
        }
        if !e.notes.trim().is_empty() {
            out.push_str(&format!("      <data key=\"d_notes\">{}</data>\n", xml_escape(&e.notes)));
        }
        out.push_str("    </node>\n");
    }

    for r in &case.relationships {
        if !include_rejected && r.review.status == ReviewStatus::Rejected {
            continue;
        }
        if !included.contains(&r.from) || !included.contains(&r.to) {
            continue;
        }
        out.push_str(&format!("    <edge id=\"{}\" source=\"{}\" target=\"{}\">\n", r.id, r.from, r.to));
        out.push_str(&format!("      <data key=\"e_kind\">{}</data>\n", xml_escape(&r.kind)));
        out.push_str(&format!("      <data key=\"e_label\">{}</data>\n", xml_escape(&rel::label(&r.kind))));
        if let Some(w) = r.weight {
            if w.is_finite() {
                out.push_str(&format!("      <data key=\"e_weight\">{w}</data>\n"));
            }
        }
        out.push_str(&format!("      <data key=\"e_status\">{}</data>\n", xml_escape(r.review.status.label())));
        out.push_str("    </edge>\n");
    }

    out.push_str("  </graph>\n</graphml>\n");
    out
}

// ---------------------------------------------------------------------------
// Obsidian Vault / linked Markdown knowledge-base export
// ---------------------------------------------------------------------------

fn yaml_quote(s: &str) -> String {
    let clean = sanitize_display(s).replace(['\r', '\n'], " ");
    let escaped = clean.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn is_windows_reserved_stem(s: &str) -> bool {
    matches!(
        s.to_ascii_uppercase().as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    )
}

/// Produce a strictly path-safe, collision-free Obsidian note stem (no slashes,
/// `..`, wiki-link brackets, Windows device names, trailing dots, or OS-reserved punctuation).
fn vault_note_stem(raw: &str, fallback: &str, id: Id, used: &mut HashSet<String>) -> String {
    let mut stem = String::new();
    let mut prev_space = false;
    for ch in sanitize_display(raw).chars() {
        let bad = matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '#' | '^' | '[' | ']');
        if bad || ch.is_control() || ch.is_whitespace() {
            if !prev_space && !stem.is_empty() {
                stem.push(' ');
                prev_space = true;
            }
        } else {
            stem.push(ch);
            prev_space = false;
        }
    }
    let no_dots = stem.replace("..", " ");
    let collapsed = no_dots.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim().trim_matches('.').trim();
    let truncated = trimmed.chars().take(60).collect::<String>();
    let base_cand = truncated.trim().trim_matches('.').trim();
    let base: String = if base_cand.is_empty() || is_windows_reserved_stem(base_cand) {
        fallback.to_string()
    } else {
        base_cand.to_string()
    };
    if used.insert(base.to_ascii_lowercase()) {
        return base;
    }
    let short = &id.to_string()[..8];
    let disamb = format!("{base} ({short})");
    if used.insert(disamb.to_ascii_lowercase()) {
        return disamb;
    }
    let mut n = 2usize;
    loop {
        let cand = format!("{base} ({short}-{n})");
        if used.insert(cand.to_ascii_lowercase()) {
            return cand;
        }
        n += 1;
    }
}

fn maybe_mask(s: &str, mask_cards: bool) -> String {
    if mask_cards {
        mask_cards_in(s)
    } else {
        s.to_string()
    }
}

/// Escape single-line untrusted prose for Markdown headings, list items, inline fields, and quotes.
fn md_inline_escape(s: &str, mask_cards: bool) -> String {
    let clean = maybe_mask(&sanitize_display(s), mask_cards).replace(['\r', '\n', '\t'], " ");
    let clean = clean.replace("obsidian://", "obsidian\\://");
    let mut out = String::with_capacity(clean.len());
    for c in clean.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '#' | '|' => {
                out.push('\\');
                out.push(c);
            }
            other => out.push(other),
        }
    }
    out
}

/// Produce a safe display alias inside `[[Folder/Stem|Alias]]` (no `[`, `]`, `|`, raw HTML, or newlines).
fn wiki_alias_escape(s: &str, mask_cards: bool) -> String {
    let clean = maybe_mask(&sanitize_display(s), mask_cards).replace(['\r', '\n', '\t'], " ");
    let clean = clean.replace("obsidian://", "obsidian\\://");
    let mut out = String::with_capacity(clean.len());
    for c in clean.chars() {
        match c {
            '[' => out.push('('),
            ']' => out.push(')'),
            '|' => out.push('-'),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' | '`' | '*' | '_' | '#' => {
                out.push('\\');
                out.push(c);
            }
            other => out.push(other),
        }
    }
    out
}

/// Sanitize multi-line prose (notes, claim statements) so untrusted text cannot
/// render raw HTML beacons (`<img src=...>`), `obsidian://` URIs, YAML frontmatter, or plugin code blocks.
fn md_multiline_safe(s: &str, mask_cards: bool) -> String {
    let clean = maybe_mask(&sanitize_display(s), mask_cards).replace("obsidian://", "obsidian\\://");
    let mut lines = Vec::new();
    for line in clean.lines() {
        let mut escaped = String::with_capacity(line.len());
        for ch in line.chars() {
            match ch {
                '<' => escaped.push_str("&lt;"),
                '>' => escaped.push_str("&gt;"),
                other => escaped.push(other),
            }
        }
        let trimmed_start = escaped.trim_start();
        if trimmed_start.starts_with("```") || trimmed_start.starts_with("~~~") || trimmed_start == "---" {
            escaped.insert(0, '\\');
        }
        lines.push(escaped);
    }
    lines.join("\n")
}

fn max_run_of(s: &str, target: char) -> usize {
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for ch in s.chars() {
        if ch == target {
            cur += 1;
            max_run = max_run.max(cur);
        } else {
            cur = 0;
        }
    }
    max_run
}

/// Build an Obsidian-ready folder of linked Markdown notes (`(relative_path, content)`)
/// with YAML provenance frontmatter and `[[wiki-links]]` across Entities, Claims, and Evidence.
/// Rejected items (and evidence exclusively backing rejected items) are always excluded;
/// set `include_unreviewed = false` to export confirmed items only.
pub fn build_obsidian_vault(case: &Case, include_unreviewed: bool, mask_cards: bool) -> Vec<(String, String)> {
    let allow_status = |s: ReviewStatus| {
        if s == ReviewStatus::Rejected {
            false
        } else if include_unreviewed {
            true
        } else {
            s.is_confirmed()
        }
    };

    let watch = case.watch_index();
    let mut rejected_ev = case.rejected_only_evidence();
    let mut kept_ev_refs: HashSet<Id> = HashSet::new();
    let mut rej_ev_refs: HashSet<Id> = HashSet::new();
    for e in &case.entities {
        let bucket = if e.review.status == ReviewStatus::Rejected {
            &mut rej_ev_refs
        } else {
            &mut kept_ev_refs
        };
        for p in &e.provenance {
            bucket.extend(p.evidence_ids.iter().copied());
        }
    }
    for r in &case.relationships {
        let bucket = if r.review.status == ReviewStatus::Rejected {
            &mut rej_ev_refs
        } else {
            &mut kept_ev_refs
        };
        for p in &r.provenance {
            bucket.extend(p.evidence_ids.iter().copied());
        }
    }
    for cl in &case.claims {
        let bucket = if cl.review.status == ReviewStatus::Rejected {
            &mut rej_ev_refs
        } else {
            &mut kept_ev_refs
        };
        bucket.extend(cl.evidence_ids.iter().copied());
        for q in &cl.quotes {
            if let Some(eid) = q.evidence_id {
                bucket.insert(eid);
            }
        }
    }
    for eid in rej_ev_refs {
        if !kept_ev_refs.contains(&eid) {
            rejected_ev.insert(eid);
        }
    }
    let mut files: Vec<(String, String)> = Vec::new();

    // 1. Assign collision-free stems & wiki-safe aliases for every exported Entity, Claim, and Evidence item.
    let mut used_ent = HashSet::new();
    let mut ent_stems: HashMap<Id, (String, String)> = HashMap::new(); // id -> (stem, safe_wiki_alias)
    let mut exported_entities: Vec<&Entity> = Vec::new();
    for e in &case.entities {
        if !allow_status(e.review.status) {
            continue;
        }
        let masked_lbl = maybe_mask(&e.label, mask_cards);
        let stem = vault_note_stem(&masked_lbl, e.kind.label(), e.id, &mut used_ent);
        let disp = wiki_alias_escape(&e.label, mask_cards);
        ent_stems.insert(e.id, (stem, disp));
        exported_entities.push(e);
    }

    let mut used_ev = HashSet::new();
    let mut ev_stems: HashMap<Id, (String, String)> = HashMap::new();
    let mut exported_evidences = Vec::new();
    for ev in &case.evidence {
        if rejected_ev.contains(&ev.id) {
            continue;
        }
        // Skip raw AI audit JSON blobs so the knowledge vault stays readable (keep translations & real evidence).
        if ev.kind == EvidenceKind::AiOutput && !ev.title.starts_with("AI translation") {
            continue;
        }
        let masked_title = maybe_mask(&ev.title, mask_cards);
        let stem = vault_note_stem(&masked_title, "Evidence", ev.id, &mut used_ev);
        let disp = wiki_alias_escape(&ev.title, mask_cards);
        ev_stems.insert(ev.id, (stem, disp));
        exported_evidences.push(ev);
    }

    let mut used_cl = HashSet::new();
    let mut cl_stems: HashMap<Id, (String, String)> = HashMap::new();
    let mut exported_claims = Vec::new();
    for (idx, cl) in case.claims.iter().enumerate() {
        if !allow_status(cl.review.status) {
            continue;
        }
        let masked_text = maybe_mask(&cl.text, mask_cards);
        let title_hint = format!("Claim {:02} - {}", idx + 1, shorten(&masked_text, 44));
        let stem = vault_note_stem(&title_hint, &format!("Claim {:02}", idx + 1), cl.id, &mut used_cl);
        let disp = wiki_alias_escape(&shorten(&masked_text, 72), false);
        cl_stems.insert(cl.id, (stem, disp));
        exported_claims.push(cl);
    }

    let now_rfc = rfc3339(&Utc::now());

    // 2. README.md case index
    let mut index = String::new();
    let _ = writeln!(index, "---");
    let _ = writeln!(index, "case_id: {}", yaml_quote(&case.id.to_string()));
    let _ = writeln!(index, "case_name: {}", yaml_quote(&maybe_mask(&case.name, mask_cards)));
    let _ = writeln!(index, "analyst: {}", yaml_quote(&maybe_mask(&case.analyst, mask_cards)));
    let _ = writeln!(index, "exported_at: {}", yaml_quote(&now_rfc));
    let _ = writeln!(index, "include_unreviewed: {include_unreviewed}");
    let _ = writeln!(index, "cards_masked: {mask_cards}");
    let _ = writeln!(index, "tags: [bananalyst, investigation]");
    let _ = writeln!(index, "---\n");
    let _ = writeln!(index, "# {}\n", md_inline_escape(&case.name, mask_cards));
    let _ = writeln!(
        index,
        "> Exported from Bananalyst on {} by {}. Rejected items are excluded.\n",
        now_rfc,
        md_inline_escape(&case.analyst, mask_cards)
    );

    if !case.questions.is_empty() {
        let _ = writeln!(index, "## Questions & Hypotheses\n");
        for q in &case.questions {
            let _ = writeln!(index, "### {}\n", md_inline_escape(&q.text, mask_cards));
            for h in case.hypotheses.iter().filter(|h| h.question_id == q.id) {
                let _ = writeln!(index, "- **Hypothesis:** {}", md_inline_escape(&h.text, mask_cards));
            }
            let _ = writeln!(index);
        }
    }

    let _ = writeln!(index, "## Claims ({})\n", exported_claims.len());
    for cl in &exported_claims {
        let (stem, disp) = &cl_stems[&cl.id];
        let ai_tag = if cl.ai_generated() { " *(AI-generated)*" } else { "" };
        let _ = writeln!(
            index,
            "- [[Claims/{stem}|{disp}]] — **{}** ({}){ai_tag}",
            cl.confidence.phrase(),
            cl.review.status.label()
        );
    }
    let _ = writeln!(index);

    let _ = writeln!(index, "## Entities ({})\n", exported_entities.len());
    for e in &exported_entities {
        let (stem, disp) = &ent_stems[&e.id];
        let _ = writeln!(
            index,
            "- [[Entities/{stem}|{disp}]] ({}, {}, grade {})",
            e.kind.label(),
            e.review.status.label(),
            e.grading.code()
        );
    }
    let _ = writeln!(index);

    let _ = writeln!(index, "## Evidence ({})\n", exported_evidences.len());
    for ev in &exported_evidences {
        let (stem, disp) = &ev_stems[&ev.id];
        let _ = writeln!(index, "- [[Evidence/{stem}|{disp}]] ({}, SHA-256 `{}`)", ev.kind.label(), &ev.sha256[..ev.sha256.len().min(12)]);
    }
    files.push(("README.md".into(), index));

    // 3. Entity notes
    for e in &exported_entities {
        let (stem, _) = &ent_stems[&e.id];
        let val = maybe_mask(&e.value, mask_cards);
        let watch_hit = watch.get(&(e.kind, e.value.clone()));
        let mut md = String::new();
        let _ = writeln!(md, "---");
        let _ = writeln!(md, "id: {}", yaml_quote(&e.id.to_string()));
        let _ = writeln!(md, "type: {}", yaml_quote(e.kind.code()));
        let _ = writeln!(md, "type_label: {}", yaml_quote(e.kind.label()));
        let _ = writeln!(md, "value: {}", yaml_quote(&val));
        let _ = writeln!(md, "review_status: {}", yaml_quote(e.review.status.label()));
        let _ = writeln!(md, "grade: {}", yaml_quote(&e.grading.code()));
        let _ = writeln!(md, "ai_generated: {}", e.ai_generated());
        if let Some(w) = watch_hit {
            let _ = writeln!(md, "watch_hit: {}", yaml_quote(&maybe_mask(w, mask_cards)));
        }
        let aliases: Vec<String> = e
            .properties
            .iter()
            .filter(|p| p.key == "alias")
            .map(|p| yaml_quote(&maybe_mask(&p.value, mask_cards)))
            .collect();
        if !aliases.is_empty() {
            let _ = writeln!(md, "aliases: [{}]", aliases.join(", "));
        }
        let _ = writeln!(md, "tags: [bananalyst, entity, {}]", e.kind.code());
        let _ = writeln!(md, "---\n");
        let _ = writeln!(md, "# {}\n", md_inline_escape(&e.label, mask_cards));
        let _ = writeln!(
            md,
            "**Type:** {} | **Value:** {} | **Review:** {} | **Grade:** {}\n",
            e.kind.label(),
            md_inline_escape(&e.value, mask_cards),
            e.review.status.label(),
            e.grading.code()
        );
        if let Some(w) = watch_hit {
            let _ = writeln!(md, "> [!WARNING] Watch-list hit: {}\n", md_inline_escape(w, mask_cards));
        }
        if !e.properties.is_empty() {
            let _ = writeln!(md, "## Properties\n");
            for p in &e.properties {
                let _ = writeln!(md, "- **{}:** {}", md_inline_escape(&p.key, mask_cards), md_inline_escape(&p.value, mask_cards));
            }
            let _ = writeln!(md);
        }
        let mut conns = Vec::new();
        for r in case.relationships_of(e.id) {
            if !allow_status(r.review.status) {
                continue;
            }
            let (arrow, other_id) = if r.from == e.id { ("->", r.to) } else { ("<-", r.from) };
            if let Some((ostem, odisp)) = ent_stems.get(&other_id) {
                let amt = r
                    .amount
                    .as_ref()
                    .map(|a| format!(" ({} {})", md_inline_escape(&a.value, mask_cards), md_inline_escape(&a.asset, mask_cards)))
                    .unwrap_or_default();
                conns.push(format!("- {arrow} *{}* [[Entities/{ostem}|{odisp}]]{amt}", md_inline_escape(&rel::label(&r.kind), mask_cards)));
            }
        }
        if !conns.is_empty() {
            let _ = writeln!(md, "## Connections\n");
            for line in conns {
                let _ = writeln!(md, "{line}");
            }
            let _ = writeln!(md);
        }
        let ev_ids = case.related_evidence_for(crate::case::ItemRef::Entity(e.id));
        let linked_ev: Vec<String> = ev_ids
            .iter()
            .filter_map(|id| ev_stems.get(id).map(|(s, d)| format!("- [[Evidence/{s}|{d}]]")))
            .collect();
        if !linked_ev.is_empty() {
            let _ = writeln!(md, "## Supporting Evidence\n");
            for line in linked_ev {
                let _ = writeln!(md, "{line}");
            }
            let _ = writeln!(md);
        }
        if !e.provenance.is_empty() {
            let _ = writeln!(md, "## Provenance\n");
            for pr in &e.provenance {
                let _ = writeln!(
                    md,
                    "- {} ({}, by {})",
                    md_inline_escape(&pr.describe(), mask_cards),
                    rfc3339(&pr.obtained_at),
                    md_inline_escape(&pr.obtained_by, mask_cards)
                );
            }
            let _ = writeln!(md);
        }
        if !e.notes.trim().is_empty() {
            let _ = writeln!(md, "## Notes\n\n{}\n", md_multiline_safe(&e.notes, mask_cards));
        }
        files.push((format!("Entities/{stem}.md"), md));
    }

    // 4. Claim notes
    for cl in &exported_claims {
        let (stem, _) = &cl_stems[&cl.id];
        let text = md_multiline_safe(&cl.text, mask_cards);
        let mut md = String::new();
        let _ = writeln!(md, "---");
        let _ = writeln!(md, "id: {}", yaml_quote(&cl.id.to_string()));
        let _ = writeln!(md, "confidence: {}", yaml_quote(cl.confidence.phrase()));
        let _ = writeln!(md, "review_status: {}", yaml_quote(cl.review.status.label()));
        let _ = writeln!(md, "ai_generated: {}", cl.ai_generated());
        let _ = writeln!(md, "tags: [bananalyst, claim]");
        let _ = writeln!(md, "---\n");
        let _ = writeln!(md, "# Claim\n\n{text}\n");
        let _ = writeln!(
            md,
            "**Assessed confidence:** {} | **Review:** {}{}\n",
            cl.confidence.describe(),
            cl.review.status.label(),
            if cl.ai_generated() { " | **Authorship:** AI-generated" } else { "" }
        );
        if !cl.links.is_empty() {
            let _ = writeln!(md, "## Hypotheses\n");
            for l in &cl.links {
                if let Some(h) = case.hypotheses.iter().find(|h| h.id == l.hypothesis_id) {
                    let verb = if l.stance == Stance::Supports { "Supports" } else { "Weakens" };
                    let _ = writeln!(md, "- **{verb}:** {}", md_inline_escape(&h.text, mask_cards));
                }
            }
            let _ = writeln!(md);
        }
        if !cl.quotes.is_empty() {
            let _ = writeln!(md, "## Supporting Quotes\n");
            for q in &cl.quotes {
                if let Some(qt) = &q.quote {
                    let src = q
                        .evidence_id
                        .and_then(|id| ev_stems.get(&id))
                        .map(|(s, d)| format!(" — [[Evidence/{s}|{d}]]"))
                        .unwrap_or_default();
                    let _ = writeln!(md, "> \"{}\"{src}\n", md_inline_escape(qt, mask_cards));
                }
            }
        }
        if !cl.evidence_ids.is_empty() {
            let _ = writeln!(md, "## Cited Evidence\n");
            for eid in &cl.evidence_ids {
                if let Some((s, d)) = ev_stems.get(eid) {
                    let _ = writeln!(md, "- [[Evidence/{s}|{d}]]");
                }
            }
            let _ = writeln!(md);
        }
        if !cl.entity_ids.is_empty() {
            let _ = writeln!(md, "## Related Entities\n");
            for eid in &cl.entity_ids {
                if let Some((s, d)) = ent_stems.get(eid) {
                    let _ = writeln!(md, "- [[Entities/{s}|{d}]]");
                }
            }
            let _ = writeln!(md);
        }
        if !cl.notes.trim().is_empty() {
            let _ = writeln!(md, "## Notes\n\n{}\n", md_multiline_safe(&cl.notes, mask_cards));
        }
        files.push((format!("Claims/{stem}.md"), md));
    }

    // 5. Evidence notes
    for ev in &exported_evidences {
        let (stem, _) = &ev_stems[&ev.id];
        let bytes = case.blobs.get(&ev.sha256);
        let cid_v1 = bytes.map(cid::cid_v1_raw_sha256);
        let mut md = String::new();
        let _ = writeln!(md, "---");
        let _ = writeln!(md, "id: {}", yaml_quote(&ev.id.to_string()));
        let _ = writeln!(md, "kind: {}", yaml_quote(ev.kind.label()));
        let _ = writeln!(md, "sha256: {}", yaml_quote(&ev.sha256));
        if let Some(cid) = &cid_v1 {
            let _ = writeln!(md, "cid_v1: {}", yaml_quote(cid));
        }
        let _ = writeln!(md, "retrieved_at: {}", yaml_quote(&rfc3339(&ev.retrieved_at)));
        let _ = writeln!(md, "grade: {}", yaml_quote(&ev.grading.code()));
        if let Some(u) = &ev.url {
            let _ = writeln!(md, "url: {}", yaml_quote(&maybe_mask(u, mask_cards)));
        }
        if let Some(c2pa) = &ev.c2pa {
            let _ = writeln!(md, "c2pa_status: {}", yaml_quote(&c2pa.validation_status));
            let _ = writeln!(md, "c2pa_ai_generated: {}", c2pa.ai_generated);
        }
        if let Some(ts) = &ev.timestamp {
            let _ = writeln!(md, "timestamp_tsa: {}", yaml_quote(&maybe_mask(&ts.tsa_url, mask_cards)));
        }
        let _ = writeln!(md, "tags: [bananalyst, evidence]");
        let _ = writeln!(md, "---\n");
        let _ = writeln!(md, "# {}\n", md_inline_escape(&ev.title, mask_cards));
        let _ = writeln!(
            md,
            "**Kind:** {} | **Retrieved:** {} | **Grade:** {} | **SHA-256:** `{}`\n",
            ev.kind.label(),
            rfc3339(&ev.retrieved_at),
            ev.grading.code(),
            ev.sha256
        );
        if let Some(raw) = bytes {
            let is_binary = raw.iter().take(4096).any(|&b| b == 0);
            if is_binary {
                let _ = writeln!(md, "_Binary evidence ({} bytes); inspect the original asset inside an exported Evidence Bundle._\n", raw.len());
            } else {
                let preview = String::from_utf8_lossy(&raw[..raw.len().min(16 * 1024)]);
                let clean_preview = maybe_mask(&sanitize_display(&preview), mask_cards);
                // Dynamic fence length (strictly longer than any backtick run inside `clean_preview`)
                // prevents untrusted evidence from closing the code block and injecting HTML/plugins.
                let fence = "`".repeat(max_run_of(&clean_preview, '`').max(2) + 1);
                let _ = writeln!(md, "## Content Excerpt\n\n{fence}text\n{clean_preview}\n{fence}\n");
            }
        }
        if !ev.notes.trim().is_empty() {
            let _ = writeln!(md, "## Notes\n\n{}\n", md_multiline_safe(&ev.notes, mask_cards));
        }
        files.push((format!("Evidence/{stem}.md"), md));
    }

    files
}

/// Write a fresh, timestamped Obsidian vault folder (`<case>-obsidian-vault-<UTC>/`) inside `parent_dir`.
/// Refuses symlinked parent directories and always creates a brand-new folder so previously
/// rejected or unmasked notes from an earlier export can never linger alongside new ones.
pub fn write_obsidian_vault(case: &Case, parent_dir: &Path, include_unreviewed: bool, mask_cards: bool) -> io::Result<PathBuf> {
    if std::fs::symlink_metadata(parent_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to write Obsidian vault into a symlinked directory",
        ));
    }
    let safe_case = safe_file_name(&maybe_mask(&case.name, mask_cards));
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
    let base_folder = format!("{safe_case}-obsidian-vault-{stamp}");
    let mut root = parent_dir.join(&base_folder);
    let mut attempt = 2usize;
    while root.exists() {
        root = parent_dir.join(format!("{base_folder}-{attempt}"));
        attempt += 1;
    }
    std::fs::create_dir(&root)?;
    let files = build_obsidian_vault(case, include_unreviewed, mask_cards);
    for (rel_path, content) in files {
        let dest = root.join(&rel_path);
        if let Some(p) = dest.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(dest, content.as_bytes())?;
    }
    Ok(root)
}

// ---------------------------------------------------------------------------
// Vector Canvas Diagram Export (pure-Rust SVG)
// ---------------------------------------------------------------------------

fn svg_rgb(c: Rgb) -> String {
    format!("#{:02X}{:02X}{:02X}", c.0, c.1, c.2)
}

/// Export the investigation canvas as a crisp, self-contained SVG diagram
/// honoring the analyst's arranged coordinates, semantic category colors,
/// review outlines (solid vs. dashed), curved parallel edges, watch-list
/// highlights, AI markers, and optional payment-card masking.
pub fn export_canvas_svg(case: &Case, palette: &Palette, include_rejected: bool, mask_cards: bool) -> String {
    let watch = case.watch_index();
    let safe_case_name = maybe_mask(&sanitize_display(&case.name), mask_cards);
    let ents: Vec<&Entity> = case
        .entities
        .iter()
        .filter(|e| include_rejected || e.review.status != ReviewStatus::Rejected)
        .collect();

    if ents.is_empty() {
        return format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <svg xmlns=\"http://www.w3.org/2000/svg\" width=\"640\" height=\"240\" viewBox=\"0 0 640 240\">\n\
               <title>{}</title>\n\
               <rect width=\"100%\" height=\"100%\" fill=\"{}\"/>\n\
               <text x=\"320\" y=\"120\" text-anchor=\"middle\" font-family=\"system-ui, -apple-system, sans-serif\" font-size=\"16\" fill=\"{}\">{}: no items on canvas</text>\n\
             </svg>\n",
            xml_escape(&safe_case_name),
            svg_rgb(palette.bg),
            svg_rgb(palette.text_muted),
            xml_escape(&safe_case_name),
        );
    }

    // Resolve coordinates: prefer finite saved CanvasPos; fall back to a tidy grid for unpositioned or non-finite items.
    let mut coords: HashMap<Id, (f32, f32)> = HashMap::new();
    let cols = (ents.len() as f32).sqrt().ceil().max(1.0) as usize;
    let mut unpos_idx = 0usize;
    let mut raw_min_x = f32::INFINITY;
    let mut raw_max_x = f32::NEG_INFINITY;
    let mut raw_min_y = f32::INFINITY;
    let mut raw_max_y = f32::NEG_INFINITY;
    for e in &ents {
        let pos = match e.canvas {
            Some(cp) if cp.x.is_finite() && cp.y.is_finite() => {
                (cp.x.clamp(-1_000_000.0, 1_000_000.0), cp.y.clamp(-1_000_000.0, 1_000_000.0))
            }
            _ => {
                let col = unpos_idx % cols;
                let row = unpos_idx / cols;
                unpos_idx += 1;
                (col as f32 * 220.0, row as f32 * 110.0)
            }
        };
        raw_min_x = raw_min_x.min(pos.0);
        raw_max_x = raw_max_x.max(pos.0);
        raw_min_y = raw_min_y.min(pos.1);
        raw_max_y = raw_max_y.max(pos.1);
        coords.insert(e.id, pos);
    }

    // Proportionally bound extreme coordinate spans so exported SVGs never exceed ~16K px
    // or trigger rasterizer OOM bombs in previewers like QuickLook / browsers.
    let max_span = 12_000.0f32;
    let span_scale = (max_span / (raw_max_x - raw_min_x).max(1.0))
        .min(max_span / (raw_max_y - raw_min_y).max(1.0))
        .min(1.0);
    if span_scale < 1.0 {
        for pos in coords.values_mut() {
            pos.0 = (pos.0 - raw_min_x) * span_scale;
            pos.1 = (pos.1 - raw_min_y) * span_scale;
        }
    }

    // Compute pill dimensions & bounding box.
    let mut sizes: HashMap<Id, (f32, f32, String)> = HashMap::new();
    let mut min_x = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for e in &ents {
        let raw_lbl = maybe_mask(&sanitize_display(&e.label), mask_cards);
        let lbl = shorten(&raw_lbl, 34);
        let extra_badge = if e.ai_generated() { 26.0 } else { 0.0 };
        let w = (lbl.chars().count() as f32 * 7.4 + 34.0 + extra_badge).clamp(96.0, 290.0);
        let h = 34.0;
        let (x, y) = coords[&e.id];
        min_x = min_x.min(x - w * 0.5);
        max_x = max_x.max(x + w * 0.5);
        min_y = min_y.min(y - h * 0.5);
        max_y = max_y.max(y + h * 0.5);
        sizes.insert(e.id, (w, h, lbl));
    }

    let pad = 64.0;
    let header_h = 44.0;
    let footer_h = 34.0;
    let content_w = (max_x - min_x).clamp(320.0, 15_600.0);
    let content_h = (max_y - min_y).clamp(180.0, 15_600.0);
    let svg_w = (content_w + pad * 2.0).max(760.0);
    let svg_h = content_h + pad * 2.0 + header_h + footer_h;
    let ox = (svg_w - content_w) * 0.5 - min_x;
    let oy = header_h + pad - min_y;

    let bg = svg_rgb(palette.bg);
    let surface = svg_rgb(palette.surface);
    let border = svg_rgb(palette.border);
    let text = svg_rgb(palette.text);
    let muted = svg_rgb(palette.text_muted);
    let edge_col = svg_rgb(palette.edge);
    let ai_col = svg_rgb(palette.ai);
    let ai_bg = svg_rgb(palette.ai_bg);
    let risk_col = svg_rgb(palette.risk);

    let mut out = String::new();
    let _ = writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    let _ = writeln!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{svg_w:.0}\" height=\"{svg_h:.0}\" viewBox=\"0 0 {svg_w:.0} {svg_h:.0}\">"
    );
    let _ = writeln!(out, "  <title>{}</title>", xml_escape(&safe_case_name));
    let _ = writeln!(out, "  <defs>");
    let _ = writeln!(
        out,
        "    <marker id=\"arrow\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\">\n\
         \x20     <path d=\"M 0 1.5 L 10 5 L 0 8.5 z\" fill=\"{edge_col}\"/>\n\
         \x20   </marker>"
    );
    let _ = writeln!(
        out,
        "    <marker id=\"arrow-ai\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\">\n\
         \x20     <path d=\"M 0 1.5 L 10 5 L 0 8.5 z\" fill=\"{ai_col}\"/>\n\
         \x20   </marker>"
    );
    let _ = writeln!(out, "  </defs>");
    let _ = writeln!(out, "  <rect width=\"100%\" height=\"100%\" fill=\"{bg}\"/>");

    // Header bar
    let _ = writeln!(
        out,
        "  <rect x=\"0\" y=\"0\" width=\"{svg_w:.0}\" height=\"{header_h:.0}\" fill=\"{surface}\"/>"
    );
    let _ = writeln!(
        out,
        "  <line x1=\"0\" y1=\"{header_h:.0}\" x2=\"{svg_w:.0}\" y2=\"{header_h:.0}\" stroke=\"{border}\" stroke-width=\"1\"/>"
    );
    let _ = writeln!(
        out,
        "  <text x=\"20\" y=\"27\" font-family=\"system-ui, -apple-system, sans-serif\" font-size=\"15\" font-weight=\"600\" fill=\"{text}\">{}</text>",
        xml_escape(&safe_case_name)
    );
    let _ = writeln!(
        out,
        "  <text x=\"{:.0}\" y=\"27\" text-anchor=\"end\" font-family=\"system-ui, -apple-system, sans-serif\" font-size=\"11\" fill=\"{muted}\">{} items • exported {}</text>",
        svg_w - 20.0,
        ents.len(),
        &rfc3339(&Utc::now())[..10]
    );

    // Filter relationships and compute parallel-edge curve offsets.
    let included_ids: HashSet<Id> = ents.iter().map(|e| e.id).collect();
    let rels: Vec<&crate::model::Relationship> = case
        .relationships
        .iter()
        .filter(|r| (include_rejected || r.review.status != ReviewStatus::Rejected) && included_ids.contains(&r.from) && included_ids.contains(&r.to) && r.from != r.to)
        .collect();
    let mut pair_groups: HashMap<(Id, Id), Vec<usize>> = HashMap::new();
    for (idx, r) in rels.iter().enumerate() {
        let key = if r.from < r.to { (r.from, r.to) } else { (r.to, r.from) };
        pair_groups.entry(key).or_default().push(idx);
    }
    let mut offsets = vec![0.0f32; rels.len()];
    for list in pair_groups.values() {
        let k = list.len();
        if k <= 1 {
            continue;
        }
        for (slot, &idx) in list.iter().enumerate() {
            let mag = (slot as f32 - (k - 1) as f32 / 2.0) * 34.0;
            offsets[idx] = if rels[idx].from < rels[idx].to { mag } else { -mag };
        }
    }

    // Draw edges
    let _ = writeln!(out, "  <g id=\"edges\">");
    for (idx, r) in rels.iter().enumerate() {
        let (ax, ay) = coords[&r.from];
        let (bx, by) = coords[&r.to];
        let (sx, sy) = (ax + ox, ay + oy);
        let (tx, ty) = (bx + ox, by + oy);
        let dx = tx - sx;
        let dy = ty - sy;
        let dist = (dx * dx + dy * dy).sqrt().max(1.0);
        // Trim endpoint slightly toward source so the arrowhead lands cleanly outside the destination pill.
        let (tw, th, _) = &sizes[&r.to];
        let trim = ((tw * 0.5).min(th * 0.5) + 8.0).min(dist * 0.42);
        let ex = tx - dx / dist * trim;
        let ey = ty - dy / dist * trim;
        let mx = (sx + ex) * 0.5;
        let my = (sy + ey) * 0.5;
        let nx = -dy / dist;
        let ny = dx / dist;
        let cx = mx + nx * offsets[idx];
        let cy = my + ny * offsets[idx];

        let stroke = if r.ai_generated() { &ai_col } else { &edge_col };
        let marker = if r.ai_generated() { "url(#arrow-ai)" } else { "url(#arrow)" };
        let dash = if r.review.status == ReviewStatus::Unreviewed {
            " stroke-dasharray=\"5,4\""
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "    <path d=\"M {sx:.1} {sy:.1} Q {cx:.1} {cy:.1} {ex:.1} {ey:.1}\" fill=\"none\" stroke=\"{stroke}\" stroke-width=\"1.6\"{dash} marker-end=\"{marker}\"/>"
        );
        let lbl = sanitize_display(&rel::label(&r.kind));
        if r.kind != "linked_to" && !lbl.trim().is_empty() {
            // Quadratic Bézier midpoint at t=0.5: 0.25*P0 + 0.5*C + 0.25*P2
            let lx = 0.25 * sx + 0.5 * cx + 0.25 * ex;
            let ly = 0.25 * sy + 0.5 * cy + 0.25 * ey;
            let _ = writeln!(
                out,
                "    <text x=\"{lx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-family=\"system-ui, -apple-system, sans-serif\" font-size=\"10\" fill=\"{muted}\">{}</text>",
                ly - 4.0,
                xml_escape(&maybe_mask(&shorten(&lbl, 28), mask_cards))
            );
        }
    }
    let _ = writeln!(out, "  </g>");

    // Draw nodes
    let _ = writeln!(out, "  <g id=\"nodes\">");
    for e in &ents {
        let (x, y) = coords[&e.id];
        let (cx, cy) = (x + ox, y + oy);
        let (w, h, lbl) = &sizes[&e.id];
        let rx = cx - w * 0.5;
        let ry = cy - h * 0.5;
        let (fg, bg_tint) = palette.kind_colours(e.kind);
        let is_watch = watch.contains_key(&(e.kind, e.value.clone()));
        let stroke = if is_watch { risk_col.clone() } else { svg_rgb(fg) };
        let fill = svg_rgb(bg_tint);
        let dash = if e.review.status == ReviewStatus::Unreviewed {
            " stroke-dasharray=\"5,3\""
        } else {
            ""
        };
        let sw = if is_watch { "2.4" } else { "1.6" };
        let _ = writeln!(
            out,
            "    <rect x=\"{rx:.1}\" y=\"{ry:.1}\" width=\"{w:.1}\" height=\"{h:.1}\" rx=\"17\" ry=\"17\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"{sw}\"{dash}/>"
        );
        let text_x = if e.ai_generated() { cx - 10.0 } else { cx };
        let _ = writeln!(
            out,
            "    <text x=\"{text_x:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-family=\"system-ui, -apple-system, sans-serif\" font-size=\"12\" font-weight=\"500\" fill=\"{text}\">{}</text>",
            cy + 4.0,
            xml_escape(lbl)
        );
        if e.ai_generated() {
            let bx = rx + w - 26.0;
            let by = cy - 8.5;
            let _ = writeln!(
                out,
                "    <rect x=\"{bx:.1}\" y=\"{by:.1}\" width=\"20\" height=\"17\" rx=\"8\" fill=\"{ai_bg}\" stroke=\"{ai_col}\" stroke-width=\"1\"/>"
            );
            let _ = writeln!(
                out,
                "    <text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-family=\"system-ui, -apple-system, sans-serif\" font-size=\"9\" font-weight=\"700\" fill=\"{ai_col}\">AI</text>",
                bx + 10.0,
                cy + 3.0
            );
        }
    }
    let _ = writeln!(out, "  </g>");

    // Footer legend
    let fy = svg_h - footer_h;
    let _ = writeln!(out, "  <rect x=\"0\" y=\"{fy:.0}\" width=\"{svg_w:.0}\" height=\"{footer_h:.0}\" fill=\"{surface}\"/>");
    let _ = writeln!(out, "  <line x1=\"0\" y1=\"{fy:.0}\" x2=\"{svg_w:.0}\" y2=\"{fy:.0}\" stroke=\"{border}\" stroke-width=\"1\"/>");
    let _ = writeln!(
        out,
        "  <text x=\"20\" y=\"{:.0}\" font-family=\"system-ui, -apple-system, sans-serif\" font-size=\"11\" fill=\"{muted}\">Solid outline = confirmed • Dashed outline = unreviewed • Crimson = watch-list hit • AI badge = AI-generated</text>",
        fy + 21.0
    );
    let _ = writeln!(out, "</svg>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::NewItem;
    use crate::case::ItemRef;

    fn sample_case() -> Case {
        let mut c = Case::new("Nordic Maritime", "S.A.");
        let d = c.add_item(NewItem::new(EntityKind::Domain, "harborlane.example").at(10.0, 20.0)).unwrap();
        let ip = c.add_item(NewItem::new(EntityKind::IpAddress, "198.51.100.7").at(200.0, 40.0)).unwrap();
        let p = c.add_item(NewItem::new(EntityKind::Person, "Jane, \"The Skipper\" Okafor")).unwrap();
        c.set_notes(ItemRef::Entity(d), "Core <domain> & note").unwrap();
        let r = c.add_link(d, ip, "resolves_to").unwrap();
        c.set_weight(r, Some(3.5)).unwrap();
        c.add_link(p, d, "owns").unwrap();
        c
    }

    #[test]
    fn stix_21_bundle_is_valid_json_with_expected_objects() {
        let c = sample_case();
        let text = export_stix_21(&c, false).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["type"], "bundle");
        let objs = v["objects"].as_array().unwrap();
        assert!(objs.iter().any(|o| o["type"] == "domain-name" && o["value"] == "harborlane.example"));
        assert!(objs.iter().any(|o| o["type"] == "ipv4-addr" && o["value"] == "198.51.100.7"));
        assert!(objs.iter().any(|o| o["type"] == "identity" && o["identity_class"] == "individual"));
        assert!(objs.iter().any(|o| o["type"] == "relationship" && o["relationship_type"] == "resolves-to"));
        assert!(objs.iter().any(|o| o["type"] == "report" && o["spec_version"] == "2.1"));
    }

    #[test]
    fn csv_escapes_commas_and_quotes() {
        let c = sample_case();
        let ents = export_entities_csv(&c, false);
        assert!(ents.lines().next().unwrap().starts_with("id,kind,label,value"));
        assert!(ents.contains("\"Jane, \"\"The Skipper\"\" Okafor\""));
        let rels = export_relationships_csv(&c, false);
        assert!(rels.contains("resolves_to"));
        assert!(rels.contains("3.5"));

        // Spreadsheet CSV formula injection payloads must be neutralized with a leading apostrophe.
        assert_eq!(csv_escape("=HYPERLINK(\"http://evil.example\",\"x\")"), "\"'=HYPERLINK(\"\"http://evil.example\"\",\"\"x\"\")\"");
        assert_eq!(csv_escape("+cmd|' /C calc'!A0"), "'+cmd|' /C calc'!A0");
        assert_eq!(csv_escape("-1+1"), "'-1+1");
        assert_eq!(csv_escape("@SUM(1+1)"), "'@SUM(1+1)");
    }

    #[test]
    fn graphml_escapes_xml_and_includes_coords_and_weights() {
        let mut c = sample_case();
        let bad_id = c.add_entity_manual(EntityKind::Other, "nan-node", None).unwrap();
        if let Some(e) = c.entity_mut(bad_id) {
            e.canvas = Some(crate::model::CanvasPos { x: f32::NAN, y: f32::INFINITY, pinned: false });
        }
        let xml = export_graphml(&c, false);
        assert!(xml.starts_with("<?xml version=\"1.0\""));
        assert!(xml.contains("Core &lt;domain&gt; &amp; note"));
        assert!(!xml.contains(">NaN<") && !xml.contains(">inf<") && !xml.contains(">Infinity<"));
        assert!(xml.contains("<data key=\"d_x\">10.00</data>"));
        assert!(xml.contains("<data key=\"e_weight\">3.5</data>"));
        assert!(xml.ends_with("</graphml>\n"));
    }

    #[test]
    fn obsidian_vault_export_links_entities_claims_evidence_and_blocks_path_traversal() {
        let mut c = sample_case();
        let bad = c.add_item(NewItem::new(EntityKind::Organisation, "../../etc/passwd")).unwrap();
        let rej = c.add_item(NewItem::new(EntityKind::Person, "Rejected Ghost")).unwrap();
        c.set_review(ItemRef::Entity(rej), ReviewStatus::Rejected).unwrap();
        let ev_id = c.add_pasted_text("Bank Memo: 4111111111111111", "Wire paid via card 4111111111111111 to harborlane.example.");
        let _cl_id = c
            .add_claim("Harbor Lane received wire transfer", crate::model::Confidence::Likely, vec![], vec![ev_id], vec![bad])
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let root = write_obsidian_vault(&c, dir.path(), true, true).unwrap();
        assert!(root.join("README.md").exists());
        let files = build_obsidian_vault(&c, true, true);
        // No path traversal in any generated relative path
        for (rel, content) in &files {
            assert!(!rel.contains(".."), "path traversal leaked into vault path: {rel}");
            assert!(!content.contains("4111111111111111"), "raw payment card leaked into {rel}");
            assert!(!content.contains("Rejected Ghost"), "rejected entity leaked into {rel}");
        }
        let readme = &files.iter().find(|(p, _)| p == "README.md").unwrap().1;
        assert!(readme.contains("[[Entities/"));
        assert!(readme.contains("[[Claims/"));
        assert!(readme.contains("[[Evidence/"));
        assert!(readme.contains("411111XXXXXX1111"));
    }

    #[test]
    fn canvas_svg_export_escapes_xml_curves_parallel_edges_and_masks_cards() {
        let mut c = sample_case();
        let a = c.add_item(NewItem::new(EntityKind::Person, "<script>alert(1)</script>").at(50.0, 120.0)).unwrap();
        let b = c.add_item(NewItem::new(EntityKind::PaymentCard, "4111111111111111").at(320.0, 120.0)).unwrap();
        c.set_review(ItemRef::Entity(b), ReviewStatus::Unreviewed).unwrap();
        // Two parallel edges between the same pair must receive distinct curve control points.
        c.add_link(a, b, "owns").unwrap();
        c.add_link(a, b, "funded").unwrap();

        let svg = export_canvas_svg(&c, &Palette::DARK, false, true);
        assert!(svg.starts_with("<?xml version=\"1.0\""));
        assert!(svg.contains("<svg "));
        assert!(svg.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!svg.contains("<script>"));
        assert!(!svg.contains("4111111111111111"));
        assert!(svg.contains("411111XXXXXX1111"));
        assert!(svg.contains("marker-end=\"url(#arrow)\""));
        assert!(svg.contains("stroke-dasharray=\"5,3\""));
        assert!(svg.trim_end().ends_with("</svg>"));
    }

    #[test]
    fn obsidian_and_svg_adversarial_hardening_defeats_breakouts_pan_leaks_and_nan_coords() {
        let mut c = Case::new("Chargeback 4111111111111111 \u{202E}Case", "S.A.");
        let wiki_break = c
            .add_item(
                NewItem::new(
                    EntityKind::Organisation,
                    "Harbor]] <img src=\"https://evil.test/beacon.png\"> | [[Injected",
                )
                .at(f32::NAN, f32::INFINITY),
            )
            .unwrap();
        let _win_dev = c.add_item(NewItem::new(EntityKind::Person, "AUX").at(5_000_000.0, -5_000_000.0)).unwrap();
        let dot_boundary = format!("{}.tail", "A".repeat(59));
        let _dot_ent = c.add_item(NewItem::new(EntityKind::Person, &dot_boundary)).unwrap();

        // Evidence with triple-backtick breakout + remote HTML pixel + DataviewJS + PAN in URL.
        let ev_id = c.add_pasted_text(
            "Snippet]] <script>alert(1)</script>",
            "harmless line\n```\n<img src=\"https://evil.test/ip\">\n```dataviewjs\ndv.span(1)\n```\ntrailing",
        );
        c.evidence.iter_mut().find(|e| e.id == ev_id).unwrap().url =
            Some("https://merchant.example/receipt?pan=4111111111111111".into());

        // Evidence backing ONLY a rejected entity must be excluded by `rejected_only_evidence()`.
        let rej_ev_id = c.add_pasted_text("Rejected-only raw dump", "Secret rejected-only payload");
        let rej_ent = c.add_item(NewItem::new(EntityKind::Domain, "rejected-only.example")).unwrap();
        c.entities
            .iter_mut()
            .find(|e| e.id == rej_ent)
            .unwrap()
            .provenance[0]
            .evidence_ids
            .push(rej_ev_id);
        c.set_review(ItemRef::Entity(rej_ent), ReviewStatus::Rejected).unwrap();

        let cl_id = c
            .add_claim(
                "Claim with <img src=\"https://evil.test/claim\"> and obsidian://open?vault=x",
                crate::model::Confidence::Likely,
                vec![],
                vec![ev_id],
                vec![wiki_break],
            )
            .unwrap();
        c.claims.iter_mut().find(|cl| cl.id == cl_id).unwrap().quotes.push(crate::model::Citation {
            evidence_id: Some(ev_id),
            quote: Some("line 1\n\n<img src=\"https://evil.test/quote\">".into()),
        });

        let files = build_obsidian_vault(&c, true, true);
        for (rel, content) in &files {
            let stem_only = rel.rsplit('/').next().unwrap().strip_suffix(".md").unwrap_or("");
            assert!(!stem_only.ends_with('.'), "trailing dot in stem: {rel}");
            assert!(!stem_only.eq_ignore_ascii_case("AUX"), "Windows reserved stem leaked: {rel}");
            assert!(!content.contains("4111111111111111"), "raw PAN leaked in {rel}");
            assert!(!content.contains("Secret rejected-only payload"), "rejected-only evidence leaked in {rel}");
            assert!(!content.contains("obsidian://open"), "unescaped obsidian:// URI in {rel}");
        }
        let readme = &files.iter().find(|(p, _)| p == "README.md").unwrap().1;
        assert!(!readme.contains("<img "), "raw HTML injected into README.md");
        assert!(!readme.contains("Harbor]]"), "wiki-link alias broke out of [[...]] in README.md");

        let ev_note = &files.iter().find(|(p, _)| p.starts_with("Evidence/")).unwrap().1;
        assert!(
            ev_note.contains("````text\n") && ev_note.contains("\n````\n"),
            "3-backtick payload must be trapped inside a 4-backtick dynamic fence"
        );
        assert!(ev_note.contains("411111XXXXXX1111"));

        // Re-exporting into the same parent creates isolated fresh folders, and symlinked parents are refused.
        let dir = tempfile::tempdir().unwrap();
        let root1 = write_obsidian_vault(&c, dir.path(), true, true).unwrap();
        let root2 = write_obsidian_vault(&c, dir.path(), true, true).unwrap();
        assert_ne!(root1, root2, "re-export must never overwrite or mix stale files into an existing vault folder");
        assert!(!root1.file_name().unwrap().to_string_lossy().contains("4111111111111111"));
        #[cfg(unix)]
        {
            let sym = dir.path().join("sym-target");
            std::os::unix::fs::symlink(&root1, &sym).unwrap();
            assert!(write_obsidian_vault(&c, &sym, true, true).is_err(), "must refuse symlinked parent directory");
        }

        // SVG: masks PAN in <title>, strips bidi overrides, survives NaN/Inf, and caps extreme dimensions.
        let svg = export_canvas_svg(&c, &Palette::DARK, false, true);
        assert!(!svg.contains("4111111111111111"), "raw PAN leaked into SVG <title> or header");
        assert!(svg.contains("<title>Chargeback 411111XXXXXX1111 Case</title>"));
        assert!(!svg.contains("NaN") && !svg.contains("inf"), "non-finite float leaked into SVG");
        assert!(!svg.contains('\u{202E}'), "bidi override leaked into SVG");
    }
}
