//! Imports onto the canvas: CSV files (a column and its type, optionally a
//! second column and a link label), plain lists (one value per line, type
//! detected), saved tool output files, and watch-lists.
//!
//! Every import keeps the file itself as evidence (byte for byte, with its
//! SHA-256) and gives each item the provenance "imported from <file name>".
//! Imported items land on the canvas directly.

use std::collections::HashSet;

use chrono::Utc;
use serde_json::json;

use crate::case::{Case, CaseError};
use crate::detect;
use crate::export::is_marked_formula;
use crate::extract::ExtractOptions;
use crate::lookup::{Draft, LookupOutput, LookupSpec, RawEvidence};
use crate::model::*;
use crate::util::shorten;

/// Read CSV (RFC 4180: quoted fields, doubled quotes, commas and line breaks
/// inside quotes). Tabs separate fields when the first line has tabs and no
/// commas. A field that was marked as text for spreadsheets loses the mark.
pub fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let first = text.lines().next().unwrap_or("");
    let sep = if first.contains('\t') && !first.contains(',') { '\t' } else if first.contains(';') && !first.contains(',') { ';' } else { ',' };
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if quoted {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    quoted = false;
                }
            } else {
                field.push(ch);
            }
        } else if ch == '"' && field.is_empty() {
            quoted = true;
        } else if ch == sep {
            row.push(std::mem::take(&mut field));
        } else if ch == '\n' || ch == '\r' {
            if ch == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
            }
            row.push(std::mem::take(&mut field));
            if !(row.len() == 1 && row[0].is_empty()) {
                rows.push(std::mem::take(&mut row));
            } else {
                row.clear();
            }
        } else {
            field.push(ch);
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    for cell in rows.iter_mut().flatten().filter(|c| is_marked_formula(c)) {
        cell.remove(0);
    }
    rows
}

/// How to read a CSV file.
#[derive(Clone, Debug, PartialEq)]
pub struct CsvPlan {
    pub has_header: bool,
    pub column: usize,
    /// None: detect each value's type.
    pub kind: Option<EntityKind>,
    /// A second column, its type, and the label of the link between them.
    pub second: Option<(usize, Option<EntityKind>, String)>,
}

fn item(value: &str, kind: Option<EntityKind>, opts: &ExtractOptions) -> Option<(EntityKind, String, bool)> {
    let v = value.trim();
    if v.is_empty() {
        return None;
    }
    match kind {
        Some(k) => {
            let n = k.normalise(v);
            (!n.is_empty()).then_some((k, n, true))
        }
        None => {
            let c = detect::classify(v, opts);
            Some((c.kind, c.value, c.sure))
        }
    }
}

fn draft(kind: EntityKind, value: &str, sure: bool, quote: &str) -> Draft {
    let mut d = Draft::entity(kind, value).quote(quote);
    if !sure {
        d = d.prop(crate::canvas::GUESSED_TYPE, &format!("{} (guessed; check it)", kind.label()));
    }
    d
}

/// Items from CSV rows.
pub fn csv_items(rows: &[Vec<String>], plan: &CsvPlan, opts: &ExtractOptions) -> LookupOutput {
    let mut out = LookupOutput::default();
    let mut seen: HashSet<(EntityKind, String)> = HashSet::new();
    let header: Vec<String> = if plan.has_header { rows.first().cloned().unwrap_or_default() } else { Vec::new() };
    for (n, row) in rows.iter().enumerate().skip(if plan.has_header { 1 } else { 0 }) {
        let Some((k, v, sure)) = row.get(plan.column).and_then(|c| item(c, plan.kind, opts)) else { continue };
        let line = shorten(&row.join(", "), 200);
        let mut d = draft(k, &v, sure, &line).prop("import.row", &(n + 1).to_string());
        // The other columns become properties of the first item.
        for (i, cell) in row.iter().enumerate() {
            if i == plan.column || plan.second.as_ref().map(|s| s.0 == i).unwrap_or(false) || cell.trim().is_empty() {
                continue;
            }
            let key = header.get(i).map(|h| h.trim().to_string()).filter(|h| !h.is_empty()).unwrap_or_else(|| format!("column {}", i + 1));
            d = d.prop(&format!("csv.{key}"), &shorten(cell.trim(), 500));
        }
        let first_new = seen.insert((k, v.clone()));
        if let Some((col, kind2, label)) = &plan.second {
            if let Some((k2, v2, sure2)) = row.get(*col).and_then(|c| item(c, *kind2, opts)) {
                if seen.insert((k2, v2.clone())) {
                    out.results.push(draft(k2, &v2, sure2, &line));
                }
                d = d.link(&crate::canvas::link_kind(label), Direction::Outgoing, EntityRef::Key { kind: k2, value: v2 });
            }
        }
        if first_new || plan.second.is_some() {
            out.results.push(d);
        }
    }
    // Second-column items first, so links resolve when the first ones are added.
    out.results.sort_by_key(|d| matches!(&d.item, ProposedItem::Entity { links, .. } if !links.is_empty()));
    out
}

/// Items from a plain list: one value per line, its type detected.
pub fn list_items(text: &str, opts: &ExtractOptions) -> LookupOutput {
    let mut out = LookupOutput::default();
    let mut seen: HashSet<(EntityKind, String)> = HashSet::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let c = detect::classify(line, opts);
        if c.value.is_empty() || !seen.insert((c.kind, c.value.clone())) {
            continue;
        }
        let mut d = draft(c.kind, &c.value, c.sure, line);
        for (k, v) in &c.properties {
            d = d.prop(k, v);
        }
        out.results.push(d);
    }
    out
}

/// Watch-list entries from a CSV or text file: every certain indicator
/// (crypto addresses, emails, domains, IBANs...) found in it, and names
/// listed one per line or in the first column.
pub fn watchlist_entries(text: &str) -> Vec<WatchEntry> {
    let mut out = Vec::new();
    let mut seen: HashSet<(EntityKind, String)> = HashSet::new();
    for x in crate::extract::extract(text) {
        let k = x.found.entity_kind().refined(&x.value);
        if seen.insert((k, x.value.clone())) {
            out.push(WatchEntry { kind: k, value: x.value, note: shorten(&x.quote, 160) });
        }
    }
    for row in parse_csv(text) {
        let Some(first) = row.first().map(|s| s.trim()).filter(|s| !s.is_empty() && s.len() <= 120) else { continue };
        if crate::extract::extract(first).is_empty() {
            let c = detect::classify(first, &ExtractOptions::default());
            if matches!(c.kind, EntityKind::Person | EntityKind::Organisation) && seen.insert((c.kind, c.value.clone())) {
                out.push(WatchEntry { kind: c.kind, value: c.value, note: shorten(&row.join(", "), 160) });
            }
        }
    }
    out
}

impl Case {
    /// Import items read from a file: the file is kept as evidence, the
    /// items get "imported from <file>" provenance, and the run is put on
    /// the canvas in one undoable step. Returns the new items.
    pub fn import_items(&mut self, what: &str, file_name: &str, bytes: &[u8], media_type: &str, mut output: LookupOutput) -> Result<Vec<Id>, CaseError> {
        let spec = LookupSpec {
            id: format!("import:{what}"),
            name: format!("Import ({what})"),
            version: "1".into(),
            description: format!("Items imported from {file_name}"),
            accepts: EntityKind::ALL.to_vec(),
            contacts_target: false,
            contact_note: "Reads a file on this computer.".into(),
            source: "import".into(),
            min_interval: std::time::Duration::ZERO,
            docs: String::new(),
            suggested_grade: None,
        };
        let input = RunInput::new(None, EntityKind::Document, file_name);
        let ticket = self.begin_run(&spec, vec![input])?;
        let ev = output.add_evidence(RawEvidence {
            title: format!("Imported file {file_name}"),
            url: None,
            final_url: None,
            request_key: None,
            media_type: Some(media_type.to_string()),
            bytes: bytes.to_vec(),
            http_status: None,
            headers: Vec::new(),
            retrieved_at: Utc::now(),
            from_cache: false,
        });
        for d in &mut output.results {
            if !d.evidence.contains(&ev) {
                d.evidence.push(ev);
            }
        }
        output.notes.push(format!("import_file={file_name}"));
        let total = output.results.len();
        // Imports are not cut by the results-per-lookup limit.
        let limit = self.settings.results_per_lookup;
        self.settings.results_per_lookup = MAX_RESULTS_PER_LOOKUP;
        let r = self.complete_run(ticket.run_id, output);
        self.settings.results_per_lookup = limit;
        r?;
        let new = self.apply_run_to_canvas(ticket.run_id)?;
        self.log("file_imported", json!({"file_name": file_name, "kind": what, "results": total, "new_items": new.len(), "run_id": ticket.run_id}));
        Ok(new)
    }

    /// Load a watch-list from a file, keeping the file as evidence.
    pub fn add_watchlist_from_file(&mut self, name: &str, entries: Vec<WatchEntry>, file_name: &str, bytes: &[u8]) -> Id {
        let source_id = self.source_for(SourceKind::File, file_name, file_name);
        let prov = Provenance::new(Method::Import { file_name: file_name.to_string(), sha256: crate::util::sha256_hex(bytes) }, &self.analyst);
        let ev = Evidence {
            id: new_id(),
            kind: EvidenceKind::FileCapture,
            title: format!("Watch-list file {file_name}"),
            source_id: Some(source_id),
            sha256: String::new(),
            size: 0,
            media_type: Some("text/plain".into()),
            url: None,
            final_url: None,
            retrieved_at: Utc::now(),
            http_status: None,
            http_headers: Vec::new(),
            request: None,
            timestamp: None,
            c2pa: None,
            provenance: prov.clone(),
            grading: Grading::default(),
            suggested_grading: None,
            graded_by: None,
            graded_at: None,
            notes: String::new(),
            from_cache: false,
        };
        let evid = self.add_evidence(ev, bytes.to_vec());
        let id = self.add_watchlist(name, entries);
        if let Some(w) = self.watchlists.iter_mut().find(|w| w.id == id) {
            let mut p = prov;
            p.evidence_ids.push(evid);
            w.provenance = p;
        }
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_quotes_and_separators() {
        let rows = parse_csv("name,email\n\"Okafor, Jane\",jane@harborlane.example\r\n\"He said \"\"hi\"\"\",x@y.example\n");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1][0], "Okafor, Jane");
        assert_eq!(rows[2][0], "He said \"hi\"");
        assert_eq!(parse_csv("a\tb\n1\t2")[1], vec!["1", "2"]);
    }
}
