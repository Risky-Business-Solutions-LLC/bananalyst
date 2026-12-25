//! CSV, list, saved tool output and watch-list imports.

use bananalyst_core::canvas::NewItem;
use bananalyst_core::case::{Case, ItemRef};
use bananalyst_core::export::{export_entities_csv, export_relationships_csv};
use bananalyst_core::extract::ExtractOptions;
use bananalyst_core::import::{self, CsvPlan};
use bananalyst_core::model::*;
use bananalyst_core::tools;

#[test]
fn csv_import_with_a_second_column_and_link_label() {
    let csv = "Director,Company,Since\nJane Okafor,Harbor Lane Holdings Ltd,2019\nRavi Bose,Harbor Lane Holdings Ltd,2021\n";
    let rows = import::parse_csv(csv);
    let plan = CsvPlan { has_header: true, column: 0, kind: Some(EntityKind::Person), second: Some((1, Some(EntityKind::Organisation), "director of".into())) };
    let out = import::csv_items(&rows, &plan, &ExtractOptions::default());
    let mut c = Case::new("T", "S.A.");
    let new = c.import_items("csv", "directors.csv", csv.as_bytes(), "text/csv", out).unwrap();
    assert_eq!(new.len(), 3);
    assert_eq!(c.relationships.len(), 2);
    assert!(c.relationships.iter().all(|r| r.kind == "director of"));
    let jane = c.find_entity(EntityKind::Person, "Jane Okafor").unwrap();
    assert_eq!(jane.property("csv.Since"), Some("2019"));
    match &jane.provenance[0].method {
        Method::Import { file_name, sha256 } => {
            assert_eq!(file_name, "directors.csv");
            assert_eq!(sha256, &bananalyst_core::util::sha256_hex(csv.as_bytes()));
        }
        m => panic!("expected import provenance, got {m:?}"),
    }
    // The file itself is kept as evidence; the items cite it.
    let ev = c.evidence_item(jane.provenance[0].evidence_ids[0]).unwrap();
    assert_eq!(ev.title, "Imported file directors.csv");
    // One undo takes the whole import off the canvas.
    c.undo();
    assert!(c.entities.is_empty());
    assert!(c.validate().is_ok());
}

/// Names and notes can come from a page that someone else wrote, so a
/// spreadsheet must not calculate them. An import gets them as they were.
#[test]
fn a_spreadsheet_shows_an_exported_cell_as_it_is() {
    let mut c = Case::new("T", "S.A.");
    let a = c.add_item(NewItem::new(EntityKind::Username, "ops")).unwrap();
    let b = c.add_item(NewItem::new(EntityKind::Organisation, "=1+1")).unwrap();
    c.add_link(a, b, "=2+2").unwrap();
    for (text, cell) in [
        ("=1+1", "'=1+1"),
        ("=HYPERLINK(\"http://evil.example\",\"Open\")", "\"'=HYPERLINK(\"\"http://evil.example\"\",\"\"Open\"\")\""),
        ("@SUM(1+1)*cmd|' /C calc'!A0", "'@SUM(1+1)*cmd|' /C calc'!A0"),
        ("-2+3+cmd|' /C calc'!A0", "'-2+3+cmd|' /C calc'!A0"),
        ("\r\n =1+1", "\"'\r\n =1+1\""),
        ("\u{ff1d}1+1", "'\u{ff1d}1+1"),
        // A spreadsheet would make -654 of this phone number.
        ("+1-555-0100", "'+1-555-0100"),
        ("''=1+1", "'''=1+1"),
        // These are no formulas.
        ("+442079460958", "+442079460958"),
        ("+44 20 7946 0958", "+44 20 7946 0958"),
        ("-3.5", "-3.5"),
        ("'Jane' = Janet", "'Jane' = Janet"),
        ("Jane;=1+1", "\"Jane;=1+1\""),
    ] {
        c.set_notes(ItemRef::Entity(a), text).unwrap();
        let csv = export_entities_csv(&c, false);
        assert!(csv.contains(&format!(",{cell},")), "{text:?} in {csv}");
        assert_eq!(import::parse_csv(&csv)[1][10], text);
    }
    let links = export_relationships_csv(&c, false);
    assert!(links.contains(",ops,'=2+2,'=2+2,") && links.contains(",'=1+1,"), "{links}");
}

#[test]
fn csv_with_detected_types() {
    let rows = import::parse_csv("value\nops@harborlane.example\n192.0.2.7\nJane Okafor\n");
    let out = import::csv_items(&rows, &CsvPlan { has_header: true, column: 0, kind: None, second: None }, &ExtractOptions::default());
    let mut c = Case::new("T", "S.A.");
    c.import_items("csv", "mixed.csv", b"...", "text/csv", out).unwrap();
    assert!(c.find_entity(EntityKind::Email, "ops@harborlane.example").is_some());
    assert!(c.find_entity(EntityKind::IpAddress, "192.0.2.7").is_some());
    let p = c.find_entity(EntityKind::Person, "Jane Okafor").unwrap();
    assert!(p.property(bananalyst_core::canvas::GUESSED_TYPE).is_some(), "names are marked as guessed");
}

#[test]
fn list_import_detects_each_line() {
    let text = "# suspects\nharborlane.example\n@harbor_ops\n+44 20 7946 0958\nharborlane.example\n";
    let out = import::list_items(text, &ExtractOptions::default());
    assert_eq!(out.results.len(), 3, "comments and duplicates are skipped");
    let mut c = Case::new("T", "S.A.");
    let new = c.import_items("list", "suspects.txt", text.as_bytes(), "text/plain", out).unwrap();
    assert_eq!(new.len(), 3);
    assert!(c.find_entity(EntityKind::Username, "harbor_ops").is_some());
}

#[test]
fn saved_tool_output_imports_with_the_same_parser() {
    let m = tools::shipped().into_iter().find(|m| m.id == "subfinder").unwrap();
    let bytes = std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tools/subfinder.jsonl")).unwrap();
    let mut c = Case::new("T", "S.A.");
    let d = c.add_entity_manual(EntityKind::Domain, "harborlane.example", None).unwrap();
    let input = RunInput::new(Some(d), EntityKind::Domain, "harborlane.example");
    let out = tools::parse_output(&m.output, &bytes, &input);
    let new = c.import_items("tool:subfinder", "subfinder-output.jsonl", &bytes, "application/x-ndjson", out).unwrap();
    assert_eq!(new.len(), 2);
    assert_eq!(c.relationships_of(d).count(), 2);
}

#[test]
fn watch_lists_from_files() {
    let text = "name,address\nSample Sanctioned Exchange,bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\nShell Trading LLC,\n";
    let entries = import::watchlist_entries(text);
    assert!(entries.iter().any(|e| e.kind == EntityKind::BitcoinAddress));
    assert!(entries.iter().any(|e| e.kind == EntityKind::Organisation && e.value == "Shell Trading LLC"));
    let mut c = Case::new("T", "S.A.");
    let w = c.add_watchlist_from_file("Sanctions sample", entries, "list.csv", text.as_bytes());
    assert_eq!(c.watchlists.len(), 1);
    assert_eq!(c.evidence.len(), 1);
    assert!(matches!(c.watchlists[0].provenance.method, Method::Import { .. }));
    let idx = c.watch_index();
    assert_eq!(idx.get(&(EntityKind::BitcoinAddress, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".into())).map(String::as_str), Some("Sanctions sample"));
    // Items from cases made before the Bitcoin type still match.
    assert_eq!(idx.get(&(EntityKind::CryptoAddress, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".into())).map(String::as_str), Some("Sanctions sample"));
    let _ = w;
}
