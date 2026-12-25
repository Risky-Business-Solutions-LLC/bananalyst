//! Checks on the whole app window: what the analyst sees and what ends up in
//! the case file, not only what one function returns.

use std::path::{Path, PathBuf};

use bananalyst_core::canvas::NewItem;
use bananalyst_core::case::{Case, ItemRef};
use bananalyst_core::casefile::{self, KdfParams, MasterKey};
use bananalyst_core::model::*;
use eframe::egui;
use egui_kittest::Harness;

use crate::app::{App, DemoOpts, Tone};

const TOR: &str = "socks5h://127.0.0.1:9050";

/// The app window with a sample case open.
fn window() -> Harness<'static, App> {
    let home = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/demo-home");
    std::fs::create_dir_all(&home).unwrap();
    std::env::set_var("BANANALYST_HOME", &home);
    let opts = DemoOpts { demo: Some("sample".into()), dark: Some(false), ..Default::default() };
    let mut h = Harness::builder().with_size(egui::vec2(1440.0, 900.0)).build_eframe(|cc| App::new(cc, opts));
    h.run_steps(2);
    h
}

/// A folder with the case files of one test, removed at the end.
struct Folder(PathBuf);

impl Folder {
    fn new(test: &str) -> Folder {
        let dir = std::env::temp_dir().join(format!("bananalyst-test-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Folder(dir)
    }

    /// A readable case file with one person in it.
    fn case(&self, name: &str, person: &str) -> PathBuf {
        let mut case = Case::new(name, "");
        case.add_item(NewItem::new(EntityKind::Person, person)).unwrap();
        let path = self.0.join(format!("{name}.bcase"));
        casefile::save_plain(&case, &path).unwrap();
        path
    }

    /// The people in every case file and backup that opens without a passphrase.
    fn readable(&self) -> Vec<(String, Vec<String>)> {
        let mut found: Vec<(String, Vec<String>)> = std::fs::read_dir(&self.0)
            .unwrap()
            .flatten()
            .filter_map(|f| {
                let case = casefile::open_plain(&std::fs::read(f.path()).ok()?).ok()?;
                Some((f.file_name().to_string_lossy().into_owned(), people(&case)))
            })
            .collect();
        found.sort();
        found
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn people(case: &Case) -> Vec<String> {
    case.entities.iter().filter(|e| e.kind == EntityKind::Person).map(|e| e.label.clone()).collect()
}

/// The window with this case file open. Unlike the sample case it is really saved.
fn window_with(path: &Path) -> Harness<'static, App> {
    let mut h = window();
    let app = h.state_mut();
    app.demo.demo = None;
    app.open_path(path.to_path_buf());
    assert_eq!(app.doc.as_ref().unwrap().path, path);
    app.save();
    h
}

fn last_toast(app: &App) -> (String, Tone) {
    app.toasts.last().map(|(text, _, tone)| (text.clone(), *tone)).unwrap()
}

#[test]
fn protecting_a_case_also_encrypts_its_older_backups() {
    let dir = Folder::new("backups");
    let path = dir.case("Before", "Very Private Name");
    let mut h = window_with(&path);
    let app = h.state_mut();
    // A backup from before the case got its present name, and one next to it.
    casefile::create_backup(&path).unwrap();
    app.rename_case("After");
    let path = app.doc.as_ref().unwrap().path.clone();
    app.save();
    let own = casefile::create_backup(&path).unwrap();
    // Backups of another case are none of this case's business.
    let other = dir.case("Other", "Somebody Else");
    casefile::create_backup(&other).unwrap();

    let (master, _) = MasterKey::create("a-long-passphrase-here", KdfParams::TESTING).unwrap();
    app.master = Some(master.clone());
    app.protect();
    let (text, tone) = last_toast(app);
    assert!(text.starts_with("Protected: this case and its") && tone == Tone::Info, "{text}");
    let somebody_else = || vec!["Somebody Else".to_string()];
    assert_eq!(dir.readable(), [("Other.bcase".to_string(), somebody_else()), ("Other.bcase.bak".to_string(), somebody_else())]);
    let (backup, _) = casefile::open_with_master(&std::fs::read(own).unwrap(), &master).unwrap();
    assert_eq!(people(&backup), ["Very Private Name"], "the backup is still there, for whoever has the passphrase");
}

#[test]
fn a_backup_that_stays_readable_is_named() {
    let dir = Folder::new("broken-backup");
    let path = dir.case("Case", "Very Private Name");
    let mut h = window_with(&path);
    let app = h.state_mut();
    std::fs::write(casefile::backup_path(&path), b"Very Private Name, in a file that is not a case").unwrap();
    app.master = Some(MasterKey::create("a-long-passphrase-here", KdfParams::TESTING).unwrap().0);
    app.protect();
    let (text, tone) = last_toast(app);
    assert!(text.contains("Case.bcase.bak") && text.contains("can still be read") && tone == Tone::Problem, "{text}");
    assert!(app.doc.as_ref().unwrap().encrypted() && dir.readable().is_empty());
}

#[test]
fn a_case_that_could_not_be_saved_is_not_shown_as_protected() {
    let dir = Folder::new("protect-fails");
    let path = dir.case("Case", "Very Private Name");
    let mut h = window_with(&path);
    let app = h.state_mut();
    app.master = Some(MasterKey::create("a-long-passphrase-here", KdfParams::TESTING).unwrap().0);
    std::fs::remove_dir_all(&dir.0).unwrap();
    app.protect();
    let (text, tone) = last_toast(app);
    assert!(text.starts_with("Not protected") && tone == Tone::Problem, "{text}");
    assert!(!app.doc.as_ref().unwrap().encrypted());
    // With the folder back, the case can be protected after all.
    std::fs::create_dir_all(&dir.0).unwrap();
    app.protect();
    assert!(last_toast(app).0.starts_with("Protected"));
    assert!(casefile::is_encrypted(&std::fs::read(&path).unwrap()));
}

#[test]
fn a_case_with_a_proxy_does_not_offer_lookups_that_bypass_it() {
    let mut h = window();
    let app = h.state_mut();
    let refused = |app: &App| app.lookup_infos().iter().filter(|l| l.proxy_refusal.is_some()).map(|l| l.id.clone()).filter(|id| !id.starts_with("tool:")).collect::<Vec<_>>();
    assert!(refused(app).is_empty(), "without a proxy nothing is refused");
    let doc = app.doc.as_mut().unwrap();
    doc.case.set_network_opsec(Some(TOR), UserAgentProfile::Bananalyst).unwrap();
    let domain = doc.case.entities.iter().find(|e| e.kind == EntityKind::Domain).unwrap().id;
    let runs = doc.case.runs.len();
    assert_eq!(refused(app), ["dns"]);
    // Asked for in another way (a shortcut, a suggestion): said, not started.
    app.run_lookup("dns", &[ItemRef::Entity(domain)]);
    assert_eq!(app.doc.as_ref().unwrap().case.runs.len(), runs);
    let (text, _, tone) = app.toasts.last().unwrap();
    assert!(text.contains("Tor") && *tone == Tone::Problem, "{text}");
}
