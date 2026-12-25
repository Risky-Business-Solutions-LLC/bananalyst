//! Checks on the whole app window: what the analyst sees and what ends up in
//! the case file, not only what one function returns.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bananalyst_core::ai::{self, AiConfig, AiError, AiTransport};
use bananalyst_core::canvas::NewItem;
use bananalyst_core::case::{Case, ItemRef};
use bananalyst_core::casefile::{self, KdfParams, MasterKey};
use bananalyst_core::lookup::{Lookup, LookupOutput, LookupSpec};
use bananalyst_core::model::*;
use bananalyst_core::net::Net;
use eframe::egui;
use egui_kittest::Harness;

use crate::app::{App, Bg, DemoOpts, Tone};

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

/// The answer of an assistant that always says "Noted.", to a question about
/// the open case.
fn answer(app: &App, question: &str) -> ai::AiOutcome {
    struct Noted;
    impl AiTransport for Noted {
        fn complete(&self, _: &AiConfig, _: &str, _: &str, _: Option<&str>) -> Result<String, AiError> {
            Ok("Noted.".into())
        }
    }
    let case = &app.doc.as_ref().unwrap().case;
    let job = ai::build_chat_job(case, AiConfig::default(), true, question, &app.assistant.chat_history(), &[], ai::ChatSearchMode::Off, false).unwrap();
    ai::execute_job(&job, &Noted, None).unwrap()
}

#[test]
fn a_newly_opened_case_starts_with_an_empty_chat() {
    let dir = Folder::new("chat");
    let (a, b) = (dir.case("A", "Jane"), dir.case("B", "John"));
    let mut h = window_with(&a);
    let app = h.state_mut();
    let ways: [(&str, &dyn Fn(&mut App)); 4] = [
        ("another case", &|app| app.open_path(b.clone())),
        ("a sample case", &|app| app.open_sample("finance")),
        ("a new case", &|app| app.new_case()),
        ("the same case from disk", &|app| app.open_path(a.clone())),
    ];
    for (what, open) in ways {
        app.open_path(a.clone());
        app.doc.as_mut().unwrap().case.set_ai_settings(true, false);
        // One question answered, one still being answered, one being typed.
        let first = answer(app, "Our source is INFORMANT-A");
        app.assistant.request_seq += 1;
        app.bg_tx.send(Bg::AiFinished { seq: app.assistant.request_seq, result: Ok(first) }).unwrap();
        app.poll_background();
        assert_eq!(app.assistant.chat_turns.len(), 1);
        let late = answer(app, "What does INFORMANT-A know?");
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        app.assistant.request_seq += 1;
        app.assistant.running = Some("Chat".into());
        app.assistant.active_cancel = Some(stop.clone());
        app.assistant.chat_input = "And about INFORMANT-A".into();
        let seq = app.assistant.request_seq;

        open(app);
        assert!(app.assistant.chat_history().is_empty() && app.assistant.chat_input.is_empty(), "{what}: the chat moved along");
        assert!(stop.load(std::sync::atomic::Ordering::Relaxed) && app.assistant.running.is_none(), "{what}: the request went on");
        app.bg_tx.send(Bg::AiFinished { seq, result: Ok(late) }).unwrap();
        app.poll_background();
        assert!(app.assistant.chat_history().is_empty(), "{what}: the late answer was shown");
        let doc = app.doc.as_ref().unwrap();
        let mentions = |e: &Evidence| doc.case.blobs.get(&e.sha256).is_some_and(|b| String::from_utf8_lossy(b).contains("INFORMANT-A"));
        assert!(what.contains("same") || !doc.case.evidence.iter().any(mentions), "{what}: the late answer was stored");
        if what == "a new case" {
            std::fs::remove_file(&doc.path).unwrap();
        }
    }
}

/// Let background work arrive until `done`.
fn wait_until(app: &mut App, done: impl Fn(&App) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done(app) {
        assert!(Instant::now() < deadline, "the background work never finished");
        std::thread::sleep(Duration::from_millis(5));
        app.poll_background();
    }
    app.poll_background();
}

/// The address of a web page that answers only after it is told to.
fn slow_page(body: &'static str) -> (String, Sender<()>) {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/page", server.local_addr().unwrap());
    let (go, wait) = channel();
    std::thread::spawn(move || {
        let (mut s, _) = server.accept().unwrap();
        let _ = s.read(&mut [0; 4096]);
        let _ = wait.recv();
        let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    });
    (url, go)
}

#[test]
fn a_capture_is_added_to_the_case_it_was_started_for() {
    let dir = Folder::new("late-capture");
    let (a, b) = (dir.case("A", "Jane"), dir.case("B", "John"));
    let mut h = window_with(&a);
    let app = h.state_mut();
    let evidence = |app: &App| app.doc.as_ref().unwrap().case.evidence.iter().map(|e| e.title.clone()).collect::<Vec<_>>();
    let (url, go) = slow_page("<p>for case A</p>");
    app.start_capture(&url).unwrap();
    app.open_path(b.clone());
    let audit = app.doc.as_ref().unwrap().case.audit.len();
    go.send(()).unwrap();
    wait_until(app, |app| app.busy.is_none());
    assert!(evidence(app).is_empty(), "stored in the case that happened to be open");
    assert_eq!(app.doc.as_ref().unwrap().case.audit.len(), audit);
    assert!(last_toast(app).0.contains("\u{201c}A\u{201d}"), "{:?}", last_toast(app));

    app.open_path(a.clone());
    assert_eq!(evidence(app), [format!("Capture of {url}")]);
    // Once is enough, and it is part of the file.
    app.save();
    app.open_path(b);
    app.open_path(a);
    assert_eq!(evidence(app).len(), 1);

    // A capture that ends while its case is open again belongs to it too,
    // also when the case has another name by then.
    let (url, go) = slow_page("<p>also for case A</p>");
    app.start_capture(&url).unwrap();
    app.open_sample("finance");
    let sample = evidence(app).len();
    app.open_path(dir.0.join("A.bcase"));
    app.rename_case("A renamed");
    go.send(()).unwrap();
    wait_until(app, |app| app.busy.is_none());
    assert_eq!(evidence(app).len(), 2);
    app.open_sample("finance");
    assert_eq!(evidence(app).len(), sample);
}

/// A lookup that waits until it is told to go on, then says which proxy it
/// would use.
struct Held(LookupSpec, Mutex<Receiver<()>>);

impl Lookup for Held {
    fn spec(&self) -> &LookupSpec {
        &self.0
    }
    fn run_one(&self, _: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let _ = self.1.lock().unwrap().recv();
        Ok(LookupOutput { notes: vec![format!("proxy: {:?}", net.proxy_url())], ..Default::default() })
    }
}

#[test]
fn a_lookup_of_a_closed_case_keeps_its_proxy_and_waits_for_the_case() {
    let dir = Folder::new("late-lookup");
    let (a, b) = (dir.case("A", "Jane"), dir.case("B", "John"));
    let mut h = window_with(&a);
    let app = h.state_mut();
    let mut spec = app.registry.all()[0].spec().clone();
    spec.id = "held".into();
    spec.name = "Held lookup".into();
    spec.accepts = vec![EntityKind::Person];
    let (go, wait) = channel();
    app.registry.add(Arc::new(Held(spec, Mutex::new(wait))));
    let settings = {
        let case = &mut app.doc.as_mut().unwrap().case;
        case.set_network_opsec(Some(TOR), UserAgentProfile::Bananalyst).unwrap();
        case.settings.clone()
    };
    app.apply_case_net(&settings);
    let jane = ItemRef::Entity(app.doc.as_ref().unwrap().case.entities[0].id);
    app.run_lookup("held", &[jane]);
    let status = |app: &App| app.doc.as_ref().unwrap().case.runs.iter().map(|r| (r.status.clone(), r.notes.clone())).collect::<Vec<_>>();

    // Case B has no proxy. The lookup of case A must not notice.
    app.open_path(b);
    assert_eq!(app.engine.net.proxy_url(), None);
    let audit = app.doc.as_ref().unwrap().case.audit.len();
    go.send(()).unwrap();
    wait_until(app, |app| app.engine.running() == 0);
    assert!(status(app).is_empty() && app.doc.as_ref().unwrap().case.audit.len() == audit);
    app.open_path(a.clone());
    assert_eq!(status(app), [(RunStatus::Finished, vec![format!("proxy: {:?}", Some(TOR))])]);

    // One that never finishes, because the app ended, is not running for ever.
    app.run_lookup("held", &[jane]);
    app.save();
    let mut h = window_with(&a);
    let app = h.state_mut();
    let (last, _) = status(app).pop().unwrap();
    assert!(matches!(&last, RunStatus::Failed { message } if message.contains("Run it again")), "{last:?}");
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
