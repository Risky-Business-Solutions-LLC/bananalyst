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
use egui::accesskit::Role;
use egui_phosphor::regular as icon;
use egui_kittest::kittest::{NodeT, Queryable};
use egui_kittest::Harness;

use crate::app::{Action, App, Bg, CaseWork, DemoOpts, InspectorTab, Tone, View};
use crate::dialogs::Dialog;
use crate::plugins::ToolStatus;

const TOR: &str = "socks5h://127.0.0.1:9050";

/// Different ways to do the same thing, each with a name for the messages.
type Ways<'a, T, const N: usize> = [(&'a str, &'a dyn Fn(&mut T)); N];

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

    /// A case file in a folder of its own, which can be taken away and put back
    /// like a USB drive.
    fn case_on_drive(&self, person: &str) -> PathBuf {
        let drive = self.0.join("drive");
        std::fs::create_dir(&drive).unwrap();
        let path = drive.join("Case.bcase");
        std::fs::rename(self.case("Case", person), &path).unwrap();
        path
    }

    fn unplug(&self) {
        std::fs::rename(self.0.join("drive"), self.0.join("unplugged")).unwrap();
    }

    fn plug_in(&self) {
        std::fs::rename(self.0.join("unplugged"), self.0.join("drive")).unwrap();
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
    app.rename_case("After");
    let path = app.doc.as_ref().unwrap().path.clone();
    app.save();
    // Its own backup, and one under the name the case had before.
    let own = casefile::create_backup(&path).unwrap();
    std::fs::copy(&own, dir.0.join("Before.bcase.bak")).unwrap();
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
    let ways: Ways<App, 4> = [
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

fn saved(path: &Path) -> Case {
    casefile::open_plain(&std::fs::read(path).unwrap()).unwrap()
}

fn open_case(app: &App) -> &Case {
    &app.doc.as_ref().unwrap().case
}

/// A change of the open case, as an analyst makes one.
fn add_person(app: &mut App, name: &str) {
    app.with_case(|case| case.add_item(NewItem::new(EntityKind::Person, name)).map(|_| ()).map_err(|e| e.to_string()));
}

/// Show the window for a few frames, after a press on its close button or
/// not, and do what the system does. Returns whether the window has closed.
fn closes(h: &mut Harness<'static, App>, button: bool) -> bool {
    let mut closing = button;
    for _ in 0..5 {
        if closing {
            h.input_mut().viewports.entry(egui::ViewportId::ROOT).or_default().events.push(egui::ViewportEvent::Close);
        }
        h.step();
        let sent = |command| h.output().viewport_output.values().any(|v| v.commands.contains(&command));
        if closing && !sent(egui::ViewportCommand::CancelClose) {
            return true;
        }
        closing = sent(egui::ViewportCommand::Close);
    }
    false
}

/// Put the cursor into the notes box of the selected item and type.
fn type_note(h: &mut Harness<'static, App>, text: &str) {
    h.run_steps(3);
    h.get_by_role(Role::MultilineTextInput).focus();
    h.run_steps(2);
    h.get_by_role(Role::MultilineTextInput).type_text(text);
    h.run_steps(2);
}

#[test]
fn a_note_being_typed_is_kept_whichever_way_the_box_is_left() {
    let dir = Folder::new("note");
    let other = dir.case("Other", "John");
    let ways: Ways<Harness<'static, App>, 9> = [
        ("close button", &|h| assert!(closes(h, true))),
        ("quitting without the window being asked", &|h| h.state_mut().save_on_exit()),
        ("closing the case", &|h| h.state_mut().actions.push(Action::CloseCase)),
        ("a new case", &|h| h.state_mut().actions.push(Action::NewCase)),
        ("another case", &|h| h.state_mut().actions.push(Action::OpenPath(other.clone()))),
        ("saving", &|h| h.state_mut().actions.push(Action::Save)),
        ("another item", &|h| h.state_mut().selection.clear()),
        ("another tab", &|h| h.state_mut().inspector_tab = InspectorTab::Findings),
        ("a hidden panel", &|h| h.state_mut().prefs.hide_inspector = true),
    ];
    for (i, (what, leave)) in ways.into_iter().enumerate() {
        let path = dir.case(&format!("Case {i}"), "Jane");
        let mut h = window_with(&path);
        let jane = open_case(h.state()).entities[0].id;
        h.state_mut().selection = vec![ItemRef::Entity(jane)];
        type_note(&mut h, "met the source ");
        // A lookup that finishes now adds a link above the box.
        add_person(h.state_mut(), "Employer");
        h.state_mut().with_case(|case| {
            let employer = case.entities[1].id;
            case.add_link(jane, employer, "works for").map(|_| ()).map_err(|e| e.to_string())
        });
        h.run_steps(2);
        h.get_by_role(Role::MultilineTextInput).type_text("at noon");
        h.run_steps(2);
        assert_eq!(open_case(h.state()).entities[0].notes, "", "still being typed");
        h.state_mut().doc.as_mut().unwrap().dirty = false; // nothing else to save

        leave(&mut h);
        h.run_steps(2);
        if h.state().doc.as_ref().is_some_and(|d| d.path == path) {
            assert_eq!(open_case(h.state()).entities[0].notes, "met the source at noon", "{what}");
            h.state_mut().save();
        }
        assert_eq!(saved(&path).entities[0].notes, "met the source at noon", "{what}");
        if what == "a new case" {
            std::fs::remove_file(&h.state().doc.as_ref().unwrap().path).unwrap();
        }
    }
}

#[test]
fn the_label_of_a_link_can_be_edited_in_the_inspector() {
    let dir = Folder::new("label");
    let mut h = window_with(&dir.case("Case", "Jane"));
    add_person(h.state_mut(), "Employer");
    h.state_mut().with_case(|case| {
        let (jane, employer) = (case.entities[0].id, case.entities[1].id);
        case.add_link(jane, employer, "director of").map(|_| ()).map_err(|e| e.to_string())
    });
    let link = open_case(h.state()).relationships[0].id;
    h.state_mut().selection = vec![ItemRef::Relationship(link)];
    let label = |h: &Harness<'static, App>| rel::label(&open_case(h.state()).relationships[0].kind);
    let edit = |h: &mut Harness<'static, App>, shown: &str, text: &str| {
        for typed in [false, true] {
            h.run_steps(3);
            let boxes: Vec<_> = h.get_all_by_role(Role::TextInput).filter(|n| n.accesskit_node().value().as_deref() == Some(shown)).collect();
            assert_eq!(boxes.len(), 1, "a box that shows {shown:?}");
            if !typed {
                boxes[0].focus();
            } else if !text.is_empty() {
                boxes[0].type_text(text);
            }
        }
        h.run_steps(2);
        h.key_press(egui::Key::Enter);
        h.run_steps(3);
    };
    // Into the box and out again changes nothing.
    edit(&mut h, "director of", "");
    assert_eq!(label(&h), "director of");
    edit(&mut h, "director of", " (former)");
    assert_eq!(label(&h), "director of (former)");
    // Nor does it touch the notes of the link, which have a box of their own.
    type_note(&mut h, "until 2019");
    h.state_mut().selection.clear();
    h.run_steps(2);
    assert_eq!(label(&h), "director of (former)");
    assert_eq!(open_case(h.state()).relationships[0].notes, "until 2019");
}

#[test]
fn a_case_that_cannot_be_saved_stays_open() {
    let dir = Folder::new("unsaved");
    let path = dir.case_on_drive("Jane");
    let other = dir.case("Other", "John");
    let mut h = window_with(&path);
    dir.unplug();
    add_person(h.state_mut(), "Late Lead");
    let shown = |h: &Harness<'static, App>| people(open_case(h.state()));

    assert!(!closes(&mut h, true), "the window closed although the case was not saved");
    let leave: Ways<App, 4> = [
        ("closing the case", &|app| app.actions.push(Action::CloseCase)),
        ("a new case", &|app| app.actions.push(Action::NewCase)),
        ("a sample case", &|app| app.actions.push(Action::OpenSample("finance"))),
        ("another case", &|app| app.actions.push(Action::OpenPath(other.clone()))),
    ];
    for (what, leave) in leave {
        leave(h.state_mut());
        h.run_steps(3);
        assert_eq!(shown(&h), ["Jane", "Late Lead"], "{what}");
        assert!(h.query_by_label_contains("Not saved").is_some());
        h.get_by_label("Close Without Saving");
        h.get_by_label("Cancel").click();
        h.run_steps(3);
        assert!(h.state().dialog.is_none() && h.state().doc.as_ref().unwrap().dirty, "{what}");
    }
    // Saving by hand does not claim to have worked.
    h.state_mut().actions.push(Action::Save);
    h.run_steps(2);
    assert!(last_toast(h.state()).0.starts_with("Could not save"), "{:?}", last_toast(h.state()));

    // With the drive back, what was asked for goes on.
    h.state_mut().actions.push(Action::OpenPath(other.clone()));
    h.run_steps(3);
    dir.plug_in();
    h.get_by_label("Try Again").click();
    h.run_steps(3);
    assert_eq!(shown(&h), ["John"]);
    assert_eq!(people(&saved(&path)), ["Jane", "Late Lead"]);

    // A copy becomes the open case, and closing without the changes is possible too.
    let mut h = window_with(&path);
    dir.unplug();
    add_person(h.state_mut(), "Later Lead");
    assert!(!closes(&mut h, true));
    let folder = dir.0.join("elsewhere");
    std::fs::create_dir(&folder).unwrap();
    let copy = folder.join("Copy.bcase");
    h.state_mut().save_copy_to(copy.clone());
    assert_eq!(h.state().doc.as_ref().unwrap().path, copy);
    assert_eq!(people(&saved(&copy)), ["Jane", "Late Lead", "Later Lead"]);
    std::fs::remove_dir_all(&folder).unwrap();
    add_person(h.state_mut(), "Not Wanted");
    assert!(!closes(&mut h, true));
    h.run_steps(2);
    h.get_by_label("Quit Without Saving").click();
    assert!(closes(&mut h, false));
}

#[test]
fn a_save_that_keeps_failing_is_reported_once() {
    let dir = Folder::new("autosave-fails");
    let path = dir.case_on_drive("Jane");
    let mut h = window_with(&path);
    let app = h.state_mut();
    dir.unplug();
    add_person(app, "Late Lead");
    let long_ago = Instant::now() - Duration::from_secs(60);
    app.doc.as_mut().unwrap().changed_at = long_ago;
    let reports = |app: &App| app.toasts.iter().filter(|(text, ..)| text.starts_with("Could not save")).count();
    let attempt = |app: &mut App| {
        app.autosave();
        let started = app.doc.as_ref().unwrap().saving;
        wait_until(app, |app| !app.doc.as_ref().unwrap().saving);
        started
    };
    assert!(attempt(app));
    assert_eq!(reports(app), 1);
    assert!(!attempt(app), "tried again at once");
    for _ in 0..3 {
        app.doc.as_mut().unwrap().save_failed.as_mut().unwrap().0 = long_ago;
        assert!(attempt(app), "never tried again");
    }
    assert_eq!(reports(app), 1, "{:?}", app.toasts);
    dir.plug_in();
    app.doc.as_mut().unwrap().save_failed.as_mut().unwrap().0 = long_ago;
    assert!(attempt(app));
    assert!(!app.doc.as_ref().unwrap().dirty && app.doc.as_ref().unwrap().save_failed.is_none());
    assert_eq!(people(&saved(&path)), ["Jane", "Late Lead"]);
}

#[test]
fn opening_the_open_case_again_keeps_its_latest_changes() {
    let dir = Folder::new("again");
    let path = dir.case("Case", "Jane");
    let mut h = window_with(&path);
    let app = h.state_mut();
    add_person(app, "Late Lead");
    app.open_path(path);
    assert_eq!(people(open_case(app)), ["Jane", "Late Lead"]);
}

#[test]
fn a_file_changed_by_another_program_is_not_overwritten_on_the_way_out() {
    let dir = Folder::new("conflict");
    let path = dir.case("Case", "Jane");
    let other = dir.case("Other", "John");
    let mut h = window_with(&path);
    add_person(h.state_mut(), "Mine");
    let change = |person: &str| {
        let mut theirs = saved(&path);
        theirs.add_item(NewItem::new(EntityKind::Person, person)).unwrap();
        casefile::save_plain(&theirs, &path).unwrap();
    };
    change("Theirs, from another computer");
    assert!(!closes(&mut h, true));
    h.state_mut().open_path(other);
    assert!(matches!(h.state().dialog, Some(Dialog::ExternalChange { .. })));
    assert_eq!(people(open_case(h.state())), ["Jane", "Mine"]);
    assert_eq!(people(&saved(&path)), ["Jane", "Theirs, from another computer"]);

    // A version that cannot be read is no reason to drop this one.
    let theirs = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"half a file").unwrap();
    h.state_mut().dialog = None;
    h.state_mut().actions.push(Action::ReloadCaseFromDisk);
    h.run_steps(2);
    let doc = h.state().doc.as_ref().unwrap();
    assert!(doc.dirty && doc.external_conflict && people(&doc.case) == ["Jane", "Mine"]);
    // The other version replaces it, with the note that is being typed.
    std::fs::write(&path, theirs).unwrap();
    h.state_mut().dialog = None;
    h.state_mut().selection = vec![ItemRef::Entity(open_case(h.state()).entities[0].id)];
    type_note(&mut h, "mine too");
    h.state_mut().dialog = None;
    h.state_mut().actions.push(Action::ReloadCaseFromDisk);
    h.run_steps(2);
    for case in [open_case(h.state()), &saved(&path)] {
        assert_eq!(people(case), ["Jane", "Theirs, from another computer"]);
        assert_eq!(case.entities[0].notes, "");
    }

    // Keeping this version means that it is the one in the file.
    add_person(h.state_mut(), "Mine again");
    change("Theirs again");
    assert!(!h.state_mut().save());
    h.state_mut().actions.push(Action::OverwriteCaseOnDisk);
    h.run_steps(2);
    assert_eq!(people(&saved(&path)), ["Jane", "Theirs, from another computer", "Mine again"]);
    assert_eq!(people(&saved(&casefile::backup_path(&path))), ["Jane", "Theirs, from another computer", "Theirs again"]);
}

#[test]
fn an_end_without_questions_keeps_what_cannot_be_saved() {
    let dir = Folder::new("kept-copy");
    // Another program changed the file: this version goes next to it.
    let path = dir.case("Case", "Jane");
    let mut h = window_with(&path);
    let app = h.state_mut();
    add_person(app, "Mine");
    std::fs::write(&path, std::fs::read(dir.case("Other", "John")).unwrap()).unwrap();
    app.save_on_exit();
    let copy = dir.0.join("Unsaved-changes-of-Case.bcase");
    assert_eq!(people(&saved(&copy)), ["Jane", "Mine"]);
    assert_eq!(people(&saved(&path)), ["John"]);
    assert_eq!(app.prefs.last_case.as_ref(), Some(&copy), "opens at the next start");

    // The drive is gone: the copy goes where new cases go.
    let path = dir.case_on_drive("Jane");
    let mut h = window_with(&path);
    dir.unplug();
    add_person(h.state_mut(), "Late Lead");
    h.state_mut().save_on_exit();
    let kept = h.state().prefs.kept_copy.clone().unwrap();
    assert_eq!(kept.of, path);
    assert_eq!(people(&saved(&kept.copy)), ["Jane", "Late Lead"]);
    // The next start says so.
    h.state_mut().doc = None;
    h.run_steps(5);
    h.get_by_label_contains("Your last changes are in a copy");
    h.get_by_label("Open the Copy").click();
    h.run_steps(3);
    assert_eq!(people(open_case(h.state())), ["Jane", "Late Lead"]);
    assert!(h.state().prefs.kept_copy.is_none() && h.state().dialog.is_none());
    h.state_mut().save_on_exit();
    std::fs::remove_file(&kept.copy).unwrap();
    assert!(h.state().prefs.kept_copy.is_none(), "nothing was left to keep");
}

#[test]
fn results_that_wait_for_a_closed_case_are_not_dropped_when_quitting() {
    let dir = Folder::new("waiting");
    let (a, b) = (dir.case("A", "Jane"), dir.case("B", "John"));
    let mut h = window_with(&a);
    let opening = h.state().doc.as_ref().unwrap().opening;
    for add in [true, false] {
        h.state_mut().open_path(b.clone());
        h.state().bg_tx.send(Bg::ForCase { opening, work: CaseWork::Captured(Err("no answer".into())) }).unwrap();
        h.run_steps(2);
        assert!(!closes(&mut h, true), "the result was dropped");
        h.run_steps(2);
        if add {
            h.get_by_label("Open the Case").click();
            h.run_steps(3);
            assert_eq!(open_case(h.state()).name, "A");
            assert!(open_case(h.state()).audit.entries().iter().any(|e| e.action == "capture_failed"));
            assert!(h.state().late_work.is_empty());
        } else {
            h.get_by_label("Quit Without Them").click();
            assert!(closes(&mut h, false));
        }
    }
}

#[test]
fn a_dialog_with_something_in_it_stays_with_its_case() {
    let dir = Folder::new("dialog");
    let (a, b) = (dir.case("A", "Jane"), dir.case("B", "John"));
    let mut h = window_with(&a);
    h.state_mut().dialog = Some(Dialog::Question { text: "Who paid for the house?".into() });
    // As when a case file is opened in the file manager meanwhile.
    h.state_mut().open_path(b.clone());
    assert_eq!(open_case(h.state()).name, "A");
    assert!(last_toast(h.state()).0.starts_with("Finish the open dialog first"));
    assert!(!closes(&mut h, true));
    assert!(matches!(&h.state().dialog, Some(Dialog::Question { text }) if text == "Who paid for the house?"));
    // An empty one goes with its case.
    h.state_mut().dialog = Some(Dialog::question());
    h.state_mut().open_path(b);
    assert_eq!(open_case(h.state()).name, "B");
    assert!(h.state().dialog.is_none());
}

#[test]
fn renaming_a_case_while_it_is_being_saved_does_not_stop_saving() {
    let dir = Folder::new("rename");
    let path = dir.case("Before", "Jane");
    let mut h = window_with(&path);
    let app = h.state_mut();
    casefile::create_backup(&path).unwrap();
    let long_ago = Instant::now() - Duration::from_secs(60);
    let autosave = |app: &mut App, person: &str| {
        add_person(app, person);
        app.doc.as_mut().unwrap().changed_at = long_ago;
        app.autosave();
        assert!(app.doc.as_ref().unwrap().saving);
    };
    autosave(app, "One");
    app.rename_case("After");
    wait_until(app, |app| !app.doc.as_ref().unwrap().saving);
    autosave(app, "Two");
    wait_until(app, |app| !app.doc.as_ref().unwrap().saving);
    let everyone: Vec<String> = ["Jane", "One", "Two"].map(String::from).into();
    let jane = vec!["Jane".to_string()];
    assert_eq!(dir.readable(), [("After.bcase".to_string(), everyone), ("After.bcase.bak".to_string(), jane)]);
    // The lock file has moved along, so that the old name is free again.
    let mut hidden: Vec<String> = std::fs::read_dir(&dir.0).unwrap().flatten().map(|f| f.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with('.')).collect();
    hidden.sort();
    assert_eq!(hidden, [".After.bcase.lock"]);
}

#[test]
fn a_fault_in_background_work_ends_as_an_error() {
    let mut h = window();
    let app = h.state_mut();
    // What a web capture does, when reading the page stumbles over a fault.
    app.busy = Some("Capturing\u{2026}".into());
    let opening = app.doc.as_ref().unwrap().opening;
    app.in_background("The capture", || panic!("a made-up fault"), move |r| Bg::ForCase { opening, work: CaseWork::Captured(r) });
    wait_until(app, |app| app.busy.is_none());
    let (text, tone) = last_toast(app);
    assert!(text.contains("internal error (a made-up fault)") && tone == Tone::Problem, "{text}");
}

/// An AI server on this computer that always gives this answer: its address,
/// and what it is asked.
fn ai_server(answer: serde_json::Value) -> (String, Receiver<String>) {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    let (asked, prompts) = channel();
    std::thread::spawn(move || {
        for mut s in server.incoming().flatten() {
            let (mut request, mut buf) = (Vec::new(), [0; 65536]);
            let question = loop {
                let n = s.read(&mut buf).unwrap_or(0);
                request.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&request);
                let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
                let length = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")?.trim().parse().ok());
                if n == 0 || body.len() >= length.unwrap_or(0) {
                    break serde_json::from_str::<serde_json::Value>(body).unwrap_or_default();
                }
            };
            if let Some(prompt) = question["messages"][1]["content"].as_str() {
                let _ = asked.send(prompt.to_string());
            }
            let line = serde_json::json!({ "message": { "content": answer.to_string() }, "done": true }).to_string();
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{line}", line.len());
        }
    });
    (url, prompts)
}

/// The window with a sample case that uses this AI server.
fn window_with_assistant(url: String) -> Harness<'static, App> {
    let mut h = window();
    let app = h.state_mut();
    app.prefs.ai = AiConfig { base_url: url, ..AiConfig::default() };
    app.doc.as_mut().unwrap().case.set_ai_settings(true, true);
    h
}

/// Do this, and wait for the answer of the assistant.
fn ask_assistant(h: &mut Harness<'static, App>, action: Option<Action>) {
    h.state_mut().actions.extend(action);
    h.run_steps(2);
    wait_until(h.state_mut(), |app| app.assistant.running.is_none());
    // The Review Queue shows some of the same texts, and the tests look at the panel.
    h.state_mut().prefs.show_queue = false;
    h.run_steps(2);
    assert_eq!(h.state().assistant.last_error, None);
}

/// A text of 36 KB, more than the assistant reads at a time.
fn hearing() -> String {
    (1..=600).map(|n| format!("{n:04}: Marlene Quist said that the ledger had missing pages.\n")).collect()
}

#[test]
fn the_assistant_says_what_it_read_and_reads_on() {
    let answer = serde_json::json!({
        "entities": [{ "kind": "person", "value": "Marlene Quist", "quote": "Marlene Quist" }],
        "translation": "Marlene Quist, encore",
        "claims": [{ "text": "Pages were missing.", "citations": [{ "evidence": "E1", "quote": "missing pages" }] }],
    });
    let (url, prompts) = ai_server(answer);
    let mut h = window_with_assistant(url);
    let evidence_id = h.state_mut().doc.as_mut().unwrap().case.add_pasted_text("Hearing transcript", &hearing());
    let count = |h: &Harness<'static, App>| {
        let case = open_case(h.state());
        let proposed = case.runs.iter().filter(|r| r.lookup_id.starts_with("ai.extract")).count();
        let translations = case.evidence.iter().filter(|e| e.title.starts_with("AI translation of")).count();
        (proposed, translations)
    };
    let read_on = [
        ("Send these to the Review Queue and read on", Action::AiExtract { evidence_id, from: 0 }, (1, 0)),
        ("Save this part and read on", Action::AiTranslate { evidence_id, from: 0, target_language: "French".into() }, (1, 1)),
        ("Read on", Action::AiDraftClaims { evidence_ids: vec![evidence_id], from: 0, entity_ids: vec![], hypothesis_id: None }, (1, 1)),
    ];
    for (button, start, kept) in read_on {
        ask_assistant(&mut h, Some(start));
        h.get_by_label_contains("It starts at the beginning of this text, and you can let it read on.");
        h.get_by_label("Read only the first 24 KB of \u{201c}Hearing transcript\u{201d} (36 KB).");
        assert!(prompts.recv().unwrap().contains("0001: "), "{button}");
        h.get_by_label(&format!("{} {button}", icon::ARROW_RIGHT)).click();
        ask_assistant(&mut h, None);
        h.get_by_label("Read only the last 12 KB of \u{201c}Hearing transcript\u{201d} (36 KB).");
        let offered = h.query_all_by_role(Role::Button).any(|b| b.accesskit_node().label().is_some_and(|l| l.contains("ead on")));
        assert!(!offered, "{button}: there is nothing left to read");
        let second = prompts.recv().unwrap();
        assert!(second.contains("0600: ") && !second.contains("0001: "), "{button}");
        assert_eq!(count(&h), kept, "{button}: what the first part gave is kept");
    }
    // Sent by hand before, it is not sent a second time.
    ask_assistant(&mut h, Some(Action::AiExtract { evidence_id, from: 0 }));
    ask_assistant(&mut h, Some(Action::AiQueueExtraction));
    h.get_by_label(&format!("{} Read on", icon::ARROW_RIGHT)).click();
    ask_assistant(&mut h, None);
    assert_eq!(count(&h), (2, 1));
}

#[test]
fn a_fact_check_says_what_it_did_not_read() {
    let (url, _prompts) = ai_server(serde_json::json!({ "verdict": "well_supported", "summary": "The pages were missing." }));
    let mut h = window_with_assistant(url);
    let case = &mut h.state_mut().doc.as_mut().unwrap().case;
    let texts = ["First", "Second", "Third"].map(|title| case.add_pasted_text(title, &hearing())).to_vec();
    let claim = case.add_claim("The ledger had missing pages.", Confidence::Likely, vec![], texts, vec![]).unwrap();
    ask_assistant(&mut h, Some(Action::AiStressTestClaim(claim)));
    let notices = ["First", "Second"].map(|title| format!("Read only the first 24 KB of \u{201c}{title}\u{201d} (36 KB)."));
    let notices = [notices[0].as_str(), notices[1].as_str(), "There was no room to read \u{201c}Third\u{201d} (36 KB)."];
    for notice in notices {
        h.get_by_label(notice);
    }
    assert_eq!(h.query_all_by_label_contains("\u{2022} not read)").count(), 1);
    ask_assistant(&mut h, Some(Action::AiAppendStressTestToNotes));
    let notes = &open_case(h.state()).claims.iter().find(|c| c.id == claim).unwrap().notes;
    assert!(notices.iter().all(|notice| notes.contains(&format!("\n- {notice}"))), "{notes}");
}

#[test]
fn the_chat_shows_what_went_wrong_in_a_search() {
    let mut h = window_with_assistant(AiConfig::default().base_url);
    let app = h.state_mut();
    app.inspector_tab = InspectorTab::Assistant;
    let ai::AiOutcome::Chat(mut out) = answer(app, "What is known?") else { panic!("expected Chat") };
    out.mode = ai::ChatReplyMode::SearchAnalyzed;
    out.search_warnings = vec!["Bing Web: HTTP 429".into(), "The assistant read only the first 48 KB of 66 KB of search results".into()];
    app.assistant.request_seq += 1;
    app.bg_tx.send(Bg::AiFinished { seq: app.assistant.request_seq, result: Ok(ai::AiOutcome::Chat(out)) }).unwrap();
    app.poll_background();
    h.run_steps(2);
    h.get_by_label("Engine notes: Bing Web: HTTP 429; The assistant read only the first 48 KB of 66 KB of search results");
}

#[test]
fn the_case_search_follows_the_query_and_the_case() {
    let mut h = window();
    h.state_mut().dialog = Some(Dialog::case_search());
    let search = |h: &mut Harness<'static, App>, text: &str| {
        let Some(Dialog::CaseSearch { query, .. }) = &mut h.state_mut().dialog else { panic!("the search is gone") };
        *query = text.into();
        h.run_steps(2);
    };
    search(&mut h, "zebrowska");
    h.get_by_label("0 matches");
    add_person(h.state_mut(), "Halina Zebrowska");
    h.run_steps(2);
    h.get_by_label("1 match");
    search(&mut h, "zebrowski");
    h.get_by_label("0 matches");
    let long = vec![b'z'; bananalyst_core::canvas::MAX_SEARCHED_BYTES + 1];
    let app = h.state_mut();
    app.doc.as_mut().unwrap().case.add_pasted_text("Log", std::str::from_utf8(&long).unwrap());
    app.mark_dirty();
    h.run_steps(2);
    h.get_by_label("0 matches. One evidence text is so long that only its first 8 MB are searched.");
}

#[test]
fn the_report_shows_names_as_they_are() {
    let mut h = window();
    let app = h.state_mut();
    add_person(app, "john_ [*]");
    let case = &mut app.doc.as_mut().unwrap().case;
    case.name = "Case_ #1".into();
    let john = case.find_entity(EntityKind::Person, "john_ [*]").unwrap().id;
    case.set_review(ItemRef::Entity(john), ReviewStatus::Confirmed).unwrap();
    app.view = View::Report;
    h.run_steps(2);
    h.get_by_label_contains("john_ [*] \u{2014} grade ");
    assert!(h.query_all_by_label("Case_ #1").any(|n| n.accesskit_node().role() == Role::Label));
    assert_eq!(h.query_all_by_label_contains("\\").count(), 0);
}

#[test]
fn the_tools_window_fits_its_content_and_the_screen() {
    let mut h = window();
    let app = h.state_mut();
    app.dialog = Some(Dialog::Plugins(Default::default()));
    let program = "/Users/analyst/Library/Application Support/Bananalyst/tools/sherlock/venv/bin/sherlock";
    app.tools.entries[0].status = ToolStatus::Installed(program.into());
    app.tools.entries[0].shipped = false;
    h.run_steps(2);
    h.get_by_label_contains(program);
    for tab in ["Command-line tools", "Add your own tool"] {
        h.get_by_label(tab).click();
        h.run_steps(2);
        for (screen, height) in [(egui::vec2(1440.0, 900.0), 650.0..900.0), (egui::vec2(1060.0, 660.0), 500.0..660.0)] {
            h.set_size(screen);
            h.run_steps(4);
            let window = h.ctx.memory(|m| m.area_rect("dialog")).unwrap();
            assert!(height.contains(&window.height()), "{tab}: {} high on a screen of {}", window.height(), screen.y);
            let (left, right) = (h.get_by_label("Command-line tools").rect().left() - window.left(), window.right() - h.get_by_label("Done").rect().right());
            assert!((left - right).abs() < 2.0, "{tab}: {left} on the left, {right} on the right");
        }
    }
}

#[test]
fn cloud_exfil_warning_banner_shows_on_new_case_and_locks_to_local_models() {
    let mut h = window();
    // Default new case starts with local_models_only = false and displays the warning banner.
    assert!(!open_case(h.state()).settings.local_models_only);
    h.get_by_label_contains("Confidential exfiltration risk:");
    h.get_by_label("Lock to local models only");

    // Dismissing hides the banner for this case opening...
    h.get_by_label("Dismiss").click();
    h.run_steps(2);
    assert_eq!(h.query_all_by_label_contains("Confidential exfiltration risk:").count(), 0);

    // ...and opening a new case resets dismissal so every case starts with the warning.
    h.state_mut().new_case();
    h.run_steps(2);
    assert!(!open_case(h.state()).settings.local_models_only);
    h.get_by_label_contains("Confidential exfiltration risk:");

    // Clicking "Lock to local models only" enables local_models_only and clears the banner.
    h.get_by_label("Lock to local models only").click();
    h.run_steps(2);
    assert!(open_case(h.state()).settings.local_models_only);
    assert_eq!(h.query_all_by_label_contains("Confidential exfiltration risk:").count(), 0);
}
