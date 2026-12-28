//! Modal dialogs. Creating a case needs none: New case is one click. These
//! are for the things that genuinely need a moment: protecting cases with
//! the master passphrase, capture, claims, imports, settings and plugins.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use bananalyst_core::canvas::{SearchHit, MAX_SEARCHED_BYTES};
use bananalyst_core::case::{Case, ItemRef};
use bananalyst_core::extract::ExtractOptions;
use bananalyst_core::import::{self, CsvPlan};
use bananalyst_core::model::*;
use bananalyst_core::util::guarded;
use bananalyst_core::{capture, tools};
use eframe::egui::{self, RichText};
use egui_phosphor::regular as icon;

use crate::app::{Action, App, Tone};
use crate::plugins::{self, PluginsState};
use crate::prefs;
use crate::style::{self, c, kind_icon};

/// Per-case settings being edited.
#[derive(Clone, PartialEq)]
pub struct CaseSettingsForm {
    pub tsa: String,
    pub cache_hours: u32,
    pub doh_on: bool,
    pub doh_url: String,
    pub rejected_cap_mb: u32,
    pub max_file_capture_mb: u32,
    pub country: String,
    pub results_mode: ResultsMode,
    pub proxy_url: String,
    pub ua_kind: u8,
    pub ua_custom: String,
    pub split_email_lookups: bool,
    pub ai_enabled: bool,
    pub local_models_only: bool,
}

pub struct CsvForm {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub rows: Vec<Vec<String>>,
    pub header: bool,
    pub column: usize,
    pub kind: Option<EntityKind>,
    pub second: bool,
    pub column2: usize,
    pub kind2: Option<EntityKind>,
    pub label: String,
}

type Slot = Arc<Mutex<Option<String>>>;
type AiProbeSlot = Arc<Mutex<Option<Result<Vec<String>, String>>>>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CaptureMode {
    RawHttp,
    RenderedWacz,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InlineSourceTab {
    Attestation,
    File,
    Paste,
}

pub struct ClaimEvidenceRow {
    pub id: Id,
    pub title: String,
    pub meta: String,
    pub matched_selection: bool,
    pub checked: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum SettingsTab {
    #[default]
    General,
    Case,
    Network,
    Assistant,
    Sources,
}

impl SettingsTab {
    pub const ALL: [(SettingsTab, &'static str); 5] = [
        (SettingsTab::General, "General"),
        (SettingsTab::Case, "This Case"),
        (SettingsTab::Network, "Network & OPSEC"),
        (SettingsTab::Assistant, "AI Assistant"),
        (SettingsTab::Sources, "API Keys & Sources"),
    ];
}

#[derive(Clone, Debug)]
pub enum UpdateCheckState {
    Checking,
    UpToDate(bananalyst_core::update::UpdateInfo),
    Available(bananalyst_core::update::UpdateInfo),
    Error(String),
}

/// One answer to [`Dialog::Ask`], and what happens then.
pub struct Answer {
    label: String,
    then: Box<dyn FnOnce(&mut App)>,
}

impl Answer {
    pub fn new(label: impl Into<String>, then: impl FnOnce(&mut App) + 'static) -> Answer {
        Answer { label: label.into(), then: Box::new(then) }
    }
}

pub enum Dialog {
    /// A question before something would be lost. The first answer is the one
    /// to recommend, and Cancel changes nothing. Without answers: a message.
    Ask { title: String, text: String, answers: Vec<Answer> },
    /// A case protected by an older per-case passphrase.
    Unlock { path: PathBuf, pass: String, remember: bool, error: Option<String> },
    /// Unlock a protected `.bcase` file in order to merge it into the open case.
    MergeCaseUnlock { path: PathBuf, pass: String, error: Option<String> },
    MasterSetup { pass1: String, pass2: String, keychain: bool, error: Option<String> },
    MasterUnlock { path: Option<PathBuf>, pass: String, error: Option<String> },
    ChangeMasterPassphrase {
        current: String,
        new1: String,
        new2: String,
        update_keychain: bool,
        error: Option<String>,
    },
    /// The one-time recovery key, shown when the master passphrase is first set.
    Recovery { key: String, stored: bool },
    Paste { title: String, text: String },
    Capture {
        url: String,
        mode: CaptureMode,
        take_screenshot: bool,
        sign_c2pa: bool,
        detected_browser: Option<bananalyst_core::web_capture::DetectedBrowser>,
        error: Option<String>,
    },
    Question { text: String },
    Hypothesis { question: Id, text: String },
    Claim {
        text: String,
        confidence: Confidence,
        hypothesis: Option<Id>,
        stance: Stance,
        evidence: Vec<ClaimEvidenceRow>,
        ev_filter: String,
        attach_open: bool,
        src_tab: InlineSourceTab,
        paste_title: String,
        paste_text: String,
        src_rel: Reliability,
        src_cred: Credibility,
        entities: Vec<Id>,
        error: Option<String>,
    },
    AddSourceForClaim {
        claim_id: Id,
        src_tab: InlineSourceTab,
        title: String,
        text: String,
        src_rel: Reliability,
        src_cred: Credibility,
        error: Option<String>,
    },
    Export { zip: bool, sign: bool, timestamp_manifest: bool },
    Settings {
        tab: SettingsTab,
        sources_filter: String,
        analyst: String,
        browser_path: String,
        case: Option<Box<CaseSettingsForm>>,
        ai: bananalyst_core::ai::AiConfig,
        ai_probe: Option<AiProbeSlot>,
        keys: Vec<(String, String, bool, String)>,
        message: Option<String>,
        tests: HashMap<String, Slot>,
        /// The values when the dialog opened, to tell whether anything changed.
        original: Box<(String, String, Option<Box<CaseSettingsForm>>, bananalyst_core::ai::AiConfig)>,
        /// Esc was pressed with unsaved changes: ask before discarding them.
        confirm_discard: bool,
    },
    Plugins(Box<PluginsState>),
    Shortcuts,
    QuickStart,
    ReportIssue,
    UpdateCheck { state: UpdateCheckState },
    CaseLocked { path: PathBuf, lock: bananalyst_core::casefile::CaseLockInfo },
    ExternalChange { path: PathBuf },
    ImportTool { tool: usize, input: String, error: Option<String> },
    ImportCsv { form: Option<CsvForm>, error: Option<String> },
    ImportList { error: Option<String> },
    /// The matches are kept with the query and the state of the case they are
    /// for, because searching every text again for each frame would be slow.
    CaseSearch { query: String, focused: bool, found: Option<(String, u64, Vec<SearchHit>)> },
    Merge { ids: Vec<Id>, keep: Id },
    About,
}

impl Dialog {
    pub fn unlock(path: PathBuf) -> Dialog {
        let saved = prefs::get_case_passphrase(&path);
        Dialog::Unlock { remember: saved.is_some(), pass: saved.unwrap_or_default(), path, error: None }
    }
    pub fn master_setup() -> Dialog {
        Dialog::MasterSetup { pass1: String::new(), pass2: String::new(), keychain: true, error: None }
    }
    pub fn master_unlock(path: Option<PathBuf>) -> Dialog {
        Dialog::MasterUnlock { path, pass: String::new(), error: None }
    }
    pub fn change_master_passphrase() -> Dialog {
        Dialog::ChangeMasterPassphrase {
            current: String::new(),
            new1: String::new(),
            new2: String::new(),
            update_keychain: true,
            error: None,
        }
    }
    pub fn paste() -> Dialog {
        Dialog::Paste { title: String::new(), text: String::new() }
    }
    pub fn capture(app: &App) -> Dialog {
        let detected_browser = bananalyst_core::web_capture::resolve_browser(app.prefs.capture_browser_path.as_deref());
        let sign_c2pa = prefs::load_signing_identity().is_some();
        Dialog::Capture {
            url: String::new(),
            mode: CaptureMode::RawHttp,
            take_screenshot: true,
            sign_c2pa,
            detected_browser,
            error: None,
        }
    }
    pub fn question() -> Dialog {
        Dialog::Question { text: String::new() }
    }
    pub fn hypothesis(q: Id) -> Dialog {
        Dialog::Hypothesis { question: q, text: String::new() }
    }
    pub fn export(app: &App) -> Dialog {
        let sign = prefs::load_signing_identity().is_some();
        let timestamp_manifest = app.case().and_then(|c| c.settings.tsa_url.as_ref()).is_some();
        Dialog::Export { zip: true, sign, timestamp_manifest }
    }
    pub fn import_tool(app: &App) -> Dialog {
        let input = app.selected_entities().first().map(|e| e.value.clone()).unwrap_or_default();
        Dialog::ImportTool { tool: 0, input, error: None }
    }
    pub fn import_csv() -> Dialog {
        Dialog::ImportCsv { form: None, error: None }
    }
    pub fn import_list() -> Dialog {
        Dialog::ImportList { error: None }
    }
    pub fn case_search() -> Dialog {
        Dialog::CaseSearch { query: String::new(), focused: false, found: None }
    }
    pub fn merge(ids: Vec<Id>) -> Dialog {
        let keep = ids[0];
        Dialog::Merge { ids, keep }
    }
    pub fn settings(app: &App) -> Dialog {
        let mut keys: Vec<(String, String, bool, String)> = prefs::KNOWN_KEYS
            .iter()
            .map(|(k, d)| {
                let present = app.prefs.saved_keys.contains(*k) || app.loaded_keys.contains_key(*k);
                (k.to_string(), d.to_string(), present, String::new())
            })
            .collect();
        keys.sort_by(|a, b| a.0.cmp(&b.0));
        let case = app.doc.as_ref().map(|d| {
            let s = &d.case.settings;
            let (ua_kind, ua_custom) = match &s.user_agent {
                UserAgentProfile::Bananalyst => (0, String::new()),
                UserAgentProfile::DesktopBrowser => (1, String::new()),
                UserAgentProfile::Custom { value } => (2, value.clone()),
            };
            Box::new(CaseSettingsForm {
                tsa: s.tsa_url.clone().unwrap_or_default(),
                cache_hours: s.cache_hours,
                doh_on: s.dns_over_https,
                doh_url: s.doh_resolver.clone(),
                rejected_cap_mb: s.rejected_bundle_cap_mb,
                max_file_capture_mb: s.max_file_capture_mb,
                country: s.default_country.clone().unwrap_or_default(),
                results_mode: s.results_mode,
                proxy_url: s.proxy_url.clone().unwrap_or_default(),
                ua_kind,
                ua_custom,
                split_email_lookups: s.split_email_lookups,
                ai_enabled: s.ai_enabled,
                local_models_only: s.local_models_only,
            })
        });
        let analyst = app.case().map(|c| c.analyst.clone()).unwrap_or(app.prefs.analyst.clone());
        let browser_path = app
            .prefs
            .capture_browser_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let ai = app.prefs.ai.clone();
        let original = Box::new((analyst.clone(), browser_path.clone(), case.clone(), ai.clone()));
        Dialog::Settings {
            tab: SettingsTab::General,
            sources_filter: String::new(),
            analyst,
            browser_path,
            case,
            ai,
            ai_probe: None,
            keys,
            message: None,
            tests: HashMap::new(),
            original,
            confirm_discard: false,
        }
    }
    pub fn claim(case: &Case, items: &[ItemRef]) -> Dialog {
        Self::claim_for_hypothesis(case, items, None)
    }

    pub fn claim_for_hypothesis(case: &Case, items: &[ItemRef], preferred_hypothesis: Option<Id>) -> Dialog {
        let mut evidence: Vec<ClaimEvidenceRow> = Vec::new();
        let mut entities = Vec::new();
        for i in items {
            match i {
                ItemRef::Entity(id) => {
                    if !entities.contains(id) {
                        entities.push(*id);
                    }
                }
                ItemRef::Relationship(rid) => {
                    if let Some(r) = case.relationship(*rid) {
                        for end in [r.from, r.to] {
                            if !entities.contains(&end) {
                                entities.push(end);
                            }
                        }
                    }
                }
                _ => {}
            }
            for e in case.related_evidence_for(*i) {
                if !evidence.iter().any(|row| row.id == e) {
                    if let Some(ev) = case.evidence_item(e) {
                        evidence.push(ClaimEvidenceRow {
                            id: e,
                            title: ev.title.clone(),
                            meta: format!("{} \u{2022} grade {}", ev.kind.label(), ev.grading.code()),
                            matched_selection: true,
                            checked: true,
                        });
                    }
                }
            }
        }
        let all_citable = case.citable_evidence();
        let auto_check_single = evidence.is_empty() && all_citable.len() == 1;
        for ev in all_citable {
            if !evidence.iter().any(|row| row.id == ev.id) {
                evidence.push(ClaimEvidenceRow {
                    id: ev.id,
                    title: ev.title.clone(),
                    meta: format!("{} \u{2022} grade {}", ev.kind.label(), ev.grading.code()),
                    matched_selection: false,
                    checked: auto_check_single,
                });
            }
        }
        let attach_open = evidence.is_empty();
        let hypothesis = preferred_hypothesis
            .filter(|hid| case.hypotheses.iter().any(|h| h.id == *hid))
            .or_else(|| case.hypotheses.first().map(|h| h.id));
        Dialog::Claim {
            text: String::new(),
            confidence: Confidence::Likely,
            hypothesis,
            stance: Stance::Supports,
            evidence,
            ev_filter: String::new(),
            attach_open,
            src_tab: InlineSourceTab::Attestation,
            paste_title: String::new(),
            paste_text: String::new(),
            src_rel: Reliability::A,
            src_cred: Credibility::Confirmed,
            entities,
            error: None,
        }
    }

    pub fn add_source_for_claim(claim_id: Id) -> Dialog {
        Dialog::AddSourceForClaim {
            claim_id,
            src_tab: InlineSourceTab::Attestation,
            title: String::new(),
            text: String::new(),
            src_rel: Reliability::A,
            src_cred: Credibility::Confirmed,
            error: None,
        }
    }

    pub fn set_error(&mut self, e: String) {
        match self {
            Dialog::Unlock { error, .. }
            | Dialog::MergeCaseUnlock { error, .. }
            | Dialog::MasterSetup { error, .. }
            | Dialog::MasterUnlock { error, .. }
            | Dialog::ChangeMasterPassphrase { error, .. }
            | Dialog::Capture { error, .. }
            | Dialog::Claim { error, .. }
            | Dialog::AddSourceForClaim { error, .. }
            | Dialog::ImportTool { error, .. }
            | Dialog::ImportCsv { error, .. }
            | Dialog::ImportList { error, .. } => *error = Some(e),
            _ => {}
        }
    }

    /// Whether the analyst has typed or changed something that closing would lose.
    fn has_input(&self) -> bool {
        match self {
            Dialog::Unlock { pass, .. } | Dialog::MergeCaseUnlock { pass, .. } | Dialog::MasterUnlock { pass, .. } => !pass.is_empty(),
            Dialog::MasterSetup { pass1, pass2, .. } => !pass1.is_empty() || !pass2.is_empty(),
            Dialog::ChangeMasterPassphrase { current, new1, new2, .. } => !current.is_empty() || !new1.is_empty() || !new2.is_empty(),
            Dialog::Paste { title, text } => !title.trim().is_empty() || !text.trim().is_empty(),
            Dialog::Capture { url, .. } => !url.trim().is_empty(),
            Dialog::Question { text } | Dialog::Hypothesis { text, .. } => !text.trim().is_empty(),
            Dialog::Claim { text, paste_text, .. } => !text.trim().is_empty() || !paste_text.trim().is_empty(),
            Dialog::AddSourceForClaim { text, .. } => !text.trim().is_empty(),
            Dialog::ImportTool { input, .. } => !input.trim().is_empty(),
            Dialog::ImportCsv { form, .. } => form.is_some(),
            Dialog::Settings { analyst, browser_path, case, ai, keys, original, .. } => {
                *analyst != original.0
                    || *browser_path != original.1
                    || *case != original.2
                    || *ai != original.3
                    || keys.iter().any(|k| !k.3.is_empty())
            }
            _ => false,
        }
    }

    /// Whether something would be lost with this dialog: a text, settings, or
    /// the recovery key that is shown only once.
    pub fn holds_work(&self) -> bool {
        match self {
            Dialog::Paste { .. } | Dialog::Question { .. } | Dialog::Hypothesis { .. } | Dialog::Claim { .. } | Dialog::AddSourceForClaim { .. } | Dialog::Settings { .. } => self.has_input(),
            Dialog::Recovery { stored, .. } => !stored,
            _ => false,
        }
    }

    /// Show the dialog. Returns false when it should close.
    pub fn show(&mut self, app: &mut App, ctx: &egui::Context) -> bool {
        let p = app.pal;
        let busy = app.busy.is_some();
        let mut keep = true;
        let width = match self {
            Dialog::Plugins(_) => 760.0,
            Dialog::Settings { .. } => 700.0,
            Dialog::Shortcuts | Dialog::ImportCsv { .. } | Dialog::CaseSearch { .. } | Dialog::QuickStart | Dialog::UpdateCheck { .. } => 620.0,
            Dialog::Claim { .. } | Dialog::AddSourceForClaim { .. } => 590.0,
            _ => 520.0,
        };
        // Capture Escape BEFORE `egui::Modal::show()`, which consumes Key::Escape internally.
        let esc = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let modal = egui::Modal::new(egui::Id::new("dialog")).frame(style::dialog_frame(&p).inner_margin(egui::Margin::same(style::tokens::SP6 as i8))).show(ctx, |ui| {
            ui.set_width(width);
            match self {
                Dialog::Ask { title, text, answers } => {
                    ui.heading(format!("{} {title}", icon::WARNING));
                    ui.label(text.as_str());
                    let mut chosen = None;
                    let main = answers.first().map_or("OK".to_string(), |a| a.label.clone());
                    let cancel = (!answers.is_empty()).then_some("Cancel");
                    match dialog_buttons(ui, &p, &main, true, Submit::Return, cancel, |ui| {
                        for (i, a) in answers.iter().enumerate().skip(1) {
                            if ui.button(&a.label).clicked() {
                                chosen = Some(i);
                            }
                        }
                    }) {
                        Choice::Primary => chosen = Some(0),
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                    if let Some(i) = chosen {
                        keep = false;
                        if i < answers.len() {
                            (answers.swap_remove(i).then)(app);
                        }
                    }
                }
                Dialog::Unlock { path, pass, remember, error } => {
                    ui.heading("Open protected case");
                    ui.label(path.display().to_string());
                    ui.add_space(style::tokens::SP2);
                    ui.label("This case uses an older per-case passphrase. Enter the passphrase or recovery key:");
                    let r = ui.add(egui::TextEdit::singleline(pass).password(true).desired_width(f32::INFINITY));
                    r.request_focus();
                    ui.checkbox(remember, format!("Remember the passphrase in {}", style::KEYRING_NAME));
                    if let Some(e) = error {
                        ui.label(RichText::new(e.as_str()).color(c(p.risk)));
                    }
                    let _ = r;
                    match dialog_buttons(ui, &p, "Unlock", !busy && !pass.is_empty(), Submit::Return, Some("Cancel"), |ui| {
                        if busy {
                            ui.spinner();
                        }
                    }) {
                        Choice::Primary => {
                            *error = None;
                            app.start_open(path.clone(), pass.clone(), *remember);
                        }
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                }
                Dialog::MergeCaseUnlock { path, pass, error } => {
                    ui.heading("Unlock case to merge");
                    ui.label(path.display().to_string());
                    ui.add_space(style::tokens::SP2);
                    ui.label("Enter the passphrase or recovery key for the case you are merging:");
                    let r = ui.add(egui::TextEdit::singleline(pass).password(true).desired_width(f32::INFINITY));
                    r.request_focus();
                    if let Some(e) = error {
                        ui.label(RichText::new(e.as_str()).color(c(p.risk)));
                    }
                    let _ = r;
                    match dialog_buttons(ui, &p, "Unlock & merge", !busy && !pass.is_empty(), Submit::Return, Some("Cancel"), |_| {}) {
                        Choice::Primary => {
                            let path_clone = path.clone();
                            let secret = pass.clone();
                            match app.merge_case_with_passphrase(&path_clone, &secret) {
                                Ok(()) => keep = false,
                                Err(e) => *error = Some(e),
                            }
                        }
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                }
                Dialog::MasterSetup { pass1, pass2, keychain, error } => {
                    ui.heading(format!("{} Set your master passphrase", icon::LOCK));
                    ui.label(format!("One passphrase protects every case you choose to protect. With it in {} you will not be asked for it again while you are logged in.", style::KEYRING_NAME));
                    egui::Grid::new("ms").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                        ui.label("Master passphrase");
                        ui.add(egui::TextEdit::singleline(pass1).password(true).desired_width(300.0));
                        ui.end_row();
                        ui.label("Repeat");
                        ui.add(egui::TextEdit::singleline(pass2).password(true).desired_width(300.0));
                        ui.end_row();
                    });
                    ui.checkbox(keychain, format!("Keep it in {} (recommended)", style::KEYRING_NAME));
                    if !pass1.is_empty() && pass1.chars().count() < 10 {
                        ui.label(RichText::new("Use at least 10 characters; a few unrelated words work well.").small().color(c(p.text_muted)));
                    }
                    if let Some(e) = error {
                        ui.label(RichText::new(e.as_str()).color(c(p.risk)));
                    }
                    let ok = pass1.chars().count() >= 10 && pass1 == pass2;
                    let differ = pass1 != pass2 && !pass2.is_empty();
                    let choice = dialog_buttons(ui, &p, "Set and protect this case", ok, Submit::Return, Some("Cancel"), |ui| {
                        if differ {
                            ui.label(RichText::new("The passphrases differ.").color(c(p.risk)));
                        }
                    });
                    if choice == Choice::Cancel {
                        keep = false;
                    }
                    {
                        if choice == Choice::Primary {
                            match app.setup_master(pass1, *keychain) {
                                Ok(recovery) => {
                                    if let Some(doc) = &mut app.doc {
                                        doc.case.log("master_passphrase_set", serde_json::json!({"keychain": *keychain}));
                                        doc.case.log("recovery_key_created", serde_json::json!({"note": "shown once to the analyst; not stored by Bananalyst"}));
                                    }
                                    app.protect();
                                    app.dialog = Some(Dialog::Recovery { key: recovery, stored: false });
                                }
                                Err(e) => *error = Some(e),
                            }
                        }
                    }
                }
                Dialog::MasterUnlock { path, pass, error } => {
                    ui.heading(format!("{} Master passphrase", icon::LOCK));
                    ui.label("Enter your master passphrase (or the master recovery key) once for this session.");
                    let r = ui.add(egui::TextEdit::singleline(pass).password(true).desired_width(f32::INFINITY));
                    r.request_focus();
                    if let Some(e) = error {
                        ui.label(RichText::new(e.as_str()).color(c(p.risk)));
                    }
                    let _ = r;
                    match dialog_buttons(ui, &p, "Unlock", !busy && !pass.is_empty(), Submit::Return, Some("Cancel"), |ui| {
                        if busy {
                            ui.spinner();
                        }
                    }) {
                        Choice::Primary => {
                            *error = None;
                            app.unlock_master_in_background(Some((pass.clone(), path.clone())));
                        }
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                }
                Dialog::ChangeMasterPassphrase { current, new1, new2, update_keychain, error } => {
                    ui.heading(format!("{} Change master passphrase", icon::LOCK));
                    ui.label("Your recovery key and existing protected cases keep working. Opening and saving an older protected case updates its embedded header too.");
                    ui.add_space(style::tokens::SP2);
                    egui::Grid::new("cmp").num_columns(2).spacing([style::tokens::SP3, style::tokens::SP2]).show(ui, |ui| {
                        ui.label("Current passphrase or recovery key");
                        ui.add(egui::TextEdit::singleline(current).password(true).desired_width(260.0));
                        ui.end_row();
                        ui.label("New master passphrase");
                        ui.add(egui::TextEdit::singleline(new1).password(true).desired_width(260.0));
                        ui.end_row();
                        ui.label("Repeat new passphrase");
                        ui.add(egui::TextEdit::singleline(new2).password(true).desired_width(260.0));
                        ui.end_row();
                    });
                    ui.checkbox(update_keychain, format!("Update saved passphrase in {}", style::KEYRING_NAME));
                    if !new1.is_empty() && new1.chars().count() < 10 {
                        ui.label(RichText::new("Use at least 10 characters; a few unrelated words work well.").small().color(c(p.text_muted)));
                    }
                    if let Some(e) = error {
                        ui.label(RichText::new(e.as_str()).color(c(p.risk)));
                    }
                    let ok = !busy && !current.is_empty() && new1.chars().count() >= 10 && new1 == new2;
                    let differ = new1 != new2 && !new2.is_empty();
                    match dialog_buttons(ui, &p, "Update passphrase", ok, Submit::Return, Some("Cancel"), |ui| {
                        if busy {
                            ui.spinner();
                        } else if differ {
                            ui.label(RichText::new("The new passphrases differ.").color(c(p.risk)));
                        }
                    }) {
                        Choice::Primary => {
                            *error = None;
                            app.start_change_master_passphrase(current.clone(), new1.clone(), *update_keychain);
                        }
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                }
                Dialog::Recovery { key, stored } => {
                    ui.heading("Your recovery key");
                    ui.label("This key opens your protected cases if the master passphrase is ever lost. It is shown only now; Bananalyst does not keep it. Store it somewhere safe and separate from this computer.");
                    ui.add_space(style::tokens::SP2);
                    style::inset(&p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(egui::Label::new(RichText::new(key.as_str()).font(style::mono(style::text::HEADLINE))).selectable(true));
                    });
                    if ui.button(format!("{} Copy", icon::COPY)).clicked() {
                        ctx.copy_text(key.clone());
                    }
                    ui.add_space(style::tokens::SP2);
                    ui.checkbox(stored, "I have stored the recovery key somewhere safe");
                    if dialog_buttons(ui, &p, "Done", *stored, Submit::Return, None, |_| {}) == Choice::Primary {
                        app.with_case(|cs| {
                            cs.log("recovery_key_acknowledged", serde_json::json!({}));
                            Ok(())
                        });
                        keep = false;
                    }
                }
                Dialog::Paste { title, text } => {
                    ui.heading("Paste text");
                    ui.label(RichText::new(format!("The text is saved as hashed evidence. What it contains goes onto the canvas (or the Review Queue, if you chose that). Tip: {} on the canvas does this in one step.", style::cmd("V"))).color(c(p.text_muted)));
                    ui.add(egui::TextEdit::singleline(title).hint_text("Where is it from? (optional)").desired_width(f32::INFINITY));
                    egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                        ui.add(egui::TextEdit::multiline(text).desired_rows(12).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace).hint_text("Paste here"));
                    });
                    match dialog_buttons(ui, &p, "Save and extract", !text.trim().is_empty(), Submit::CmdReturn, Some("Cancel"), |_| {}) {
                        Choice::Primary => {
                            let t = if title.trim().is_empty() { "Pasted text".to_string() } else { title.trim().to_string() };
                            app.actions.push(Action::PasteAndExtract { title: t, text: text.clone() });
                            keep = false;
                        }
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                }
                Dialog::Capture { url, mode, take_screenshot, sign_c2pa, detected_browser, error } => {
                    ui.heading("Capture");
                    ui.add(egui::TextEdit::singleline(url).hint_text("https://\u{2026}").desired_width(f32::INFINITY));
                    ui.add_space(style::tokens::SP2);

                    ui.radio_value(mode, CaptureMode::RawHttp, "Zero-script raw HTTP (default \u{2014} highest OPSEC)");
                    ui.label(
                        RichText::new("Saves the exact bytes the server sends, with headers, SHA-256 hash, and optional RFC 3161 time-stamp. No scripts run and nothing is rendered.")
                            .small()
                            .color(c(p.text_muted)),
                    );
                    ui.add_space(style::tokens::SP1);

                    let browser_label = match detected_browser {
                        Some(b) => format!("Rendered web archive: WACZ + screenshot + text ({})", b.name),
                        None => "Rendered web archive: WACZ + screenshot + text (no browser detected)".to_string(),
                    };
                    ui.radio_value(mode, CaptureMode::RenderedWacz, browser_label);
                    ui.label(
                        RichText::new("Runs an isolated headless browser profile (wiped after capture) to save a ReplayWeb.page .wacz archive, full-page PNG screenshot, and searchable page text.")
                            .small()
                            .color(c(p.text_muted)),
                    );

                    if *mode == CaptureMode::RenderedWacz {
                        ui.add_space(style::tokens::SP1);
                        style::inset(&p).show(ui, |ui| {
                            if let Some(b) = detected_browser {
                                ui.label(RichText::new(format!("Browser: {} ({})", b.name, b.path.display())).small().color(c(p.text_muted)));
                            } else {
                                ui.label(
                                    RichText::new("Install Chrome, Brave, Chromium, Edge, or Vivaldi \u{2014} or set a custom browser path in Settings.")
                                        .small()
                                        .color(c(p.risk)),
                                );
                            }
                            ui.checkbox(take_screenshot, "Include full-page PNG screenshot (previewable in Inspector)");
                            let has_key = prefs::load_signing_identity().is_some();
                            if *take_screenshot {
                                ui.add_enabled_ui(has_key, |ui| {
                                    ui.checkbox(sign_c2pa, "Embed outbound C2PA Content Credentials in screenshot");
                                });
                                if !has_key {
                                    ui.label(
                                        RichText::new("Generate an analyst signing key in Settings to embed C2PA Content Credentials.")
                                            .small()
                                            .color(c(p.text_muted)),
                                    );
                                }
                            }
                            if let Some(proxy) = app.case().and_then(|c| c.settings.proxy_url.as_deref()) {
                                let redacted = bananalyst_core::net::redact_proxy_url(proxy);
                                let dns_note = if proxy.to_ascii_lowercase().starts_with("socks5h://") {
                                    " (local DNS blocked)"
                                } else {
                                    ""
                                };
                                ui.label(
                                    RichText::new(format!("{} Outbound proxy active: {redacted}{dns_note}", icon::SHIELD_CHECK))
                                        .small()
                                        .color(c(p.text_muted)),
                                );
                            }
                        });
                    }

                    if app.quiet() {
                        ui.add_space(style::tokens::SP1);
                        ui.label(RichText::new(format!("{} Quiet mode is on: capturing a web page contacts the target, so it is blocked. File capture still works.", icon::EAR_SLASH)).color(c(p.text_muted)));
                    }
                    if let Some(e) = error {
                        ui.label(RichText::new(e.as_str()).color(c(p.risk)));
                    }
                    let mut pick_file = false;
                    let can_capture = !url.trim().is_empty()
                        && !app.quiet()
                        && !busy
                        && (*mode == CaptureMode::RawHttp || detected_browser.is_some());
                    let primary_label = if *mode == CaptureMode::RenderedWacz {
                        "Preserve web archive"
                    } else {
                        "Capture page"
                    };
                    let choice = dialog_buttons(ui, &p, primary_label, can_capture, Submit::Return, Some("Cancel"), |ui| {
                        pick_file = ui.button(format!("{} Capture a file\u{2026}", icon::FILE_TEXT)).clicked();
                    });
                    match choice {
                        Choice::Primary => {
                            let res = match *mode {
                                CaptureMode::RawHttp => app.start_capture(url),
                                CaptureMode::RenderedWacz => app.start_rendered_capture(url, *take_screenshot, *sign_c2pa),
                            };
                            match res {
                                Ok(()) => keep = false,
                                Err(e) => *error = Some(e),
                            }
                        }
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                    {
                        if pick_file {
                            if let Some(path) = rfd::FileDialog::new().pick_file() {
                                let mut made = None;
                                let mut ev_captured = None;
                                let mut has_c2pa = false;
                                app.with_case_step("Capture file", |cs| {
                                    let id = capture::capture_file(cs, &path).map_err(|e| e.to_string())?;
                                    ev_captured = Some(id);
                                    has_c2pa = cs.evidence_item(id).and_then(|e| e.c2pa.as_ref()).is_some();
                                    // The file also goes onto the canvas as a document.
                                    let name = cs.evidence_item(id).map(|e| e.title.clone()).unwrap_or_default();
                                    let mut item = bananalyst_core::canvas::NewItem::new(EntityKind::Document, &name);
                                    item.evidence = vec![id];
                                    item.properties.push(("file.path".into(), path.display().to_string()));
                                    made = Some(cs.add_item(item).map_err(|e| e.to_string())?);
                                    Ok(())
                                });
                                if let Some(id) = made {
                                    app.after_add(vec![id]);
                                    if let Some(ev_id) = ev_captured {
                                        if app.case().and_then(|c| c.settings.tsa_url.as_ref()).is_some() {
                                            app.start_timestamp_evidence(ev_id);
                                        }
                                    }
                                    let note = if has_c2pa {
                                        "File captured, hashed, and C2PA Content Credentials detected"
                                    } else {
                                        "File captured and hashed; it is on the canvas as a document"
                                    };
                                    app.toast(note, Tone::Info);
                                    keep = false;
                                }
                            }
                        }
                    }
                }
                Dialog::Question { text } => {
                    ui.heading("New question");
                    ui.add(egui::TextEdit::singleline(text).hint_text("What do you need to find out?").desired_width(f32::INFINITY));
                    match dialog_buttons(ui, &p, "Add question", !text.trim().is_empty(), Submit::Return, Some("Cancel"), |_| {}) {
                        Choice::Primary => {
                            let t = text.clone();
                            app.with_case_step("Question", |cs| {
                                cs.add_question(&t);
                                Ok(())
                            });
                            app.inspector_tab = crate::app::InspectorTab::Findings;
                            keep = false;
                        }
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                }
                Dialog::Hypothesis { question, text } => {
                    ui.heading("New hypothesis");
                    ui.add(egui::TextEdit::singleline(text).hint_text("One possible answer to the question").desired_width(f32::INFINITY));
                    match dialog_buttons(ui, &p, "Add hypothesis", !text.trim().is_empty(), Submit::Return, Some("Cancel"), |_| {}) {
                        Choice::Primary => {
                            let (q, t) = (*question, text.clone());
                            app.with_case_step("Hypothesis", |cs| cs.add_hypothesis(q, &t).map(|_| ()).map_err(|e| e.to_string()));
                            keep = false;
                        }
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                }
                Dialog::Claim {
                    text,
                    confidence,
                    hypothesis,
                    stance,
                    evidence,
                    ev_filter,
                    attach_open,
                    src_tab,
                    paste_title,
                    paste_text,
                    src_rel,
                    src_cred,
                    entities,
                    error,
                } => {
                    ui.heading("New claim");
                    ui.label(
                        RichText::new("A claim is an investigative judgment you own and defend. Cite OSINT lookups, uploaded files/screenshots, or a first-hand analyst attestation below.")
                            .color(c(p.text_muted)),
                    );
                    if let Some(case) = app.case() {
                        if !entities.is_empty() {
                            let names: Vec<String> = entities
                                .iter()
                                .filter_map(|id| case.entity(*id).map(|e| bananalyst_core::util::shorten(&e.label, 36)))
                                .collect();
                            if !names.is_empty() {
                                ui.label(RichText::new(format!("About: {}", names.join(", "))).small().color(c(p.text_muted)));
                            }
                        }
                    }
                    ui.add(egui::TextEdit::multiline(text).desired_rows(3).desired_width(f32::INFINITY).hint_text("e.g. J. Okafor controls the declared treasury wallet."));
                    egui::ComboBox::from_id_salt("conf").selected_text(confidence.describe()).show_ui(ui, |ui| {
                        for cf in Confidence::ALL {
                            ui.selectable_value(confidence, cf, cf.describe());
                        }
                    });
                    if let Some(case) = app.case() {
                        ui.horizontal(|ui| {
                            egui::ComboBox::from_id_salt("stance").selected_text(if *stance == Stance::Supports { "Supports" } else { "Weakens" }).show_ui(ui, |ui| {
                                ui.selectable_value(stance, Stance::Supports, "Supports");
                                ui.selectable_value(stance, Stance::Weakens, "Weakens");
                            });
                            let current = hypothesis.and_then(|h| case.hypotheses.iter().find(|x| x.id == h)).map(|h| h.text.clone()).unwrap_or("No hypothesis".into());
                            egui::ComboBox::from_id_salt("hyp").selected_text(bananalyst_core::util::shorten(&current, 42)).width(320.0).show_ui(ui, |ui| {
                                ui.selectable_value(hypothesis, None, "No hypothesis");
                                for h in &case.hypotheses {
                                    ui.selectable_value(hypothesis, Some(h.id), &h.text);
                                }
                            });
                        });
                    }

                    style::section(ui, &p, "Rests on evidence (lookups, files/screenshots, attestations)");
                    ui.horizontal_wrapped(|ui| {
                        if evidence.len() > 4 {
                            ui.add(
                                egui::TextEdit::singleline(ev_filter)
                                    .hint_text("Filter lookups & sources\u{2026}")
                                    .desired_width(200.0),
                            );
                        }
                        let toggle_lbl = if *attach_open {
                            "Hide add-source box".to_string()
                        } else {
                            format!("{} Add attestation, file, or text\u{2026}", icon::PLUS)
                        };
                        if ui.small_button(toggle_lbl).clicked() {
                            *attach_open = !*attach_open;
                        }
                    });

                    if *attach_open {
                        let max_mb = app.case().map(|c| c.settings.max_file_capture_mb).unwrap_or(DEFAULT_MAX_FILE_CAPTURE_MB);
                        let mut save_attestation = false;
                        let mut save_inline_paste = false;
                        let mut pick_inline_file = false;
                        style::inset(&p).show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if ui.selectable_label(*src_tab == InlineSourceTab::Attestation, "Analyst attestation").clicked() {
                                    *src_tab = InlineSourceTab::Attestation;
                                    *src_rel = Reliability::A;
                                    *src_cred = Credibility::Confirmed;
                                }
                                if ui.selectable_label(*src_tab == InlineSourceTab::File, "Attach file / screenshot").clicked() {
                                    *src_tab = InlineSourceTab::File;
                                    *src_rel = Reliability::B;
                                    *src_cred = Credibility::ProbablyTrue;
                                }
                                if ui.selectable_label(*src_tab == InlineSourceTab::Paste, "Paste text").clicked() {
                                    *src_tab = InlineSourceTab::Paste;
                                    *src_rel = Reliability::F;
                                    *src_cred = Credibility::CannotBeJudged;
                                }
                            });
                            ui.add_space(style::tokens::SP1);
                            match *src_tab {
                                InlineSourceTab::Attestation => {
                                    ui.label(
                                        RichText::new("Record a dated, hashed first-hand observation attributed to you (e.g. direct verification, login, or interview).")
                                            .small()
                                            .color(c(p.text_muted)),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(paste_title)
                                            .hint_text("Short title (optional, e.g. Direct account verification)")
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.add(
                                        egui::TextEdit::multiline(paste_text)
                                            .desired_rows(3)
                                            .desired_width(f32::INFINITY)
                                            .hint_text("e.g. On 2026-11-26 I logged into this account directly and verified ownership."),
                                    );
                                }
                                InlineSourceTab::File => {
                                    ui.label(
                                        RichText::new(format!(
                                            "Attach screenshots (.png, .jpg), emails (.eml), .pdf, .json, .txt, etc. (up to {max_mb} MB — configurable in Settings)."
                                        ))
                                        .small()
                                        .color(c(p.text_muted)),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(paste_text)
                                            .hint_text("Optional caption/description (helps search & SIFT understand screenshots)")
                                            .desired_width(f32::INFINITY),
                                    );
                                }
                                InlineSourceTab::Paste => {
                                    ui.add(
                                        egui::TextEdit::singleline(paste_title)
                                            .hint_text("Source name or URL (optional)")
                                            .desired_width(f32::INFINITY),
                                    );
                                    ui.add(
                                        egui::TextEdit::multiline(paste_text)
                                            .desired_rows(3)
                                            .desired_width(f32::INFINITY)
                                            .hint_text("Paste raw source text, quote, or excerpt\u{2026}"),
                                    );
                                }
                            }
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new("Grade").small().color(c(p.text_muted)));
                                egui::ComboBox::from_id_salt("claim_src_rel")
                                    .width(56.0)
                                    .selected_text(src_rel.letter())
                                    .show_ui(ui, |ui| {
                                        for r in Reliability::ALL {
                                            ui.selectable_value(src_rel, r, format!("{} \u{2014} {}", r.letter(), r.label()));
                                        }
                                    });
                                egui::ComboBox::from_id_salt("claim_src_cred")
                                    .width(56.0)
                                    .selected_text(src_cred.digit().to_string())
                                    .show_ui(ui, |ui| {
                                        for cr in Credibility::ALL {
                                            ui.selectable_value(src_cred, cr, format!("{} \u{2014} {}", cr.digit(), cr.label()));
                                        }
                                    });
                                match *src_tab {
                                    InlineSourceTab::Attestation => {
                                        if ui
                                            .add_enabled(!paste_text.trim().is_empty(), egui::Button::new("Save attestation & cite"))
                                            .clicked()
                                        {
                                            save_attestation = true;
                                        }
                                    }
                                    InlineSourceTab::File => {
                                        if ui.button(format!("{} Choose file / screenshot\u{2026}", icon::FILE_TEXT)).clicked() {
                                            pick_inline_file = true;
                                        }
                                    }
                                    InlineSourceTab::Paste => {
                                        if ui
                                            .add_enabled(!paste_text.trim().is_empty(), egui::Button::new("Save text & cite"))
                                            .clicked()
                                        {
                                            save_inline_paste = true;
                                        }
                                    }
                                }
                            });
                        });
                        let chosen_grade = Grading::new(*src_rel, *src_cred);
                        if save_attestation {
                            let t_clean = paste_title.clone();
                            let b_clean = paste_text.clone();
                            let mut created: Option<(Id, String, String)> = None;
                            app.with_case_step("Record analyst attestation", |cs| {
                                let ev_id = cs.add_attestation(&t_clean, &b_clean, chosen_grade).map_err(|e| e.to_string())?;
                                if let Some(ev) = cs.evidence_item(ev_id) {
                                    created = Some((
                                        ev_id,
                                        ev.title.clone(),
                                        format!("{} \u{2022} grade {}", ev.kind.label(), ev.grading.code()),
                                    ));
                                }
                                Ok(())
                            });
                            if let Some((ev_id, ev_title, meta)) = created {
                                evidence.insert(
                                    0,
                                    ClaimEvidenceRow { id: ev_id, title: ev_title, meta, matched_selection: true, checked: true },
                                );
                                paste_title.clear();
                                paste_text.clear();
                                *error = None;
                                *attach_open = false;
                            }
                        }
                        if save_inline_paste {
                            let title_clean = if paste_title.trim().is_empty() {
                                "Pasted source".to_string()
                            } else {
                                paste_title.trim().to_string()
                            };
                            let body_clean = paste_text.clone();
                            let mut created: Option<(Id, String, String)> = None;
                            app.with_case_step("Paste source for claim", |cs| {
                                let ev_id = cs.add_pasted_text(&title_clean, &body_clean);
                                if chosen_grade != Grading::default() {
                                    let _ = cs.set_grading(ItemRef::Evidence(ev_id), chosen_grade);
                                }
                                if let Some(ev) = cs.evidence_item(ev_id) {
                                    created = Some((
                                        ev_id,
                                        ev.title.clone(),
                                        format!("{} \u{2022} grade {}", ev.kind.label(), ev.grading.code()),
                                    ));
                                }
                                Ok(())
                            });
                            if let Some((ev_id, ev_title, meta)) = created {
                                evidence.insert(
                                    0,
                                    ClaimEvidenceRow { id: ev_id, title: ev_title, meta, matched_selection: true, checked: true },
                                );
                                paste_title.clear();
                                paste_text.clear();
                                *error = None;
                                *attach_open = false;
                            }
                        }
                        if pick_inline_file {
                            if let Some(path) = rfd::FileDialog::new().pick_file() {
                                let desc = paste_text.clone();
                                let mut created: Option<(Id, String, String)> = None;
                                let mut cap_err: Option<String> = None;
                                app.with_case_step("Capture file for claim", |cs| {
                                    match capture::capture_file_with_options(cs, &path, Some(&desc), Some(chosen_grade)) {
                                        Ok(ev_id) => {
                                            if let Some(ev) = cs.evidence_item(ev_id) {
                                                let name = ev.title.clone();
                                                let meta = format!("{} \u{2022} grade {}", ev.kind.label(), ev.grading.code());
                                                let mut item = bananalyst_core::canvas::NewItem::new(EntityKind::Document, &name);
                                                item.evidence = vec![ev_id];
                                                item.properties.push(("file.path".into(), path.display().to_string()));
                                                let _ = cs.add_item(item);
                                                created = Some((ev_id, name, meta));
                                            }
                                            Ok(())
                                        }
                                        Err(e) => {
                                            cap_err = Some(e.to_string());
                                            Err(e.to_string())
                                        }
                                    }
                                });
                                if let Some(e) = cap_err {
                                    *error = Some(e);
                                } else if let Some((ev_id, ev_title, meta)) = created {
                                    evidence.insert(
                                        0,
                                        ClaimEvidenceRow { id: ev_id, title: ev_title, meta, matched_selection: true, checked: true },
                                    );
                                    paste_text.clear();
                                    *error = None;
                                    *attach_open = false;
                                }
                            }
                        }
                    }

                    if evidence.is_empty() {
                        ui.label(
                            RichText::new("No lookups or sources in this case yet — add an attestation, file/screenshot, or pasted source above.")
                                .small()
                                .color(c(p.text_muted)),
                        );
                    } else {
                        let q = ev_filter.trim().to_ascii_lowercase();
                        let has_matched = evidence.iter().any(|r| r.matched_selection);
                        let has_other = evidence.iter().any(|r| !r.matched_selection);
                        egui::ScrollArea::vertical()
                            .id_salt("claim_ev_picker")
                            .max_height(165.0)
                            .show(ui, |ui| {
                                let mut printed_other_hdr = false;
                                for row in evidence.iter_mut() {
                                    if !q.is_empty()
                                        && !row.title.to_ascii_lowercase().contains(&q)
                                        && !row.meta.to_ascii_lowercase().contains(&q)
                                    {
                                        continue;
                                    }
                                    if has_matched && has_other && !row.matched_selection && !printed_other_hdr {
                                        printed_other_hdr = true;
                                        ui.add_space(style::tokens::SP1);
                                        ui.label(
                                            RichText::new("Other lookups & sources in this case")
                                                .small()
                                                .color(c(p.text_muted)),
                                        );
                                    }
                                    ui.horizontal_wrapped(|ui| {
                                        ui.checkbox(
                                            &mut row.checked,
                                            bananalyst_core::util::shorten(&bananalyst_core::util::sanitize_display(&row.title), 54),
                                        );
                                        ui.label(RichText::new(&row.meta).small().color(c(p.text_muted)));
                                    });
                                }
                            });
                    }
                    if let Some(e) = error {
                        ui.label(RichText::new(e.as_str()).color(c(p.risk)));
                    }
                    let chosen: Vec<Id> = evidence.iter().filter(|r| r.checked).map(|r| r.id).collect();
                    let choice = dialog_buttons(ui, &p, "Add claim", !text.trim().is_empty() && !chosen.is_empty(), Submit::CmdReturn, Some("Cancel"), |_| {});
                    if choice == Choice::Cancel {
                        keep = false;
                    }
                    if choice == Choice::Primary {
                        let links = hypothesis.map(|h| vec![ClaimLink { hypothesis_id: h, stance: *stance }]).unwrap_or_default();
                        let (t, conf, ents) = (text.clone(), *confidence, entities.clone());
                        let mut made_id = None;
                        app.with_case_step("Claim", |cs| {
                            made_id = Some(cs.add_claim(&t, conf, links, chosen, ents).map_err(|e| e.to_string())?);
                            Ok(())
                        });
                        if let Some(cid) = made_id {
                            app.selection = vec![ItemRef::Claim(cid)];
                            app.inspector_tab = crate::app::InspectorTab::Inspector;
                            app.toast("Claim added to canvas and Findings (starts unreviewed)", Tone::Info);
                            keep = false;
                        }
                    }
                }
                Dialog::AddSourceForClaim {
                    claim_id,
                    src_tab,
                    title,
                    text,
                    src_rel,
                    src_cred,
                    error,
                } => {
                    let max_mb = app.case().map(|c| c.settings.max_file_capture_mb).unwrap_or(DEFAULT_MAX_FILE_CAPTURE_MB);
                    ui.heading("Add evidence to claim");
                    ui.horizontal_wrapped(|ui| {
                        if ui.selectable_label(*src_tab == InlineSourceTab::Attestation, "Analyst attestation").clicked() {
                            *src_tab = InlineSourceTab::Attestation;
                            *src_rel = Reliability::A;
                            *src_cred = Credibility::Confirmed;
                        }
                        if ui.selectable_label(*src_tab == InlineSourceTab::File, "Attach file / screenshot").clicked() {
                            *src_tab = InlineSourceTab::File;
                            *src_rel = Reliability::B;
                            *src_cred = Credibility::ProbablyTrue;
                        }
                        if ui.selectable_label(*src_tab == InlineSourceTab::Paste, "Paste text").clicked() {
                            *src_tab = InlineSourceTab::Paste;
                            *src_rel = Reliability::F;
                            *src_cred = Credibility::CannotBeJudged;
                        }
                    });
                    ui.add_space(style::tokens::SP1);
                    match *src_tab {
                        InlineSourceTab::Attestation => {
                            ui.label(
                                RichText::new("Record a dated, hashed first-hand observation attributed to you.")
                                    .small()
                                    .color(c(p.text_muted)),
                            );
                            ui.add(egui::TextEdit::singleline(title).hint_text("Short title (optional)").desired_width(f32::INFINITY));
                            ui.add(
                                egui::TextEdit::multiline(text)
                                    .desired_rows(4)
                                    .desired_width(f32::INFINITY)
                                    .hint_text("e.g. On 2026-11-26 I logged into this email account and verified ownership."),
                            );
                        }
                        InlineSourceTab::File => {
                            ui.label(
                                RichText::new(format!(
                                    "Attach screenshots (.png, .jpg), emails (.eml), .pdf, .json, .txt, etc. (up to {max_mb} MB — configurable in Settings)."
                                ))
                                .small()
                                .color(c(p.text_muted)),
                            );
                            ui.add(
                                egui::TextEdit::singleline(text)
                                    .hint_text("Optional caption/description (helps search & SIFT understand screenshots)")
                                    .desired_width(f32::INFINITY),
                            );
                        }
                        InlineSourceTab::Paste => {
                            ui.add(egui::TextEdit::singleline(title).hint_text("Source name or URL (optional)").desired_width(f32::INFINITY));
                            ui.add(
                                egui::TextEdit::multiline(text)
                                    .desired_rows(4)
                                    .desired_width(f32::INFINITY)
                                    .hint_text("Paste raw source text, quote, or excerpt\u{2026}"),
                            );
                        }
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Grade").small().color(c(p.text_muted)));
                        egui::ComboBox::from_id_salt("add_src_rel")
                            .width(56.0)
                            .selected_text(src_rel.letter())
                            .show_ui(ui, |ui| {
                                for r in Reliability::ALL {
                                    ui.selectable_value(src_rel, r, format!("{} \u{2014} {}", r.letter(), r.label()));
                                }
                            });
                        egui::ComboBox::from_id_salt("add_src_cred")
                            .width(56.0)
                            .selected_text(src_cred.digit().to_string())
                            .show_ui(ui, |ui| {
                                for cr in Credibility::ALL {
                                    ui.selectable_value(src_cred, cr, format!("{} \u{2014} {}", cr.digit(), cr.label()));
                                }
                            });
                    });
                    if let Some(e) = error {
                        ui.label(RichText::new(e.as_str()).color(c(p.risk)));
                    }
                    let primary_lbl = match *src_tab {
                        InlineSourceTab::Attestation => "Save attestation & cite",
                        InlineSourceTab::File => "Choose file / screenshot\u{2026}",
                        InlineSourceTab::Paste => "Save text & cite",
                    };
                    let can_submit = match *src_tab {
                        InlineSourceTab::File => true,
                        _ => !text.trim().is_empty(),
                    };
                    let choice = dialog_buttons(ui, &p, primary_lbl, can_submit, Submit::CmdReturn, Some("Cancel"), |_| {});
                    if choice == Choice::Cancel {
                        keep = false;
                    }
                    if choice == Choice::Primary {
                        let cid = *claim_id;
                        let chosen_grade = Grading::new(*src_rel, *src_cred);
                        match *src_tab {
                            InlineSourceTab::Attestation => {
                                let (t_c, b_c) = (title.clone(), text.clone());
                                let mut att_err: Option<String> = None;
                                app.with_case_step("Attach attestation to claim", |cs| {
                                    let res = cs
                                        .add_attestation(&t_c, &b_c, chosen_grade)
                                        .and_then(|ev_id| cs.cite_evidence_in_claim(cid, ev_id))
                                        .map_err(|e| e.to_string());
                                    if let Err(e) = &res {
                                        att_err = Some(e.clone());
                                    }
                                    res
                                });
                                if let Some(e) = att_err {
                                    *error = Some(e);
                                } else {
                                    app.toast("Analyst attestation saved and cited on claim", Tone::Info);
                                    keep = false;
                                }
                            }
                            InlineSourceTab::Paste => {
                                let t_c = if title.trim().is_empty() { "Pasted source".to_string() } else { title.trim().to_string() };
                                let b_c = text.clone();
                                app.with_case_step("Attach text source to claim", |cs| {
                                    let ev_id = cs.add_pasted_text(&t_c, &b_c);
                                    if chosen_grade != Grading::default() {
                                        let _ = cs.set_grading(ItemRef::Evidence(ev_id), chosen_grade);
                                    }
                                    cs.cite_evidence_in_claim(cid, ev_id).map_err(|e| e.to_string())
                                });
                                app.toast("Text source saved and cited on claim", Tone::Info);
                                keep = false;
                            }
                            InlineSourceTab::File => {
                                if let Some(path) = rfd::FileDialog::new().pick_file() {
                                    let desc = text.clone();
                                    let mut cap_err: Option<String> = None;
                                    app.with_case_step("Attach file to claim", |cs| {
                                        match capture::capture_file_with_options(cs, &path, Some(&desc), Some(chosen_grade)) {
                                            Ok(ev_id) => {
                                                if let Some(ev) = cs.evidence_item(ev_id) {
                                                    let name = ev.title.clone();
                                                    let mut item = bananalyst_core::canvas::NewItem::new(EntityKind::Document, &name);
                                                    item.evidence = vec![ev_id];
                                                    item.properties.push(("file.path".into(), path.display().to_string()));
                                                    let _ = cs.add_item(item);
                                                }
                                                cs.cite_evidence_in_claim(cid, ev_id).map_err(|e| e.to_string())
                                            }
                                            Err(e) => {
                                                cap_err = Some(e.to_string());
                                                Err(e.to_string())
                                            }
                                        }
                                    });
                                    if let Some(e) = cap_err {
                                        *error = Some(e);
                                    } else {
                                        app.toast("File captured, hashed, and cited on claim", Tone::Info);
                                        keep = false;
                                    }
                                }
                            }
                        }
                    }
                }
                Dialog::Export { zip, sign, timestamp_manifest } => {
                    ui.heading("Export");
                    let exp_h = (ctx.content_rect().height() - 165.0).clamp(160.0, 520.0);
                    egui::ScrollArea::vertical().id_salt("export_scroll").max_height(exp_h).show(ui, |ui| {
                    style::section(ui, &p, "Evidence Bundle (full verifiable archive)");
                    ui.label("Holds the draft report (confirmed claims only), every piece of evidence byte for byte, per-file metadata (SHA-256, MD5, BLAKE3, IPFS CIDv1, C2PA), time-stamps, the case data, the hash-chained audit log, a SHA-256 manifest, a README, and verify.py.");
                    ui.horizontal(|ui| {
                        ui.radio_value(zip, true, "One zip file");
                        ui.radio_value(zip, false, "A folder");
                    });
                    if let Some(sig_id) = prefs::load_signing_identity() {
                        ui.checkbox(
                            sign,
                            format!("Sign bundle with analyst key ({})", bananalyst_core::util::short_hash(&sig_id.fingerprint)),
                        )
                        .on_hover_text(format!(
                            "Writes manifest/bundle-signature.json (fingerprint {}) over manifest/sha256sums.txt, any manifest .tsr, and the audit log head",
                            sig_id.fingerprint
                        ));
                    } else {
                        *sign = false;
                        ui.label(RichText::new("No analyst signing key set (generate one in Settings to sign exported bundles).").small().color(c(p.text_muted)));
                    }
                    if let Some(tsa) = app.case().and_then(|c| c.settings.tsa_url.as_deref()) {
                        ui.checkbox(timestamp_manifest, format!("Attach RFC 3161 time-stamp token to bundle manifest ({tsa})"))
                            .on_hover_text("Requests an RFC 3161 time-stamp token over manifest/sha256sums.txt and writes manifest/sha256sums.tsr (verify TSA signature with openssl ts -verify)");
                    } else {
                        *timestamp_manifest = false;
                    }
                    if ui.add(style::primary_button(&p, "Export Evidence Bundle\u{2026}")).clicked() {
                        let (z, s, t) = (*zip, *sign, *timestamp_manifest);
                        app.export_bundle(z, s, t);
                        keep = false;
                    }
                    ui.label(RichText::new("The bundle keeps full payment card numbers: it is the verifiable copy of the case, so nothing in it is altered.").small().color(c(p.text_muted)));
                    style::section(ui, &p, "Interoperability formats");
                    ui.checkbox(&mut app.mask_cards, "Mask card numbers (first 6 and last 4 digits)")
                        .on_hover_text("Applies to STIX, GraphML, CSV, Obsidian Vault, Canvas SVG, and the report. The case keeps the full numbers.");
                    ui.label(RichText::new("Export confirmed and unreviewed graph data for external threat-intel platforms, spreadsheets, or link-analysis tools.").small().color(c(p.text_muted)));
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(format!("{} STIX 2.1 JSON\u{2026}", icon::FILE_CODE)).on_hover_text("Standard STIX 2.1 bundle for MISP, OpenCTI, and SIEMs").clicked() {
                            app.export_stix();
                            keep = false;
                        }
                        if ui.button(format!("{} GraphML\u{2026}", icon::GRAPH)).on_hover_text("Graph XML with coordinates & weights for Maltego, Gephi, yEd, Cytoscape").clicked() {
                            app.export_graphml();
                            keep = false;
                        }
                        if ui.button(format!("{} CSV tables\u{2026}", icon::TABLE)).on_hover_text("Writes entities.csv and relationships.csv into a chosen folder").clicked() {
                            app.export_csv();
                            keep = false;
                        }
                        if ui.button(format!("{} Obsidian Vault\u{2026}", icon::BOOK_OPEN_TEXT)).on_hover_text("Writes a linked Markdown folder with YAML provenance frontmatter and [[wiki-links]]").clicked() {
                            app.export_obsidian();
                            keep = false;
                        }
                        if ui.button(format!("{} Canvas SVG\u{2026}", icon::SHARE_NETWORK)).on_hover_text("Exports a scalable vector diagram of the canvas graph using the current theme").clicked() {
                            app.export_svg();
                            keep = false;
                        }
                    });
                    });
                    if dialog_buttons(ui, &p, "Done", true, Submit::None, None, |_| {}) == Choice::Primary {
                        keep = false;
                    }
                }
                Dialog::CaseSearch { query, focused, found } => {
                    ui.heading(format!("{} Search whole case", icon::MAGNIFYING_GLASS));
                    ui.label(RichText::new("Searches items, properties, notes, links, evidence text, questions, hypotheses, and claims.").small().color(c(p.text_muted)));
                    let r = ui.add(egui::TextEdit::singleline(query).hint_text("Type one or more words\u{2026}").desired_width(f32::INFINITY));
                    if !*focused {
                        r.request_focus();
                        *focused = true;
                    }
                    let state = app.doc.as_ref().map_or(0, |d| d.dirty_epoch);
                    if !found.as_ref().is_some_and(|(q, s, _)| q == query && *s == state) {
                        let hits = app.case().map(|c| c.search_all(query)).unwrap_or_default();
                        *found = Some((query.clone(), state, hits));
                    }
                    let hits = found.as_ref().map_or(&[][..], |(_, _, hits)| hits);
                    if !query.trim().is_empty() {
                        let mut count = format!("{} match{}", hits.len(), if hits.len() == 1 { "" } else { "es" });
                        let (mb, long) = (MAX_SEARCHED_BYTES / (1024 * 1024), app.case().map_or(0, |c| c.texts_searched_in_part()));
                        match long {
                            0 => {}
                            1 => count.push_str(&format!(". One evidence text is so long that only its first {mb} MB are searched.")),
                            _ => count.push_str(&format!(". {long} evidence texts are so long that only their first {mb} MB are searched.")),
                        }
                        ui.label(RichText::new(count).small().color(c(p.text_muted)));
                    }
                    egui::ScrollArea::vertical().max_height(380.0).show(ui, |ui| {
                        for h in hits.iter().take(120) {
                            let resp = ui
                                .horizontal(|ui| {
                                    style::tag(ui, h.category, p.text_muted, p.surface_alt);
                                    ui.vertical(|ui| {
                                        if ui.link(RichText::new(&h.title).strong()).clicked() {
                                            app.actions.push(Action::Select(h.item, false));
                                            if let ItemRef::Entity(id) = h.item {
                                                app.view = crate::app::View::Canvas;
                                                app.canvas.zoom_to = Some(vec![id]);
                                            } else if let ItemRef::Relationship(rid) = h.item {
                                                if let Some((from, to)) = app.case().and_then(|c| c.relationship(rid)).map(|r| (r.from, r.to)) {
                                                    app.view = crate::app::View::Canvas;
                                                    app.canvas.zoom_to = Some(vec![from, to]);
                                                }
                                            }
                                            keep = false;
                                        }
                                        if !h.snippet.is_empty() {
                                            ui.label(RichText::new(&h.snippet).small().color(c(p.text_muted)));
                                        }
                                    });
                                })
                                .response;
                            let _ = resp;
                            ui.add_space(style::tokens::SP1);
                        }
                    });
                    if dialog_buttons(ui, &p, "Done", true, Submit::None, None, |_| {}) == Choice::Primary {
                        keep = false;
                    }
                }
                Dialog::Merge { ids, keep: keep_id } => {
                    ui.heading(format!("{} Merge {} items into one", icon::GIT_MERGE, ids.len()));
                    ui.label("Choose which item remains the primary record. All aliases, properties, provenance, notes, claim citations, and links from the other items are preserved on it.");
                    ui.add_space(style::tokens::SP2);
                    if let Some(case) = app.case() {
                        egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                            for &id in ids.iter() {
                                if let Some(e) = case.entity(id) {
                                    let degree = case.relationships.iter().filter(|r| r.from == id || r.to == id).count();
                                    let label = format!(
                                        "{} {}  ({} \u{2022} {} link{})",
                                        kind_icon(e.kind),
                                        bananalyst_core::util::shorten(&e.label, 48),
                                        e.kind.label(),
                                        degree,
                                        if degree == 1 { "" } else { "s" }
                                    );
                                    ui.radio_value(keep_id, id, label);
                                }
                            }
                        });
                    }
                    match dialog_buttons(ui, &p, "Merge items", true, Submit::Return, Some("Cancel"), |_| {}) {
                        Choice::Primary => {
                            app.actions.push(Action::MergeEntities(*keep_id, ids.clone()));
                            keep = false;
                        }
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                }
                Dialog::Plugins(st) => {
                    // Without this, the list would keep the height that a new window has.
                    ui.set_max_height(ctx.content_rect().height() - 3.0 * style::tokens::SP6);
                    // The form for a new tool can be longer than the screen. The lists scroll by themselves.
                    let form = st.tab == 1;
                    keep = egui::ScrollArea::new([false, form]).show(ui, |ui| plugins::show(app, ui, st)).inner;
                }
                Dialog::About => {
                    ui.horizontal(|ui| {
                        style::logo(ui, 48.0);
                        ui.vertical(|ui| {
                            ui.heading("Bananalyst");
                            ui.label(
                                RichText::new(format!(
                                    "Version {} \u{00b7} Built by Risky Business Solutions",
                                    env!("CARGO_PKG_VERSION")
                                ))
                                .color(c(p.text_muted)),
                            );
                        });
                    });
                    ui.add_space(style::tokens::SP2);
                    ui.label("An open-canvas link-analysis workbench for open-source investigations. Local-first: no account, no telemetry, and every finding stays traceable to its source.");
                    ui.add_space(style::tokens::SP1);
                    ui.label(
                        RichText::new("Built by Risky Business Solutions. Free and open-source software under the GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later). Atkinson Hyperlegible Next and Mono fonts (SIL Open Font License 1.1), Phosphor Icons (MIT).")
                            .font(style::regular(style::text::FOOTNOTE))
                            .color(c(p.text_muted)),
                    );
                    ui.add_space(style::tokens::SP3);
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(format!("{} Check for Updates\u{2026}", icon::ARROWS_CLOCKWISE)).clicked() {
                            app.actions.push(Action::CheckUpdates { manual: true });
                            keep = false;
                        }
                        if ui.button(format!("{} Release Notes", icon::ARROW_SQUARE_OUT)).clicked() {
                            app.actions.push(Action::OpenUrl(bananalyst_core::update::RELEASES_URL.to_string()));
                        }
                        if ui.button(format!("{} Copy System Info", icon::COPY)).clicked() {
                            app.actions.push(Action::CopySystemInfo);
                        }
                    });
                    if dialog_buttons(ui, &p, "Done", true, Submit::Return, None, |_| {}) == Choice::Primary {
                        keep = false;
                    }
                }
                Dialog::QuickStart => {
                    ui.heading(format!("{} Quick Start Guide", icon::BOOK_OPEN));
                    ui.label(RichText::new("Five steps to run a traceable open-source investigation.").color(c(p.text_muted)));
                    ui.add_space(style::tokens::SP2);
                    egui::ScrollArea::vertical().max_height(420.0).show(ui, |ui| {
                        let steps = [
                            ("1. Start or open a case", "Click New case (no sign-up or setup wizard). Cases are local .bcase files in your Documents/Bananalyst Cases folder and autosave as you work."),
                            ("2. Paste anything onto the canvas", "Press Paste on the canvas with an email, domain, wallet, IBAN, VIN, vessel IMO, or a whole paragraph. Bananalyst detects indicators with checksum validation."),
                            ("3. Right-click to run lookups", "Choose Run all suitable lookups to query free passive sources automatically, or pick an individual lookup or CLI tool. Undo reverses an entire lookup in one step."),
                            ("4. Grade evidence and test claims", "Select any item to inspect its raw evidence, Admiralty grade, and notes. Place Claim cards on the canvas and use Findings or the local AI SIFT checker to verify support."),
                            ("5. Preserve and export", "Use Capture to archive web pages (zero-script HTTP by default, or opt-in WACZ + C2PA screenshots) and Export for verifiable Evidence Bundles, PDF/Markdown reports, STIX 2.1, Obsidian, or SVG."),
                        ];
                        for (title, body) in steps {
                            style::inset(&p).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(RichText::new(title).font(style::semibold(style::text::BODY)));
                                ui.label(RichText::new(body).color(c(p.text_muted)));
                            });
                            ui.add_space(style::tokens::SP2);
                        }
                    });
                    let choice = dialog_buttons(ui, &p, "Done", true, Submit::Return, None, |ui| {
                        if ui.button(format!("{} Explore Sample Case", icon::SPARKLE)).clicked() {
                            app.actions.push(Action::OpenSample("sample"));
                            keep = false;
                        }
                        if ui.button(format!("{} Online Guide", icon::ARROW_SQUARE_OUT)).clicked() {
                            app.actions.push(Action::OpenUrl(bananalyst_core::update::DOCS_URL.to_string()));
                        }
                    });
                    if choice == Choice::Primary {
                        keep = false;
                    }
                }
                Dialog::ReportIssue => {
                    ui.heading(format!("{} Report an Issue", icon::BUG));
                    ui.label("Help improve Bananalyst by sharing clear reproduction steps on GitHub Issues.");
                    ui.add_space(style::tokens::SP2);
                    style::inset(&p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(format!("{} Operational security reminder", icon::SHIELD_WARNING)).font(style::semibold(style::text::CONTROL)).color(c(p.risk)));
                        ui.label("Never attach real .bcase files, private watch-lists, API keys, or target personal information to public bug reports. Reproduce issues using a built-in sample case whenever possible.");
                    });
                    ui.add_space(style::tokens::SP2);
                    ui.label(RichText::new("Non-sensitive system info you can paste into your report:").small().color(c(p.text_muted)));
                    let info = prefs::system_info_summary(env!("CARGO_PKG_VERSION"), app.prefs.appearance(), app.prefs.text_size());
                    style::inset(&p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(egui::Label::new(RichText::new(&info).font(style::mono(style::text::FOOTNOTE))).selectable(true));
                    });
                    let choice = dialog_buttons(ui, &p, "Open GitHub Issues", true, Submit::Return, Some("Close"), |ui| {
                        if ui.button(format!("{} Copy System Info", icon::COPY)).clicked() {
                            app.actions.push(Action::CopySystemInfo);
                        }
                    });
                    match choice {
                        Choice::Primary => {
                            app.actions.push(Action::OpenUrl(bananalyst_core::update::ISSUES_URL.to_string()));
                            keep = false;
                        }
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                }
                Dialog::UpdateCheck { state } => {
                    ui.heading(format!("{} Check for Updates", icon::ARROWS_CLOCKWISE));
                    ui.label(RichText::new(format!("Installed version: v{}", env!("CARGO_PKG_VERSION"))).color(c(p.text_muted)));
                    ui.add_space(style::tokens::SP2);
                    let mut retry = false;
                    let mut open_url: Option<String> = None;
                    match state {
                        UpdateCheckState::Checking => {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label("Checking GitHub Releases\u{2026}");
                            });
                            ui.add_space(style::tokens::SP1);
                            ui.label(RichText::new("Uses your active case proxy/Tor setting if configured. Sends no personal or case data.").small().color(c(p.text_muted)));
                        }
                        UpdateCheckState::UpToDate(info) => {
                            ui.label(RichText::new(format!("{} You are running the latest version (v{}).", icon::CHECK_CIRCLE, info.current)).font(style::semibold(style::text::BODY)));
                            if let Some(date) = &info.published_at {
                                ui.label(RichText::new(format!("Latest published release: v{} ({date})", info.latest)).small().color(c(p.text_muted)));
                            }
                        }
                        UpdateCheckState::Available(info) => {
                            let date_suffix = info.published_at.as_deref().map(|d| format!(" ({d})")).unwrap_or_default();
                            ui.label(
                                RichText::new(format!(
                                    "{} Bananalyst v{} is available{date_suffix}",
                                    icon::DOWNLOAD_SIMPLE,
                                    info.latest
                                ))
                                .font(style::semibold(style::text::HEADLINE)),
                            );
                            ui.add_space(style::tokens::SP2);
                            if !info.release_notes.is_empty() {
                                ui.label(RichText::new("What\u{2019}s new").font(style::semibold(style::text::SECTION)).color(c(p.text_muted)));
                                style::inset(&p).show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                                        ui.add(egui::Label::new(RichText::new(&info.release_notes).font(style::regular(style::text::FOOTNOTE))).wrap());
                                    });
                                });
                                ui.add_space(style::tokens::SP2);
                            }
                            ui.label(
                                RichText::new("Bananalyst never overwrites itself silently. Download the signed installer for your OS from GitHub Releases and verify its checksum against SHA256SUMS.txt.")
                                    .small()
                                    .color(c(p.text_muted)),
                            );
                            open_url = Some(info.release_url.clone());
                        }
                        UpdateCheckState::Error(msg) => {
                            ui.label(RichText::new(format!("{} {msg}", icon::WARNING)).color(c(p.risk)));
                            ui.add_space(style::tokens::SP1);
                            ui.label(RichText::new("You can retry or open the official Releases page in your browser.").small().color(c(p.text_muted)));
                            retry = true;
                        }
                    }
                    ui.add_space(style::tokens::SP2);
                    let mut auto = app.prefs.check_updates_on_startup;
                    if ui.checkbox(&mut auto, "Check for new versions when Bananalyst opens (skipped in Quiet mode)").changed() {
                        app.prefs.check_updates_on_startup = auto;
                        app.prefs.save();
                    }
                    if let Some(url) = open_url {
                        let choice = dialog_buttons(ui, &p, "Open Download Page", true, Submit::Return, Some("Later"), |ui| {
                            if ui.button(format!("{} Copy Link", icon::COPY)).clicked() {
                                app.actions.push(Action::Copy(url.clone()));
                            }
                        });
                        match choice {
                            Choice::Primary => {
                                app.actions.push(Action::OpenUrl(url));
                                keep = false;
                            }
                            Choice::Cancel => keep = false,
                            Choice::None => {}
                        }
                    } else {
                        let choice = dialog_buttons(ui, &p, "Done", true, Submit::Return, None, |ui| {
                            if retry && ui.button("Retry").clicked() {
                                app.actions.push(Action::CheckUpdates { manual: true });
                            }
                            if ui.button(format!("{} Releases Page", icon::ARROW_SQUARE_OUT)).clicked() {
                                app.actions.push(Action::OpenUrl(bananalyst_core::update::RELEASES_URL.to_string()));
                            }
                        });
                        if choice == Choice::Primary {
                            keep = false;
                        }
                    }
                }
                Dialog::CaseLocked { path, lock } => {
                    ui.heading(format!("{} Case may already be open", icon::WARNING));
                    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.display().to_string());
                    ui.label(format!("\u{201c}{name}\u{201d} appears to be open in another Bananalyst window (process {}).", lock.pid));
                    ui.add_space(style::tokens::SP1);
                    ui.label(RichText::new("Opening the same .bcase file in two windows at once can cause one window\u{2019}s autosave to overwrite the other. Close the other window first, or open anyway only if that process is no longer running.").color(c(p.text_muted)));
                    match dialog_buttons(ui, &p, "Open Anyway", true, Submit::None, Some("Cancel"), |_| {}) {
                        Choice::Primary => {
                            let target = path.clone();
                            app.actions.push(Action::ForceOpenPath(target));
                            keep = false;
                        }
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                }
                Dialog::ExternalChange { path } => {
                    ui.heading(format!("{} Case file changed on disk", icon::WARNING));
                    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.display().to_string());
                    ui.label(format!("\u{201c}{name}\u{201d} was modified outside this window (for example, by another app or cloud sync)."));
                    ui.add_space(style::tokens::SP1);
                    ui.label(RichText::new("Autosave is paused so neither copy is silently overwritten. Choose how to continue:").color(c(p.text_muted)));
                    ui.add_space(style::tokens::SP3);
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(format!("{} Reload from Disk", icon::ARROWS_CLOCKWISE)).on_hover_text("Discard unsaved edits in this window and load the version on disk").clicked() {
                            app.actions.push(Action::ReloadCaseFromDisk);
                            keep = false;
                        }
                        if ui.button(format!("{} Save a Copy\u{2026}", icon::FLOPPY_DISK)).on_hover_text("Save your current version to a new file so both versions are kept").clicked() {
                            app.actions.push(Action::SaveCopy);
                            keep = false;
                        }
                    });
                    match dialog_buttons(ui, &p, "Keep Mine & Overwrite (saves .bak)", true, Submit::None, Some("Pause Autosave"), |_| {}) {
                        Choice::Primary => {
                            app.actions.push(Action::OverwriteCaseOnDisk);
                            keep = false;
                        }
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                }
                Dialog::Shortcuts => {
                    ui.heading(format!("{} Keyboard shortcuts", icon::KEYBOARD));
                    egui::ScrollArea::vertical().max_height(520.0).show(ui, |ui| {
                        egui::Grid::new("keys").striped(true).num_columns(2).show(ui, |ui| {
                            for (k, what) in SHORTCUTS {
                                if k.is_empty() {
                                    ui.label(RichText::new(*what).strong());
                                    ui.end_row();
                                    continue;
                                }
                                let display = style::keys(k).replace("Option", style::OPT);
                                ui.label(RichText::new(display).monospace());
                                ui.label(*what);
                                ui.end_row();
                            }
                        });
                    });
                    if dialog_buttons(ui, &p, "Done", true, Submit::Return, None, |_| {}) == Choice::Primary {
                        keep = false;
                    }
                }
                Dialog::ImportTool { tool, input, error } => {
                    ui.heading("Import from tool output");
                    ui.label(RichText::new("Read a file a tool saved earlier, with the same parser Bananalyst uses when it runs the tool. The file is kept as evidence.").color(c(p.text_muted)));
                    let all: Vec<tools::ToolManifest> = app.tools.entries.iter().map(|e| e.manifest.clone()).collect();
                    if *tool >= all.len() {
                        *tool = 0;
                    }
                    egui::ComboBox::from_id_salt("imp_tool").selected_text(all.get(*tool).map(|m| m.name.clone()).unwrap_or_default()).show_ui(ui, |ui| {
                        for (i, m) in all.iter().enumerate() {
                            ui.selectable_value(tool, i, &m.name);
                        }
                    });
                    let m = all.get(*tool).cloned();
                    let kind = m.as_ref().and_then(|m| m.input_kinds().first().copied()).unwrap_or(EntityKind::Other);
                    ui.horizontal(|ui| {
                        ui.label(format!("What the tool ran on ({}):", kind.label().to_lowercase()));
                        ui.add(egui::TextEdit::singleline(input).desired_width(240.0));
                    });
                    if let Some(e) = error {
                        ui.label(RichText::new(e.as_str()).color(c(p.risk)));
                    }
                    let choice = dialog_buttons(ui, &p, "Choose file and import\u{2026}", m.is_some() && !input.trim().is_empty(), Submit::Return, Some("Cancel"), |_| {});
                    if choice == Choice::Cancel {
                        keep = false;
                    }
                    {
                        if choice == Choice::Primary {
                            if let (Some(m), Some(path)) = (m, rfd::FileDialog::new().pick_file()) {
                                match std::fs::read(&path) {
                                    Ok(bytes) => {
                                        let file = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                                        let value = input.trim().to_string();
                                        let mut new = Vec::new();
                                        app.with_case_step("Import tool output", |cs| {
                                            let existing = cs.find_entity(kind, &value).map(|e| e.id);
                                            let eid = match existing {
                                                Some(id) => id,
                                                None => cs.add_item(bananalyst_core::canvas::NewItem::new(kind, &value)).map_err(|e| e.to_string())?,
                                            };
                                            let ri = RunInput::new(Some(eid), kind, value.clone());
                                            let out = tools::parse_output(&m.output, &bytes, &ri);
                                            new = cs.import_items(&format!("tool:{}", m.id), &file, &bytes, "text/plain", out).map_err(|e| e.to_string())?;
                                            Ok(())
                                        });
                                        let n = new.len();
                                        app.after_add(new);
                                        app.toast(format!("Imported {n} items from {file}"), Tone::Info);
                                        keep = false;
                                    }
                                    Err(e) => *error = Some(format!("Could not read the file: {e}")),
                                }
                            }
                        }
                    }
                }
                Dialog::ImportCsv { form, error } => {
                    ui.heading("Import a CSV file");
                    if form.is_none() {
                        ui.label("Choose a column and its type; optionally a second column and the label of the link between them.");
                        if ui.button(format!("{} Choose a CSV file\u{2026}", icon::FOLDER_OPEN)).clicked() {
                            if let Some(path) = rfd::FileDialog::new().add_filter("CSV", &["csv", "tsv", "txt"]).pick_file() {
                                match std::fs::read(&path) {
                                    Ok(bytes) => {
                                        let rows = import::parse_csv(&String::from_utf8_lossy(&bytes));
                                        *form = Some(CsvForm { path, bytes, rows, header: true, column: 0, kind: None, second: false, column2: 1, kind2: None, label: String::new() });
                                    }
                                    Err(e) => *error = Some(e.to_string()),
                                }
                            }
                        }
                    }
                    let mut do_import = false;
                    if let Some(f) = form.as_mut() {
                        ui.label(RichText::new(format!("{} \u{2014} {} rows", f.path.display(), f.rows.len())).small().color(c(p.text_muted)));
                        let ncols = f.rows.iter().map(|r| r.len()).max().unwrap_or(1);
                        let names: Vec<String> = (0..ncols).map(|i| if f.header { f.rows.first().and_then(|r| r.get(i)).cloned().unwrap_or_default() } else { format!("Column {}", i + 1) }).collect();
                        ui.checkbox(&mut f.header, "The first row holds column names");
                        let kind_pick = |ui: &mut egui::Ui, id: &str, k: &mut Option<EntityKind>| {
                            let text = k.map(|k| format!("{} {}", kind_icon(k), k.label())).unwrap_or_else(|| "Detect each value".into());
                            egui::ComboBox::from_id_salt(id).selected_text(text).show_ui(ui, |ui| {
                                ui.selectable_value(k, None, "Detect each value");
                                for kk in EntityKind::ALL {
                                    ui.selectable_value(k, Some(kk), format!("{} {}", kind_icon(kk), kk.label()));
                                }
                            });
                        };
                        ui.horizontal(|ui| {
                            ui.label("Column");
                            egui::ComboBox::from_id_salt("csv_c1").selected_text(names.get(f.column).cloned().unwrap_or_default()).show_ui(ui, |ui| {
                                for (i, n) in names.iter().enumerate() {
                                    ui.selectable_value(&mut f.column, i, n);
                                }
                            });
                            ui.label("is");
                            kind_pick(ui, "csv_k1", &mut f.kind);
                        });
                        ui.checkbox(&mut f.second, "Also a second column, linked to the first");
                        if f.second {
                            ui.horizontal(|ui| {
                                ui.label("Column");
                                egui::ComboBox::from_id_salt("csv_c2").selected_text(names.get(f.column2).cloned().unwrap_or_default()).show_ui(ui, |ui| {
                                    for (i, n) in names.iter().enumerate() {
                                        ui.selectable_value(&mut f.column2, i, n);
                                    }
                                });
                                ui.label("is");
                                kind_pick(ui, "csv_k2", &mut f.kind2);
                            });
                            ui.horizontal(|ui| {
                                ui.label("Link label");
                                ui.add(egui::TextEdit::singleline(&mut f.label).hint_text("e.g. director of (or leave blank)").desired_width(260.0));
                            });
                        }
                        egui::ScrollArea::vertical().max_height(140.0).show(ui, |ui| {
                            for r in f.rows.iter().take(6) {
                                ui.label(RichText::new(bananalyst_core::util::shorten(&r.join(" | "), 120)).font(style::mono(style::text::FOOTNOTE)));
                            }
                        });
                    }
                    if let Some(e) = error {
                        ui.label(RichText::new(e.as_str()).color(c(p.risk)));
                    }
                    match dialog_buttons(ui, &p, "Import onto the canvas", form.is_some(), Submit::Return, Some("Cancel"), |_| {}) {
                        Choice::Primary => do_import = true,
                        Choice::Cancel => keep = false,
                        Choice::None => {}
                    }
                    if do_import {
                        if let Some(f) = form.take() {
                            let plan = CsvPlan { has_header: f.header, column: f.column, kind: f.kind, second: f.second.then(|| (f.column2, f.kind2, f.label.clone())) };
                            let opts = ExtractOptions { default_country: app.case().and_then(|c| c.settings.default_country.clone()) };
                            let out = import::csv_items(&f.rows, &plan, &opts);
                            let file = f.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                            let mut new = Vec::new();
                            app.with_case_step("Import CSV", |cs| {
                                new = cs.import_items("csv", &file, &f.bytes, "text/csv", out).map_err(|e| e.to_string())?;
                                Ok(())
                            });
                            let n = new.len();
                            app.after_add(new);
                            app.toast(format!("Imported {n} items from {file}"), Tone::Info);
                            keep = false;
                        }
                    }
                }
                Dialog::ImportList { error } => {
                    ui.heading("Import a list");
                    ui.label("A text file with one value per line: each value's type is detected (lines starting with # are skipped).");
                    if let Some(e) = error {
                        ui.label(RichText::new(e.as_str()).color(c(p.risk)));
                    }
                    let choice = dialog_buttons(ui, &p, "Choose file and import\u{2026}", true, Submit::Return, Some("Cancel"), |_| {});
                    if choice == Choice::Cancel {
                        keep = false;
                    }
                    {
                        if choice == Choice::Primary {
                            if let Some(path) = rfd::FileDialog::new().pick_file() {
                                match std::fs::read(&path) {
                                    Ok(bytes) => {
                                        let opts = ExtractOptions { default_country: app.case().and_then(|c| c.settings.default_country.clone()) };
                                        let out = import::list_items(&String::from_utf8_lossy(&bytes), &opts);
                                        let file = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                                        let mut new = Vec::new();
                                        app.with_case_step("Import list", |cs| {
                                            new = cs.import_items("list", &file, &bytes, "text/plain", out).map_err(|e| e.to_string())?;
                                            Ok(())
                                        });
                                        let n = new.len();
                                        app.after_add(new);
                                        app.toast(format!("Imported {n} items from {file}"), Tone::Info);
                                        keep = false;
                                    }
                                    Err(e) => *error = Some(e.to_string()),
                                }
                            }
                        }
                    }
                }
                Dialog::Settings { tab, sources_filter, analyst, browser_path, case, ai, ai_probe, keys, message, tests, original, confirm_discard } => {
                    ui.heading("Settings");
                    ui.add_space(style::tokens::SP1);
                    style::segmented_bar(ui, &p, |ui| {
                        for (t, label) in SettingsTab::ALL {
                            let r = style::segmented_tab(ui, &p, *tab == t, label);
                            style::name(&r, egui::WidgetType::Button, true, label);
                            if r.clicked() {
                                *tab = t;
                            }
                        }
                    });
                    ui.add_space(style::tokens::SP2);
                    let settings_body_h = (ctx.content_rect().height() - 210.0).clamp(160.0, 460.0);
                    egui::ScrollArea::vertical()
                        .id_salt(("settings_scroll", *tab))
                        .min_scrolled_height(settings_body_h)
                        .max_height(settings_body_h)
                        .show(ui, |ui| {
                        match *tab {
                            SettingsTab::General => {
                                style::section(ui, &p, "Profile");
                                ui.horizontal(|ui| {
                                    ui.label("Analyst name");
                                    ui.add(egui::TextEdit::singleline(analyst).desired_width(280.0));
                                });

                                // Viewing preferences apply at once (not part of Save).
                                style::section(ui, &p, "Appearance");
                                ui.horizontal(|ui| {
                                    let current = app.prefs.appearance();
                                    for a in prefs::Appearance::ALL {
                                        if ui.radio(current == a, a.label()).clicked() {
                                            app.prefs.set_appearance(a);
                                            app.prefs.save();
                                        }
                                    }
                                });
                                let mut rm = app.prefs.reduce_motion;
                                if ui.checkbox(&mut rm, "Reduce motion: no layout animation or fading highlights").changed() {
                                    app.prefs.reduce_motion = rm;
                                    app.prefs.save();
                                }
                                ui.label(RichText::new("Appearance and update check settings apply at once.").small().color(c(p.text_muted)));

                                style::section(ui, &p, "Updates");
                                ui.horizontal_wrapped(|ui| {
                                    let mut auto_upd = app.prefs.check_updates_on_startup;
                                    if ui.checkbox(&mut auto_upd, "Check for new versions when Bananalyst opens").changed() {
                                        app.prefs.check_updates_on_startup = auto_upd;
                                        app.prefs.save();
                                    }
                                    if ui.small_button(format!("{} Check now", icon::ARROWS_CLOCKWISE)).clicked() {
                                        app.actions.push(Action::CheckUpdates { manual: true });
                                        keep = false;
                                    }
                                });
                                ui.label(
                                    RichText::new("Off by default for zero background network traffic. When enabled, checks GitHub Releases once on launch unless Quiet mode is on; sends no personal or case data.")
                                        .small()
                                        .color(c(p.text_muted)),
                                );

                                style::section(ui, &p, "Encryption & signing identity");
                                ui.horizontal_wrapped(|ui| {
                                    let set = prefs::load_master_block().is_some();
                                    ui.label(if set { format!("{} Master passphrase set", icon::LOCK) } else { "No master passphrase yet (set the first time you protect a case)".into() });
                                    if set && app.master.is_some() {
                                        ui.label(RichText::new("unlocked for this session").small().color(c(p.text_muted)));
                                    }
                                    if set && ui.small_button("Change passphrase\u{2026}").clicked() {
                                        app.actions.push(Action::ChangeMasterPassphrase);
                                        keep = false;
                                    }
                                });
                                ui.horizontal_wrapped(|ui| {
                                    match prefs::load_signing_identity() {
                                        Some(sig_id) => {
                                            ui.label(format!("{} Signing key (Ed25519): {}", icon::SHIELD_CHECK, sig_id.fingerprint));
                                            if ui.small_button("Copy fingerprint").on_hover_text("Copy the 128-bit key fingerprint for verify.py --expect-key").clicked() {
                                                app.actions.push(Action::Copy(sig_id.fingerprint.clone()));
                                            }
                                            if ui.small_button("Copy public key").on_hover_text("Copy the public key in PEM format for bundle verification").clicked() {
                                                app.actions.push(Action::Copy(sig_id.public_key_pem));
                                            }
                                            if style::confirm_button(
                                                ui,
                                                &p,
                                                "remove_signing_key",
                                                "Remove",
                                                &format!("Remove the signing key from {}? You can\u{2019}t sign with this identity again.", style::KEYRING_NAME),
                                                "Remove Key",
                                            ) {
                                                match prefs::delete_signing_key() {
                                                    Ok(()) => *message = Some("Removed analyst signing key".into()),
                                                    Err(e) => *message = Some(format!("Could not remove signing key: {e}")),
                                                }
                                            }
                                        }
                                        None => {
                                            ui.label("No analyst signing key yet (signs Evidence Bundles & C2PA screenshots)");
                                            if ui.small_button("Generate signing key").on_hover_text(format!("Creates an Ed25519 key stored in {}", style::KEYRING_NAME)).clicked() {
                                                match prefs::generate_signing_key(analyst) {
                                                    Ok(sig_id) => *message = Some(format!("Generated signing key ({})", sig_id.fingerprint)),
                                                    Err(e) => *message = Some(format!("Could not create signing key: {e}")),
                                                }
                                            }
                                        }
                                    }
                                });
                                ui.label(
                                    RichText::new("Your Ed25519 key signs Evidence Bundles and embeds local C2PA Content Credentials in captured screenshots (tamper-evident and bound to your key fingerprint; reported as local unverified signer unless using a CA-issued C2PA trust-list cert).")
                                        .small()
                                        .color(c(p.text_muted)),
                                );

                                style::section(ui, &p, "Rendered web capture browser (app-wide)");
                                let detected_list = bananalyst_core::web_capture::detect_browsers();
                                let detected_summary = if detected_list.is_empty() {
                                    "No Chromium-family browser auto-detected.".to_string()
                                } else {
                                    let names: Vec<&str> = detected_list.iter().map(|b| b.name.as_str()).collect();
                                    format!("Auto-detected: {}", names.join(", "))
                                };
                                ui.label(RichText::new(detected_summary).small().color(c(p.text_muted)));
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(browser_path)
                                            .hint_text("Leave blank to auto-detect Chrome, Brave, Chromium, Edge, or Vivaldi")
                                            .desired_width(480.0),
                                    );
                                    if ui.small_button("Browse\u{2026}").clicked() {
                                        if let Some(p) = rfd::FileDialog::new().pick_file() {
                                            *browser_path = p.display().to_string();
                                        }
                                    }
                                    if !browser_path.is_empty() && ui.small_button("Clear").clicked() {
                                        browser_path.clear();
                                    }
                                });
                            }
                            SettingsTab::Case => {
                                if let Some(f) = case.as_mut() {
                                    style::section(ui, &p, "Lookup workflow");
                                    ui.label("New lookup results");
                                    ui.radio_value(&mut f.results_mode, ResultsMode::Canvas, "Add to canvas (unreviewed, undoable in one step)");
                                    ui.radio_value(&mut f.results_mode, ResultsMode::ReviewQueue, "Send to the Review Queue first");
                                    ui.add_space(style::tokens::SP1);
                                    ui.horizontal(|ui| {
                                        ui.label("Reuse cached lookup responses for");
                                        ui.add(egui::DragValue::new(&mut f.cache_hours).range(0..=720).suffix(" hours"));
                                    });
                                    ui.horizontal(|ui| {
                                        ui.label("Default country for phone numbers");
                                        ui.add(egui::TextEdit::singleline(&mut f.country).hint_text("e.g. GB").desired_width(50.0).char_limit(2));
                                    });

                                    style::section(ui, &p, "Evidence & timestamps");
                                    ui.label("RFC 3161 time-stamp server (optional)");
                                    ui.add(egui::TextEdit::singleline(&mut f.tsa).hint_text("e.g. https://freetsa.org/tsr").desired_width(f32::INFINITY));
                                    ui.add_space(style::tokens::SP1);
                                    ui.horizontal(|ui| {
                                        ui.label("Rejected responses in Evidence Bundles, at most");
                                        ui.add(egui::DragValue::new(&mut f.rejected_cap_mb).range(0..=100_000).suffix(" MB"));
                                    });
                                    ui.horizontal(|ui| {
                                        ui.label("Maximum single-file attachment size");
                                        ui.add(egui::DragValue::new(&mut f.max_file_capture_mb).range(1..=HARD_MAX_FILE_CAPTURE_MB).suffix(" MB"));
                                        ui.label(RichText::new("(default 50 MB)").small().color(c(p.text_muted)));
                                    });
                                    if f.max_file_capture_mb > DEFAULT_MAX_FILE_CAPTURE_MB {
                                        ui.label(
                                            RichText::new("Large-file warning: attaching files over 50 MB grows the single-file .bcase archive and slows encryption, autosave, and sharing.")
                                                .small()
                                                .color(c(p.risk)),
                                        );
                                    }

                                    style::section(ui, &p, "DNS options");
                                    ui.checkbox(&mut f.doh_on, "Offer \u{201c}DNS via DNS-over-HTTPS resolver\u{201d}");
                                    ui.label(RichText::new(bananalyst_core::lookup::doh::NOTE).small().color(c(p.text_muted)));
                                    if f.doh_on {
                                        ui.horizontal(|ui| {
                                            ui.label("Resolver");
                                            ui.add(egui::TextEdit::singleline(&mut f.doh_url).desired_width(360.0));
                                        });
                                    }
                                } else {
                                    ui.add_space(style::tokens::SP2);
                                    style::inset(&p).show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.label("No case is currently open.");
                                        ui.label(RichText::new("Open or create a case to edit per-case lookup, timestamp, cache, and attachment settings.").small().color(c(p.text_muted)));
                                    });
                                }
                            }
                            SettingsTab::Network => {
                                if let Some(f) = case.as_mut() {
                                    style::section(ui, &p, "Outbound proxy & Tor (this case)");
                                    ui.label("Outbound proxy (HTTP, HTTPS, SOCKS5, or SOCKS5h/Tor)");
                                    ui.horizontal(|ui| {
                                        ui.add(egui::TextEdit::singleline(&mut f.proxy_url).hint_text("e.g. socks5h://127.0.0.1:9050 or http://127.0.0.1:8080").desired_width(380.0));
                                        if ui.small_button("Tor preset").on_hover_text("Send lookups, captures and the tools that can use it through local Tor, with remote DNS (socks5h://127.0.0.1:9050)").clicked() {
                                            f.proxy_url = TOR_PROXY_URL.to_string();
                                        }
                                        if !f.proxy_url.is_empty() && ui.small_button("Clear").clicked() {
                                            f.proxy_url.clear();
                                        }
                                    });
                                    ui.label(RichText::new("Use socks5h:// (not socks5://) for Tor so DNS resolves remotely without leaking locally. The DNS lookup, and tools and plugins that cannot use the proxy, are blocked in this case. Proxy credentials are redacted from the audit log.").small().color(c(p.text_muted)));

                                    style::section(ui, &p, "HTTP User-Agent profile");
                                    ui.horizontal_wrapped(|ui| {
                                        ui.radio_value(&mut f.ua_kind, 0, "Bananalyst (default)");
                                        ui.radio_value(&mut f.ua_kind, 1, "Desktop browser (Firefox ESR)");
                                        ui.radio_value(&mut f.ua_kind, 2, "Custom");
                                    });
                                    if f.ua_kind == 2 {
                                        ui.add(egui::TextEdit::singleline(&mut f.ua_custom).hint_text("Custom User-Agent header value").desired_width(f32::INFINITY));
                                    }

                                    style::section(ui, &p, "Email lookup OPSEC");
                                    ui.checkbox(
                                        &mut f.split_email_lookups,
                                        "Split email lookups (separate Gravatar hash from PGP keyserver)",
                                    )
                                    .on_hover_text("Off by default: Email profiles checks both Gravatar (SHA-256 hash only) and the Ubuntu HKP PGP keyserver together. When on, they appear separately and Run all suitable lookups runs only hash-based Gravatar.");
                                    ui.label(
                                        RichText::new("Off by default (combined). Turn on if you want Run all suitable lookups to send only SHA-256 email hashes to Gravatar and hold back plaintext PGP keyserver queries until clicked directly.")
                                            .small()
                                            .color(c(p.text_muted)),
                                    );
                                } else {
                                    ui.add_space(style::tokens::SP2);
                                    style::inset(&p).show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.label("No case is currently open.");
                                        ui.label(RichText::new("Network proxy, Tor routing, User-Agent, and email OPSEC settings are stored per case. Open or create a case to configure them.").small().color(c(p.text_muted)));
                                    });
                                }
                            }
                            SettingsTab::Assistant => {
                                if let Some(f) = case.as_mut() {
                                    style::section(ui, &p, "This case");
                                    ui.checkbox(&mut f.ai_enabled, "Enable AI assistant for this case")
                                        .on_hover_text("Off by default. Proposals are always marked AI-generated, locked to verbatim evidence quotes, and start unreviewed.");
                                    ui.checkbox(&mut f.local_models_only, "Local models only (127.0.0.1 / localhost)")
                                        .on_hover_text("Optional. Refuses any non-loopback AI endpoint (and Ollama cloud models) so case evidence never leaves this computer. Turn on for sensitive cases.");
                                    if !f.local_models_only {
                                        let loopback = bananalyst_core::ai::is_loopback_url(&ai.base_url).unwrap_or(false);
                                        let cloud_ollama = ai.backend == bananalyst_core::ai::AiBackend::Ollama
                                            && bananalyst_core::ai::is_ollama_cloud_model(&ai.model);
                                        if cloud_ollama {
                                            ui.label(
                                                RichText::new(format!(
                                                    "Cloud egress warning: Ollama cloud model \u{201c}{}\u{201d} sends text you submit to Ollama\u{2019}s servers.",
                                                    ai.model.trim()
                                                ))
                                                .small()
                                                .color(c(p.risk)),
                                            );
                                        } else if !loopback {
                                            let host = bananalyst_core::ai::endpoint_host(&ai.base_url);
                                            ui.label(
                                                RichText::new(format!(
                                                    "Cloud egress warning: when off, selected evidence text and entity labels you send to the Assistant may leave this computer for {host}."
                                                ))
                                                .small()
                                                .color(c(p.risk)),
                                            );
                                        }
                                    }
                                }
                                style::section(ui, &p, "AI Assistant provider (app-wide)");
                                ui.horizontal(|ui| {
                                    ui.label("Provider");
                                    let prev_backend = ai.backend;
                                    egui::ComboBox::from_id_salt("ai_backend")
                                        .selected_text(ai.backend.label())
                                        .show_ui(ui, |ui| {
                                            for b in bananalyst_core::ai::AiBackend::ALL {
                                                ui.selectable_value(&mut ai.backend, b, b.label());
                                            }
                                        });
                                    if ai.backend != prev_backend {
                                        ai.base_url = ai.backend.default_base_url().to_string();
                                        ai.model = ai.backend.default_model().to_string();
                                        if !matches!(
                                            ai.backend,
                                            bananalyst_core::ai::AiBackend::Ollama
                                                | bananalyst_core::ai::AiBackend::LmStudio
                                                | bananalyst_core::ai::AiBackend::LlamaCpp
                                        ) {
                                            ai.num_ctx = None;
                                        }
                                        *ai_probe = None;
                                    }
                                });
                                ui.horizontal(|ui| {
                                    ui.label("Endpoint URL");
                                    ui.add(egui::TextEdit::singleline(&mut ai.base_url).hint_text("http://127.0.0.1:11434").desired_width(360.0));
                                });
                                ui.horizontal(|ui| {
                                    ui.label("Model name");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut ai.model)
                                            .hint_text("e.g. qwen3.5:9b, gemini-3.5-flash-lite, claude-sonnet-5-6")
                                            .desired_width(260.0),
                                    );
                                    let probing = ai_probe.as_ref().map(|s| s.lock().map(|g| g.is_none()).unwrap_or(false)).unwrap_or(false);
                                    if ui.add_enabled(!probing, egui::Button::new("Test & detect models")).clicked() {
                                        let slot = Arc::new(Mutex::new(None));
                                        *ai_probe = Some(slot.clone());
                                        let cfg_clone = ai.clone();
                                        let local_only = case.as_ref().map(|c| c.local_models_only).unwrap_or(false);
                                        let net = app.engine.net.clone();
                                        let key = cfg_clone.backend.api_key_name().and_then(|k| {
                                            if let Some(v) = app.loaded_keys.get(k).cloned() {
                                                return Some(v);
                                            }
                                            if !app.prefs.saved_keys.contains(k) && !cfg_clone.backend.requires_api_key() {
                                                return None;
                                            }
                                            let v = prefs::get_secret(k)?;
                                            app.loaded_keys.insert(k.to_string(), v.clone());
                                            if app.prefs.saved_keys.insert(k.to_string()) {
                                                app.prefs.save();
                                            }
                                            Some(v)
                                        });
                                        let ctx2 = ctx.clone();
                                        std::thread::spawn(move || {
                                            let res = guarded("The test", || bananalyst_core::ai::probe_models_checked(local_only, &cfg_clone, &net, key.as_deref()).map_err(|e| e.to_string()));
                                            *slot.lock().expect("ai probe lock") = Some(res);
                                            ctx2.request_repaint();
                                        });
                                    }
                                    if probing {
                                        ui.spinner();
                                    }
                                });
                                if ai.backend == bananalyst_core::ai::AiBackend::Ollama
                                    && bananalyst_core::ai::is_ollama_cloud_model(&ai.model)
                                    && case.as_ref().is_some_and(|c| c.local_models_only)
                                {
                                    ui.label(
                                        RichText::new(format!(
                                            "Blocked by Local models only: \u{201c}{}\u{201d} is an Ollama cloud model and will not run while local-only mode is checked.",
                                            ai.model.trim()
                                        ))
                                        .small()
                                        .color(c(p.risk)),
                                    );
                                }
                                if matches!(
                                    ai.backend,
                                    bananalyst_core::ai::AiBackend::Ollama
                                        | bananalyst_core::ai::AiBackend::LmStudio
                                        | bananalyst_core::ai::AiBackend::LlamaCpp
                                ) {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label("Context length (tokens)");
                                        let mut ctx_val = ai.effective_num_ctx();
                                        let dv = ui.add(
                                            egui::DragValue::new(&mut ctx_val)
                                                .range(bananalyst_core::ai::MIN_OLLAMA_NUM_CTX..=bananalyst_core::ai::MAX_OLLAMA_NUM_CTX)
                                                .speed(1024),
                                        );
                                        if dv.changed() {
                                            ai.num_ctx = Some(ctx_val);
                                        }
                                        for (preset, lbl) in [(8_192u32, "8k"), (16_384, "16k"), (25_000, "25k (default)"), (32_768, "32k")] {
                                            let active = ai.effective_num_ctx() == preset;
                                            if ui.selectable_label(active, lbl).clicked() {
                                                ai.num_ctx = if preset == bananalyst_core::ai::DEFAULT_OLLAMA_NUM_CTX {
                                                    None
                                                } else {
                                                    Some(preset)
                                                };
                                            }
                                        }
                                    });
                                    let ctx_help = if ai.backend == bananalyst_core::ai::AiBackend::Ollama {
                                        "Sent as Ollama num_ctx (avoids Ollama\u{2019}s 4k default truncating prompts). Larger values fit more evidence but use more RAM/VRAM."
                                    } else {
                                        "Used to budget evidence size and output tokens for your local server\u{2019}s context window."
                                    };
                                    ui.label(RichText::new(ctx_help).small().color(c(p.text_muted)));
                                }
                                let active_envs = ai.active_env_overrides();
                                if !active_envs.is_empty() {
                                    ui.label(
                                        RichText::new(format!(
                                            "Environment override active: {} (takes precedence when running AI tasks).",
                                            active_envs.join(", ")
                                        ))
                                        .small()
                                        .color(c(p.text_muted)),
                                    );
                                }
                                if let Some(res) = ai_probe.as_ref().and_then(|s| s.lock().ok().and_then(|g| g.clone())) {
                                    match res {
                                        Ok(models) if models.is_empty() => {
                                            let pull_hint = if ai.backend == bananalyst_core::ai::AiBackend::Ollama {
                                                format!(
                                                    "Connected, but no local models are installed yet. Pull one with: ollama pull {}",
                                                    if ai.model.trim().is_empty() { "qwen3.5:9b" } else { ai.model.trim() }
                                                )
                                            } else {
                                                "Connected, but the server reported no installed models yet.".into()
                                            };
                                            ui.label(RichText::new(pull_hint).small().color(c(p.text_muted)));
                                        }
                                        Ok(models) => {
                                            let local_only = case.as_ref().map(|c| c.local_models_only).unwrap_or(false);
                                            let hdr = if ai.backend == bananalyst_core::ai::AiBackend::Ollama && local_only {
                                                format!("Connected: {} local model(s) found (click one to select):", models.len())
                                            } else {
                                                format!("Connected: {} model(s) found (click one to select):", models.len())
                                            };
                                            ui.label(RichText::new(hdr).small().color(c(p.text_muted)));
                                            ui.horizontal_wrapped(|ui| {
                                                for m in models.iter().take(12) {
                                                    if ui.small_button(m).clicked() {
                                                        ai.model = m.clone();
                                                    }
                                                }
                                            });
                                            let cur = ai.model.trim();
                                            if ai.backend == bananalyst_core::ai::AiBackend::Ollama
                                                && !cur.is_empty()
                                                && !models.iter().any(|m| m == cur || m.strip_suffix(":latest") == Some(cur))
                                            {
                                                ui.label(
                                                    RichText::new(format!(
                                                        "Model \u{201c}{cur}\u{201d} is not installed \u{2014} click an installed model above or run: ollama pull {cur}"
                                                    ))
                                                    .small()
                                                    .color(c(p.risk)),
                                                );
                                            }
                                        }
                                        Err(e) => {
                                            ui.label(RichText::new(format!("Connection test failed: {e}")).small().color(c(p.risk)));
                                        }
                                    }
                                }
                                ui.add_space(style::tokens::SP1);
                                ui.label(RichText::new("Cloud AI API keys (OpenAI, Anthropic, Google Gemini) are managed in the API Keys & Sources tab.").small().color(c(p.text_muted)));
                            }
                            SettingsTab::Sources => {
                                ui.horizontal_wrapped(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(sources_filter)
                                            .hint_text(format!("{} Filter services\u{2026}", icon::FUNNEL))
                                            .desired_width(240.0),
                                    );
                                    if !sources_filter.is_empty() && ui.small_button("Clear").clicked() {
                                        sources_filter.clear();
                                    }
                                    if ui
                                        .small_button("Check saved keys")
                                        .on_hover_text(format!("Scan {} for API keys saved in an earlier version of Bananalyst", style::KEYRING_NAME))
                                        .clicked()
                                    {
                                        let mut found = 0usize;
                                        for (name, _, present, _) in keys.iter_mut() {
                                            if let Some(v) = prefs::get_secret(name).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
                                                *present = true;
                                                app.loaded_keys.insert(name.clone(), v);
                                                app.prefs.saved_keys.insert(name.clone());
                                                found += 1;
                                            } else {
                                                *present = false;
                                                app.loaded_keys.remove(name);
                                                app.prefs.saved_keys.remove(name);
                                            }
                                        }
                                        app.prefs.save();
                                        app.reload_tools();
                                        *message = Some(format!("Found {found} saved API key(s) in {}.", style::KEYRING_NAME));
                                    }
                                    if ui.small_button(format!("{} Plugins & CLI Tools\u{2026}", icon::PUZZLE_PIECE)).clicked() {
                                        app.actions.push(Action::Plugins);
                                        keep = false;
                                    }
                                });
                                ui.label(
                                    RichText::new(format!(
                                        "API keys are kept in {} and only read when you run a lookup that needs them.",
                                        style::KEYRING_NAME
                                    ))
                                    .small()
                                    .color(c(p.text_muted)),
                                );
                                let q = sources_filter.trim().to_lowercase();
                                style::section(ui, &p, "API keys & keyed services");
                                for (name, desc, present, input) in keys.iter_mut() {
                                    if !q.is_empty() && !name.to_lowercase().contains(&q) && !desc.to_lowercase().contains(&q) {
                                        continue;
                                    }
                                    let test_target = key_test_target(name.as_str());
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(RichText::new(desc.as_str()).font(style::medium(style::text::CONTROL)));
                                        ui.label(RichText::new(if *present { "key set" } else { "no key" }).small().color(c(p.text_muted)));
                                    });
                                    ui.horizontal_wrapped(|ui| {
                                        ui.add(egui::TextEdit::singleline(input).password(true).hint_text("Paste a new key").desired_width(230.0));
                                        if ui.add_enabled(!input.trim().is_empty(), egui::Button::new("Save key")).clicked() {
                                            let trimmed = input.trim().to_string();
                                            match prefs::set_secret(name, &trimmed) {
                                                Ok(()) => {
                                                    *present = true;
                                                    input.clear();
                                                    app.loaded_keys.insert(name.clone(), trimmed);
                                                    app.prefs.saved_keys.insert(name.clone());
                                                    app.prefs.save();
                                                    *message = Some(format!("Key saved to {}", style::KEYRING_NAME));
                                                    app.reload_tools();
                                                }
                                                Err(e) => *message = Some(format!("Credential store error: {e}")),
                                            }
                                        }
                                        if *present
                                            && style::confirm_button(
                                                ui,
                                                &p,
                                                ("remove_key", name.as_str()),
                                                "Remove",
                                                &format!("Remove the key from {}? This can\u{2019}t be undone.", style::KEYRING_NAME),
                                                "Remove Key",
                                            )
                                        {
                                            match prefs::delete_secret(name) {
                                                Ok(()) => {
                                                    *present = false;
                                                    app.loaded_keys.remove(name);
                                                    app.prefs.saved_keys.remove(name);
                                                    app.prefs.save();
                                                    app.reload_tools();
                                                }
                                                Err(e) => *message = Some(format!("Credential store error: {e}")),
                                            }
                                        }
                                        if let Some((lookup_id, sample)) = test_target {
                                            if app.registry.get(lookup_id).is_some() {
                                                render_connection_test(ui, app, ctx, tests, lookup_id, sample);
                                            }
                                        }
                                    });
                                    if let Some((lookup_id, _)) = test_target {
                                        if let Some(t) = tests.get(lookup_id).and_then(|s| s.lock().ok().and_then(|g| g.clone())) {
                                            let col = if t.starts_with("Failed") { p.risk } else { p.text_muted };
                                            ui.label(RichText::new(t).small().color(c(col)));
                                        }
                                    }
                                    ui.add_space(style::tokens::SP1);
                                }

                                style::section(ui, &p, "Key-free sources (test connection)");
                                ui.label(RichText::new("One harmless test query to verify network / proxy connectivity.").small().color(c(p.text_muted)));
                                for (id, sample) in [
                                    ("gleif", "Bananalyst test"),
                                    ("fr-annuaire", "383474814"),
                                    ("no-brreg", "923609016"),
                                    ("internetdb", "1.1.1.1"),
                                    ("littlesis", "ExxonMobil"),
                                    ("peeringdb", "AS13335"),
                                    ("xposedornot", "test@example.com"),
                                    ("malwarebazaar", "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d"),
                                    ("urlhaus", "https://example.com/"),
                                ] {
                                    let Some(l) = app.registry.get(id) else { continue };
                                    let sname = l.spec().name.clone();
                                    if !q.is_empty() && !sname.to_lowercase().contains(&q) && !id.contains(&q) {
                                        continue;
                                    }
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(&sname);
                                        render_connection_test(ui, app, ctx, tests, id, sample);
                                        if let Some(t) = tests.get(id).and_then(|s| s.lock().ok().and_then(|g| g.clone())) {
                                            let col = if t.starts_with("Failed") { p.risk } else { p.text_muted };
                                            ui.label(RichText::new(t).small().color(c(col)));
                                        }
                                    });
                                }
                            }
                        }
                        if let Some(m) = message {
                            ui.add_space(style::tokens::SP2);
                            ui.label(RichText::new(m.as_str()).color(c(p.text_muted)));
                        }
                    });
                    if *confirm_discard {
                        ui.add_space(style::tokens::SP2);
                        style::inset(&p).show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label("You have unsaved changes.");
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.button("Discard changes").clicked() {
                                        keep = false;
                                    }
                                    if ui.button("Keep editing").clicked() {
                                        *confirm_discard = false;
                                    }
                                });
                            });
                        });
                    }
                    let _ = original;
                    let choice = dialog_buttons(ui, &p, "Save", true, Submit::CmdReturn, Some("Cancel"), |_| {});
                    if choice == Choice::Cancel {
                        keep = false;
                    }
                    if choice == Choice::Primary {
                        app.prefs.analyst = analyst.trim().to_string();
                        app.prefs.capture_browser_path = {
                            let bp = browser_path.trim();
                            if bp.is_empty() { None } else { Some(PathBuf::from(bp)) }
                        };
                        app.prefs.ai = ai.clone();
                        app.prefs.save();
                        let a = analyst.clone();
                        let mut problem = None;
                        if let (Some(f), Some(doc)) = (case.as_ref(), app.doc.as_mut()) {
                            let cs = &mut doc.case;
                            cs.set_analyst(&a);
                            cs.set_tsa_url(Some(f.tsa.clone()));
                            cs.set_results_mode(f.results_mode);
                            cs.set_ai_settings(f.ai_enabled, f.local_models_only);
                            if cs.settings.cache_hours != f.cache_hours {
                                cs.settings.cache_hours = f.cache_hours;
                                cs.log("setting_changed", serde_json::json!({"setting": "cache_hours", "value": f.cache_hours}));
                            }
                            cs.set_rejected_bundle_cap(f.rejected_cap_mb);
                            cs.set_max_file_capture_mb(f.max_file_capture_mb);
                            if let Err(e) = cs.set_dns_over_https(f.doh_on, &f.doh_url) {
                                problem = Some(e.to_string());
                            }
                            let country = f.country.trim();
                            if let Err(e) = cs.set_default_country(if country.is_empty() { None } else { Some(country) }) {
                                problem = Some(e.to_string());
                            }
                            let ua = match f.ua_kind {
                                1 => UserAgentProfile::DesktopBrowser,
                                2 => UserAgentProfile::Custom { value: f.ua_custom.clone() },
                                _ => UserAgentProfile::Bananalyst,
                            };
                            let proxy_arg = if f.proxy_url.trim().is_empty() { None } else { Some(f.proxy_url.as_str()) };
                            if let Err(e) = cs.set_network_opsec(proxy_arg, ua) {
                                problem = Some(e.to_string());
                            }
                            cs.set_split_email_lookups(f.split_email_lookups);
                            let settings_snapshot = doc.case.settings.clone();
                            app.apply_case_net(&settings_snapshot);
                        }
                        app.mark_dirty();
                        match problem {
                            Some(e) => *message = Some(e),
                            None => keep = false,
                        }
                    }
                }
            }
        });
        // Esc cancels; a click outside closes only when nothing has been typed.
        // Settings asks before Esc discards changes. The recovery key closes
        // only through "Done", after "I have stored it".
        if modal.should_close() && !busy && !matches!(self, Dialog::Recovery { .. } | Dialog::MasterSetup { .. } | Dialog::ExternalChange { .. }) {
            let dirty = self.has_input();
            match self {
                Dialog::Settings { confirm_discard, .. } if dirty => {
                    if esc {
                        *confirm_discard = true;
                    }
                }
                _ if !esc && dirty => {}
                _ => keep = false,
            }
        }
        keep
    }
}

/// Map a stored API key name to a safe built-in lookup test query, so the
/// "Test" button can sit right alongside each key row in Settings.
fn key_test_target(key_name: &str) -> Option<(&'static str, &'static str)> {
    match key_name {
        "opensanctions" => Some(("opensanctions", "Test")),
        "threatfox" => Some(("threatfox", "example.com")),
        "uk_companies_house" => Some(("uk-companies-house", "00445790")),
        "virustotal" => Some(("virustotal", "1.1.1.1")),
        "gfw_token" => Some(("gfw-vessels", "9074729")),
        "occrp_aleph" => Some(("occrp-aleph", "Gazprom")),
        "abuseipdb" => Some(("abuseipdb", "1.1.1.1")),
        "greynoise" => Some(("greynoise", "1.1.1.1")),
        "alienvault_otx" => Some(("alienvault-otx", "1.1.1.1")),
        "urlscan" => Some(("urlscan", "example.com")),
        "tronscan" => Some(("tron-address", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")),
        "solscan" => Some(("solana-address", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")),
        _ => None,
    }
}

fn render_connection_test(
    ui: &mut egui::Ui,
    app: &mut App,
    ctx: &egui::Context,
    tests: &mut HashMap<String, Slot>,
    lookup_id: &'static str,
    sample: &'static str,
) {
    let slot = tests.get(lookup_id).cloned();
    let running = slot.as_ref().map(|s| s.lock().map(|g| g.is_none()).unwrap_or(false)).unwrap_or(false);
    if ui.add_enabled(!running, egui::Button::new("Test")).clicked() {
        app.ensure_key_for_lookup(lookup_id);
        let Some(l) = app.registry.get(lookup_id) else { return };
        let s: Slot = Arc::new(Mutex::new(None));
        tests.insert(lookup_id.to_string(), s.clone());
        let (net, kind) = (app.engine.net.clone(), l.spec().accepts.first().copied().unwrap_or(EntityKind::Other));
        let ctx2 = ctx.clone();
        std::thread::spawn(move || {
            let r = bananalyst_core::lookup::run_guarded(l.as_ref(), &RunInput::new(None, kind, sample), &net);
            *s.lock().expect("slot") = Some(match r {
                Ok(o) => format!("OK: connected ({} results, {} responses)", o.results.len(), o.evidence.len()),
                Err(e) => format!("Failed: {e}"),
            });
            ctx2.request_repaint();
        });
    }
    if running {
        ui.spinner();
    }
}

/// The Help > Shortcuts sheet ("" rows are headings).
pub const SHORTCUTS: &[(&str, &str)] = &[
    ("", "Anywhere"),
    ("\u{2318}K", "Command palette: any command or lookup by name"),
    ("\u{2318}N", "New case (one click, no dialog)"),
    ("\u{2318}O", "Open a case"),
    ("\u{2318}W", "Close the case (it is already saved)"),
    ("\u{2318}Z / Shift-\u{2318}Z", "Undo / redo"),
    ("\u{2318}1 \u{2026} \u{2318}5", "Canvas, Table, Timeline, Money Flow, Report"),
    ("\u{2318}L", "Run a lookup on the selection"),
    ("Shift-\u{2318}A", "Add an item (type any value)"),
    ("Shift-\u{2318}V", "Paste text to extract (with a title)"),
    ("Shift-\u{2318}C", "Capture a web page or file"),
    ("Shift-\u{2318}P", "Plugins and tools"),
    (style::QUIET_SHORTCUT, "Quiet mode on or off"),
    (style::SIDEBAR_SHORTCUT, "Show or hide the sidebar"),
    ("Opt-\u{2318}I", "Show or hide the inspector"),
    ("Shift-\u{2318}R", "Show or hide the Review Queue"),
    ("Opt-\u{2318}+ / Opt-\u{2318}\u{2212} / Opt-\u{2318}0", "Interface text size: larger / smaller / default"),
    ("Shift-\u{2318}L", "Light or dark theme"),
    ("\u{2318}E", "Export (Evidence Bundle, STIX 2.1, GraphML, CSV)"),
    ("Shift-\u{2318}F", "Search the whole case (items, notes, evidence text, claims)"),
    ("\u{2318},", "Settings"),
    ("\u{2318}/", "This sheet"),
    ("", "On the canvas"),
    ("\u{2318}V", "Paste anything: one value becomes an item where the pointer is; a block of text offers a list"),
    ("Double-click empty space", "Quick-add a value (type detected)"),
    ("Double-click an item", "Rename it (a group: open it)"),
    ("Drag the + handle, or Option-drag", "Draw a link to another item"),
    ("Drag a type from the sidebar", "Add an item of that type"),
    ("Right-click", "Lookups (Run all suitable lookups first) and item actions"),
    ("Drag on empty space", "Selection box (Shift adds)"),
    ("Two-finger scroll / Space-drag", "Pan"),
    ("Pinch / \u{2318}-scroll / + and \u{2212}", "Zoom"),
    ("F / Shift-F", "Fit everything / zoom to selection"),
    ("\u{2318}F", "Find"),
    ("\u{2318}G / Shift-\u{2318}G", "Next / previous Find match"),
    ("\u{2318}+ / \u{2318}\u{2212} / \u{2318}0", "Zoom the canvas in / out / to 100%"),
    ("Shift-\u{2318}M", "Show or hide the overview map"),
    ("\u{2318}A", "Select all"),
    ("\u{2318}C / \u{2318}X", "Copy / cut items (paste into any case)"),
    (style::DELETE_KEY, "Remove the selection from the case (undoable)"),
    ("Tab / Shift-Tab", "Next / previous item"),
    ("Esc", "Clear the selection"),
];

/// What the analyst chose in a dialog's button row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Choice {
    None,
    Primary,
    Cancel,
}

/// Which key presses the primary button.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Submit {
    /// Return (single-line dialogs), or Cmd/Ctrl+Return.
    Return,
    /// Only Cmd/Ctrl+Return: Return makes a new line in multi-line text.
    CmdReturn,
    /// No key (a sheet with nothing to submit).
    None,
}

/// Cancel and the primary button, right-aligned in each platform's order:
/// Cancel then primary on macOS and Linux, primary then Cancel on Windows.
/// `extra` goes on the left (a spinner, a secondary action, a hint).
pub fn dialog_buttons(ui: &mut egui::Ui, p: &bananalyst_core::theme::Palette, primary: &str, enabled: bool, submit: Submit, cancel: Option<&str>, extra: impl FnOnce(&mut egui::Ui)) -> Choice {
    let mut choice = Choice::None;
    ui.add_space(style::tokens::SP3);
    ui.horizontal(|ui| {
        extra(ui);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let tip = match submit {
                Submit::Return => "Return".to_string(),
                Submit::CmdReturn => format!("{}Return", style::CMD),
                Submit::None => String::new(),
            };
            // Right to left: the first button added is the rightmost.
            let windows = cfg!(target_os = "windows");
            if windows {
                if let Some(cl) = cancel {
                    if ui.button(cl).on_hover_text("Esc").clicked() {
                        choice = Choice::Cancel;
                    }
                }
            }
            let r = ui.add_enabled(enabled, style::primary_button(p, primary));
            let r = if tip.is_empty() { r } else { r.on_hover_text(tip) };
            if r.clicked() {
                choice = Choice::Primary;
            }
            if !windows {
                if let Some(cl) = cancel {
                    if ui.button(cl).on_hover_text("Esc").clicked() {
                        choice = Choice::Cancel;
                    }
                }
            }
        });
    });
    if choice == Choice::None && enabled && submit != Submit::None {
        let (enter, cmd, shift) = ui.input(|i| (i.key_pressed(egui::Key::Enter), i.modifiers.command, i.modifiers.shift));
        if enter && !shift && (cmd || submit == Submit::Return) {
            choice = Choice::Primary;
        }
    }
    choice
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui_kittest::kittest::Queryable;
    use egui_kittest::Harness;

    /// The button row, with the app's fonts (installed on the first frame,
    /// drawn from the second).
    fn harness(submit: Submit, enabled: bool) -> Harness<'static, Vec<Choice>> {
        let mut fonts_ready = false;
        let mut h = Harness::new_ui_state(
            move |ui, got: &mut Vec<Choice>| {
                if !fonts_ready {
                    style::install_fonts(ui.ctx());
                    fonts_ready = true;
                    ui.ctx().request_repaint();
                    return;
                }
                let p = bananalyst_core::theme::Palette::LIGHT;
                let c = dialog_buttons(ui, &p, "Save", enabled, submit, Some("Cancel"), |_| {});
                if c != Choice::None {
                    got.push(c);
                }
            },
            Vec::new(),
        );
        h.run();
        h
    }

    #[test]
    fn buttons_follow_the_platform_order() {
        let mut h = harness(Submit::Return, true);
        h.run();
        let (save, cancel) = (h.get_by_label("Save").rect(), h.get_by_label("Cancel").rect());
        if cfg!(target_os = "windows") {
            assert!(save.center().x < cancel.center().x, "Windows: primary, then Cancel");
        } else {
            assert!(cancel.center().x < save.center().x, "macOS and Linux: Cancel, then primary");
        }
    }

    #[test]
    fn return_presses_the_primary_button() {
        let mut h = harness(Submit::Return, true);
        h.run();
        h.key_press(egui::Key::Enter);
        h.run();
        assert_eq!(h.state(), &vec![Choice::Primary]);
    }

    #[test]
    fn return_makes_a_new_line_where_text_is_multi_line() {
        let mut h = harness(Submit::CmdReturn, true);
        h.run();
        h.key_press(egui::Key::Enter);
        h.run();
        assert!(h.state().is_empty(), "plain Return must not submit");
        h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::Enter);
        h.run();
        assert_eq!(h.state(), &vec![Choice::Primary]);
    }

    #[test]
    fn a_disabled_primary_button_ignores_return() {
        let mut h = harness(Submit::Return, false);
        h.run();
        h.key_press(egui::Key::Enter);
        h.run();
        assert!(h.state().is_empty());
    }
}
