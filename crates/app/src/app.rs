//! Application state and the action loop (the window layout is in
//! `layout.rs`).
//!
//! Panels never change the case directly: they push [`Action`]s, which are
//! applied once per frame in [`App::apply`]. Every change therefore goes
//! through the core's audit-logged operations, and every canvas change
//! records an undo checkpoint first.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bananalyst_core::canvas::{self as ops, NewItem};
use bananalyst_core::capture::{self, CaptureOutput};
use bananalyst_core::case::{Case, ItemRef};
use bananalyst_core::casefile::{self, CaseKey, KdfParams, MasterKey};
use bananalyst_core::graph;
use bananalyst_core::lookup::{Engine, JobEvent, Lookup, Registry};
use bananalyst_core::model::*;
use bananalyst_core::net::Net;
use bananalyst_core::theme::Palette;
use bananalyst_core::util::guarded;
use bananalyst_core::{bundle, plugin};
use eframe::egui::{self, Key, KeyboardShortcut, Modifiers};

use crate::canvas::{self, LookupInfo};
use crate::dialogs::{Answer, Dialog};
use crate::prefs::{self, Prefs};
use crate::style;
use crate::{assistant, palette, plugins, queue, table, views};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum View {
    Canvas,
    Table,
    Timeline,
    MoneyFlow,
    Report,
}

impl View {
    pub const ALL: [(View, &'static str, &'static str); 5] = [
        (View::Canvas, "Canvas", "\u{2318}1"),
        (View::Table, "Table", "\u{2318}2"),
        (View::Timeline, "Timeline", "\u{2318}3"),
        (View::MoneyFlow, "Money Flow", "\u{2318}4"),
        (View::Report, "Report", "\u{2318}5"),
    ];
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InspectorTab {
    Inspector,
    Findings,
    Assistant,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Info,
    Problem,
}

/// The bottom panel's tabs.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum BottomTab {
    #[default]
    Queue,
    RunLog,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LayoutKind {
    Block,
    Radial,
    Force,
    Hierarchical,
    HierarchicalLR,
    Circular,
    Grid,
}

impl LayoutKind {
    pub fn label(self) -> &'static str {
        match self {
            LayoutKind::Block => "Block (clusters)",
            LayoutKind::Radial => "Radial (concentric)",
            LayoutKind::Hierarchical => "Hierarchical (top-down)",
            LayoutKind::HierarchicalLR => "Hierarchical (left-to-right)",
            LayoutKind::Force => "Force-directed",
            LayoutKind::Circular => "Circular",
            LayoutKind::Grid => "Grid",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            LayoutKind::Block => "Block",
            LayoutKind::Radial => "Radial",
            LayoutKind::Hierarchical => "Hierarchical (top-down)",
            LayoutKind::HierarchicalLR => "Hierarchical (left-to-right)",
            LayoutKind::Force => "Force-directed",
            LayoutKind::Circular => "Circular",
            LayoutKind::Grid => "Grid",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SelectTool {
    All,
    Neighbours,
    /// The selection plus one hop (repeat to grow further).
    Grow,
    Children,
    Parents,
    Leaves,
    SameType,
    SimilarSiblings,
    /// The shortest paths joining every selected pair (2 to 12 items).
    ShortestPath,
    /// Directed cycles (A -> B -> ... -> A), optionally scoped to selected items.
    DirectedCycles,
    /// Closed circular loops regardless of link direction (e.g. circular financing ties).
    ClosedLoops,
    Invert,
    OfType(EntityKind),
    Bookmarked,
    WatchHits,
    Unreviewed,
}

impl SelectTool {
    /// The Select menu, in groups: (tool, label, needs a selection).
    pub const MENU: [&'static [(SelectTool, &'static str, bool)]; 4] = [
        &[(SelectTool::All, "All", false), (SelectTool::Invert, "Invert", true)],
        &[
            (SelectTool::Neighbours, "Neighbours", true),
            (SelectTool::Grow, "Grow by one hop", true),
            (SelectTool::Parents, "Parents (what links to it)", true),
            (SelectTool::Children, "Children (what it links to)", true),
            (SelectTool::Leaves, "Leaves (items with one link)", false),
            (SelectTool::SameType, "Same type", true),
            (SelectTool::SimilarSiblings, "Similar siblings (same type, same link)", true),
        ],
        &[
            (SelectTool::ShortestPath, "Path between selected items", true),
            (SelectTool::DirectedCycles, "Directed cycles (loops)", false),
            (SelectTool::ClosedLoops, "Closed loops (circular ties)", false),
        ],
        &[(SelectTool::Bookmarked, "Bookmarked", false), (SelectTool::WatchHits, "Watch-list hits", false), (SelectTool::Unreviewed, "Unreviewed", false)],
    ];
}

/// A text box of the Inspector whose text goes into the case when the analyst
/// leaves the box.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum TextBox {
    Notes(ItemRef),
    LinkLabel(Id),
}

/// What was typed in such a box and is not in the case yet.
pub struct Typed {
    pub text: String,
    /// The last frame in which the cursor was in the box.
    pub frame: u64,
}

/// Why the open case is not in its file.
enum Unsaved {
    /// Another program changed the file.
    ChangedOnDisk(PathBuf),
    Failed(String),
}

/// How a case is stored on disk.
#[derive(Clone)]
pub enum Protection {
    /// A plain (unencrypted) case file.
    None,
    /// Encrypted; the key is held while the case is open.
    Key(CaseKey),
}

/// Write a case to a file, encrypted if it is protected.
fn write_to(case: &Case, protection: &Protection, path: &Path) -> Result<(), String> {
    match protection {
        Protection::None => casefile::save_plain(case, path),
        Protection::Key(k) => casefile::save_to_path(case, k, path),
    }
    .map_err(|e| e.to_string())
}

pub struct Doc {
    /// Which opening of a case this is. Work in the background belongs to one.
    pub opening: u64,
    pub case: Case,
    pub protection: Protection,
    pub path: PathBuf,
    pub is_sample: bool,
    pub dirty: bool,
    pub dirty_epoch: u64,
    pub saving: bool,
    pub saved_at: Option<Instant>,
    pub changed_at: Instant,
    pub chain: Result<(), String>,
    pub verified_audit_len: usize,
    pub disk_stamp: Option<casefile::DiskStamp>,
    pub external_conflict: bool,
    /// The analyst chose the version on disk: this one goes once that is open.
    pub reload: bool,
    /// When and why the last save failed.
    pub save_failed: Option<(Instant, String)>,
    pub lock_refreshed_at: Instant,
    pub external_checked_at: Instant,
}

/// A case that was open before, for work that was started in it.
pub struct ClosedCase {
    id: Id,
    path: PathBuf,
    name: String,
    /// Lookups that had not finished yet.
    runs: HashSet<Id>,
}

/// What came out of work that was started for one case.
pub enum CaseWork {
    Captured(Result<CaptureOutput, String>),
    RenderedCaptured(Box<Result<bananalyst_core::web_capture::RenderedCaptureOutput, String>>),
    Timestamped { evidence_id: Id, result: Result<(TimestampToken, Vec<u8>), String> },
}

struct SaveJob {
    opening: u64,
    case: Case,
    protection: Protection,
    path: PathBuf,
    epoch: u64,
    verified_audit_len: usize,
}

/// Dedicated single-threaded background writer so autosaves never freeze the
/// UI thread. Keeps an in-flight counter so that a save before closing or
/// switching cases can wait for it.
pub struct SaveWorker {
    tx: Sender<SaveJob>,
    in_flight: Arc<(Mutex<usize>, Condvar)>,
}

impl SaveWorker {
    fn new(bg_tx: Sender<Bg>, ctx: egui::Context) -> SaveWorker {
        let (tx, rx) = channel::<SaveJob>();
        let in_flight = Arc::new((Mutex::new(0usize), Condvar::new()));
        let state = in_flight.clone();
        let _ = std::thread::Builder::new().name("case-saver".into()).spawn(move || {
            while let Ok(job) = rx.recv() {
                // The window waits for every save, so a fault must not end this thread.
                let result = guarded("saving", || write_to(&job.case, &job.protection, &job.path));
                let chain = guarded("checking the audit log", || job.case.audit.verify_from(job.verified_audit_len).map_err(|e| e.to_string()));
                let audit_len = job.case.audit.len();
                let _ = bg_tx.send(Bg::Saved {
                    opening: job.opening,
                    epoch: job.epoch,
                    audit_len,
                    chain,
                    result,
                });
                {
                    let (lock, cvar) = &*state;
                    let mut n = lock.lock().expect("save worker lock");
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        cvar.notify_all();
                    }
                }
                ctx.request_repaint();
            }
        });
        SaveWorker { tx, in_flight }
    }

    fn enqueue(&self, job: SaveJob) {
        {
            let (lock, _) = &*self.in_flight;
            let mut n = lock.lock().expect("save worker lock");
            *n += 1;
        }
        if self.tx.send(job).is_err() {
            let (lock, cvar) = &*self.in_flight;
            let mut n = lock.lock().expect("save worker lock");
            *n = n.saturating_sub(1);
            cvar.notify_all();
        }
    }

    fn wait_idle(&self) {
        let (lock, cvar) = &*self.in_flight;
        let mut n = lock.lock().expect("save worker lock");
        while *n > 0 {
            n = cvar.wait(n).expect("save worker condvar");
        }
    }
}

impl Doc {
    /// Changes whenever the case changes (every change writes an audit entry).
    pub fn sig(&self) -> usize {
        self.case.audit.len()
    }
    pub fn encrypted(&self) -> bool {
        matches!(self.protection, Protection::Key(_))
    }

    /// Whether another program has changed the file since this window read or
    /// wrote it.
    fn changed_on_disk(&self) -> bool {
        self.external_conflict || (!self.saving && matches!((self.disk_stamp, casefile::disk_stamp(&self.path)), (Some(ours), Some(now)) if ours != now))
    }

    /// How long until the next autosave, if there is something to save: shortly
    /// after a change, and after a save that failed not before a while.
    pub fn autosave_in(&self) -> Option<Duration> {
        if !self.dirty || self.saving || self.is_sample || self.external_conflict {
            return None;
        }
        Some(match &self.save_failed {
            Some((at, _)) => Duration::from_secs(10).saturating_sub(at.elapsed()),
            None => Duration::from_millis(800).saturating_sub(self.changed_at.elapsed()),
        })
    }
}

#[derive(Clone, Debug)]
pub enum Action {
    NewCase,
    OpenCase,
    OpenPath(PathBuf),
    ForceOpenPath(PathBuf),
    OpenSample(&'static str),
    Save,
    SaveCopy,
    RevealCase,
    CloseCase,
    Quit,
    RenameCase(String),
    Protect,
    ChangeMasterPassphrase,
    ReloadCaseFromDisk,
    OverwriteCaseOnDisk,
    CheckUpdates { manual: bool },
    QuickStart,
    ReportIssue,
    CopySystemInfo,
    OpenUrl(String),
    OpenAssistantWithPrompt(String),
    PasteText,
    PasteAndExtract { title: String, text: String },
    Capture,
    AddEntity,
    Export,
    Settings,
    Plugins,
    Shortcuts,
    ToggleQuiet,
    ToggleTheme,
    ShowPalette,
    SetView(View),
    FitBoard,
    ZoomToSelection,
    Find,
    CaseSearch,
    Select(ItemRef, bool),
    SelectOnly(Vec<ItemRef>),
    SelectGroup(Option<Id>),
    SelectTool(SelectTool),
    ClearSelection,
    ToggleSidebar,
    ToggleInspector,
    /// Open the bottom panel on this tab, or close it if that tab is showing.
    BottomPanel(BottomTab),
    /// Next (+1) or previous (-1) Find match.
    FindStep(i32),
    /// Multiply the canvas zoom; 0 resets it to 100%.
    CanvasZoom(f32),
    /// Change the interface text size by this much; 0 resets it.
    TextSize(f32),
    About,
    ToggleMinimap,
    /// Open the Table's Relationships tab filtered to one item's label.
    ShowLinksInTable(String),
    RunLookup(String, Vec<ItemRef>),
    RunAll(Vec<ItemRef>),
    Decide(Id, Id, Decision),
    /// Accept a proposed entity as the same as an existing one (run, result, entity).
    AcceptAsMatch(Id, Id, Id),
    DecideRun(Id, Decision),
    DecideAll(Decision),
    DismissRun(Id),
    Review(Vec<ItemRef>, ReviewStatus),
    SecondReview(ItemRef, String),
    Grade(ItemRef, Grading),
    AcceptSuggestedGrade(ItemRef),
    Extract(Id),
    NewQuestion,
    NewHypothesis(Id),
    NewClaim(Vec<ItemRef>),
    NewClaimForHypothesis(Id),
    CiteInClaim(Id, Vec<Id>),
    CiteEvidenceInClaim(Id, Id),
    UnlinkEntityFromClaim(Id, Id),
    SetClaimConfidence(Id, Confidence),
    SaveClaimPos(Id, CanvasPos),
    OpenAddSourceForClaim(Id),
    Copy(String),
    SaveEvidenceCopy(Id),
    SaveC2paSignedCopy(Id),
    TimestampEvidence(Id),
    InspectC2pa(Id),
    Toast(String, Tone),
    // Canvas
    AddItems(Vec<NewItem>, Option<String>),
    AddPasted { text: String, items: Vec<NewItem>, at: (f32, f32) },
    PasteClip(String, (f32, f32)),
    ChangeKind(Id, EntityKind),
    SetLabel(Id, String),
    AddLink(Id, Id, String, (f32, f32)),
    SetLinkLabel(Id, String),
    ReverseRelationship(Id),
    Bookmark(Vec<Id>, bool),
    Pin(Vec<Id>, bool),
    Weight(Id, Option<f64>),
    Remove(Vec<ItemRef>),
    CopyItems(Vec<Id>),
    SavePositions(Vec<(Id, CanvasPos)>, bool),
    GroupOpen(Id, bool),
    Ungroup(Id),
    GroupItems(Vec<Id>),
    OpenMerge(Vec<Id>),
    MergeEntities(Id, Vec<Id>),
    Layout(LayoutKind, bool),
    SpreadLayout(f32, bool),
    SetLayoutSpacing(graph::LayoutSpacing),
    Undo,
    Redo,
    SetResultsMode(ResultsMode),
    SetResultsLimit(u32),
    // Imports & Exports
    ImportToolOutput,
    ImportCsv,
    ImportList,
    ImportWatchlist,
    MergeCase,
    ExportAuditLog,
    ExportStix,
    ExportCsv,
    ExportGraphMl,
    ExportObsidian,
    ExportSvg,
    // AI Assistant (Milestone 3B & 4)
    AiEnable,
    EnableLocalModelsOnly,
    // The assistant reads a long text in parts, each from the byte `from` on.
    AiExtract { evidence_id: Id, from: usize },
    AiSuggestConnections { evidence_ids: Vec<Id>, entity_ids: Vec<Id> },
    AiDraftClaims { evidence_ids: Vec<Id>, from: usize, entity_ids: Vec<Id>, hypothesis_id: Option<Id> },
    AiProposePlan {
        entity_ids: Vec<Id>,
        evidence_id: Option<Id>,
    },
    AiTranslate { evidence_id: Id, from: usize, target_language: String },
    AiStressTestClaim(Id),
    AiAppendStressTestToNotes,
    AiChatSend(String),
    AiRunSearch { user_message: String, queries: Vec<bananalyst_core::websearch::SearchQuery> },
    AiQueueChatEntities(usize),
    AiCancel,
    AiQueueExtraction,
    AiQueueConnections,
    AiAddClaim(usize),
    AiSaveTranslation,
}

pub enum Bg {
    Opened(Box<Result<(Case, Protection, PathBuf), String>>),
    ForCase { opening: u64, work: CaseWork },
    AiProgress { seq: u64, progress: bananalyst_core::ai::AiProgress },
    AiFinished { seq: u64, result: Result<bananalyst_core::ai::AiOutcome, String> },
    MasterUnlocked(Result<MasterKey, String>, Option<PathBuf>),
    Saved { opening: u64, epoch: u64, audit_len: usize, chain: Result<(), String>, result: Result<(), String> },
    /// The background check of installed tools has finished.
    ToolsChecked,
    /// The analyst's own tools that had never been inspected, with what
    /// their help says they accept.
    ToolsInspected(Vec<(String, bananalyst_core::inspect::Profile)>),
    /// GitHub Releases version check finished.
    UpdateChecked { manual: bool, result: Result<bananalyst_core::update::UpdateInfo, String> },
    /// Master passphrase re-wrap finished in the background.
    MasterPassphraseChanged(Result<(MasterKey, bool), String>),
}

/// Command-line options for demos and documentation screenshots:
/// `--demo sample|large`, `--dark`, `--light`, `--view canvas|table|timeline|money|report`,
/// `--select <label>`, `--palette`, `--screenshot <file.png>`.
#[derive(Default, Clone)]
pub struct DemoOpts {
    pub demo: Option<String>,
    pub dark: Option<bool>,
    pub view: Option<View>,
    pub select: Option<String>,
    pub palette: bool,
    pub quiet: bool,
    pub screenshot: Option<PathBuf>,
    /// Apply this layout once the case is open (screenshots).
    pub layout: Option<LayoutKind>,
    /// Show the overview map even when everything fits (screenshots).
    pub minimap: bool,
    /// Open the Settings dialog (screenshots).
    pub settings: bool,
    /// Open the Assistant tab in the Inspector (screenshots).
    pub assistant: bool,
    /// Open the bottom panel on the Review Queue (screenshots).
    pub queue: bool,
    /// Optional `.bcase` file passed as a positional argument on launch.
    pub open_file: Option<PathBuf>,
}

impl DemoOpts {
    pub fn from_args() -> DemoOpts {
        let mut o = DemoOpts::default();
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut i = 0;
        while i < args.len() {
            let next = args.get(i + 1).cloned();
            match args[i].as_str() {
                "--demo" => {
                    o.demo = next;
                    i += 1;
                }
                "--dark" => o.dark = Some(true),
                "--light" => o.dark = Some(false),
                "--quiet" => o.quiet = true,
                "--palette" => o.palette = true,
                "--view" => {
                    o.view = next.map(|v| match v.as_str() {
                        "table" => View::Table,
                        "timeline" => View::Timeline,
                        "money" => View::MoneyFlow,
                        "report" => View::Report,
                        _ => View::Canvas,
                    });
                    i += 1;
                }
                "--select" => {
                    o.select = next;
                    i += 1;
                }
                "--screenshot" => {
                    o.screenshot = next.map(PathBuf::from);
                    i += 1;
                }
                "--assistant" => o.assistant = true,
                other if !other.starts_with('-') && o.open_file.is_none() => {
                    let p = PathBuf::from(other);
                    if p.extension().map(|e| e.eq_ignore_ascii_case("bcase")).unwrap_or(false) || p.is_file() {
                        o.open_file = Some(p);
                    }
                }
                _ => {}
            }
            i += 1;
        }
        o
    }
}

pub type ImagePreviewEntry = (String, Result<(egui::TextureHandle, [usize; 2]), String>);

pub struct App {
    pub ctx: egui::Context,
    pub demo: DemoOpts,
    pub frames: u64,
    pub prefs: Prefs,
    pub pal: Palette,
    pub registry: Registry,
    pub engine: Engine,
    pub tools: plugins::ToolSet,
    pub doc: Option<Doc>,
    /// The number of the latest opening of a case.
    pub openings: u64,
    /// Cases closed since the app started, by opening.
    pub closed: HashMap<u64, ClosedCase>,
    /// Results for cases that are closed at the moment. They are added when
    /// the case is opened again, never to another one.
    pub late_work: Vec<(u64, CaseWork)>,
    pub late_runs: Vec<JobEvent>,
    pub view: View,
    pub selection: Vec<ItemRef>,
    pub inspector_tab: InspectorTab,
    pub assistant: assistant::AssistantState,
    pub canvas: canvas::CanvasState,
    pub table: table::TableState,
    pub queue: queue::QueueState,
    pub views: views::ViewsState,
    pub dialog: Option<Dialog>,
    pub palette: Option<palette::PaletteState>,
    pub toasts: Vec<(String, Instant, Tone)>,
    pub actions: Vec<Action>,
    pub bg_tx: Sender<Bg>,
    pub bg_rx: Receiver<Bg>,
    pub saver: SaveWorker,
    pub busy: Option<String>,
    /// What the analyst is typing in the Inspector.
    pub typing: HashMap<TextBox, Typed>,
    pub plugin_messages: Vec<String>,
    pub watch: HashMap<(EntityKind, String), String>,
    /// The master key for protected cases, once unlocked this session.
    pub master: Option<MasterKey>,
    pub types_filter: String,
    pub renaming: Option<String>,
    /// The window title last sent, so it is only sent when it changes.
    pub last_title: String,
    pub bottom_tab: BottomTab,
    /// Reports and interoperability exports show payment cards as
    /// 411111XXXXXX1111 (on by default; the investigation keeps full numbers).
    pub mask_cards: bool,
    pub watch_sig: usize,
    pub styled_dark: Option<bool>,
    /// Cached GPU texture for the currently inspected image evidence item, keyed by SHA-256.
    pub image_preview: Mutex<Option<ImagePreviewEntry>>,
    /// In-memory session cache of secrets loaded lazily from the OS Keychain
    /// (populated only when the analyst runs a keyed lookup/tool or saves a key).
    pub loaded_keys: HashMap<String, String>,
    /// Secret key names declared by custom external plugins (lookup id -> secret names).
    pub plugin_secrets: HashMap<String, Vec<String>>,
    /// Cached latest release check result (if a check ran this session).
    pub latest_update: Option<bananalyst_core::update::UpdateInfo>,
    /// True while a GitHub Releases update check is in flight.
    pub update_checking: bool,
    /// Deferred opt-in startup update check (runs once after launch if Quiet mode is off).
    pub pending_startup_update_check: bool,
    /// Last persisted window geometry to avoid redundant writes.
    pub last_window_saved: Option<prefs::WindowBounds>,
    /// Last time window bounds were polled.
    pub window_checked_at: Instant,
    /// Whether the analyst dismissed the case-start cloud AI exfiltration warning banner for this case opening.
    pub cloud_exfil_banner_dismissed: bool,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, demo: DemoOpts) -> App {
        style::install_fonts(&cc.egui_ctx);
        crate::open_file::set_context(cc.egui_ctx.clone());
        let mut prefs = Prefs::load();
        if let Some(d) = demo.dark {
            prefs.set_appearance(if d { prefs::Appearance::Dark } else { prefs::Appearance::Light });
        }
        let pending_startup_update_check = prefs.check_updates_on_startup && demo.demo.is_none() && demo.screenshot.is_none();
        let last_window_saved = prefs.window;
        let registry = Registry::builtin();
        let mut engine = Engine::new(Net::new());
        let ctx = cc.egui_ctx.clone();
        engine.set_notifier(Arc::new(move || ctx.request_repaint()));
        let (bg_tx, bg_rx) = channel();
        let saver = SaveWorker::new(bg_tx.clone(), cc.egui_ctx.clone());
        let pal = Palette::get(prefs.dark);
        let mut app = App {
            ctx: cc.egui_ctx.clone(),
            demo: demo.clone(),
            frames: 0,
            prefs,
            pal,
            registry,
            engine,
            tools: plugins::ToolSet::default(),
            doc: None,
            openings: 0,
            closed: HashMap::new(),
            late_work: Vec::new(),
            late_runs: Vec::new(),
            view: View::Canvas,
            selection: Vec::new(),
            inspector_tab: InspectorTab::Inspector,
            assistant: assistant::AssistantState::default(),
            canvas: canvas::CanvasState::default(),
            table: table::TableState::default(),
            queue: queue::QueueState::default(),
            views: views::ViewsState::default(),
            dialog: None,
            palette: None,
            toasts: Vec::new(),
            actions: Vec::new(),
            bg_tx,
            bg_rx,
            saver,
            busy: None,
            typing: HashMap::new(),
            plugin_messages: Vec::new(),
            watch: HashMap::new(),
            master: None,
            types_filter: String::new(),
            renaming: None,
            last_title: String::new(),
            bottom_tab: BottomTab::Queue,
            mask_cards: true,
            watch_sig: usize::MAX,
            styled_dark: None,
            image_preview: Mutex::new(None),
            loaded_keys: HashMap::new(),
            plugin_secrets: HashMap::new(),
            latest_update: None,
            update_checking: false,
            pending_startup_update_check,
            last_window_saved,
            window_checked_at: Instant::now(),
            cloud_exfil_banner_dismissed: false,
        };
        app.reload_tools();
        // Check in the background that the tools found really start (a
        // broken Python install shows as broken, with an Install button).
        if demo.demo.is_none() {
            let (prefs, tx) = (app.prefs.clone(), app.bg_tx.clone());
            std::thread::spawn(move || {
                let set = plugins::ToolSet::load(&prefs, true);
                let _ = tx.send(Bg::ToolsChecked);
                // Tools added before Bananalyst read their help: read it now, once.
                let todo = plugins::needing_inspection(&set, &prefs);
                if !todo.is_empty() {
                    let found = todo
                        .into_iter()
                        .map(|(id, program, binary, src)| {
                            let (profile, _) = bananalyst_core::inspect::inspect_program(&program, &binary, src.as_deref());
                            let kinds: Vec<&str> = profile.kinds.iter().map(|k| k.0.label()).collect();
                            plugins::run_log().push(format!("[inspect] {binary} accepts: {}", if kinds.is_empty() { "nothing recognised".to_string() } else { kinds.join(", ") }));
                            (id, profile)
                        })
                        .collect();
                    let _ = tx.send(Bg::ToolsInspected(found));
                }
            });
        }
        if let Some(kind) = &demo.demo {
            let analyst = if app.prefs.analyst.is_empty() { "S.A.".to_string() } else { app.prefs.analyst.clone() };
            let mut case = match kind.as_str() {
                "large" => bananalyst_core::sample::large(&analyst, 600),
                "infra" => bananalyst_core::sample::infrastructure(&analyst),
                "finance" => bananalyst_core::sample::finance(&analyst),
                _ => bananalyst_core::sample::harbor_lane(&analyst),
            };
            if demo.quiet {
                case.set_quiet_mode(true);
                let dns = app.registry.get("dns").expect("dns");
                let inputs: Vec<RunInput> = case
                    .entities
                    .iter()
                    .filter(|e| e.kind == EntityKind::Domain)
                    .take(3)
                    .map(|e| RunInput::new(Some(e.id), e.kind, e.value.clone()))
                    .collect();
                for i in inputs {
                    let _ = case.begin_run(dns.spec(), vec![i]);
                }
            }
            let path = std::env::temp_dir().join("bananalyst-demo.bcase");
            app.install_doc(case, Protection::None, path, true);
            if let Some(v) = demo.view {
                app.view = v;
            }
            if let Some(label) = &demo.select {
                let found = app.case().and_then(|c| c.entities.iter().find(|e| e.label.contains(label.as_str())).map(|e| e.id));
                if let Some(id) = found {
                    app.selection = vec![ItemRef::Entity(id)];
                }
            }
            if demo.palette {
                app.palette = Some(palette::PaletteState::default());
            }
            if let Some(k) = demo.layout {
                app.canvas.pending_layout = Some(k);
            }
            if demo.minimap {
                app.canvas.minimap = Some(true);
            }
            if demo.queue {
                app.prefs.show_queue = true;
                app.bottom_tab = BottomTab::Queue;
            }
            if demo.settings {
                app.dialog = Some(crate::dialogs::Dialog::settings(&app));
            }
            if demo.assistant {
                app.inspector_tab = InspectorTab::Assistant;
            }
        } else if let Some(path) = demo
            .open_file
            .clone()
            .or_else(|| crate::open_file::take_pending().into_iter().next())
        {
            app.actions.push(Action::OpenPath(path));
        } else if let Some(last) = app.prefs.last_case.clone().filter(|p| p.exists()) {
            // Never read macOS Keychain / credential store at startup: master
            // passphrases and API keys are only requested lazily when an
            // encrypted case is opened or a keyed lookup/tool is actually run.
            app.actions.push(Action::OpenPath(last));
        }
        app
    }

    /// Load (again) the plugins and command-line tools, and register the
    /// enabled ones as lookups using ONLY already-loaded in-memory session
    /// keys (never prompting the OS Keychain on startup).
    pub fn reload_tools(&mut self) {
        let mut registry = Registry::builtin();
        self.plugin_messages.clear();
        self.plugin_secrets.clear();
        if let Some(dir) = prefs::plugins_dir() {
            let (loaded, errors) = plugin::load_all(&dir);
            for p in loaded {
                let secrets: HashMap<String, String> = p
                    .manifest
                    .secrets
                    .iter()
                    .filter_map(|s| self.loaded_keys.get(s).map(|v| (s.clone(), v.clone())))
                    .collect();
                if let Ok(pl) = plugin::PluginLookup::load(&p.dir).map(|pl| pl.with_secrets(secrets)) {
                    if !pl.manifest.secrets.is_empty() {
                        self.plugin_secrets.insert(pl.spec().id.clone(), pl.manifest.secrets.clone());
                    }
                    self.plugin_messages.push(format!("Loaded plugin {} {}", pl.manifest.name, pl.manifest.version));
                    registry.add(Arc::new(pl));
                }
            }
            self.plugin_messages.extend(errors);
        }
        registry.set_api_keys(&self.loaded_keys);
        self.tools = plugins::ToolSet::load(&self.prefs, false);
        for t in self.tools.enabled_lookups(&self.loaded_keys) {
            registry.add(t);
        }
        self.registry = registry;
    }

    /// True when a lookup still requires an API key that is neither loaded in
    /// memory nor recorded in `prefs.saved_keys`.
    pub fn lookup_needs_key(&self, l: &dyn Lookup) -> bool {
        if !l.needs_api_key() {
            return false;
        }
        match prefs::lookup_key_name(&l.spec().id) {
            Some(k) => !self.prefs.saved_keys.contains(&k),
            None => true,
        }
    }

    /// Lazily fetch the OS Keychain secret(s) needed by `id` right before
    /// running that lookup or testing its connection. Never touches Keychain
    /// for zero-key lookups or unconfigured optional keys.
    pub fn ensure_key_for_lookup(&mut self, id: &str) {
        let mut names: Vec<String> = Vec::new();
        if let Some(k) = prefs::lookup_key_name(id) {
            names.push(k);
        }
        if let Some(ps) = self.plugin_secrets.get(id) {
            names.extend(ps.iter().cloned());
        }
        if names.is_empty() {
            return;
        }
        let requires_key_now = self.registry.get(id).map(|l| l.needs_api_key()).unwrap_or(false);
        let mut changed = false;
        let mut prefs_dirty = false;
        for name in names {
            if self.loaded_keys.contains_key(&name) {
                continue;
            }
            if !self.prefs.saved_keys.contains(&name) && !requires_key_now {
                continue;
            }
            if let Some(val) = prefs::get_secret(&name) {
                let clean = val.trim().to_string();
                if !clean.is_empty() {
                    self.loaded_keys.insert(name.clone(), clean);
                    if self.prefs.saved_keys.insert(name) {
                        prefs_dirty = true;
                    }
                    changed = true;
                }
            } else if self.prefs.saved_keys.remove(&name) {
                prefs_dirty = true;
            }
        }
        if prefs_dirty {
            self.prefs.save();
        }
        if changed {
            if id.starts_with("tool:") || self.plugin_secrets.contains_key(id) {
                self.reload_tools();
            } else {
                self.registry.set_api_keys(&self.loaded_keys);
            }
        }
    }

    /// Do work in the background. Its result comes back through
    /// [`App::poll_background`] in any case, also after a fault in the work, so
    /// that nothing in the window waits for ever.
    pub fn in_background<T: 'static>(&self, what: &'static str, work: impl FnOnce() -> Result<T, String> + Send + 'static, arrived: impl FnOnce(Result<T, String>) -> Bg + Send + 'static) {
        let (tx, ctx) = (self.bg_tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(arrived(guarded(what, work)));
            ctx.request_repaint();
        });
    }

    pub fn toast(&mut self, msg: impl Into<String>, tone: Tone) {
        self.toasts.push((msg.into(), Instant::now(), tone));
    }

    pub fn case(&self) -> Option<&Case> {
        self.doc.as_ref().map(|d| &d.case)
    }

    pub fn mark_dirty(&mut self) {
        if let Some(d) = &mut self.doc {
            d.dirty = true;
            d.dirty_epoch = d.dirty_epoch.wrapping_add(1);
            d.changed_at = Instant::now();
        }
    }

    pub fn quiet(&self) -> bool {
        self.case().map(|c| c.settings.quiet_mode).unwrap_or(false)
    }

    /// Why this lookup cannot run in the open case because of its proxy.
    pub fn proxy_refusal(&self, l: &dyn Lookup) -> Option<String> {
        self.case().and_then(|c| c.settings.proxy_url.as_deref()).and_then(|p| l.refuses_proxy(p))
    }

    /// Entities among the current selection.
    pub fn selected_entities(&self) -> Vec<&Entity> {
        let Some(case) = self.case() else { return Vec::new() };
        self.selection
            .iter()
            .filter_map(|s| match s {
                ItemRef::Entity(id) => case.entity(*id),
                _ => None,
            })
            .collect()
    }

    pub fn selected_ids(&self) -> Vec<Id> {
        self.selection.iter().filter_map(|s| if let ItemRef::Entity(id) = s { Some(*id) } else { None }).collect()
    }

    /// Whether a lookup is offered for this case (DNS-over-HTTPS when opted in,
    /// and combined vs. split email lookups per the case's OPSEC preference).
    pub fn lookup_offered(&self, spec: &bananalyst_core::lookup::LookupSpec) -> bool {
        let split_email = self.case().map(|c| c.settings.split_email_lookups).unwrap_or(false);
        match spec.id.as_str() {
            bananalyst_core::lookup::doh::ID => self.case().map(|c| c.settings.dns_over_https).unwrap_or(false),
            bananalyst_core::lookup::identity::EMAIL_COMBINED_ID => !split_email,
            bananalyst_core::lookup::identity::GRAVATAR_ID | bananalyst_core::lookup::identity::PGP_ID => split_email,
            _ => true,
        }
    }

    /// Whether "Run all suitable lookups" runs this lookup automatically.
    /// When split email lookups are on, plaintext-email lookups (`pgp-keyserver`
    /// and `xposedornot`) are skipped by batch Run-All so plaintext email
    /// addresses are only sent externally when clicked directly.
    pub fn lookup_auto_run(&self, spec: &bananalyst_core::lookup::LookupSpec) -> bool {
        let split_email = self.case().map(|c| c.settings.split_email_lookups).unwrap_or(false);
        spec.id != bananalyst_core::lookup::identity::PGP_ID && !(split_email && spec.id == "xposedornot")
    }

    /// Every lookup offered now, for the menus.
    pub fn lookup_infos(&self) -> Vec<LookupInfo> {
        let split_email = self.case().map(|c| c.settings.split_email_lookups).unwrap_or(false);
        self.registry
            .all()
            .iter()
            .filter(|l| self.lookup_offered(l.spec()))
            .map(|l| {
                let s = l.spec();
                let auto_run = self.lookup_auto_run(s);
                let skip_email_auto_run = split_email && s.id == "occrp-aleph";
                let needs_key = self.lookup_needs_key(l.as_ref());
                let mut tip = format!("{}\n{}", s.description, s.contact_note);
                if needs_key {
                    tip.push_str("\nNeeds an API key in Settings -> Sources (skipped by Run all suitable lookups until a key is saved).");
                } else if !auto_run {
                    tip.push_str("\nSkipped by Run all suitable lookups while split email lookups are on; click directly to run.");
                } else if skip_email_auto_run {
                    tip.push_str("\nEmail items are skipped by Run all suitable lookups while split email lookups are on; click directly to search an email.");
                }
                LookupInfo {
                    id: s.id.clone(),
                    name: s.name.clone(),
                    group: canvas::source_group(&s.source),
                    accepts: s.accepts.clone(),
                    contacts_target: s.contacts_target,
                    proxy_refusal: self.proxy_refusal(l.as_ref()),
                    auto_run,
                    skip_email_auto_run,
                    needs_key,
                    tip,
                }
            })
            .collect()
    }

    pub fn suitable_lookups(&self, ents: &[&Entity]) -> Vec<Arc<dyn Lookup>> {
        self.registry
            .all()
            .iter()
            .filter(|l| self.lookup_offered(l.spec()) && ents.iter().any(|e| bananalyst_core::model::accepts_item(&l.spec().accepts, e.kind, &e.value)))
            .cloned()
            .collect()
    }

    // ----- cases: create, open, save -----------------------------------------

    /// A new case in one click: unencrypted, auto-named, ready to paste into.
    pub fn new_case(&mut self) {
        if !self.ready_to_leave(Action::NewCase) {
            return;
        }
        self.release_current_lock();
        let analyst = if self.prefs.analyst.trim().is_empty() { prefs::default_analyst() } else { self.prefs.analyst.clone() };
        let name = format!("Untitled case {}", chrono::Local::now().format("%Y-%m-%d %H.%M"));
        let dir = prefs::cases_dir();
        let _ = std::fs::create_dir_all(&dir);
        let path = prefs::unique_path(&dir, &name);
        let case = Case::new(&name, &analyst);
        self.install_doc(case, Protection::None, path.clone(), false);
        self.save();
        self.prefs.last_case = Some(path);
        self.prefs.save();
        self.renaming = Some(name);
    }

    /// Open one of the built-in fictional sample cases in sandbox mode (does
    /// not touch Recent Cases or disk until the analyst chooses Save a Copy).
    pub fn open_sample(&mut self, kind: &'static str) {
        if !self.ready_to_leave(Action::OpenSample(kind)) {
            return;
        }
        self.release_current_lock();
        let analyst = if self.prefs.analyst.trim().is_empty() { "S.A.".to_string() } else { self.prefs.analyst.clone() };
        let case = match kind {
            "large" => bananalyst_core::sample::large(&analyst, 600),
            "infra" => bananalyst_core::sample::infrastructure(&analyst),
            "finance" => bananalyst_core::sample::finance(&analyst),
            _ => bananalyst_core::sample::harbor_lane(&analyst),
        };
        let name = case.name.clone();
        let path = std::env::temp_dir().join(format!("bananalyst-sample-{kind}.bcase"));
        self.install_doc(case, Protection::None, path, true);
        if kind == "infra" {
            self.canvas.pending_layout = Some(LayoutKind::Hierarchical);
        }
        self.toast(format!("Exploring sample case \u{201c}{name}\u{201d}. Use Case > Save a Copy\u{2026} to keep your edits."), Tone::Info);
    }

    /// Open a case file: checks for a concurrent-open lock from another
    /// Bananalyst window first unless `force` is true.
    pub fn open_path(&mut self, path: PathBuf) {
        if let Some(doc) = &mut self.doc {
            doc.reload = false;
        }
        self.open_path_inner(path, false);
    }

    pub fn open_path_inner(&mut self, path: PathBuf, force: bool) {
        if !force {
            let same_open = self.doc.as_ref().map(|d| !d.is_sample && d.path == path).unwrap_or(false);
            if !same_open {
                if let Some(lock) = casefile::check_lock(&path, std::process::id(), casefile::LOCK_STALE_SECS) {
                    self.dialog = Some(Dialog::CaseLocked { path, lock });
                    return;
                }
            }
        }
        // Before the file is read, because it may be the one that is open.
        if !self.may_open(&path) {
            return;
        }
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => return self.toast(format!("Could not open {}: {e}", path.display()), Tone::Problem),
        };
        if !casefile::is_encrypted(&bytes) {
            match casefile::open_plain(&bytes) {
                Ok(case) => self.opened(case, Protection::None, path),
                Err(e) => self.toast(format!("Could not open the case: {e}"), Tone::Problem),
            }
            return;
        }
        if casefile::uses_master_key(&bytes) {
            match &self.master {
                Some(mk) => match casefile::open_with_master(&bytes, mk) {
                    Ok((case, key)) => self.opened(case, Protection::Key(key), path),
                    Err(e) => self.toast(format!("Could not open the case: {e}"), Tone::Problem),
                },
                None => {
                    if !self.try_unlock_master_from_keychain(Some(path.clone())) {
                        self.dialog = Some(Dialog::master_unlock(Some(path)));
                    }
                }
            }
        } else {
            self.dialog = Some(Dialog::unlock(path));
        }
    }

    /// Whether the case in this file may take the place of the open one.
    fn may_open(&mut self, path: &Path) -> bool {
        self.doc.as_ref().is_some_and(|d| d.reload && d.path == path) || self.ready_to_leave(Action::OpenPath(path.to_path_buf()))
    }

    fn opened(&mut self, mut case: Case, protection: Protection, path: PathBuf) {
        if !self.may_open(&path) {
            return;
        }
        self.release_current_lock();
        case.log("case_opened", serde_json::json!({"file": path.file_name().map(|n| n.to_string_lossy().into_owned()), "encrypted": matches!(protection, Protection::Key(_))}));
        let name = case.name.clone();
        self.install_doc(case, protection, path.clone(), false);
        self.mark_dirty();
        self.prefs.last_case = Some(path);
        self.prefs.save();
        self.toast(format!("Opened \u{201c}{name}\u{201d}"), Tone::Info);
        self.take_late_results();
    }

    /// Whether work that was started in this opening of a case belongs to the
    /// case that is open now: the same opening, or the same file opened again.
    fn is_for_open_case(&self, opening: u64) -> bool {
        let Some(doc) = &self.doc else { return false };
        doc.opening == opening || self.closed.get(&opening).is_some_and(|c| c.id == doc.case.id && c.path == doc.path)
    }

    /// Add what has finished for this case since it was closed.
    fn take_late_results(&mut self) {
        let (mine, others): (Vec<_>, Vec<_>) = std::mem::take(&mut self.late_work).into_iter().partition(|(opening, _)| self.is_for_open_case(*opening));
        self.late_work = others;
        for (_, work) in mine {
            self.add_work(work);
        }
        // In this order, so that a lookup that finishes right now is seen.
        let going = self.engine.running_ids();
        self.take_lookup_results();
        if let Some(doc) = &mut self.doc {
            doc.case.end_lost_runs(&going);
        }
    }

    /// Work that was started for a case is done: add it to that case, or keep
    /// it until the case is opened again.
    fn finish_work(&mut self, opening: u64, work: CaseWork) {
        if self.is_for_open_case(opening) {
            return self.add_work(work);
        }
        let what = match &work {
            CaseWork::Captured(_) | CaseWork::RenderedCaptured(_) => "web capture",
            CaseWork::Timestamped { .. } => "time-stamp",
        };
        match self.closed.get(&opening) {
            Some(c) => {
                let text = format!("The {what} for \u{201c}{}\u{201d} has finished. It will be added when you open that case again.", c.name);
                self.late_work.push((opening, work));
                self.toast(text, Tone::Info);
            }
            None => self.toast(format!("The {what} was not kept, because it was for a sample case that is closed now."), Tone::Info),
        }
    }

    /// Release the sidecar lock file for the currently open case, if any.
    pub fn release_current_lock(&self) {
        if let Some(doc) = &self.doc {
            if !doc.is_sample {
                casefile::release_lock(&doc.path, std::process::id());
            }
        }
    }

    /// Save a copy of the currently open case to a new `.bcase` path.
    pub fn save_copy(&mut self) {
        let Some((default_dir, default_name)) = self.doc.as_ref().map(|d| {
            let dir = if d.is_sample {
                prefs::cases_dir()
            } else {
                d.path.parent().map(PathBuf::from).unwrap_or_else(prefs::cases_dir)
            };
            let base = bananalyst_core::util::safe_file_name(&d.case.name);
            let name = if d.is_sample {
                format!("{base}.bcase")
            } else {
                format!("{base} (copy).bcase")
            };
            (dir, name)
        }) else {
            return;
        };
        let _ = std::fs::create_dir_all(&default_dir);
        let dest = rfd::FileDialog::new()
            .set_directory(&default_dir)
            .set_file_name(&default_name)
            .add_filter("Bananalyst case", &["bcase"])
            .save_file();
        if let Some(dest) = dest {
            self.save_copy_to(dest);
        }
    }

    /// Save a copy to this file. If the open case has no file of its own that
    /// it can be saved to (a sample case, a file that another program changed,
    /// a folder that is gone), the copy becomes the open case, so that autosave
    /// resumes cleanly.
    pub fn save_copy_to(&mut self, dest: PathBuf) {
        self.store_typing(true);
        self.saver.wait_idle();
        let Some(doc) = &self.doc else { return };
        if let Err(e) = write_to(&doc.case, &doc.protection, &dest) {
            return self.toast(format!("Could not save copy: {e}"), Tone::Problem);
        }
        if doc.is_sample || doc.external_conflict || doc.save_failed.is_some() {
            self.release_current_lock();
            if let Some(doc) = &mut self.doc {
                doc.path = dest.clone();
                doc.is_sample = false;
                doc.dirty = false;
                doc.saving = false;
                doc.external_conflict = false;
                doc.save_failed = None;
                doc.disk_stamp = casefile::disk_stamp(&dest);
                doc.lock_refreshed_at = Instant::now();
                doc.external_checked_at = Instant::now();
                let _ = casefile::acquire_lock(&dest, std::process::id());
            }
            self.prefs.note_opened(&dest);
            self.prefs.last_case = Some(dest.clone());
            self.prefs.save();
        }
        self.toast(format!("Saved copy to {}", dest.display()), Tone::Info);
    }

    pub fn reveal_case(&mut self) {
        let Some(doc) = &self.doc else { return };
        if doc.is_sample {
            self.toast("Sample cases are not saved on disk yet. Use Case > Save a Copy\u{2026} to save one.", Tone::Info);
            return;
        }
        if let Err(e) = prefs::reveal_in_file_manager(&doc.path) {
            self.toast(e, Tone::Problem);
        }
    }

    /// Rotate the master passphrase in the background so Argon2id never freezes
    /// the UI thread.
    pub fn start_change_master_passphrase(&mut self, current: String, new_pass: String, update_keychain: bool) {
        let Some(block) = prefs::load_master_block() else {
            if let Some(d) = &mut self.dialog {
                d.set_error("No master passphrase is configured yet.".into());
            }
            return;
        };
        self.busy = Some("Updating master passphrase\u{2026}".into());
        let work = move || {
            let mk = MasterKey::unlock(&block, &current).map_err(|_| "Current passphrase or recovery key is incorrect.".to_string())?;
            let new_mk = mk.change_passphrase(&new_pass).map_err(|e| e.to_string())?;
            prefs::save_master_block(&new_mk.block()).map_err(|e| format!("Could not save updated master key file: {e}"))?;
            let kc_ok = !update_keychain || prefs::set_master_passphrase(&new_pass).is_ok();
            Ok((new_mk, kc_ok))
        };
        self.in_background("Changing the passphrase", work, Bg::MasterPassphraseChanged);
    }

    /// Query GitHub Releases for a newer Bananalyst version in the background.
    pub fn start_update_check(&mut self, manual: bool) {
        if manual {
            self.dialog = Some(Dialog::UpdateCheck { state: crate::dialogs::UpdateCheckState::Checking });
        }
        if self.update_checking {
            return;
        }
        self.update_checking = true;
        let net = self.engine.net.clone();
        self.in_background(
            "The update check",
            move || bananalyst_core::update::check_latest_release(&net, env!("CARGO_PKG_VERSION")),
            move |result| Bg::UpdateChecked { manual, result },
        );
    }

    /// Refresh the sidecar lock heartbeat and watch for unexpected external
    /// edits on disk so autosave never silently overwrites another copy.
    pub fn maintain_doc_safeguards(&mut self) {
        let Some(doc) = &mut self.doc else { return };
        if doc.is_sample {
            return;
        }
        if doc.lock_refreshed_at.elapsed() >= Duration::from_secs(15) {
            let _ = casefile::acquire_lock(&doc.path, std::process::id());
            doc.lock_refreshed_at = Instant::now();
        }
        if !doc.saving && !doc.external_conflict && doc.external_checked_at.elapsed() >= Duration::from_secs(3) {
            doc.external_checked_at = Instant::now();
            if let (Some(expected), Some(actual)) = (doc.disk_stamp, casefile::disk_stamp(&doc.path)) {
                if actual != expected {
                    doc.external_conflict = true;
                    let path = doc.path.clone();
                    if self.dialog.is_none() {
                        self.dialog = Some(Dialog::ExternalChange { path });
                    }
                }
            }
        }
    }

    /// Save remembered window size, position, and maximized state across launches.
    pub fn record_window_bounds(&mut self, ctx: &egui::Context, force: bool) {
        if self.demo.screenshot.is_some() {
            return;
        }
        if !force && self.window_checked_at.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.window_checked_at = Instant::now();
        let bounds = ctx.input(|i| {
            let vp = i.viewport();
            let inner = vp.inner_rect?;
            let outer = vp.outer_rect;
            let maximized = vp.maximized.unwrap_or(false);
            prefs::WindowBounds {
                width: inner.width().round(),
                height: inner.height().round(),
                x: outer.map(|r| r.left().round()),
                y: outer.map(|r| r.top().round()),
                maximized,
            }
            .validated()
        });
        if let Some(b) = bounds {
            if self.last_window_saved != Some(b) {
                self.prefs.window = Some(b);
                self.prefs.save();
                self.last_window_saved = Some(b);
            }
        }
    }

    /// Open a case protected by its own passphrase (cases from Phase 1).
    pub fn start_open(&mut self, path: PathBuf, passphrase: String, remember: bool) {
        self.busy = Some("Unlocking the case\u{2026}".into());
        let work = move || {
            let (case, key) = casefile::open_path(&path, &passphrase).map_err(|e| e.to_string())?;
            if casefile::normalise_recovery_key(&passphrase).is_none() {
                let _ = if remember { prefs::set_case_passphrase(&path, &passphrase) } else { prefs::forget_case_passphrase(&path) };
            }
            Ok((case, Protection::Key(key), path))
        };
        self.in_background("Opening the case", work, |r| Bg::Opened(Box::new(r)));
    }

    /// Try unlocking the master key lazily from the OS Keychain when the
    /// analyst opens a protected case or invokes Case > Protect. Returns true
    /// if a saved passphrase was found and unlocking started in the background.
    pub fn try_unlock_master_from_keychain(&mut self, then_open: Option<PathBuf>) -> bool {
        let Some(block) = prefs::load_master_block() else { return false };
        let Some(secret) = prefs::get_master_passphrase() else { return false };
        if then_open.is_some() {
            self.busy = Some("Unlocking\u{2026}".into());
        }
        self.in_background("Unlocking", move || MasterKey::unlock(&block, &secret).map_err(|e| e.to_string()), move |r| Bg::MasterUnlocked(r, then_open));
        true
    }

    /// Unlock the master key with a passphrase the analyst typed.
    pub fn unlock_master_in_background(&mut self, typed: Option<(String, Option<PathBuf>)>) {
        let Some(block) = prefs::load_master_block() else { return };
        let (secret, then_open) = match typed {
            Some((s, p)) => (Some(s), p),
            None => (prefs::get_master_passphrase(), None),
        };
        let Some(secret) = secret else { return };
        if then_open.is_some() {
            self.busy = Some("Unlocking\u{2026}".into());
        }
        self.in_background("Unlocking", move || MasterKey::unlock(&block, &secret).map_err(|e| e.to_string()), move |r| Bg::MasterUnlocked(r, then_open));
    }

    /// Protect the open case with the master passphrase (set it up first if
    /// this is the first protected case).
    pub fn protect(&mut self) {
        let Some(mk) = self.master.clone() else {
            self.dialog = Some(if prefs::load_master_block().is_some() { Dialog::master_unlock(None) } else { Dialog::master_setup() });
            return;
        };
        let Some(doc) = &mut self.doc else { return };
        if doc.encrypted() {
            return self.toast("This case is already protected.", Tone::Info);
        }
        if doc.external_conflict {
            self.dialog = Some(Dialog::ExternalChange { path: doc.path.clone() });
            return;
        }
        let key = CaseKey::for_master(&mk);
        doc.protection = Protection::Key(key.clone());
        doc.case.log("case_protected", serde_json::json!({"cipher": "XChaCha20-Poly1305", "key": "master passphrase"}));
        if doc.is_sample {
            return self.toast("The copy you save of this sample case will be encrypted with your master passphrase.", Tone::Info);
        }
        self.mark_dirty();
        let written = self.write_case();
        let Some(doc) = &mut self.doc else { return };
        if let Err(e) = written {
            // The file is still the readable one, so the case must not look protected.
            doc.protection = Protection::None;
            doc.case.log("case_protection_failed", serde_json::json!({"error": e}));
            self.mark_dirty();
            return self.toast(format!("Not protected: the case could not be saved ({e}). Its file can still be read without a passphrase."), Tone::Problem);
        }
        let (mut done, mut readable) = (Vec::new(), Vec::new());
        for (bak, result) in casefile::protect_backups(&doc.path, doc.case.id, &key) {
            let name = bak.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            match result {
                Ok(()) => done.push(name),
                Err(e) => readable.push(format!("\u{201c}{name}\u{201d} ({e})")),
            }
        }
        if !done.is_empty() {
            doc.case.log("backups_protected", serde_json::json!({"files": done}));
            self.mark_dirty();
        }
        if !readable.is_empty() {
            return self.toast(
                format!("This case is now encrypted, but an older backup next to it can still be read without a passphrase: {}. Delete it if you do not need it.", readable.join(", ")),
                Tone::Problem,
            );
        }
        let what = match done.len() {
            0 => "this case is".to_string(),
            1 => "this case and its backup are".to_string(),
            n => format!("this case and its {n} backups are"),
        };
        self.toast(format!("Protected: {what} now encrypted with your master passphrase."), Tone::Info);
    }

    /// Set up the master passphrase for the first time. Returns the recovery key.
    pub fn setup_master(&mut self, passphrase: &str, keep_in_keychain: bool) -> Result<String, String> {
        let (mk, recovery) = MasterKey::create(passphrase, KdfParams::RECOMMENDED).map_err(|e| e.to_string())?;
        prefs::save_master_block(&mk.block()).map_err(|e| format!("could not save the master key file: {e}"))?;
        if keep_in_keychain {
            prefs::set_master_passphrase(passphrase).map_err(|e| format!("Keychain: {e}"))?;
        }
        self.master = Some(mk);
        Ok(recovery)
    }

    pub fn apply_case_net(&mut self, settings: &CaseSettings) {
        self.engine.net.set_doh_url(&settings.doh_resolver);
        if let Err(e) = self.engine.net.configure(settings.proxy_url.as_deref(), &settings.user_agent.header_value()) {
            self.toast(format!("Network configuration warning: {e}"), Tone::Problem);
        }
    }

    /// Nothing of the case that was open may show up in, or be sent with, the
    /// next one. Lookups and captures that are still running go on, with the
    /// proxy of their own case, and wait for it to be opened again.
    fn put_case_away(&mut self) {
        if let Some(doc) = self.doc.take().filter(|d| !d.is_sample) {
            let going = self.engine.running_ids();
            let runs: HashSet<Id> = doc.case.runs.iter().map(|r| r.id).filter(|id| going.contains(id)).collect();
            if !runs.is_empty() {
                let (lookups, its) = if runs.len() == 1 { ("1 lookup is".to_string(), "Its") } else { (format!("{} lookups are", runs.len()), "Their") };
                self.toast(format!("{lookups} still running for \u{201c}{}\u{201d}. {its} results will be added when you open that case again.", doc.case.name), Tone::Info);
            }
            self.closed.insert(doc.opening, ClosedCase { id: doc.case.id, path: doc.path, name: doc.case.name, runs });
        }
        self.engine.net = self.engine.net.for_next_case();
        self.selection.clear();
        self.typing.clear();
        self.renaming = None;
        // A dialog about this case would act on the next one.
        if !matches!(self.dialog, Some(Dialog::Plugins(_) | Dialog::Shortcuts | Dialog::QuickStart | Dialog::ReportIssue | Dialog::UpdateCheck { .. } | Dialog::About)) {
            self.dialog = None;
        }
        if self.assistant.leave_case() {
            self.toast("The assistant's answer was stopped because its case was closed.", Tone::Info);
        }
    }

    fn install_doc(&mut self, case: Case, protection: Protection, path: PathBuf, is_sample: bool) {
        self.put_case_away();
        let chain = case.audit.verify().map_err(|e| e.to_string());
        self.apply_case_net(&case.settings);
        self.engine.net.seed_cache(case.cache_snapshot());
        if !is_sample && self.demo.demo.is_none() {
            self.prefs.note_opened(&path);
            self.prefs.save();
        }
        self.canvas = canvas::CanvasState::default();
        self.canvas.last_layout = match self.prefs.hierarchy_cases.get(&path.to_string_lossy().to_string()).map(String::as_str) {
            Some("lr") => Some(LayoutKind::HierarchicalLR),
            Some(_) => Some(LayoutKind::Hierarchical),
            None => None,
        };
        self.table = table::TableState::default();
        self.queue = queue::QueueState::default();
        self.views = views::ViewsState::default();
        self.view = View::Canvas;
        self.cloud_exfil_banner_dismissed = false;
        if !is_sample && !case.analyst.is_empty() {
            self.prefs.analyst = case.analyst.clone();
            self.prefs.save();
        }
        let disk_stamp = if is_sample {
            None
        } else {
            let _ = casefile::acquire_lock(&path, std::process::id());
            casefile::disk_stamp(&path)
        };
        let verified_audit_len = if chain.is_ok() { case.audit.len() } else { 0 };
        let now = Instant::now();
        self.openings += 1;
        self.doc = Some(Doc {
            opening: self.openings,
            case,
            protection,
            path,
            is_sample,
            dirty: false,
            dirty_epoch: 0,
            saving: false,
            saved_at: Some(now),
            changed_at: now,
            chain,
            verified_audit_len,
            disk_stamp,
            external_conflict: false,
            reload: false,
            save_failed: None,
            lock_refreshed_at: now,
            external_checked_at: now,
        });
    }

    pub fn poll_background(&mut self) {
        for path in crate::open_file::take_pending() {
            if path.extension().map(|e| e.eq_ignore_ascii_case("bcase")).unwrap_or(false) {
                self.actions.push(Action::OpenPath(path));
            }
        }
        while let Ok(msg) = self.bg_rx.try_recv() {
            match msg {
                Bg::Opened(res) => match *res {
                    Ok((case, protection, path)) => {
                        self.busy = None;
                        self.dialog = None;
                        self.opened(case, protection, path);
                    }
                    Err(e) => {
                        self.busy = None;
                        if let Some(d) = &mut self.dialog {
                            d.set_error(e);
                        } else {
                            self.toast(e, Tone::Problem);
                        }
                    }
                },
                Bg::Saved { opening, epoch, audit_len, chain, result } => {
                    if let Some(doc) = &mut self.doc {
                        if doc.opening == opening {
                            doc.saving = false;
                            match result {
                                Ok(()) => {
                                    if doc.dirty_epoch == epoch {
                                        doc.dirty = false;
                                    }
                                    doc.save_failed = None;
                                    doc.saved_at = Some(Instant::now());
                                    doc.disk_stamp = casefile::disk_stamp(&doc.path);
                                    if chain.is_ok() {
                                        doc.verified_audit_len = audit_len;
                                    }
                                    doc.chain = chain;
                                }
                                Err(e) => {
                                    // Autosave tries again: say it once.
                                    let known = doc.save_failed.replace((Instant::now(), e.clone())).is_some_and(|(_, last)| last == e);
                                    if !known {
                                        self.toast(format!("Could not save: {e}"), Tone::Problem);
                                    }
                                }
                            }
                        }
                    }
                }
                Bg::MasterUnlocked(r, then_open) => {
                    self.busy = None;
                    match r {
                        Ok(mk) => {
                            self.master = Some(mk);
                            if matches!(self.dialog, Some(Dialog::MasterUnlock { .. })) {
                                self.dialog = None;
                            }
                            if let Some(p) = then_open {
                                self.open_path(p);
                            }
                        }
                        Err(e) => {
                            if let Some(d) = &mut self.dialog {
                                d.set_error(e);
                            }
                        }
                    }
                }
                Bg::ToolsChecked => self.reload_tools(),
                Bg::UpdateChecked { manual, result } => {
                    self.update_checking = false;
                    match result {
                        Ok(info) => {
                            self.latest_update = Some(info.clone());
                            let state = if info.is_newer {
                                crate::dialogs::UpdateCheckState::Available(info.clone())
                            } else {
                                crate::dialogs::UpdateCheckState::UpToDate(info.clone())
                            };
                            if let Some(Dialog::UpdateCheck { state: cur }) = &mut self.dialog {
                                *cur = state;
                            } else if !manual && info.is_newer {
                                self.toast(
                                    format!("Bananalyst v{} is available (open Help > Check for Updates\u{2026}).", info.latest),
                                    Tone::Info,
                                );
                            }
                        }
                        Err(e) => {
                            if let Some(Dialog::UpdateCheck { state: cur }) = &mut self.dialog {
                                *cur = crate::dialogs::UpdateCheckState::Error(e);
                            } else if manual {
                                self.toast(e, Tone::Problem);
                            }
                        }
                    }
                }
                Bg::MasterPassphraseChanged(res) => {
                    self.busy = None;
                    match res {
                        Ok((new_mk, kc_ok)) => {
                            self.master = Some(new_mk.clone());
                            let mut refreshed_open = false;
                            if let Some(doc) = &mut self.doc {
                                if let Protection::Key(ref mut ck) = doc.protection {
                                    if ck.refresh_master_slots(&new_mk) {
                                        doc.case.log("master_passphrase_changed", serde_json::json!({"key_id": new_mk.id_hex()}));
                                        refreshed_open = true;
                                    }
                                }
                            }
                            if refreshed_open {
                                self.mark_dirty();
                                self.save();
                            }
                            if matches!(self.dialog, Some(Dialog::ChangeMasterPassphrase { .. })) {
                                self.dialog = None;
                            }
                            if kc_ok {
                                self.toast("Master passphrase updated.", Tone::Info);
                            } else {
                                self.toast(
                                    format!("Master passphrase updated, but could not update {} automatically.", crate::style::KEYRING_NAME),
                                    Tone::Problem,
                                );
                            }
                        }
                        Err(e) => {
                            if let Some(d) = &mut self.dialog {
                                d.set_error(e);
                            } else {
                                self.toast(e, Tone::Problem);
                            }
                        }
                    }
                }
                Bg::ToolsInspected(found) => {
                    for (id, profile) in found {
                        self.prefs.tools_inspected.insert(id.clone());
                        let Some(entry) = self.tools.entries.iter().find(|e| e.manifest.id == id).cloned() else { continue };
                        let program = match &entry.status {
                            plugins::ToolStatus::Installed(p) => Some(p.clone()),
                            _ => None,
                        };
                        let Some(m) = plugins::auto_update(&entry.manifest, program.as_deref(), &profile) else { continue };
                        match plugins::store_manifest(&m) {
                            Ok(()) => {
                                let kinds: Vec<String> = m.input_kinds().iter().map(|k| k.label().to_lowercase()).collect();
                                plugins::run_log().push(format!("[inspect] updated {}: it now takes {}", m.name, kinds.join(", ")));
                                self.toast(format!("Read the help of {}: it now takes {}.", m.name, kinds.join(", ")), Tone::Info);
                            }
                            Err(e) => self.toast(format!("Could not update {}: {e}", m.name), Tone::Problem),
                        }
                    }
                    self.prefs.save();
                    self.reload_tools();
                }
                Bg::ForCase { opening, work } => {
                    if !matches!(work, CaseWork::Timestamped { .. }) {
                        self.busy = None;
                    }
                    self.finish_work(opening, work);
                }
                Bg::AiProgress { seq, progress } => {
                    if seq == self.assistant.request_seq {
                        self.assistant.push_progress(progress);
                    }
                }
                Bg::AiFinished { seq, result } => {
                    if seq != self.assistant.request_seq {
                        continue;
                    }
                    self.assistant.clear_live();
                    match result {
                        Ok(mut outcome) => {
                            let mut saved_search_ev = None;
                            if let bananalyst_core::ai::AiOutcome::Chat(ref mut chat) = outcome {
                                if let Some(bundle) = chat.search_bundle.take() {
                                    if !bundle.hits.is_empty() {
                                        if let Some(doc) = &mut self.doc {
                                            let ev_id = doc.case.add_search_evidence(&bundle);
                                            chat.source_evidence_id = Some(ev_id);
                                            saved_search_ev = Some(ev_id);
                                            self.assistant.selected_evidence = Some(ev_id);
                                        }
                                    }
                                }
                                if chat.mode == bananalyst_core::ai::ChatReplyMode::SearchAnalyzed && chat.steps.is_empty() {
                                    let ready_specs: Vec<bananalyst_core::lookup::LookupSpec> = self
                                        .registry
                                        .all()
                                        .iter()
                                        .filter(|l| !self.lookup_needs_key(l.as_ref()))
                                        .map(|l| l.spec().clone())
                                        .collect();
                                    if let Some(doc) = &self.doc {
                                        chat.steps = bananalyst_core::ai::suggest_follow_up_lookups(
                                            &doc.case,
                                            &chat.matched_case_entity_ids,
                                            &chat.entities,
                                            &ready_specs,
                                            4,
                                        );
                                    }
                                }
                            }
                            if let Some(doc) = &mut self.doc {
                                doc.case.record_ai_run(outcome.audit());
                                self.mark_dirty();
                            }
                            let verified = outcome.audit().verified_count;
                            let dropped = outcome.audit().dropped_count;
                            match outcome {
                                bananalyst_core::ai::AiOutcome::Chat(chat) => {
                                    let msg = match chat.mode {
                                        bananalyst_core::ai::ChatReplyMode::SearchProposed => {
                                            format!("Assistant proposed {} search query/queries for your approval", chat.proposed_searches.len())
                                        }
                                        bananalyst_core::ai::ChatReplyMode::SearchAnalyzed => format!(
                                            "Search captured ({} hit(s), {} proposed item(s){})",
                                            chat.search_hits.len(),
                                            chat.entities.len() + chat.relationships.len(),
                                            if saved_search_ev.is_some() { ", saved as evidence" } else { "" }
                                        ),
                                        bananalyst_core::ai::ChatReplyMode::Answered => "Assistant replied".to_string(),
                                    };
                                    self.assistant.chat_turns.push(assistant::ChatTurnCard {
                                        user_message: chat.user_message.clone(),
                                        outcome: *chat,
                                        queued_entities: false,
                                    });
                                    self.assistant.mode = assistant::AssistantMode::Chat;
                                    self.toast(msg, Tone::Info);
                                }
                                other => {
                                    self.assistant.reset_results();
                                    self.assistant.last_outcome = Some(other);
                                    self.assistant.mode = assistant::AssistantMode::Tools;
                                    let msg = if dropped > 0 {
                                        format!("Assistant finished: {verified} verified, {dropped} dropped (unverified quote or ID)")
                                    } else {
                                        format!("Assistant finished: {verified} verified result(s)")
                                    };
                                    self.toast(msg, Tone::Info);
                                }
                            }
                        }
                        Err(e) => {
                            self.assistant.last_error = Some(e.clone());
                            self.toast(format!("Assistant error: {e}"), Tone::Problem);
                        }
                    }
                }
            }
        }
        self.take_lookup_results();
    }

    /// Store finished work in the open case.
    fn add_work(&mut self, work: CaseWork) {
        let Some(doc) = &mut self.doc else { return };
        let (text, tone) = match work {
            CaseWork::Captured(Ok(out)) => {
                let mut text = format!("Captured (HTTP {}), hashed{}", out.status, if out.timestamp.is_some() { " and time-stamped" } else { "" });
                if let Some(e) = &out.timestamp_error {
                    text.push_str(&format!(". Time-stamp failed: {e}"));
                }
                let id = capture::finish_web_capture(&mut doc.case, out);
                self.selection = vec![ItemRef::Evidence(id)];
                (text, Tone::Info)
            }
            CaseWork::Captured(Err(e)) => {
                doc.case.log("capture_failed", serde_json::json!({"error": e}));
                (format!("Capture failed: {e}"), Tone::Problem)
            }
            CaseWork::RenderedCaptured(out) => match *out {
                Ok(out) => {
                    let res = capture::finish_rendered_web_capture(&mut doc.case, out);
                    self.selection = vec![ItemRef::Evidence(res.screenshot_id.unwrap_or(res.wacz_id))];
                    self.inspector_tab = InspectorTab::Inspector;
                    let mut parts = vec!["WACZ archive"];
                    if res.screenshot_id.is_some() {
                        parts.push(if res.screenshot_c2pa_signed { "C2PA-signed PNG screenshot" } else { "PNG screenshot" });
                    }
                    parts.push("page text");
                    let mut text = format!("Preserved {}", parts.join(", "));
                    if !res.warnings.is_empty() {
                        text.push_str(&format!(" ({})", res.warnings.join("; ")));
                    }
                    (text, Tone::Info)
                }
                Err(e) => {
                    doc.case.log("rendered_capture_failed", serde_json::json!({"error": e}));
                    (format!("Rendered capture failed: {e}"), Tone::Problem)
                }
            },
            CaseWork::Timestamped { evidence_id, result: Ok((token, der)) } => {
                doc.case.attach_timestamp(evidence_id, token, der);
                ("RFC 3161 time-stamp token recorded".to_string(), Tone::Info)
            }
            CaseWork::Timestamped { result: Err(e), .. } => return self.toast(format!("Time-stamp failed: {e}"), Tone::Problem),
        };
        self.mark_dirty();
        self.toast(text, tone);
    }

    /// Add the results of finished lookups to the open case. Those of a case
    /// that is closed wait until it is opened again.
    fn take_lookup_results(&mut self) {
        let mut events = std::mem::take(&mut self.late_runs);
        events.extend(self.engine.poll());
        if events.is_empty() {
            return;
        }
        let (mine, others): (Vec<_>, Vec<_>) =
            events.into_iter().partition(|ev| self.case().and_then(|c| c.run(ev.run_id())).is_some_and(|r| r.status == RunStatus::Running));
        self.late_runs = others;
        self.late_runs.retain(|ev| self.closed.values().any(|c| c.runs.contains(&ev.run_id())));
        let Some(doc) = self.doc.as_mut().filter(|_| !mine.is_empty()) else { return };
        let mut added: Vec<Id> = Vec::new();
        let mut messages: Vec<(String, Tone)> = Vec::new();
        for ev in mine {
            match ev {
                JobEvent::Finished { run_id, output } => {
                    if doc.case.complete_run(run_id, output).is_ok() && doc.case.settings.results_mode == ResultsMode::Canvas {
                        if let Ok(new) = doc.case.apply_run_to_canvas(run_id) {
                            let title = doc.case.run(run_id).map(|r| r.lookup_name.clone()).unwrap_or_default();
                            let groups = doc.case.groups.iter().filter(|g| g.run_id == Some(run_id)).count();
                            let undo_hint = crate::style::cmd("Z");
                            let msg = if groups > 0 {
                                format!("{title}: {} new items ({groups} folded into a group). {undo_hint} undoes.", new.len())
                            } else {
                                format!("{title}: {} new items on the canvas. {undo_hint} undoes.", new.len())
                            };
                            messages.push((msg, Tone::Info));
                            added.extend(new);
                        }
                    }
                }
                JobEvent::Failed { run_id, message } => {
                    doc.case.fail_run(run_id, &message);
                    let title = doc.case.run(run_id).map(|r| r.lookup_name.clone()).unwrap_or_default();
                    messages.push((format!("{title} failed: {}", bananalyst_core::util::shorten(&message, 160)), Tone::Problem));
                }
            }
        }
        let now = Instant::now();
        for id in added {
            self.canvas.recent.insert(id, now);
        }
        for (m, tone) in messages {
            self.toast(m, tone);
        }
        self.mark_dirty();
    }

    /// Save now, with what is being typed. Returns whether the case is in its file.
    pub fn save(&mut self) -> bool {
        match self.save_now() {
            Ok(()) => true,
            Err(Unsaved::ChangedOnDisk(path)) => {
                self.dialog = Some(Dialog::ExternalChange { path });
                false
            }
            Err(Unsaved::Failed(e)) => {
                self.toast(format!("Could not save: {e}"), Tone::Problem);
                false
            }
        }
    }

    fn save_now(&mut self) -> Result<(), Unsaved> {
        self.store_typing(true);
        let demo = self.demo.demo.is_some();
        if let Some(doc) = self.doc.as_mut().filter(|d| demo || d.is_sample) {
            doc.dirty = false;
            return Ok(());
        }
        if let Some(doc) = self.doc.as_mut().filter(|d| d.changed_on_disk()) {
            doc.external_conflict = true;
            return Err(Unsaved::ChangedOnDisk(doc.path.clone()));
        }
        self.write_case().map_err(Unsaved::Failed)
    }

    /// Save what is not in the file yet.
    fn save_changes(&mut self) -> Result<(), Unsaved> {
        self.store_typing(true);
        if self.doc.as_ref().is_some_and(|d| d.dirty) {
            self.save_now()
        } else {
            Ok(())
        }
    }

    /// Before the open case makes way for another one, or the window closes:
    /// save it. If that is not possible the case stays open, and the analyst is
    /// told or asked. `then` is what they wanted to do, for when that is settled.
    pub fn ready_to_leave(&mut self, then: Action) -> bool {
        if self.dialog.as_ref().is_some_and(Dialog::holds_work) {
            self.toast("Finish the open dialog first, so that nothing in it is lost.", Tone::Problem);
            return false;
        }
        match self.save_changes() {
            Ok(()) => return true,
            Err(Unsaved::ChangedOnDisk(path)) => self.dialog = Some(Dialog::ExternalChange { path }),
            Err(Unsaved::Failed(error)) => {
                let name = self.case().map(|c| c.name.clone()).unwrap_or_default();
                let leave = if matches!(then, Action::Quit) { "Quit Without Saving" } else { "Close Without Saving" };
                let (again, after_copy) = (then.clone(), then.clone());
                self.dialog = Some(Dialog::Ask {
                    title: format!("\u{201c}{name}\u{201d} could not be saved"),
                    text: format!("Your latest changes are only in this window. Save them as a copy somewhere else, or try again once the folder can be reached.\n\nReason: {error}"),
                    answers: vec![
                        Answer::new("Save a Copy\u{2026}", move |app| app.actions.extend([Action::SaveCopy, after_copy])),
                        Answer::new("Try Again", move |app| app.actions.push(again)),
                        Answer::new(leave, move |app| {
                            if let Some(doc) = &mut app.doc {
                                doc.dirty = false;
                            }
                            app.actions.push(then);
                        }),
                    ],
                });
            }
        }
        false
    }

    /// Whether the window may close. Results that came in for a case after it
    /// was closed are only in this window too.
    pub fn ready_to_quit(&mut self) -> bool {
        if !self.ready_to_leave(Action::Quit) {
            return false;
        }
        let of_run = |ev: &JobEvent| self.closed.iter().find(|(_, c)| c.runs.contains(&ev.run_id())).map(|(opening, _)| *opening);
        let waiting = self.late_work.iter().map(|(opening, _)| *opening).chain(self.late_runs.iter().filter_map(of_run));
        let Some(case) = waiting.filter_map(|opening| self.closed.get(&opening)).find(|c| c.path.exists()) else { return true };
        let path = case.path.clone();
        self.dialog = Some(Dialog::Ask {
            title: format!("Results for \u{201c}{}\u{201d} have not been added yet", case.name),
            text: "They came in after you closed that case. Open it to add them, or quit without them.".into(),
            answers: vec![
                Answer::new("Open the Case", move |app| app.actions.push(Action::OpenPath(path))),
                Answer::new("Quit Without Them", |app| {
                    app.late_work.clear();
                    app.late_runs.clear();
                    app.actions.push(Action::Quit);
                }),
            ],
        });
        false
    }

    /// The app ends without asking anything, as with \u{2318}Q or logging out
    /// on a Mac. What cannot be saved goes into a copy that opens at the next start.
    pub fn save_on_exit(&mut self) {
        if self.save_changes().is_err() {
            if let Some(doc) = &self.doc {
                let name = format!("Unsaved changes of {}", doc.case.name);
                let cases = prefs::cases_dir();
                let _ = std::fs::create_dir_all(&cases);
                let copy = doc.path.parent().into_iter().chain([cases.as_path()]).map(|dir| prefs::unique_path(dir, &name)).find(|copy| write_to(&doc.case, &doc.protection, copy).is_ok());
                if let Some(copy) = copy {
                    self.prefs.kept_copy = Some(prefs::KeptCopy { of: doc.path.clone(), copy: copy.clone() });
                    self.prefs.last_case = Some(copy);
                    self.prefs.save();
                }
            }
        }
        self.release_current_lock();
    }

    /// At the start, tell the analyst about a copy that `save_on_exit` made.
    pub fn tell_about_kept_copy(&mut self) {
        if self.prefs.kept_copy.is_none() || self.dialog.is_some() || self.busy.is_some() || self.frames < 4 {
            return;
        }
        let Some(kept) = self.prefs.kept_copy.take() else { return };
        self.prefs.save();
        let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let open = self.doc.as_ref().is_some_and(|d| d.path == kept.copy);
        self.dialog = Some(Dialog::Ask {
            title: "Your last changes are in a copy".into(),
            text: format!(
                "When Bananalyst was closed, \u{201c}{}\u{201d} could not be saved, because the file could not be reached or another program had changed it. Your version was kept as \u{201c}{}\u{201d} in this folder:\n{}",
                name(&kept.of),
                name(&kept.copy),
                kept.copy.parent().unwrap_or(&kept.copy).display()
            ),
            answers: if open { Vec::new() } else { vec![Answer::new("Open the Copy", move |app| app.actions.push(Action::OpenPath(kept.copy)))] },
        });
    }

    /// Write the open case to its file, waiting for a background save that is
    /// still running so that the two never race.
    fn write_case(&mut self) -> Result<(), String> {
        self.saver.wait_idle();
        let Some(doc) = &mut self.doc else { return Ok(()) };
        doc.saving = false;
        if let Err(e) = write_to(&doc.case, &doc.protection, &doc.path) {
            doc.save_failed = Some((Instant::now(), e.clone()));
            return Err(e);
        }
        doc.save_failed = None;
        doc.dirty = false;
        doc.saved_at = Some(Instant::now());
        doc.disk_stamp = casefile::disk_stamp(&doc.path);
        let chain = doc.case.audit.verify_from(doc.verified_audit_len).map_err(|e| e.to_string());
        if chain.is_ok() {
            doc.verified_audit_len = doc.case.audit.len();
        }
        doc.chain = chain;
        Ok(())
    }

    /// Autosave shortly after every change, off the UI thread.
    pub fn autosave(&mut self) {
        if let Some(doc) = self.doc.as_mut().filter(|d| d.is_sample) {
            doc.dirty = false;
        }
        if self.demo.demo.is_some() {
            return;
        }
        let job = match &mut self.doc {
            Some(d) if d.autosave_in() == Some(Duration::ZERO) => {
                d.saving = true;
                Some(SaveJob {
                    opening: d.opening,
                    case: d.case.save_snapshot(),
                    protection: d.protection.clone(),
                    path: d.path.clone(),
                    epoch: d.dirty_epoch,
                    verified_audit_len: d.verified_audit_len,
                })
            }
            _ => None,
        };
        if let Some(job) = job {
            self.saver.enqueue(job);
        }
    }

    // ----- actions ------------------------------------------------------------

    pub fn apply(&mut self, ctx: &egui::Context) {
        // First, because the click that took the cursor out of a text box may
        // have been on New Case, or on another item.
        self.store_typing(false);
        let actions = std::mem::take(&mut self.actions);
        for a in actions {
            self.apply_one(ctx, a);
        }
    }

    /// Put what was typed into the case: the text of each box that the analyst
    /// has left, by whichever way, or with `all` also of one they are still in.
    fn store_typing(&mut self, all: bool) {
        let (left, open): (HashMap<_, _>, HashMap<_, _>) = std::mem::take(&mut self.typing).into_iter().partition(|(_, t)| all || t.frame != self.frames);
        self.typing = open;
        for (text_box, Typed { text, .. }) in left {
            match text_box {
                TextBox::Notes(item) => self.step("Notes", |c| c.set_notes(item, &text).map_err(|e| e.to_string())),
                TextBox::LinkLabel(id) if !text.trim().is_empty() => self.step("Link label", |c| c.set_link_label(id, &text).map_err(|e| e.to_string())),
                // An emptied box leaves the label as it was.
                TextBox::LinkLabel(_) => {}
            }
        }
        if all {
            if let Some(name) = self.renaming.take() {
                self.rename_case(&name);
            }
        }
    }

    /// Run a change on the case as one undoable step.
    pub fn step(&mut self, label: &str, f: impl FnOnce(&mut Case) -> Result<(), String>) {
        let Some(doc) = &mut self.doc else { return };
        let before = doc.case.audit.len();
        doc.case.checkpoint(label);
        let r = f(&mut doc.case);
        if doc.case.audit.len() == before {
            doc.case.discard_checkpoint();
        }
        self.mark_dirty();
        if let Err(e) = r {
            self.toast(e, Tone::Problem);
        }
    }

    fn apply_one(&mut self, ctx: &egui::Context, a: Action) {
        match a {
            Action::NewCase => self.new_case(),
            Action::OpenCase => {
                if let Some(path) = rfd::FileDialog::new().add_filter("Bananalyst case", &["bcase"]).set_directory(prefs::cases_dir()).pick_file() {
                    self.open_path(path);
                }
            }
            Action::OpenPath(p) => self.open_path(p),
            Action::ForceOpenPath(p) => self.open_path_inner(p, true),
            Action::OpenSample(kind) => self.open_sample(kind),
            Action::Save => {
                if self.doc.as_ref().map(|d| d.is_sample).unwrap_or(false) {
                    self.save_copy();
                } else if self.save() {
                    self.toast("Saved", Tone::Info);
                }
            }
            Action::SaveCopy => self.save_copy(),
            Action::RevealCase => self.reveal_case(),
            Action::CloseCase => {
                if !self.ready_to_leave(Action::CloseCase) {
                    return;
                }
                self.release_current_lock();
                let was_sample = self.doc.as_ref().map(|d| d.is_sample).unwrap_or(false);
                self.put_case_away();
                if !was_sample {
                    self.prefs.last_case = None;
                    self.prefs.save();
                }
            }
            Action::Quit => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Action::RenameCase(name) => self.rename_case(&name),
            Action::Protect => self.protect(),
            Action::ChangeMasterPassphrase => {
                if prefs::load_master_block().is_some() {
                    self.dialog = Some(Dialog::change_master_passphrase());
                } else {
                    self.toast("No master passphrase is set yet. Protect a case first.", Tone::Info);
                }
            }
            Action::ReloadCaseFromDisk => {
                if let Some(doc) = &mut self.doc {
                    doc.reload = true;
                    let path = doc.path.clone();
                    self.open_path_inner(path, true);
                }
            }
            Action::OverwriteCaseOnDisk => {
                let bak_msg = if let Some(path) = self.doc.as_ref().filter(|d| !d.is_sample && d.path.exists()).map(|d| d.path.clone()) {
                    casefile::create_backup(&path)
                        .ok()
                        .and_then(|b| b.file_name().map(|n| n.to_string_lossy().into_owned()))
                } else {
                    None
                };
                if let Some(doc) = &mut self.doc {
                    doc.external_conflict = false;
                    doc.disk_stamp = casefile::disk_stamp(&doc.path);
                }
                if !self.save() {
                    return;
                }
                match bak_msg {
                    Some(name) => self.toast(format!("Saved your version (external copy backed up to {name})."), Tone::Info),
                    None => self.toast("Saved your version to disk.", Tone::Info),
                }
            }
            Action::CheckUpdates { manual } => self.start_update_check(manual),
            Action::QuickStart => self.dialog = Some(Dialog::QuickStart),
            Action::ReportIssue => self.dialog = Some(Dialog::ReportIssue),
            Action::CopySystemInfo => {
                let info = prefs::system_info_summary(env!("CARGO_PKG_VERSION"), self.prefs.appearance(), self.prefs.text_size());
                ctx.copy_text(info);
                self.toast("Copied non-sensitive system info to clipboard", Tone::Info);
            }
            Action::OpenUrl(url) => {
                if url.starts_with("https://") {
                    ctx.open_url(egui::OpenUrl::new_tab(url));
                }
            }
            Action::OpenAssistantWithPrompt(prompt) => {
                if self.doc.is_none() {
                    return;
                }
                self.prefs.hide_inspector = false;
                self.inspector_tab = InspectorTab::Assistant;
                self.assistant.mode = assistant::AssistantMode::Chat;
                if self.case().map(|c| c.settings.ai_enabled).unwrap_or(false) {
                    self.actions.push(Action::AiChatSend(prompt));
                } else {
                    self.assistant.chat_input = prompt;
                    self.toast("AI Assistant is off for this case. Enable AI in the Assistant panel to send your question.", Tone::Info);
                }
            }
            Action::PasteText if self.doc.is_some() => self.dialog = Some(Dialog::paste()),
            Action::PasteAndExtract { title, text } if self.doc.is_some() => {
                let mode = self.case().map(|c| c.settings.results_mode).unwrap_or_default();
                let mut ran = None;
                let mut added_ids = Vec::new();
                self.step("Paste and extract", |c| {
                    let ev = c.add_pasted_text(&title, &text);
                    let run = capture::extract_from_evidence(c, ev).map_err(|e| e.to_string())?;
                    if mode == ResultsMode::Canvas {
                        added_ids = c.apply_run_to_canvas(run).map_err(|e| e.to_string())?;
                    }
                    ran = Some(run);
                    Ok(())
                });
                if let Some(run) = ran {
                    if mode == ResultsMode::Canvas {
                        let n = added_ids.len();
                        self.after_add(added_ids);
                        self.toast(format!("Extraction added {n} items to the canvas."), Tone::Info);
                    } else {
                        let n = self.case().and_then(|c| c.run(run)).map(|r| r.results.len()).unwrap_or(0);
                        self.toast(format!("Extraction found {n} items. They are waiting in the Review Queue."), Tone::Info);
                        self.prefs.show_queue = true;
                    }
                }
            }
            Action::Capture if self.doc.is_some() => self.dialog = Some(Dialog::capture(self)),
            Action::AddEntity if self.doc.is_some() => {
                let at = self.canvas.view_center();
                self.view = View::Canvas;
                self.canvas.inline = Some(canvas::Inline::new(canvas::InlineKind::Add(None), at, ""));
            }
            Action::Export if self.doc.is_some() => self.dialog = Some(Dialog::export(self)),
            Action::Settings => self.dialog = Some(Dialog::settings(self)),
            Action::Plugins => self.dialog = Some(Dialog::Plugins(Box::default())),
            Action::Shortcuts => self.dialog = Some(Dialog::Shortcuts),
            Action::ToggleQuiet => {
                if let Some(doc) = &mut self.doc {
                    let on = !doc.case.settings.quiet_mode;
                    doc.case.set_quiet_mode(on);
                    self.mark_dirty();
                    self.toast(if on { "Quiet mode on: lookups that contact the target are blocked" } else { "Quiet mode off" }, Tone::Info);
                }
            }
            Action::ToggleTheme => {
                // Switch to the opposite of what is showing, as an explicit choice.
                let showing_dark = self.styled_dark.unwrap_or(self.prefs.dark);
                self.prefs.set_appearance(if showing_dark { prefs::Appearance::Light } else { prefs::Appearance::Dark });
                self.prefs.save();
            }
            Action::ShowPalette => self.palette = Some(palette::PaletteState::default()),
            Action::SetView(v) => self.view = v,
            Action::FitBoard => self.canvas.fit_requested = true,
            Action::ZoomToSelection => {
                self.view = View::Canvas;
                self.canvas.zoom_to = Some(self.selected_ids());
            }
            Action::Find => {
                self.view = View::Canvas;
                if self.canvas.find.is_none() {
                    self.canvas.find = Some(Default::default());
                }
            }
            Action::Select(item, additive) => {
                self.canvas.selected_group = None;
                if additive {
                    if let Some(pos) = self.selection.iter().position(|s| *s == item) {
                        self.selection.remove(pos);
                    } else {
                        self.selection.push(item);
                    }
                } else {
                    self.selection = vec![item];
                }
                if self.inspector_tab == InspectorTab::Assistant {
                    self.inspector_tab = InspectorTab::Inspector;
                }
            }
            Action::SelectOnly(items) => {
                self.canvas.selected_group = None;
                self.selection = items;
            }
            Action::SelectGroup(g) => self.canvas.selected_group = g,
            Action::SelectTool(t) => self.select_tool(t),
            Action::ShowLinksInTable(label) => {
                self.table.tab = table::Tab::Relationships;
                self.table.filter = label;
                self.view = View::Table;
            }
            Action::ToggleMinimap => {
                self.canvas.minimap = Some(!self.canvas.minimap_shown);
            }
            Action::FindStep(d) => {
                self.view = View::Canvas;
                match self.canvas.find.as_mut() {
                    Some(fb) if !fb.matches.is_empty() => {
                        let n = fb.matches.len() as i32;
                        fb.index = (fb.index as i32 + d).rem_euclid(n) as usize;
                        let id = fb.matches[fb.index];
                        self.selection = vec![ItemRef::Entity(id)];
                        self.canvas.selected_group = None;
                        self.canvas.zoom_to = Some(vec![id]);
                    }
                    _ => self.actions.push(Action::Find),
                }
            }
            Action::CanvasZoom(f) => {
                self.view = View::Canvas;
                self.canvas.zoom = if f == 0.0 { 1.0 } else { (self.canvas.zoom * f).clamp(0.01, 3.0) };
            }
            Action::TextSize(d) => {
                self.prefs.ui_zoom = if d == 0.0 { 1.0 } else { (self.prefs.text_size() + d).clamp(0.8, 1.8) };
                self.prefs.save();
            }
            Action::About => self.dialog = Some(Dialog::About),
            Action::ToggleSidebar => {
                self.prefs.hide_sidebar = !self.prefs.hide_sidebar;
                self.prefs.save();
            }
            Action::ToggleInspector => {
                self.prefs.hide_inspector = !self.prefs.hide_inspector;
                self.prefs.save();
            }
            Action::BottomPanel(tab) => {
                if self.prefs.show_queue && self.bottom_tab == tab {
                    self.prefs.show_queue = false;
                } else {
                    self.prefs.show_queue = true;
                    self.bottom_tab = tab;
                }
                self.prefs.save();
            }
            Action::ClearSelection => {
                self.selection.clear();
                self.canvas.selected_group = None;
            }
            Action::RunLookup(id, items) => self.run_lookup(&id, &items),
            Action::RunAll(items) => {
                let split_email = self.case().map(|c| c.settings.split_email_lookups).unwrap_or(false);
                let non_email_items: Vec<ItemRef> = if split_email {
                    self.case()
                        .map(|c| {
                            items
                                .iter()
                                .copied()
                                .filter(|i| !matches!(i, ItemRef::Entity(id) if c.entity(*id).map(|e| e.kind == EntityKind::Email).unwrap_or(false)))
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    items.clone()
                };
                let ids: Vec<String> = {
                    let ents: Vec<&Entity> = self.case().map(|c| items.iter().filter_map(|i| if let ItemRef::Entity(id) = i { c.entity(*id) } else { None }).collect()).unwrap_or_default();
                    let quiet = self.quiet();
                    self.suitable_lookups(&ents)
                        .iter()
                        .filter(|l| !(quiet && l.spec().contacts_target) && self.proxy_refusal(l.as_ref()).is_none() && self.lookup_auto_run(l.spec()) && !self.lookup_needs_key(l.as_ref()))
                        .map(|l| l.spec().id.clone())
                        .collect()
                };
                for id in ids {
                    if split_email && id == "occrp-aleph" {
                        if !non_email_items.is_empty() {
                            self.run_lookup(&id, &non_email_items);
                        }
                    } else {
                        self.run_lookup(&id, &items);
                    }
                }
            }
            Action::Decide(run, result, d) => self.step("Review Queue decision", |c| c.decide(run, result, d).map_err(|e| e.to_string())),
            Action::AcceptAsMatch(run, result, entity) => {
                self.step("Review Queue match", |c| c.accept_as_match(run, result, entity).map_err(|e| e.to_string()))
            }
            Action::DecideRun(run, d) => self.step("Review Queue decision", |c| c.decide_all(run, d).map_err(|e| e.to_string())),
            Action::DecideAll(d) => self.step("Review Queue decisions", |c| {
                let runs: Vec<Id> = c.runs.iter().filter(|r| r.pending() > 0).map(|r| r.id).collect();
                for r in runs {
                    c.decide_all(r, d).map_err(|e| e.to_string())?;
                }
                Ok(())
            }),
            Action::DismissRun(id) => {
                self.queue.dismissed.insert(id);
            }
            Action::Review(items, status) => self.step("Review", |c| {
                for i in items {
                    c.set_review(i, status).map_err(|e| e.to_string())?;
                }
                Ok(())
            }),
            Action::Grade(item, g) => self.step("Grade", |c| c.set_grading(item, g).map_err(|e| e.to_string())),
            Action::AcceptSuggestedGrade(item) => self.step("Grade", |c| c.accept_suggested_grade(item).map_err(|e| e.to_string())),
            Action::Extract(ev) => {
                let mut ran = None;
                self.step("Extract", |c| {
                    ran = Some(capture::extract_from_evidence(c, ev).map_err(|e| e.to_string())?);
                    Ok(())
                });
                if let Some(run) = ran {
                    let mode = self.case().map(|c| c.settings.results_mode).unwrap_or_default();
                    if mode == ResultsMode::Canvas {
                        let new = self.doc.as_mut().and_then(|d| d.case.apply_run_to_canvas(run).ok()).unwrap_or_default();
                        let n = new.len();
                        self.after_add(new);
                        self.toast(format!("Extraction added {n} items to the canvas."), Tone::Info);
                    } else {
                        let n = self.case().and_then(|c| c.run(run)).map(|r| r.results.len()).unwrap_or(0);
                        self.toast(format!("Extraction found {n} items. They are waiting in the Review Queue."), Tone::Info);
                        self.prefs.show_queue = true;
                    }
                }
            }
            Action::NewQuestion if self.doc.is_some() => self.dialog = Some(Dialog::question()),
            Action::NewHypothesis(q) => self.dialog = Some(Dialog::hypothesis(q)),
            Action::NewClaim(items) => {
                if let Some(case) = self.case() {
                    self.dialog = Some(Dialog::claim(case, &items));
                }
            }
            Action::NewClaimForHypothesis(hid) => {
                let sel = self.selection.clone();
                if let Some(case) = self.case() {
                    self.dialog = Some(Dialog::claim_for_hypothesis(case, &sel, Some(hid)));
                }
            }
            Action::CiteInClaim(claim, ids) => self.step("Cite in claim", |c| {
                for id in ids {
                    c.cite_in_claim(claim, id).map_err(|e| e.to_string())?;
                }
                Ok(())
            }),
            Action::CiteEvidenceInClaim(claim, ev_id) => self.step("Cite evidence in claim", |c| {
                c.cite_evidence_in_claim(claim, ev_id).map_err(|e| e.to_string())
            }),
            Action::UnlinkEntityFromClaim(claim, entity_id) => self.step("Unlink entity from claim", |c| {
                c.unlink_entity_from_claim(claim, entity_id).map_err(|e| e.to_string())
            }),
            Action::SetClaimConfidence(claim, conf) => self.step("Claim confidence", |c| {
                c.set_claim_confidence(claim, conf).map_err(|e| e.to_string())
            }),
            Action::SaveClaimPos(claim_id, pos) => {
                if let Some(doc) = &mut self.doc {
                    doc.case.set_claim_pos(claim_id, pos);
                    self.mark_dirty();
                }
            }
            Action::OpenAddSourceForClaim(claim_id) => {
                if self.doc.is_some() {
                    self.dialog = Some(Dialog::add_source_for_claim(claim_id));
                }
            }
            Action::Copy(text) => {
                ctx.copy_text(text);
                self.toast("Copied", Tone::Info);
            }
            Action::SaveEvidenceCopy(id) => self.save_evidence_copy(id),
            Action::SaveC2paSignedCopy(id) => self.save_c2pa_signed_copy(id),
            Action::TimestampEvidence(id) => self.start_timestamp_evidence(id),
            Action::InspectC2pa(id) => {
                if let Some(doc) = &mut self.doc {
                    match doc.case.inspect_evidence_c2pa(id) {
                        Ok(Some(info)) => {
                            self.mark_dirty();
                            self.toast(format!("C2PA Content Credentials found ({})", info.validation_status), Tone::Info);
                        }
                        Ok(None) => {
                            self.mark_dirty();
                            self.toast("No C2PA Content Credentials found in this file", Tone::Info);
                        }
                        Err(e) => self.toast(format!("C2PA check failed: {e}"), Tone::Problem),
                    }
                }
            }
            Action::Toast(m, t) => self.toast(m, t),
            // ----- canvas -----
            Action::AddItems(items, label) => {
                let mut added = Vec::new();
                let n = items.len();
                self.step(label.as_deref().unwrap_or(if n == 1 { "Add item" } else { "Add items" }), |c| {
                    for it in items {
                        added.push(c.add_item(it).map_err(|e| e.to_string())?);
                    }
                    Ok(())
                });
                self.after_add(added);
            }
            Action::AddPasted { text, items, at } => {
                let mut added = Vec::new();
                let sizes: Vec<(Id, f32, f32)> = items.iter().map(|_| (new_id(), 150.0, 32.0)).collect();
                let grid = graph::grid_layout(&sizes, at);
                self.step("Paste", |c| {
                    let ev = c.add_pasted_text("Pasted text", &text);
                    for (i, mut it) in items.into_iter().enumerate() {
                        it.evidence = vec![ev];
                        it.pos = grid.get(&sizes[i].0).copied();
                        added.push(c.add_item(it).map_err(|e| e.to_string())?);
                    }
                    Ok(())
                });
                self.after_add(added);
            }
            Action::PasteClip(text, at) => {
                let mut added = None;
                self.step("Paste items", |c| {
                    added = c.paste_items(&text, Some(at));
                    Ok(())
                });
                self.canvas.reload_positions = true;
                if let Some(ids) = added {
                    let n = ids.len();
                    self.after_add(ids);
                    self.toast(format!("Pasted {n} items"), Tone::Info);
                }
            }
            Action::ChangeKind(id, k) => self.step("Change type", |c| c.change_kind(id, k).map_err(|e| e.to_string())),
            Action::SetLabel(id, l) => self.step("Rename", |c| c.set_label(id, &l).map_err(|e| e.to_string())),
            Action::AddLink(from, to, label, mid) => {
                let mut made = None;
                self.step("Link", |c| {
                    made = Some(c.add_link(from, to, &label).map_err(|e| e.to_string())?);
                    Ok(())
                });
                if let Some(rid) = made {
                    self.canvas.inline = Some(canvas::Inline::new(canvas::InlineKind::LinkLabel(rid), mid, ""));
                }
            }
            Action::SetLinkLabel(id, l) => self.step("Link label", |c| c.set_link_label(id, &l).map_err(|e| e.to_string())),
            Action::Bookmark(ids, on) => self.step("Bookmark", |c| {
                for id in ids {
                    c.set_bookmark(id, on).map_err(|e| e.to_string())?;
                }
                Ok(())
            }),
            Action::Pin(ids, on) => {
                let pos: Vec<(Id, CanvasPos)> = ids.iter().filter_map(|id| self.canvas.layout.node(*id).map(|n| (*id, CanvasPos { x: n.x, y: n.y, pinned: on }))).collect();
                for id in &ids {
                    self.canvas.layout.set_pinned(*id, on);
                }
                if let Some(doc) = &mut self.doc {
                    doc.case.checkpoint(if on { "Pin" } else { "Unpin" });
                    doc.case.set_positions(&pos);
                }
                self.mark_dirty();
            }
            Action::Weight(id, w) => self.step("Weight", |c| c.set_weight(id, w).map_err(|e| e.to_string())),
            Action::Remove(items) => {
                let ents: Vec<Id> = items.iter().filter_map(|i| if let ItemRef::Entity(id) = i { Some(*id) } else { None }).collect();
                let rels: Vec<Id> = items.iter().filter_map(|i| if let ItemRef::Relationship(id) = i { Some(*id) } else { None }).collect();
                let mut n = 0;
                self.step("Remove", |c| {
                    n = c.delete_entities(&ents) + c.delete_relationships(&rels);
                    Ok(())
                });
                if n > 0 {
                    self.selection.clear();
                    self.toast(format!("Removed {n} item{} ({} undoes)", if n == 1 { "" } else { "s" }, crate::style::cmd("Z")), Tone::Info);
                }
            }
            Action::CopyItems(ids) => {
                if let Some(case) = self.case() {
                    let text = case.copy_items(&ids);
                    ctx.copy_text(text);
                    self.toast(format!("Copied {} item{}", ids.len(), if ids.len() == 1 { "" } else { "s" }), Tone::Info);
                }
            }
            Action::SavePositions(pos, undoable) => {
                if let Some(doc) = &mut self.doc {
                    if undoable {
                        doc.case.checkpoint("Move");
                    }
                    doc.case.set_positions(&pos);
                }
                self.mark_dirty();
            }
            Action::CaseSearch => {
                if self.doc.is_some() {
                    self.dialog = Some(Dialog::case_search());
                }
            }
            Action::SecondReview(item, reviewer) => {
                self.step("Second review", |c| c.set_second_review(item, &reviewer).map_err(|e| e.to_string()));
                self.toast("Confirmed by second reviewer", Tone::Info);
            }
            Action::ReverseRelationship(id) => {
                self.step("Reverse link", |c| c.reverse_relationship(id).map_err(|e| e.to_string()));
            }
            Action::OpenMerge(ids) => {
                if ids.len() >= 2 {
                    self.dialog = Some(Dialog::merge(ids));
                }
            }
            Action::MergeEntities(keep, merge_ids) => {
                let mut count = 0usize;
                self.step("Merge items", |c| {
                    count = c.merge_entities(keep, &merge_ids).map_err(|e| e.to_string())?;
                    Ok(())
                });
                if count > 0 {
                    self.selection = vec![ItemRef::Entity(keep)];
                    self.canvas.selected_group = None;
                    self.toast(format!("Merged {count} item{} into one ({} undoes)", if count == 1 { "" } else { "s" }, crate::style::cmd("Z")), Tone::Info);
                }
            }
            Action::SpreadLayout(factor, sel_only) => {
                let sel: HashSet<Id> = self.selected_ids().into_iter().collect();
                let filter = if sel_only && !sel.is_empty() { Some(&sel) } else { None };
                let respect_pins = self.canvas.respect_pins;
                self.canvas.layout.spread_with_pins(factor, filter, respect_pins);
                let pos: Vec<(Id, CanvasPos)> = self.canvas.layout.nodes.iter().map(|n| (n.id, CanvasPos { x: n.x, y: n.y, pinned: n.pinned })).collect();
                if let Some(doc) = &mut self.doc {
                    doc.case.checkpoint("Spread layout");
                    doc.case.set_positions(&pos);
                }
                self.mark_dirty();
                if !sel_only {
                    self.canvas.fit_requested = true;
                }
            }
            Action::SetLayoutSpacing(spacing) => {
                self.canvas.spacing = spacing;
                self.canvas.layout.set_spacing(spacing);
                // Immediately re-apply the active layout (or Block if none set yet)
                // so changing Compact / Normal / Spacious / Wide takes visible effect at once.
                let kind = self.canvas.last_layout.unwrap_or(LayoutKind::Block);
                self.apply_layout(kind, false);
            }
            Action::ExportStix => self.export_stix(),
            Action::ExportCsv => self.export_csv(),
            Action::ExportGraphMl => self.export_graphml(),
            Action::ExportObsidian => self.export_obsidian(),
            Action::ExportSvg => self.export_svg(),
            Action::GroupOpen(g, open) => self.step(if open { "Open group" } else { "Close group" }, |c| c.set_group_open(g, open).map_err(|e| e.to_string())),
            Action::Ungroup(g) => self.step("Ungroup", |c| c.ungroup(g).map_err(|e| e.to_string())),
            Action::GroupItems(ids) => self.step("Group", |c| c.group_items(&ids, "").map(|_| ()).map_err(|e| e.to_string())),
            Action::Layout(kind, sel_only) => self.apply_layout(kind, sel_only),
            Action::Undo => {
                let r = self.doc.as_mut().and_then(|d| d.case.undo());
                match r {
                    Some(l) => {
                        self.canvas.reload_positions = true;
                        self.toast(format!("Undid: {l}"), Tone::Info);
                    }
                    None => self.toast("Nothing to undo", Tone::Info),
                }
                self.mark_dirty();
            }
            Action::Redo => {
                let r = self.doc.as_mut().and_then(|d| d.case.redo());
                match r {
                    Some(l) => {
                        self.canvas.reload_positions = true;
                        self.toast(format!("Redid: {l}"), Tone::Info);
                    }
                    None => self.toast("Nothing to redo", Tone::Info),
                }
                self.mark_dirty();
            }
            Action::SetResultsMode(m) => {
                if let Some(doc) = &mut self.doc {
                    doc.case.set_results_mode(m);
                }
                if m == ResultsMode::ReviewQueue {
                    self.prefs.show_queue = true;
                }
                self.mark_dirty();
            }
            Action::SetResultsLimit(n) => {
                if let Some(doc) = &mut self.doc {
                    doc.case.set_results_per_lookup(n);
                }
                self.mark_dirty();
            }
            Action::ImportToolOutput => self.dialog = Some(Dialog::import_tool(self)),
            Action::ImportCsv => self.dialog = Some(Dialog::import_csv()),
            Action::ImportList => self.dialog = Some(Dialog::import_list()),
            Action::ImportWatchlist => self.import_watchlist(),
            Action::MergeCase => self.merge_case_picker(),
            Action::ExportAuditLog => {
                let Some(case) = self.case() else { return };
                let text = case.audit.to_jsonl();
                let name = format!("{} audit log.jsonl", bananalyst_core::util::safe_file_name(&case.name));
                if let Some(path) = rfd::FileDialog::new().set_file_name(&name).save_file() {
                    match std::fs::write(&path, text.as_bytes()) {
                        Ok(()) => {
                            let sha = bananalyst_core::util::sha256_hex(text.as_bytes());
                            self.with_case(|c| {
                                c.log("audit_log_exported", serde_json::json!({"sha256": sha}));
                                Ok(())
                            });
                            self.toast(format!("Audit log saved to {} (one JSON entry per line; check it with the bundle's verify.py)", path.display()), Tone::Info);
                        }
                        Err(e) => self.toast(format!("Could not save: {e}"), Tone::Problem),
                    }
                }
            }
            Action::AiEnable => {
                if let Some(doc) = &mut self.doc {
                    let local_only = doc.case.settings.local_models_only;
                    doc.case.set_ai_settings(true, local_only);
                    self.mark_dirty();
                    let msg = if local_only {
                        "AI assistant enabled for this case (local models only)"
                    } else {
                        "AI assistant enabled for this case"
                    };
                    self.toast(msg, Tone::Info);
                }
            }
            Action::EnableLocalModelsOnly => {
                if let Some(doc) = &mut self.doc {
                    let ai_on = doc.case.settings.ai_enabled;
                    doc.case.set_ai_settings(ai_on, true);
                    self.cloud_exfil_banner_dismissed = true;
                    self.mark_dirty();
                    self.toast("Locked case to local models only (127.0.0.1 / localhost)", Tone::Info);
                }
            }
            Action::AiExtract { evidence_id, from } => {
                self.inspector_tab = InspectorTab::Assistant;
                self.assistant.mode = assistant::AssistantMode::Tools;
                self.assistant.selected_evidence = Some(evidence_id);
                let cfg = self.effective_ai_config();
                let job = self
                    .case()
                    .map(|c| bananalyst_core::ai::build_extract_job(c, cfg, self.mask_cards, evidence_id, from));
                if let Some(j) = job {
                    self.start_ai_job("Extracting entities & links", j);
                }
            }
            Action::AiSuggestConnections { evidence_ids, entity_ids } => {
                self.inspector_tab = InspectorTab::Assistant;
                self.assistant.mode = assistant::AssistantMode::Tools;
                if let Some(&first_ev) = evidence_ids.first() {
                    self.assistant.selected_evidence = Some(first_ev);
                }
                let cfg = self.effective_ai_config();
                let job = self.case().map(|c| {
                    let focus_q = c.questions.first().map(|q| q.text.clone());
                    bananalyst_core::ai::build_connections_job(c, cfg, self.mask_cards, &evidence_ids, &entity_ids, focus_q)
                });
                if let Some(j) = job {
                    self.start_ai_job("Suggesting graph connections", j);
                }
            }
            Action::AiDraftClaims { evidence_ids, from, entity_ids, hypothesis_id } => {
                self.inspector_tab = InspectorTab::Assistant;
                self.assistant.mode = assistant::AssistantMode::Tools;
                let cfg = self.effective_ai_config();
                let job = self.case().map(|c| {
                    bananalyst_core::ai::build_claims_job(c, cfg, self.mask_cards, &evidence_ids, from, &entity_ids, hypothesis_id)
                });
                if let Some(j) = job {
                    self.start_ai_job("Drafting cited claims", j);
                }
            }
            Action::AiProposePlan { entity_ids, evidence_id } => {
                self.inspector_tab = InspectorTab::Assistant;
                self.assistant.mode = assistant::AssistantMode::Tools;
                let specs: Vec<bananalyst_core::lookup::LookupSpec> = self.registry.all().iter().map(|l| l.spec().clone()).collect();
                let cfg = self.effective_ai_config();
                let job = self.case().map(|c| {
                    let ev_slice: Vec<Id> = evidence_id.into_iter().collect();
                    let (_, reason) = bananalyst_core::ai::resolve_scope_entities(c, &entity_ids, &ev_slice, 30);
                    let focus_q = if reason == "linked to selected evidence" {
                        evidence_id
                            .and_then(|eid| c.evidence_item(eid))
                            .map(|ev| format!("Focus lookups on entities from evidence: {}", ev.title))
                    } else if !entity_ids.is_empty() {
                        None
                    } else {
                        c.questions.first().map(|q| q.text.clone())
                    };
                    bananalyst_core::ai::build_plan_job_with_evidence(
                        c,
                        cfg,
                        self.mask_cards,
                        &entity_ids,
                        evidence_id,
                        &specs,
                        focus_q,
                    )
                });
                if let Some(j) = job {
                    self.start_ai_job("Proposing lookup plan", j);
                }
            }
            Action::AiTranslate { evidence_id, from, target_language } => {
                self.inspector_tab = InspectorTab::Assistant;
                self.assistant.mode = assistant::AssistantMode::Tools;
                self.assistant.selected_evidence = Some(evidence_id);
                let cfg = self.effective_ai_config();
                let job = self.case().map(|c| {
                    bananalyst_core::ai::build_translate_job(c, cfg, self.mask_cards, evidence_id, from, &target_language)
                });
                if let Some(j) = job {
                    self.start_ai_job("Translating evidence", j);
                }
            }
            Action::AiStressTestClaim(claim_id) => {
                self.inspector_tab = InspectorTab::Assistant;
                self.assistant.mode = assistant::AssistantMode::Tools;
                let cfg = self.effective_ai_config();
                let job = self.case().map(|c| {
                    bananalyst_core::ai::build_stress_test_claim_job(c, cfg, self.mask_cards, claim_id)
                });
                if let Some(j) = job {
                    self.start_ai_job("Stress-testing claim (SIFT)", j);
                }
            }
            Action::AiAppendStressTestToNotes => {
                if let Some(bananalyst_core::ai::AiOutcome::StressTested(out)) = self.assistant.last_outcome.clone() {
                    let clean_model = bananalyst_core::util::sanitize_display(&out.audit.model).replace(['\r', '\n'], " ");
                    let checked_at = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC");
                    let mut saved = false;
                    self.step("Append SIFT check to claim notes", |c| {
                        let cl = c
                            .claims
                            .iter()
                            .find(|cl| cl.id == out.claim_id)
                            .ok_or_else(|| "claim not found".to_string())?;
                        let existing = cl.notes.clone();
                        let changed = cl.text != out.claim_text || cl.confidence != out.original_confidence;
                        let mut note_block = format!(
                            "[AI SIFT check — {} ({clean_model}, audited at {}, {checked_at})]\n{}",
                            out.verdict.label(),
                            out.original_confidence.phrase(),
                            bananalyst_core::util::sanitize_display(&out.summary)
                        );
                        if changed {
                            note_block.push_str("\n(Warning: claim wording or confidence was edited after this SIFT check ran.)");
                        }
                        for notice in out.audit.read_notices() {
                            note_block.push_str(&format!("\n- {notice}"));
                        }
                        for iss in &out.issues {
                            note_block.push_str(&format!(
                                "\n- {}: {}",
                                bananalyst_core::util::sanitize_display(&iss.category),
                                bananalyst_core::util::sanitize_display(&iss.detail)
                            ));
                        }
                        if let Some(conf) = out.suggested_confidence {
                            note_block.push_str(&format!("\nSuggested confidence (advisory): {}", conf.describe()));
                        }
                        let combined = if existing.trim().is_empty() {
                            note_block
                        } else {
                            format!("{}\n\n{note_block}", existing.trim_end())
                        };
                        c.set_notes(ItemRef::Claim(out.claim_id), &combined).map_err(|e| e.to_string())?;
                        saved = true;
                        Ok(())
                    });
                    if saved {
                        self.assistant.saved_stress_test = true;
                        self.toast("Appended advisory SIFT check to claim notes", Tone::Info);
                    }
                }
            }
            Action::AiChatSend(prompt) => {
                self.inspector_tab = InspectorTab::Assistant;
                self.assistant.mode = assistant::AssistantMode::Chat;
                let sel_ents = self.selected_ids();
                let hist = self.assistant.chat_history();
                let search_mode = self.assistant.search_mode;
                let auto_search = self.assistant.auto_run_search;
                let cfg = self.effective_ai_config();
                let job = self.case().map(|c| {
                    bananalyst_core::ai::build_chat_job(
                        c,
                        cfg,
                        self.mask_cards,
                        &prompt,
                        &hist,
                        &sel_ents,
                        search_mode,
                        auto_search,
                    )
                });
                if let Some(j) = job {
                    self.start_ai_job("Working on request", j);
                }
            }
            Action::AiRunSearch { user_message, queries } => {
                self.inspector_tab = InspectorTab::Assistant;
                self.assistant.mode = assistant::AssistantMode::Chat;
                let sel_ents = self.selected_ids();
                let cfg = self.effective_ai_config();
                let job = self.case().map(|c| {
                    bananalyst_core::ai::build_analyze_search_job(c, cfg, self.mask_cards, &user_message, queries, &sel_ents)
                });
                if let Some(j) = job {
                    self.start_ai_job("Searching & summarizing", j);
                }
            }
            Action::AiQueueChatEntities(turn_idx) => {
                if let Some(turn) = self.assistant.chat_turns.get(turn_idx).cloned() {
                    if let Some(ev_id) = turn.outcome.source_evidence_id {
                        let ext = bananalyst_core::ai::AiExtractionOutcome {
                            evidence_id: ev_id,
                            evidence_title: turn.outcome.source_evidence_title.clone().unwrap_or_else(|| "Assistant search".into()),
                            entities: turn.outcome.entities.clone(),
                            relationships: turn.outcome.relationships.clone(),
                            dropped_unverified: turn.outcome.dropped_unverified,
                            audit: turn.outcome.audit.clone(),
                        };
                        let mut queued = false;
                        self.step("AI search entities", |c| {
                            c.add_ai_extraction_run(&ext).map_err(|e| e.to_string())?;
                            queued = true;
                            Ok(())
                        });
                        if queued {
                            if let Some(t) = self.assistant.chat_turns.get_mut(turn_idx) {
                                t.queued_entities = true;
                            }
                            self.prefs.show_queue = true;
                            self.bottom_tab = BottomTab::Queue;
                            self.toast("Proposed entities sent to Review Queue (all start unreviewed)", Tone::Info);
                        }
                    }
                }
            }
            Action::AiCancel => {
                self.assistant.request_seq = self.assistant.request_seq.wrapping_add(1);
                self.assistant.cancel_active();
                self.toast("AI request cancelled", Tone::Info);
            }
            Action::AiQueueExtraction => {
                if let Some(bananalyst_core::ai::AiOutcome::Extracted(out)) = self.assistant.last_outcome.clone() {
                    let mut queued = false;
                    self.step("AI extraction", |c| {
                        c.add_ai_extraction_run(&out).map_err(|e| e.to_string())?;
                        queued = true;
                        Ok(())
                    });
                    if queued {
                        self.assistant.queued_extraction = true;
                        self.prefs.show_queue = true;
                        self.bottom_tab = BottomTab::Queue;
                        self.toast("AI proposals sent to Review Queue (all start unreviewed)", Tone::Info);
                    }
                }
            }
            Action::AiQueueConnections => {
                if let Some(bananalyst_core::ai::AiOutcome::SuggestedConnections(out)) = self.assistant.last_outcome.clone() {
                    let mut queued = false;
                    self.step("AI connections", |c| {
                        c.add_ai_connections_run(&out).map_err(|e| e.to_string())?;
                        queued = true;
                        Ok(())
                    });
                    if queued {
                        self.assistant.queued_connections = true;
                        self.prefs.show_queue = true;
                        self.bottom_tab = BottomTab::Queue;
                        self.toast("Suggested graph connections sent to Review Queue (all start unreviewed)", Tone::Info);
                    }
                }
            }
            Action::AiAddClaim(idx) => {
                if let Some(bananalyst_core::ai::AiOutcome::DraftedClaims(out)) = self.assistant.last_outcome.clone() {
                    if let Some(cl) = out.claims.get(idx) {
                        let mut made = None;
                        self.step("Add AI claim", |c| {
                            made = Some(c.add_ai_claim(cl, &out.audit).map_err(|e| e.to_string())?);
                            Ok(())
                        });
                        if let Some(id) = made {
                            self.assistant.added_claims.insert(idx);
                            self.toast(format!("Added unreviewed AI claim (review in Findings; id {id})"), Tone::Info);
                        }
                    }
                }
            }
            Action::AiSaveTranslation => {
                if let Some(bananalyst_core::ai::AiOutcome::Translated(out)) = self.assistant.last_outcome.clone() {
                    let mut saved = false;
                    self.step("Save AI translation", |c| {
                        c.save_ai_translation(&out).map_err(|e| e.to_string())?;
                        saved = true;
                        Ok(())
                    });
                    if saved {
                        self.assistant.saved_translation = true;
                        self.toast("Saved AI translation as separate AI-output evidence (original untouched)", Tone::Info);
                    }
                }
            }
            _ => {}
        }
    }

    pub fn after_add(&mut self, ids: Vec<Id>) {
        let now = Instant::now();
        for id in &ids {
            self.canvas.recent.insert(*id, now);
        }
        self.view = View::Canvas;
        self.selection = ids.into_iter().map(ItemRef::Entity).collect();
        self.canvas.selected_group = None;
    }

    pub fn rename_case(&mut self, name: &str) {
        let name = name.trim().to_string();
        let Some(doc) = &mut self.doc else { return };
        if name.is_empty() || name == doc.case.name {
            return;
        }
        doc.case.rename(&name);
        // Rename the file too, if the new name is free. A save that is still
        // running would write it again under the old name.
        self.saver.wait_idle();
        let new_path = doc.path.with_file_name(format!("{}.bcase", bananalyst_core::util::safe_file_name(&name)));
        if !new_path.exists() && doc.path.exists() && std::fs::rename(&doc.path, &new_path).is_ok() {
            casefile::release_lock(&doc.path, std::process::id());
            let _ = casefile::acquire_lock(&new_path, std::process::id());
            let (old_backup, new_backup) = (casefile::backup_path(&doc.path), casefile::backup_path(&new_path));
            if old_backup.exists() && !new_backup.exists() {
                let _ = std::fs::rename(old_backup, new_backup);
            }
            for c in self.closed.values_mut().filter(|c| c.path == doc.path) {
                c.path = new_path.clone();
            }
            doc.path = new_path.clone();
            self.prefs.last_case = Some(new_path);
            self.prefs.save();
        }
        self.mark_dirty();
    }

    pub fn with_case(&mut self, f: impl FnOnce(&mut Case) -> Result<(), String>) {
        let Some(doc) = &mut self.doc else { return };
        let r = f(&mut doc.case);
        self.mark_dirty();
        if let Err(e) = r {
            self.toast(e, Tone::Problem);
        }
    }

    /// An undoable change from a dialog (imports, claims, questions).
    pub fn with_case_step(&mut self, label: &str, f: impl FnOnce(&mut Case) -> Result<(), String>) {
        self.step(label, f);
    }

    fn select_tool(&mut self, t: SelectTool) {
        let Some(case) = self.case() else { return };
        let sel = self.selected_ids();
        let ids: Vec<Id> = match t {
            SelectTool::All => case.entities.iter().filter(|e| e.review.status != ReviewStatus::Rejected).map(|e| e.id).collect(),
            SelectTool::Neighbours => ops::neighbours(case, &sel),
            SelectTool::Grow => ops::grow(case, &sel),
            SelectTool::Leaves => ops::leaves(case, &sel),
            SelectTool::SimilarSiblings => ops::similar_siblings(case, &sel),
            SelectTool::Bookmarked => ops::bookmarked(case),
            SelectTool::WatchHits => ops::watch_hits(case),
            SelectTool::Unreviewed => ops::unreviewed(case),
            SelectTool::Children => ops::children(case, &sel),
            SelectTool::Parents => ops::parents(case, &sel),
            SelectTool::SameType => ops::same_type(case, &sel),
            SelectTool::ShortestPath => {
                if sel.len() < 2 || sel.len() > ops::PATH_MAX_ITEMS {
                    self.toast(format!("Select 2 to {} items to find the paths between them.", ops::PATH_MAX_ITEMS), Tone::Info);
                    return;
                }
                match ops::path_through(case, &sel) {
                    Some((ents, rels)) => {
                        let hops = rels.len();
                        let zoom_ids = ents.clone();
                        self.selection = ents.into_iter().map(ItemRef::Entity).collect();
                        self.canvas.selected_group = None;
                        self.canvas.zoom_to = Some(zoom_ids);
                        self.toast(format!("Path: {hops} link{}", if hops == 1 { "" } else { "s" }), Tone::Info);
                        return;
                    }
                    None => {
                        self.toast("No path connects those items.", Tone::Info);
                        return;
                    }
                }
            }
            SelectTool::DirectedCycles => {
                match ops::directed_cycles(case, &sel) {
                    Some(rep) => {
                        let n_ent = rep.entity_ids.len();
                        let n_rel = rep.relationship_ids.len();
                        let n_cyc = rep.cycle_count;
                        let zoom_ids = rep.entity_ids.clone();
                        self.selection = rep.entity_ids.into_iter().map(ItemRef::Entity).collect();
                        self.canvas.selected_group = None;
                        self.canvas.zoom_to = Some(zoom_ids);
                        self.toast(
                            format!(
                                "Found {n_cyc} directed cycle{} ({n_ent} entities, {n_rel} links)",
                                if n_cyc == 1 { "" } else { "s" }
                            ),
                            Tone::Info,
                        );
                        return;
                    }
                    None => {
                        let msg = if sel.is_empty() {
                            "No directed cycles found in this case."
                        } else {
                            "No directed cycles involve the selected item(s)."
                        };
                        self.toast(msg, Tone::Info);
                        return;
                    }
                }
            }
            SelectTool::ClosedLoops => {
                match ops::closed_loops(case, &sel) {
                    Some(rep) => {
                        let n_ent = rep.entity_ids.len();
                        let n_rel = rep.relationship_ids.len();
                        let n_cyc = rep.cycle_count;
                        let zoom_ids = rep.entity_ids.clone();
                        self.selection = rep.entity_ids.into_iter().map(ItemRef::Entity).collect();
                        self.canvas.selected_group = None;
                        self.canvas.zoom_to = Some(zoom_ids);
                        self.toast(
                            format!(
                                "Found {n_cyc} closed loop{} ({n_ent} entities, {n_rel} links)",
                                if n_cyc == 1 { "" } else { "s" }
                            ),
                            Tone::Info,
                        );
                        return;
                    }
                    None => {
                        let msg = if sel.is_empty() {
                            "No closed loops found in this case."
                        } else {
                            "No closed loops involve the selected item(s)."
                        };
                        self.toast(msg, Tone::Info);
                        return;
                    }
                }
            }
            SelectTool::Invert => {
                let all: Vec<Id> = case.entities.iter().filter(|e| e.review.status != ReviewStatus::Rejected).map(|e| e.id).collect();
                ops::invert(&all, &sel)
            }
            SelectTool::OfType(k) => ops::of_type(case, k),
        };
        let n = ids.len();
        self.selection = ids.into_iter().map(ItemRef::Entity).collect();
        self.canvas.selected_group = None;
        if n == 0 {
            self.toast("Nothing matched", Tone::Info);
        }
    }

    fn apply_layout(&mut self, kind: LayoutKind, sel_only: bool) {
        self.view = View::Canvas;
        self.canvas.last_layout = Some(kind);
        if kind == LayoutKind::Force {
            self.canvas.paused = false;
        }
        // Demo cases share one temporary file, so they record nothing.
        if let Some(path) = self.doc.as_ref().filter(|_| self.demo.demo.is_none()).map(|d| d.path.to_string_lossy().to_string()) {
            let before = self.prefs.hierarchy_cases.get(&path).cloned();
            let now = match kind {
                LayoutKind::Hierarchical => Some("td".to_string()),
                LayoutKind::HierarchicalLR => Some("lr".to_string()),
                _ => None,
            };
            if before != now {
                match now {
                    Some(v) => self.prefs.hierarchy_cases.insert(path, v),
                    None => self.prefs.hierarchy_cases.remove(&path),
                };
                self.prefs.save();
            }
        }
        let sel_vec = self.selected_ids();
        let sel: HashSet<Id> = sel_vec.iter().copied().collect();
        let spacing = self.canvas.spacing;
        let respect_pins = self.canvas.respect_pins;
        let l = &mut self.canvas.layout;
        l.set_spacing(spacing);
        // Unless the analyst explicitly turned on "Keep pinned items fixed", an
        // explicit Layout command clears stale pins on its target items so moving
        // an item by hand never breaks future layouts.
        if !respect_pins {
            for n in &mut l.nodes {
                if !sel_only || sel.contains(&n.id) {
                    n.pinned = false;
                }
            }
        }
        let target: Vec<(Id, f32, f32)> = l
            .nodes
            .iter()
            .filter(|n| !sel_only || sel.contains(&n.id))
            .filter(|n| !respect_pins || !n.pinned)
            .map(|n| (n.id, n.w, n.h))
            .collect();
        if target.is_empty() {
            self.toast("All target items are pinned — unpin them or uncheck 'Keep pinned items fixed' in Layout.", Tone::Info);
            return;
        }
        let ids: HashSet<Id> = target.iter().map(|t| t.0).collect();
        let center = {
            let k = target.len() as f32;
            let (sx, sy) = l.nodes.iter().filter(|n| ids.contains(&n.id)).fold((0.0, 0.0), |a, n| (a.0 + n.x, a.1 + n.y));
            if sel_only { (sx / k, sy / k) } else { (0.0, 0.0) }
        };
        let edges = l.edge_ids();
        match kind {
            LayoutKind::Block => l.apply(&graph::block_layout(&target, &edges, center, spacing)),
            LayoutKind::Radial => {
                let anchors: &[Id] = if sel_only { &[] } else { &sel_vec };
                l.apply(&graph::radial_layout(&target, &edges, anchors, center, spacing));
            }
            LayoutKind::Force => l.force(if sel_only { Some(&ids) } else { None }, respect_pins),
            LayoutKind::Grid => l.apply(&graph::grid_layout_spaced(&target, center, spacing)),
            LayoutKind::Circular => l.apply(&graph::circle_layout_ordered(&target, &edges, center, spacing)),
            LayoutKind::Hierarchical => l.apply(&graph::hierarchical_layout_spaced(&target, &edges, center, false, spacing)),
            LayoutKind::HierarchicalLR => l.apply(&graph::hierarchical_lr_layout(&target, &edges, center, spacing)),
        }
        let pos: Vec<(Id, CanvasPos)> = l.nodes.iter().map(|n| (n.id, CanvasPos { x: n.x, y: n.y, pinned: n.pinned })).collect();
        if let Some(doc) = &mut self.doc {
            doc.case.checkpoint("Layout");
            doc.case.set_positions(&pos);
        }
        self.mark_dirty();
        if !sel_only {
            self.canvas.fit_requested = true;
        }
    }

    pub fn run_lookup(&mut self, id: &str, items: &[ItemRef]) {
        self.ensure_key_for_lookup(id);
        let Some(lookup) = self.registry.get(id) else { return };
        if let Some(why) = self.proxy_refusal(lookup.as_ref()) {
            return self.toast(why, Tone::Problem);
        }
        let Some(doc) = &mut self.doc else { return };
        let inputs: Vec<RunInput> = items
            .iter()
            .filter_map(|i| match i {
                ItemRef::Entity(eid) => doc.case.entity(*eid),
                _ => None,
            })
            .filter(|e| bananalyst_core::model::accepts_item(&lookup.spec().accepts, e.kind, &e.value))
            .map(|e| {
                let (file, file_blob) = plugins::input_file_ref(&doc.case, e);
                RunInput { entity_id: Some(e.id), kind: e.kind, value: e.value.clone(), file, file_blob }
            })
            .collect();
        let mode = doc.case.settings.results_mode;
        match doc.case.begin_run(lookup.spec(), inputs) {
            Ok(ticket) => {
                self.engine.spawn(ticket, lookup.clone());
                let where_to = if mode == ResultsMode::Canvas { "Results will appear on the canvas." } else { "Results will land in the Review Queue." };
                if mode == ResultsMode::ReviewQueue {
                    self.prefs.show_queue = true;
                }
                self.mark_dirty();
                self.toast(format!("{} is running in the background. {where_to}", lookup.spec().name), Tone::Info);
            }
            Err(e) => {
                self.mark_dirty();
                self.toast(e.to_string(), Tone::Problem);
            }
        }
    }

    fn import_watchlist(&mut self) {
        let Some(path) = rfd::FileDialog::new().add_filter("CSV or text", &["csv", "txt", "tsv"]).pick_file() else { return };
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => return self.toast(format!("Could not read the file: {e}"), Tone::Problem),
        };
        let name = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "Watch-list".into());
        let entries = bananalyst_core::import::watchlist_entries(&String::from_utf8_lossy(&bytes));
        if entries.is_empty() {
            return self.toast("No addresses or values were found in that file.", Tone::Problem);
        }
        let n = entries.len();
        let file = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        self.step("Load watch-list", |c| {
            c.add_watchlist_from_file(&name, entries, &file, &bytes);
            Ok(())
        });
        self.toast(format!("Watch-list \u{201c}{name}\u{201d} loaded: {n} entries. Matches are highlighted in the risk colour."), Tone::Info);
    }

    fn merge_case_picker(&mut self) {
        if self.doc.is_none() {
            return;
        }
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Bananalyst case", &["bcase"])
            .set_directory(prefs::cases_dir())
            .pick_file()
        else {
            return;
        };
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => return self.toast(format!("Could not read case file: {e}"), Tone::Problem),
        };
        if !casefile::is_encrypted(&bytes) {
            match casefile::open_plain(&bytes) {
                Ok(other) => self.apply_merged_case(other, &path),
                Err(e) => self.toast(format!("Could not open case to merge: {e}"), Tone::Problem),
            }
            return;
        }
        if casefile::uses_master_key(&bytes) {
            if let Some(mk) = &self.master {
                if let Ok((other, _)) = casefile::open_with_master(&bytes, mk) {
                    self.apply_merged_case(other, &path);
                    return;
                }
            }
        }
        self.dialog = Some(Dialog::MergeCaseUnlock { path, pass: String::new(), error: None });
    }

    pub fn merge_case_with_passphrase(&mut self, path: &std::path::Path, secret: &str) -> Result<(), String> {
        let bytes = std::fs::read(path).map_err(|e| format!("Could not read case file: {e}"))?;
        let (other, _) = casefile::open(&bytes, secret).map_err(|e| e.to_string())?;
        self.apply_merged_case(other, path);
        Ok(())
    }

    fn apply_merged_case(&mut self, other: Case, path: &std::path::Path) {
        let bak_name = if let Some(cur_path) = self.doc.as_ref().filter(|d| !d.is_sample && d.path.exists()).map(|d| d.path.clone()) {
            // Without this the backup would not be the case as it is now.
            if !self.save() {
                return;
            }
            casefile::create_backup(&cur_path)
                .ok()
                .and_then(|b| b.file_name().map(|n| n.to_string_lossy().into_owned()))
        } else {
            None
        };
        let file_name = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "case.bcase".into());
        let mut summary_out = None;
        self.step("Merge case", |c| {
            let s = c.merge_case(&other, &file_name).map_err(|e| e.to_string())?;
            summary_out = Some(s);
            Ok(())
        });
        if let Some(s) = summary_out {
            self.canvas.reload_positions = true;
            let bak_suffix = bak_name.map(|b| format!(" (backup saved to {b})")).unwrap_or_default();
            self.toast(
                format!(
                    "Merged \u{201c}{}\u{201d}: +{} entities ({} merged), +{} links, +{} evidence, +{} claims{bak_suffix}",
                    s.source_case_name,
                    s.entities_added,
                    s.entities_deduplicated,
                    s.relationships_added,
                    s.evidence_added,
                    s.claims_added
                ),
                Tone::Info,
            );
        }
    }

    fn save_evidence_copy(&mut self, id: Id) {
        let Some(case) = self.case() else { return };
        let Some(ev) = case.evidence_item(id) else { return };
        let Some(bytes) = case.blobs.get(&ev.sha256) else { return };
        let name = bananalyst_core::report::asset_name(ev);
        if let Some(path) = rfd::FileDialog::new().set_file_name(&name).save_file() {
            let r = std::fs::write(&path, bytes);
            let sha = ev.sha256.clone();
            match r {
                Ok(()) => {
                    self.with_case(|c| {
                        c.log("evidence_copy_saved", serde_json::json!({"evidence_id": id, "sha256": sha}));
                        Ok(())
                    });
                    self.toast("Saved a copy of the evidence", Tone::Info);
                }
                Err(e) => self.toast(format!("Could not save: {e}"), Tone::Problem),
            }
        }
    }

    fn save_c2pa_signed_copy(&mut self, id: Id) {
        let Some(case) = self.case() else { return };
        let Some(ev) = case.evidence_item(id).cloned() else { return };
        let Some(bytes) = case.blobs.get(&ev.sha256).map(|b| b.to_vec()) else { return };
        let Some(format) = bananalyst_core::c2pa_check::detect_format(&bytes, ev.media_type.as_deref()) else {
            self.toast("C2PA signing is supported for PNG, JPEG, WebP, TIFF, AVIF, HEIC, MP4, WAV, and PDF assets.", Tone::Problem);
            return;
        };
        let Some(seed) = prefs::get_signing_seed() else {
            self.toast(
                format!(
                    "Generate an analyst signing key in Settings first (stored in {}) to embed C2PA Content Credentials.",
                    crate::style::KEYRING_NAME
                ),
                Tone::Problem,
            );
            return;
        };
        let analyst = case.analyst.clone();
        let creds = bananalyst_core::c2pa_check::C2paSigningCredentials::from_ed25519_seed(&seed, &analyst);
        let title_out = self.for_report(ev.title.clone());
        let url_out = ev.url.as_ref().map(|u| self.for_report(u.clone()));
        let final_url_out = ev.final_url.as_ref().map(|u| self.for_report(u.clone()));
        let meta = bananalyst_core::c2pa_check::CaptureC2paMetadata {
            role: bananalyst_core::c2pa_check::C2paSignRole::ExportedEvidenceCopy,
            title: title_out,
            url: url_out,
            final_url: final_url_out,
            captured_at: bananalyst_core::util::rfc3339(&ev.retrieved_at),
            companion_wacz_sha256: None,
            companion_text_sha256: None,
            source_sha256: Some(ev.sha256.clone()),
            analyst_key_fingerprint: Some(creds.key_fingerprint.clone()),
        };
        let signed = match bananalyst_core::c2pa_check::sign_asset_bytes(&bytes, format, &creds, &meta) {
            Ok(b) => b,
            Err(e) => {
                self.toast(format!("Could not sign C2PA copy: {e}"), Tone::Problem);
                return;
            }
        };
        let ext = bananalyst_core::report::extension_for(&ev);
        let default_name = format!("{}-c2pa.{ext}", bananalyst_core::util::short_hash(&ev.sha256));
        if let Some(path) = rfd::FileDialog::new().set_file_name(&default_name).save_file() {
            let signed_sha = bananalyst_core::util::sha256_hex(&signed);
            match std::fs::write(&path, &signed) {
                Ok(()) => {
                    self.with_case(|c| {
                        c.log(
                            "evidence_c2pa_copy_saved",
                            serde_json::json!({
                                "evidence_id": id,
                                "source_sha256": ev.sha256,
                                "signed_sha256": signed_sha,
                                "key_fingerprint": creds.key_fingerprint,
                            }),
                        );
                        Ok(())
                    });
                    self.toast("Saved C2PA-signed copy (original evidence in case is untouched)", Tone::Info);
                }
                Err(e) => self.toast(format!("Could not save signed copy: {e}"), Tone::Problem),
            }
        }
    }

    pub fn export_bundle(&mut self, as_zip: bool, sign: bool, timestamp_manifest: bool) {
        let signing_seed = if sign {
            match prefs::get_signing_seed() {
                Some(seed) => Some(seed),
                None => {
                    self.toast(
                        format!(
                            "Could not read your analyst signing key from {} \u{2014} bundle was not exported",
                            crate::style::KEYRING_NAME
                        ),
                        Tone::Problem,
                    );
                    return;
                }
            }
        } else {
            None
        };
        let Some(doc) = &mut self.doc else { return };
        let tsa_url = if timestamp_manifest { doc.case.settings.tsa_url.clone() } else { None };
        let opts = bundle::BundleOptions {
            signing_seed,
            tsa: tsa_url.map(|u| bundle::BundleTsa::Http(self.engine.net.as_ref(), u)),
        };
        let built = bundle::build_with_options(&mut doc.case, opts);
        let b = built.bundle;
        let result = if as_zip {
            rfd::FileDialog::new().set_file_name(format!("{}.zip", b.name)).add_filter("Zip", &["zip"]).save_file().map(|p| bundle::write_zip(&b, &p).map(|_| p))
        } else {
            rfd::FileDialog::new().set_title("Choose where to create the bundle folder").pick_folder().map(|p| bundle::write_folder(&b, &p))
        };
        match result {
            Some(Ok(path)) => {
                bundle::record_export(&mut doc.case, &b, as_zip);
                let sha = b.manifest_sha256();
                let mut msg = format!("Evidence Bundle written to {}. Manifest SHA-256 {}", path.display(), bananalyst_core::util::short_hash(&sha));
                if let Some(fp) = &built.signed_fingerprint {
                    msg.push_str(&format!(", signed ({})", bananalyst_core::util::short_hash(fp)));
                }
                if built.manifest_timestamped {
                    msg.push_str(", time-stamp token attached");
                } else if let Some(err) = &built.timestamp_error {
                    msg.push_str(&format!(" (time-stamp skipped: {err})"));
                }
                self.toast(msg, Tone::Info);
            }
            Some(Err(e)) => self.toast(format!("Export failed: {e}"), Tone::Problem),
            None => {
                doc.case.log("bundle_export_cancelled", serde_json::json!({"bundle": b.name}));
            }
        }
        self.mark_dirty();
    }

    pub fn start_timestamp_evidence(&mut self, evidence_id: Id) {
        let Some(case) = self.case() else { return };
        let Some(tsa_url) = case.settings.tsa_url.clone() else {
            self.toast("Configure an RFC 3161 time-stamp server in Settings first", Tone::Problem);
            return;
        };
        let Some(sha) = case.evidence_item(evidence_id).map(|e| e.sha256.clone()) else { return };
        let (net, opening) = (self.engine.net.clone(), self.openings);
        self.in_background(
            "The time-stamp",
            move || capture::timestamp_evidence_hash(&net, &tsa_url, &sha),
            move |result| Bg::ForCase { opening, work: CaseWork::Timestamped { evidence_id, result } },
        );
    }

    fn start_ai_job(&mut self, label: &str, job: Result<bananalyst_core::ai::AiJob, bananalyst_core::ai::AiError>) {
        let job = match job {
            Ok(j) => j,
            Err(e) => {
                self.assistant.last_error = Some(e.to_string());
                self.toast(e.to_string(), Tone::Problem);
                return;
            }
        };
        if let Some(doc) = &mut self.doc {
            if let Err(e) = doc.case.check_ai_policy(&job.config) {
                self.mark_dirty();
                self.assistant.last_error = Some(e.to_string());
                self.toast(e.to_string(), Tone::Problem);
                return;
            }
        }
        let api_key = job.config.backend.api_key_name().and_then(|k| {
            if let Some(v) = self.loaded_keys.get(k).cloned() {
                return Some(v);
            }
            if !self.prefs.saved_keys.contains(k) && !job.config.backend.requires_api_key() {
                return None;
            }
            let v = prefs::get_secret(k)?;
            self.loaded_keys.insert(k.to_string(), v.clone());
            if self.prefs.saved_keys.insert(k.to_string()) {
                self.prefs.save();
            }
            Some(v)
        });
        if job.config.backend.requires_api_key() && api_key.as_deref().map(str::trim).unwrap_or("").is_empty() {
            let msg = format!("Add an API key for {} in Settings > Sources first", job.config.backend.label());
            self.assistant.last_error = Some(msg.clone());
            self.toast(msg, Tone::Problem);
            return;
        }
        self.assistant.request_seq = self.assistant.request_seq.wrapping_add(1);
        let seq = self.assistant.request_seq;
        self.assistant.cancel_active();
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.assistant.active_cancel = Some(cancel.clone());
        self.assistant.running = Some(label.to_string());
        self.assistant.started_at = Some(Instant::now());
        self.assistant.live_phase = format!("Starting {label}...");
        self.assistant.last_error = None;
        let (net, tx, ctx) = (self.engine.net.clone(), self.bg_tx.clone(), self.ctx.clone());
        let work = move || {
            let transport = bananalyst_core::ai::HttpTransport { net: &net, cancel: Some(cancel) };
            bananalyst_core::ai::execute_job_with(&job, &transport, Some(&net), api_key.as_deref(), &|progress| {
                let _ = tx.send(Bg::AiProgress { seq, progress });
                ctx.request_repaint();
            })
            .map_err(|e| e.to_string())
        };
        self.in_background("The assistant", work, move |result| Bg::AiFinished { seq, result });
    }

    /// Effective AI config with optional `BANANALYST_OLLAMA_*` environment overrides applied.
    pub fn effective_ai_config(&self) -> bananalyst_core::ai::AiConfig {
        self.prefs.ai.with_env_overrides()
    }

    /// Text for a report or an interoperability export: payment card numbers
    /// masked to the first 6 and last 4 digits when Mask card numbers is on.
    pub fn for_report(&self, text: String) -> String {
        if self.mask_cards {
            bananalyst_core::extract::mask_cards_in(&text)
        } else {
            text
        }
    }

    pub fn export_stix(&mut self) {
        let Some(case) = self.case() else { return };
        let json = match bananalyst_core::export::export_stix_21(case, false) {
            Ok(j) => self.for_report(j),
            Err(e) => return self.toast(format!("STIX export failed: {e}"), Tone::Problem),
        };
        let masked = self.mask_cards;
        let name = format!("{}.stix.json", bananalyst_core::util::safe_file_name(&case.name));
        if let Some(path) = rfd::FileDialog::new().set_file_name(&name).add_filter("STIX 2.1 JSON", &["json"]).save_file() {
            match std::fs::write(&path, json.as_bytes()) {
                Ok(()) => {
                    let sha = bananalyst_core::util::sha256_hex(json.as_bytes());
                    self.with_case(|c| {
                        c.log("stix_exported", serde_json::json!({"sha256": sha, "cards_masked": masked}));
                        Ok(())
                    });
                    self.toast(format!("STIX 2.1 bundle written to {}", path.display()), Tone::Info);
                }
                Err(e) => self.toast(format!("Could not save: {e}"), Tone::Problem),
            }
        }
    }

    pub fn export_csv(&mut self) {
        let Some(case) = self.case() else { return };
        let ents = self.for_report(bananalyst_core::export::export_entities_csv(case, false));
        let rels = self.for_report(bananalyst_core::export::export_relationships_csv(case, false));
        let masked = self.mask_cards;
        let base = bananalyst_core::util::safe_file_name(&case.name);
        if let Some(dir) = rfd::FileDialog::new().set_title("Choose folder for CSV export").pick_folder() {
            let p1 = dir.join(format!("{base}-entities.csv"));
            let p2 = dir.join(format!("{base}-relationships.csv"));
            match std::fs::write(&p1, ents.as_bytes()).and_then(|_| std::fs::write(&p2, rels.as_bytes())) {
                Ok(()) => {
                    let sha = bananalyst_core::util::sha256_hex(ents.as_bytes());
                    self.with_case(|c| {
                        c.log("csv_exported", serde_json::json!({"entities_sha256": sha, "cards_masked": masked}));
                        Ok(())
                    });
                    self.toast(format!("Exported entities & relationships CSV to {}", dir.display()), Tone::Info);
                }
                Err(e) => self.toast(format!("Could not save CSV: {e}"), Tone::Problem),
            }
        }
    }

    pub fn export_graphml(&mut self) {
        let Some(case) = self.case() else { return };
        let xml = self.for_report(bananalyst_core::export::export_graphml(case, false));
        let masked = self.mask_cards;
        let name = format!("{}.graphml", bananalyst_core::util::safe_file_name(&case.name));
        if let Some(path) = rfd::FileDialog::new().set_file_name(&name).add_filter("GraphML", &["graphml", "xml"]).save_file() {
            match std::fs::write(&path, xml.as_bytes()) {
                Ok(()) => {
                    let sha = bananalyst_core::util::sha256_hex(xml.as_bytes());
                    self.with_case(|c| {
                        c.log("graphml_exported", serde_json::json!({"sha256": sha, "cards_masked": masked}));
                        Ok(())
                    });
                    self.toast(format!("GraphML written to {}", path.display()), Tone::Info);
                }
                Err(e) => self.toast(format!("Could not save: {e}"), Tone::Problem),
            }
        }
    }

    pub fn export_obsidian(&mut self) {
        let Some(case) = self.case().cloned() else { return };
        let masked = self.mask_cards;
        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
            match bananalyst_core::export::write_obsidian_vault(&case, &dir, true, masked) {
                Ok(root) => {
                    self.with_case(|c| {
                        c.log(
                            "obsidian_vault_exported",
                            serde_json::json!({"path": root.display().to_string(), "cards_masked": masked}),
                        );
                        Ok(())
                    });
                    self.toast(format!("Obsidian vault written to {}", root.display()), Tone::Info);
                }
                Err(e) => self.toast(format!("Could not export Obsidian vault: {e}"), Tone::Problem),
            }
        }
    }

    pub fn export_svg(&mut self) {
        let Some(case) = self.case() else { return };
        let masked = self.mask_cards;
        let svg = bananalyst_core::export::export_canvas_svg(case, &self.pal, false, masked);
        let raw_name = if masked {
            bananalyst_core::extract::mask_cards_in(&case.name)
        } else {
            case.name.clone()
        };
        let name = format!("{}.svg", bananalyst_core::util::safe_file_name(&raw_name));
        if let Some(path) = rfd::FileDialog::new().set_file_name(&name).add_filter("SVG diagram", &["svg"]).save_file() {
            match std::fs::write(&path, svg.as_bytes()) {
                Ok(()) => {
                    let sha = bananalyst_core::util::sha256_hex(svg.as_bytes());
                    self.with_case(|c| {
                        c.log("canvas_svg_exported", serde_json::json!({"sha256": sha, "cards_masked": masked}));
                        Ok(())
                    });
                    self.toast(format!("Canvas SVG saved to {}", path.display()), Tone::Info);
                }
                Err(e) => self.toast(format!("Could not save SVG: {e}"), Tone::Problem),
            }
        }
    }

    pub fn start_capture(&mut self, url: &str) -> Result<(), String> {
        let Some(doc) = &mut self.doc else { return Err("no case is open".into()) };
        let r = capture::begin_web_capture(&mut doc.case, url);
        self.mark_dirty();
        let ticket = r.map_err(|e| e.to_string())?;
        let (net, opening) = (self.engine.net.clone(), self.openings);
        self.busy = Some(format!("Capturing {}\u{2026}", ticket.url));
        self.in_background("The capture", move || capture::fetch_web_capture(&net, &ticket), move |r| Bg::ForCase { opening, work: CaseWork::Captured(r) });
        Ok(())
    }

    pub fn start_rendered_capture(&mut self, url: &str, take_screenshot: bool, sign_c2pa: bool) -> Result<(), String> {
        let browser = bananalyst_core::web_capture::resolve_browser(self.prefs.capture_browser_path.as_deref())
            .ok_or_else(|| "No Chrome, Brave, Chromium, Edge, or Vivaldi browser was found. Set a custom browser path in Settings or use Zero-script raw HTTP.".to_string())?;
        let (r, proxy_url, user_agent, analyst) = {
            let Some(doc) = &mut self.doc else { return Err("no case is open".into()) };
            let r = capture::begin_web_capture(&mut doc.case, url);
            let proxy_url = doc.case.settings.proxy_url.clone();
            let user_agent = match &doc.case.settings.user_agent {
                UserAgentProfile::Bananalyst => None,
                UserAgentProfile::DesktopBrowser => Some(bananalyst_core::net::DESKTOP_USER_AGENT.to_string()),
                UserAgentProfile::Custom { value } => {
                    let t = value.trim();
                    if t.is_empty() { None } else { Some(t.to_string()) }
                }
            };
            let analyst = doc.case.analyst.clone();
            (r, proxy_url, user_agent, analyst)
        };
        self.mark_dirty();
        let ticket = r.map_err(|e| e.to_string())?;
        let c2pa_signer = if take_screenshot && sign_c2pa {
            prefs::get_signing_seed().map(|seed| bananalyst_core::c2pa_check::C2paSigningCredentials::from_ed25519_seed(&seed, &analyst))
        } else {
            None
        };
        let opts = bananalyst_core::web_capture::RenderedCaptureOptions {
            browser_path: browser.path,
            proxy_url,
            user_agent,
            analyst,
            take_screenshot,
            c2pa_signer,
            settle_secs: 2,
            timeout_secs: 60,
            allow_loopback_for_tests: false,
        };
        let (net, opening) = (self.engine.net.clone(), self.openings);
        self.busy = Some(format!("Preserving {} ({})\u{2026}", ticket.url, browser.name));
        self.in_background(
            "The capture",
            move || bananalyst_core::web_capture::fetch_rendered_web_capture(&net, &ticket, &opts),
            move |r| Bg::ForCase { opening, work: CaseWork::RenderedCaptured(Box::new(r)) },
        );
        Ok(())
    }

    // ----- keyboard -------------------------------------------------------------

    pub fn shortcuts(&mut self, ctx: &egui::Context) {
        let cmd = Modifiers::COMMAND;
        let shift = Modifiers::COMMAND | Modifiers::SHIFT;
        let alt = Modifiers::COMMAND | Modifiers::ALT;
        if self.dialog.is_some() || self.palette.is_some() {
            return;
        }
        let typing = ctx.memory(|m| m.focused().is_some());
        // Shift and Alt variants come before the plain ones: a plain shortcut
        // would also match its Shift variant.
        #[cfg(target_os = "macos")]
        let sidebar_keys = KeyboardShortcut::new(Modifiers::COMMAND | Modifiers::CTRL, Key::S);
        #[cfg(not(target_os = "macos"))]
        let sidebar_keys = KeyboardShortcut::new(shift, Key::S);
        let mut pairs: Vec<(KeyboardShortcut, Action)> = vec![
            (sidebar_keys, Action::ToggleSidebar),
            (KeyboardShortcut::new(alt, Key::I), Action::ToggleInspector),
            (KeyboardShortcut::new(shift, Key::R), Action::BottomPanel(BottomTab::Queue)),
            (KeyboardShortcut::new(shift, Key::G), Action::FindStep(-1)),
            (KeyboardShortcut::new(cmd, Key::G), Action::FindStep(1)),
            (KeyboardShortcut::new(alt, Key::Plus), Action::TextSize(0.1)),
            (KeyboardShortcut::new(alt, Key::Equals), Action::TextSize(0.1)),
            (KeyboardShortcut::new(alt, Key::Minus), Action::TextSize(-0.1)),
            (KeyboardShortcut::new(alt, Key::Num0), Action::TextSize(0.0)),
            (KeyboardShortcut::new(cmd, Key::Plus), Action::CanvasZoom(1.25)),
            (KeyboardShortcut::new(cmd, Key::Equals), Action::CanvasZoom(1.25)),
            (KeyboardShortcut::new(cmd, Key::Minus), Action::CanvasZoom(0.8)),
            (KeyboardShortcut::new(cmd, Key::Num0), Action::CanvasZoom(0.0)),
            (KeyboardShortcut::new(cmd, Key::W), Action::CloseCase),
            (KeyboardShortcut::new(cmd, Key::K), Action::ShowPalette),
            (KeyboardShortcut::new(cmd, Key::N), Action::NewCase),
            (KeyboardShortcut::new(cmd, Key::O), Action::OpenCase),
            (KeyboardShortcut::new(cmd, Key::S), Action::Save),
            (KeyboardShortcut::new(shift, Key::F), Action::CaseSearch),
            (KeyboardShortcut::new(shift, Key::V), Action::PasteText),
            (KeyboardShortcut::new(shift, Key::C), Action::Capture),
            (KeyboardShortcut::new(cmd, Key::E), Action::Export),
            (KeyboardShortcut::new(alt, Key::Q), Action::ToggleQuiet),
            (KeyboardShortcut::new(shift, Key::L), Action::ToggleTheme),
            (KeyboardShortcut::new(cmd, Key::Num1), Action::SetView(View::Canvas)),
            (KeyboardShortcut::new(cmd, Key::Num2), Action::SetView(View::Table)),
            (KeyboardShortcut::new(cmd, Key::Num3), Action::SetView(View::Timeline)),
            (KeyboardShortcut::new(cmd, Key::Num4), Action::SetView(View::MoneyFlow)),
            (KeyboardShortcut::new(cmd, Key::Num5), Action::SetView(View::Report)),
            (KeyboardShortcut::new(shift, Key::A), Action::AddEntity),
            (KeyboardShortcut::new(cmd, Key::Comma), Action::Settings),
            (KeyboardShortcut::new(shift, Key::P), Action::Plugins),
            (KeyboardShortcut::new(shift, Key::M), Action::ToggleMinimap),
            (KeyboardShortcut::new(cmd, Key::Slash), Action::Shortcuts),
        ];
        if !typing {
            pairs.push((KeyboardShortcut::new(shift, Key::Z), Action::Redo));
            pairs.push((KeyboardShortcut::new(cmd, Key::Z), Action::Undo));
        }
        for (sc, action) in pairs {
            if ctx.input_mut(|i| i.consume_shortcut(&sc)) {
                self.actions.push(action);
            }
        }
        if ctx.input_mut(|i| i.consume_shortcut(&KeyboardShortcut::new(cmd, Key::L))) {
            self.palette = Some(palette::PaletteState::with_query(if self.selection.is_empty() { "add " } else { "run " }));
        }
    }

    pub fn refresh_watch(&mut self) {
        if let Some(doc) = &self.doc {
            let sig = doc.sig();
            if sig != self.watch_sig {
                self.watch = doc.case.watch_index();
                self.watch_sig = sig;
            }
        }
    }
}
