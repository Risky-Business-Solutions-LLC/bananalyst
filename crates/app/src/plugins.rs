//! The Plugins screen: every command-line tool (shipped and the analyst's
//! own) and every plugin, with its status, install hint, inputs and outputs,
//! whether it contacts the target, an enable switch, a custom program path,
//! a Test button, and the live run log. Plus "Add your own tool".

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use bananalyst_core::case::Case;
use bananalyst_core::install::program_name;
use bananalyst_core::lookup::Lookup;
use bananalyst_core::model::*;
use bananalyst_core::tools::{self, KeySpec, OutputSpec, ProcessOutput, ProxySpec, RunLog, TestSpec, ToolLookup, ToolManifest, TOOL_FILE, TOOL_PROTOCOL};
use bananalyst_core::util::guarded;
use eframe::egui::{self, RichText};
use egui_phosphor::regular as icon;

use crate::app::{App, Tone};
use crate::prefs::{self, Prefs};
use crate::style::{self, c, kind_icon};

#[derive(Clone, Debug, PartialEq)]
pub enum ToolStatus {
    Installed(PathBuf),
    NotInstalled,
    Broken(String),
}

#[derive(Clone, Debug)]
pub struct ToolEntry {
    pub manifest: ToolManifest,
    pub status: ToolStatus,
    pub shipped: bool,
    pub enabled: bool,
}

#[derive(Default)]
pub struct ToolSet {
    pub entries: Vec<ToolEntry>,
    /// Manifest files that could not be read.
    pub broken: Vec<(PathBuf, String)>,
}

/// The run log shared by every tool run in this session.
pub fn run_log() -> Arc<RunLog> {
    static LOG: OnceLock<Arc<RunLog>> = OnceLock::new();
    LOG.get_or_init(|| Arc::new(RunLog::default())).clone()
}

impl ToolSet {
    /// Load every tool. With `check`, programs are run once to check they
    /// start and are the right tool (cached); without it, earlier results
    /// are used and unchecked programs are assumed fine until checked.
    pub fn load(prefs: &Prefs, check: bool) -> ToolSet {
        let mut set = ToolSet::default();
        let mut manifests: Vec<(ToolManifest, bool)> = tools::shipped().into_iter().map(|m| (m, true)).collect();
        if let Some(dir) = prefs::plugins_dir() {
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for e in rd.flatten() {
                    let f = e.path().join(TOOL_FILE);
                    if !f.is_file() {
                        continue;
                    }
                    match std::fs::read_to_string(&f).map_err(|e| e.to_string()).and_then(|t| ToolManifest::parse(&t).map_err(|e| e.to_string())) {
                        Ok(m) => {
                            manifests.retain(|(x, _)| x.id != m.id);
                            manifests.push((m, false));
                        }
                        Err(err) => set.broken.push((f, err)),
                    }
                }
            }
        }
        for (m, shipped) in manifests {
            let custom = prefs.tool_paths.get(&m.id).cloned();
            let status = detect(&m, custom.as_deref(), check);
            let enabled = prefs.tool_enabled.get(&m.id).copied().unwrap_or(m.enabled_by_default);
            set.entries.push(ToolEntry { manifest: m, status, shipped, enabled });
        }
        set
    }

    /// The tools that are installed and switched on, as lookups. Uses only
    /// already-loaded session keys so startup never touches the OS Keychain.
    pub fn enabled_lookups(&self, loaded_keys: &std::collections::HashMap<String, String>) -> Vec<Arc<dyn Lookup>> {
        self.entries
            .iter()
            .filter(|e| e.enabled)
            .filter_map(|e| match &e.status {
                ToolStatus::Installed(p) => {
                    let key = e.manifest.key.as_ref().and_then(|_| loaded_keys.get(&KeySpec::secret_name(&e.manifest.id)).cloned());
                    Some(Arc::new(ToolLookup::new(e.manifest.clone(), p.clone(), run_log()).with_key(key)) as Arc<dyn Lookup>)
                }
                _ => None,
            })
            .collect()
    }

    pub fn enabled_count(&self) -> usize {
        self.entries.iter().filter(|e| e.enabled && matches!(e.status, ToolStatus::Installed(_))).count()
    }
}

/// A tool ready to run, with its API key from the Keychain when it needs one.
pub fn tool_lookup(m: &ToolManifest, program: &std::path::Path) -> ToolLookup {
    let key = m.key.as_ref().and_then(|_| prefs::get_secret(&KeySpec::secret_name(&m.id)));
    ToolLookup::new(m.clone(), program.to_path_buf(), run_log()).with_key(key)
}

/// Save a tool's API key in the Keychain and, when the tool stores keys
/// itself (`shodan init KEY`), give it the key once in the background,
/// through the open case's `proxy` if it has one.
pub fn save_key(m: &ToolManifest, program: Option<PathBuf>, key: &str, proxy: Option<String>, ctx: egui::Context) -> Result<String, String> {
    let key = key.trim().to_string();
    prefs::set_secret(&KeySpec::secret_name(&m.id), &key)?;
    let Some(spec) = &m.key else { return Ok("Key saved in the Keychain.".into()) };
    if spec.setup_args.is_empty() {
        return Ok(format!("Key saved in the Keychain; it is {}.", spec.describe()));
    }
    let Some(program) = program else { return Ok("Key saved in the Keychain. Install the tool, then save the key again to give it to the tool.".into()) };
    let t = ToolLookup::new(m.clone(), program, run_log()).with_key(Some(key));
    let name = m.name.clone();
    std::thread::spawn(move || {
        match t.setup_key(proxy.as_deref()) {
            Ok(o) if o.status == Some(0) => run_log().push(format!("[key] {name} accepted the key")),
            Ok(o) => run_log().push(format!("[key] {name} did not accept the key (exit status {}): {}", o.status.unwrap_or(-1), o.stderr.trim())),
            Err(e) => run_log().push(format!("[key] {name}: {e}")),
        }
        ctx.request_repaint();
    });
    Ok(format!("Key saved in the Keychain and given to {} with \u{201c}{}\u{201d} (see the Run log).", m.name, spec.setup_args.join(" ").replace("{key}", "\u{2022}\u{2022}\u{2022}\u{2022}")))
}

/// Find a tool's program: a custom path, then a copy Bananalyst installed,
/// then PATH and the common folders. When the manifest has an identity
/// check, programs that fail it (another program with the same name, such as
/// the Python package "httpx") are skipped.
fn detect(m: &ToolManifest, custom: Option<&std::path::Path>, check: bool) -> ToolStatus {
    if let Some(c) = custom {
        return match tools::find_program(&m.binary, Some(c)) {
            Some(p) => ToolStatus::Installed(p),
            None => ToolStatus::Broken(format!("{} is not an executable program", c.display())),
        };
    }
    let mut cands: Vec<PathBuf> = Vec::new();
    if let Some(p) = prefs::tools_root().and_then(|r| bananalyst_core::install::managed_program(&r, &m.id, &m.binary)) {
        cands.push(p);
    }
    cands.extend(tools::find_all_programs(&m.binary));
    if cands.is_empty() {
        return ToolStatus::NotInstalled;
    }
    let managed = prefs::tools_root();
    let ok = |p: &PathBuf, v: &tools::VerifySpec| -> bool {
        // Copies Bananalyst installed were checked when installed.
        if managed.as_ref().map(|r| p.starts_with(r)).unwrap_or(false) {
            return true;
        }
        if check { tools::verify_program(p, v) } else { tools::verified(p) != Some(false) }
    };
    match &m.verify {
        None => ToolStatus::Installed(cands.remove(0)),
        Some(v) => match cands.iter().find(|p| ok(p, v)) {
            Some(p) => ToolStatus::Installed(p.clone()),
            None => ToolStatus::Broken(format!(
                "found {}, but it does not start (missing or mismatched dependencies) or is a different program with the same name. Press Install to set up a working copy",
                cands[0].display()
            )),
        },
    }
}

pub type InputFileRef = (Option<String>, Option<(String, Arc<Vec<u8>>)>);

/// For tools that read a file (exiftool): either an existing path on disk
/// (`file.path`) or an in-memory `(asset_name, bytes)` handle from the case's
/// blob store. Bytes are never written to a persistent temporary folder; the
/// tool runner stages them ephemerally (0600) inside its private working dir
/// and deletes them immediately on exit.
pub fn input_file_ref(case: &Case, e: &Entity) -> InputFileRef {
    if e.kind != EntityKind::Document {
        return (None, None);
    }
    if let Some(p) = e.property("file.path").filter(|p| std::path::Path::new(p).is_file()) {
        return (Some(p.to_string()), None);
    }
    for id in case.evidence_for(bananalyst_core::case::ItemRef::Entity(e.id)) {
        let Some(ev) = case.evidence_item(id) else { continue };
        let Some(bytes) = case.blobs.get_arc(&ev.sha256) else { continue };
        return (None, Some((bananalyst_core::report::asset_name(ev), bytes)));
    }
    (None, None)
}

type InstallSlot = Arc<Mutex<Option<Result<bananalyst_core::install::Installed, String>>>>;
type GitHubSlot = Arc<Mutex<Option<Result<(bananalyst_core::install::Installed, String, bananalyst_core::inspect::Profile), String>>>>;
type InspectSlot = Arc<Mutex<Option<(bananalyst_core::inspect::Profile, String)>>>;
type TestSlot = Arc<Mutex<Option<Result<ProcessOutput, String>>>>;

/// The screen's own state.
#[derive(Default)]
pub struct PluginsState {
    pub tab: usize,
    pub installs: HashMap<String, InstallSlot>,
    pub github_url: String,
    pub github_trust: bool,
    pub github: Option<GitHubSlot>,
    pub inspecting: Option<InspectSlot>,
    /// "Inspect and update" runs for existing tools, by tool id.
    pub updating: HashMap<String, InspectSlot>,
    pub tests: HashMap<String, TestSlot>,
    pub shown_test: Option<String>,
    pub form: NewTool,
    pub message: Option<String>,
    /// Keys being typed on the tool cards, by tool id.
    pub keys: HashMap<String, String>,
    /// A field label being added in the form.
    pub new_field: String,
}

#[derive(Clone, Debug)]
pub struct NewTool {
    pub name: String,
    /// Kept when editing an existing tool, so saving replaces it.
    pub id: Option<String>,
    /// The program: a name on PATH or a full path.
    pub program: String,
    /// Each input type with its arguments (containing {input}).
    pub inputs: Vec<(EntityKind, String)>,
    pub format: usize,
    pub field: String,
    pub output: Option<EntityKind>,
    pub contacts_target: bool,
    /// Values to leave out of results (the tool's own banner addresses).
    pub ignore: Vec<String>,
    /// What inspection found, shown in the form.
    pub reasons: Vec<String>,
    pub install: Option<bananalyst_core::install::InstallSpec>,
    /// Output fields it prints and what each becomes (item type code or "property").
    pub fields: Vec<(String, String)>,
    /// The API key it needs, if any, and the key typed in the form.
    pub key: Option<KeySpec>,
    pub key_value: String,
    /// What it does in a case with a proxy: an index into [`PROXY_USES`].
    pub proxy_use: usize,
    /// The arguments that send it through the proxy (containing {proxy}).
    pub proxy_args: String,
    /// Whether the proxy variables are set too (see [`ProxySpec::env`]).
    pub proxy_env: bool,
}

/// How a tool of the analyst's own behaves in a case with a proxy.
const PROXY_USES: [&str; 3] = ["Do not run it", "Run it: it never uses the network", "Run it with these arguments"];

impl Default for NewTool {
    fn default() -> Self {
        NewTool {
            name: String::new(),
            id: None,
            program: String::new(),
            inputs: vec![(EntityKind::Username, "{input}".into())],
            format: 4,
            field: String::new(),
            output: None,
            contacts_target: false,
            ignore: Vec::new(),
            reasons: Vec::new(),
            install: None,
            fields: Vec::new(),
            key: None,
            key_value: String::new(),
            proxy_use: 0,
            proxy_args: "--proxy {proxy}".into(),
            proxy_env: true,
        }
    }
}

/// Split a command line into words without a shell: spaces separate words,
/// and quotes keep a word together.
pub fn split_command(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut any = false;
    for ch in s.chars() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '"') | (None, '\'') => {
                quote = Some(ch);
                any = true;
            }
            (None, c) if c.is_whitespace() => {
                if !cur.is_empty() || any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if !cur.is_empty() || any {
        out.push(cur);
    }
    out
}

const FORMATS: [&str; 5] = ["JSON", "JSON lines", "CSV", "One value per line", "Text: find indicators (best for most tools)"];

fn quote_arg(a: &str) -> String {
    if a.is_empty() || a.contains(char::is_whitespace) || a.contains('"') {
        format!("\"{}\"", a.replace('"', "'"))
    } else {
        a.to_string()
    }
}

impl NewTool {
    /// The form for an existing tool (to edit or update it).
    pub fn from_manifest(m: &ToolManifest, program: Option<&std::path::Path>) -> NewTool {
        let inputs: Vec<(EntityKind, String)> =
            m.input_kinds().into_iter().map(|k| (k, m.args_for(k).iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" "))).collect();
        let mut fields = Vec::new();
        let (format, field, output, ignore) = match &m.output {
            OutputSpec::Json { field, kind } => (0, field.clone().unwrap_or_default(), kind.as_deref().and_then(EntityKind::from_code), Vec::new()),
            OutputSpec::JsonLines { field, kind } => (1, field.clone().unwrap_or_default(), kind.as_deref().and_then(EntityKind::from_code), Vec::new()),
            OutputSpec::Csv { column, kind } => (2, column.clone().unwrap_or_default(), kind.as_deref().and_then(EntityKind::from_code), Vec::new()),
            OutputSpec::Lines { kind } => (3, String::new(), EntityKind::from_code(kind), Vec::new()),
            OutputSpec::Text { ignore, fields: f } => {
                fields = f.iter().map(|(a, b)| (a.clone(), b.clone())).collect();
                (4, String::new(), None, ignore.clone())
            }
            OutputSpec::Builtin { .. } => (4, String::new(), None, Vec::new()),
        };
        NewTool {
            name: m.name.clone(),
            id: Some(m.id.clone()),
            program: program.map(|p| p.display().to_string()).unwrap_or_else(|| m.binary.clone()),
            inputs,
            format,
            field,
            output,
            contacts_target: m.contacts_target,
            ignore,
            reasons: Vec::new(),
            install: m.install.clone(),
            fields,
            key: m.key.clone(),
            key_value: String::new(),
            proxy_use: if m.offline { 1 } else { m.proxy.as_ref().map(|_| 2).unwrap_or(0) },
            proxy_args: m.proxy.as_ref().map(|p| p.args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ")).unwrap_or_else(|| "--proxy {proxy}".into()),
            proxy_env: m.proxy.as_ref().map(|p| p.env).unwrap_or(true),
        }
    }

    /// Use what inspection found: its input types and their arguments, the
    /// plain-output options, and free-text reading with the tool's own
    /// addresses ignored.
    pub fn apply(&mut self, p: &bananalyst_core::inspect::Profile) {
        if !p.kinds.is_empty() {
            self.inputs = p
                .kinds
                .iter()
                .map(|(k, args)| (*k, args.iter().map(|a| quote_arg(a)).chain(p.plain_flags.iter().cloned()).collect::<Vec<_>>().join(" ")))
                .collect();
            if self.format == 3 {
                self.format = 4;
            }
        }
        if self.format == 4 {
            self.ignore = p.ignore.clone();
            if !p.fields.is_empty() {
                self.fields = p.fields.clone();
            }
        }
        if p.key.is_some() {
            self.key = p.key.clone();
        }
        self.reasons = if p.kinds.is_empty() {
            vec!["Its help did not say what it accepts: choose the input types yourself.".into()]
        } else {
            p.reasons.clone()
        };
    }

    /// Build a manifest from the form. Returns it with a custom program
    /// path when the program is a file rather than a name on PATH.
    pub fn manifest(&self) -> Result<(ToolManifest, Option<PathBuf>), String> {
        let prog = self.program.trim().trim_matches('"').to_string();
        if prog.is_empty() {
            return Err("choose the program (a name on PATH or a full path)".into());
        }
        if self.inputs.is_empty() {
            return Err("add at least one input type".into());
        }
        let path = PathBuf::from(&prog);
        let (binary, custom) = if tools::is_path(&prog) { (program_name(&path), Some(path)) } else { (prog.clone(), None) };
        let id = self.id.clone().unwrap_or_else(|| bananalyst_core::install::tool_id(&self.name));
        let mut by_kind = std::collections::BTreeMap::new();
        for (k, args) in &self.inputs {
            let a = split_command(args);
            if !a.iter().any(|x| x.contains("{input}") || x.contains("{input_file}")) {
                return Err(format!("the arguments for {} need {{input}} where the value goes", k.label().to_lowercase()));
            }
            by_kind.insert(k.code().to_string(), a);
        }
        let first = by_kind.get(self.inputs[0].0.code()).cloned().unwrap_or_default();
        let field = (!self.field.trim().is_empty()).then(|| self.field.trim().to_string());
        let kind = self.output.map(|k| k.code().to_string());
        let output = match self.format {
            0 => OutputSpec::Json { field, kind },
            1 => OutputSpec::JsonLines { field, kind },
            2 => OutputSpec::Csv { column: field, kind },
            3 => OutputSpec::Lines { kind: kind.unwrap_or_else(|| "other".into()) },
            _ => OutputSpec::Text { ignore: self.ignore.clone(), fields: self.fields.iter().filter(|f| !f.0.trim().is_empty()).map(|(a, b)| (a.trim().to_ascii_lowercase().trim_end_matches(':').to_string(), b.clone())).collect() },
        };
        let key = self.key.clone().map(|mut k| {
            if k.label.trim().is_empty() {
                k.label = format!("{} API key", self.name.trim());
            }
            k
        });
        let proxy = (self.proxy_use == 2).then(|| ProxySpec { args: split_command(&self.proxy_args), env: self.proxy_env });
        if proxy.as_ref().is_some_and(|p| !p.args.is_empty() && !p.args.iter().any(|a| a.contains("{proxy}"))) {
            return Err("the arguments for the proxy need {proxy} where its address goes".into());
        }
        let cmd: Vec<String> = self.inputs.iter().map(|(k, a)| format!("{}: {binary} {a}", k.label())).collect();
        let m = ToolManifest {
            protocol: TOOL_PROTOCOL.into(),
            id,
            name: self.name.trim().to_string(),
            version: "1".into(),
            description: format!("Added by the analyst. {}", cmd.join("; ")),
            docs: String::new(),
            install_hint: String::new(),
            binary,
            inputs: self.inputs.iter().map(|(k, _)| k.code().to_string()).collect(),
            outputs: self.output.map(|k| vec![k.code().to_string()]).unwrap_or_default(),
            contacts_target: self.contacts_target,
            contact_note: String::new(),
            enabled_by_default: true,
            args: first,
            args_by_kind: if by_kind.len() > 1 { by_kind } else { Default::default() },
            output,
            timeout_seconds: 900,
            max_output_bytes: 32 * 1024 * 1024,
            test: None,
            suggested_grade: None,
            min_interval_ms: 0,
            install: self.install.clone(),
            verify: None,
            key,
            offline: self.proxy_use == 1,
            proxy,
        };
        m.validate().map_err(|e| e.to_string())?;
        Ok((m, custom))
    }
}

/// Inspect a program in the background.
pub fn spawn_inspect(program: PathBuf, binary: String, src: Option<PathBuf>, ctx: egui::Context) -> Arc<Mutex<Option<(bananalyst_core::inspect::Profile, String)>>> {
    let slot = Arc::new(Mutex::new(None));
    let s2 = slot.clone();
    std::thread::spawn(move || {
        let r = guarded("Reading the help", || Ok(bananalyst_core::inspect::inspect_program(&program, &binary, src.as_deref()))).unwrap_or_else(|e| {
            run_log().push(format!("[inspect] {binary}: {e}"));
            Default::default()
        });
        let found = if r.0.kinds.is_empty() { "nothing recognised".to_string() } else { r.0.kinds.iter().map(|k| k.0.label()).collect::<Vec<_>>().join(", ") };
        run_log().push(format!("[inspect] {binary} accepts: {found}"));
        *s2.lock().expect("inspect slot") = Some(r);
        ctx.request_repaint();
    });
    slot
}

/// The downloaded source folder of a tool Bananalyst installed, if any: by
/// its id, or by where its program really lives (a tool saved as
/// "consensus" whose program is in `tools/consensus-osint/venv/bin`).
pub fn source_dir(id: &str, program: Option<&std::path::Path>) -> Option<PathBuf> {
    let root = prefs::tools_root()?;
    let by_id = root.join(id).join("src");
    if by_id.is_dir() {
        return Some(by_id);
    }
    let real = program?.canonicalize().ok()?;
    let root = root.canonicalize().unwrap_or(root);
    let folder = real.strip_prefix(&root).ok()?.components().next()?;
    Some(root.join(folder).join("src")).filter(|p| p.is_dir())
}

/// The analyst's own installed tools whose help has never been read: tools
/// saved before Bananalyst could inspect them kept the form's default input
/// type. Returns (id, program, binary, source folder).
pub fn needing_inspection(set: &ToolSet, prefs: &Prefs) -> Vec<(String, PathBuf, String, Option<PathBuf>)> {
    set.entries
        .iter()
        .filter(|e| !e.shipped && !prefs.tools_inspected.contains(&e.manifest.id))
        .filter_map(|e| match &e.status {
            ToolStatus::Installed(p) => Some((e.manifest.id.clone(), p.clone(), e.manifest.binary.clone(), source_dir(&e.manifest.id, Some(p)))),
            _ => None,
        })
        .collect()
}

/// The tool with what inspection found, when that should replace its saved
/// input types without asking: the saved types have nothing in common with
/// the ones found (the old form's default, such as Consensus saved as a
/// domain tool), or are some of them. A tool the analyst gave other types
/// by hand, or one that already matches, is left as it is.
pub fn auto_update(m: &ToolManifest, program: Option<&std::path::Path>, profile: &bananalyst_core::inspect::Profile) -> Option<ToolManifest> {
    let found: Vec<EntityKind> = profile.kinds.iter().map(|k| k.0).collect();
    let saved = m.input_kinds();
    if found.is_empty() {
        return None;
    }
    let same = saved.len() == found.len() && saved.iter().all(|k| found.contains(k));
    let disjoint = !saved.iter().any(|k| found.contains(k));
    let subset = saved.iter().all(|k| found.contains(k));
    if same || !(disjoint || subset) {
        return None;
    }
    let mut f = NewTool::from_manifest(m, program);
    f.apply(profile);
    f.manifest().ok().map(|(m, _)| m)
}

/// Store a tool manifest in the plugins folder.
pub fn store_manifest(m: &ToolManifest) -> Result<(), String> {
    let dir = prefs::plugins_dir().ok_or("no application folder")?.join(&m.id);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(TOOL_FILE), serde_json::to_vec_pretty(m).unwrap_or_default()).map_err(|e| e.to_string())
}

/// The Plugins screen. Returns false when it should close.
pub fn show(app: &mut App, ui: &mut egui::Ui, st: &mut PluginsState) -> bool {
    let p = app.pal;
    let case_proxy = app.engine.net.proxy_url();
    let mut keep = true;
    let mut reload = false;
    ui.horizontal(|ui| {
        ui.heading(format!("{} Plugins and tools", icon::PUZZLE_PIECE));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Done").clicked() {
                keep = false;
            }
            if ui.button(format!("{} Check again", icon::ARROW_CLOCKWISE)).on_hover_text("Look for installed tools again").clicked() {
                reload = true;
            }
        });
    });
    ui.horizontal(|ui| {
        for (i, t) in ["Command-line tools", "Add your own tool", "Run log", "Plugins"].iter().enumerate() {
            if ui.selectable_label(st.tab == i, *t).clicked() {
                st.tab = i;
            }
        }
    });
    ui.separator();
    // Finished installations.
    let done: Vec<(String, Result<bananalyst_core::install::Installed, String>)> = st
        .installs
        .iter()
        .filter_map(|(id, slot)| slot.lock().ok().and_then(|g| g.clone()).map(|r| (id.clone(), r)))
        .collect();
    for (id, r) in done {
        st.installs.remove(&id);
        match r {
            Ok(inst) => {
                app.prefs.tool_paths.insert(id.clone(), inst.program.clone());
                app.prefs.tool_enabled.insert(id.clone(), true);
                app.prefs.save();
                // A tool the analyst added: read the reinstalled program's help again and
                // correct its description (program, input types, output fields, key).
                if app.tools.entries.iter().any(|e| e.manifest.id == id && !e.shipped) {
                    let binary = program_name(&inst.program);
                    let slot = spawn_inspect(inst.program.clone(), binary, source_dir(&id, Some(&inst.program)), ui.ctx().clone());
                    st.updating.insert(id.clone(), slot);
                }
                st.message = Some(format!("Installed {id}: {}. {}", inst.program.display(), inst.notes.join(" ")));
                reload = true;
            }
            Err(e) => st.message = Some(format!("Could not install {id}: {e} (details in the Run log)")),
        }
    }
    if let Some(slot) = st.github.clone() {
        if let Some(r) = slot.lock().ok().and_then(|g| g.clone()) {
            st.github = None;
            match r {
                Ok((inst, _, _)) if app.tools.entries.iter().any(|e| e.shipped && Some(&e.manifest.id) == bananalyst_core::install::parse_github(&st.github_url).map(|x| bananalyst_core::install::tool_id(&x.1)).as_ref()) => {
                    // A tool with a ready-made description (SpiderFoot): use that, not a guess.
                    st.message = Some(format!("Installed: {}. Bananalyst already knows this tool, so it is ready in the Command-line tools list. {}", inst.program.display(), inst.notes.join(" ")));
                    st.tab = 0;
                    reload = true;
                }
                Ok((inst, name, profile)) => {
                    let repo = bananalyst_core::install::parse_github(&st.github_url).map(|x| x.1).unwrap_or(name.clone());
                    let mut f = NewTool { name: repo.clone(), id: Some(bananalyst_core::install::tool_id(&repo)), program: inst.program.display().to_string(), ..Default::default() };
                    f.install = Some(bananalyst_core::install::InstallSpec::Git { url: st.github_url.trim().to_string() });
                    f.apply(&profile);
                    st.form = f;
                    let accepts = if profile.kinds.is_empty() { "its help did not say what it accepts, so choose the input types".to_string() } else { format!("it accepts {}", profile.kinds.iter().map(|k| k.0.label().to_lowercase()).collect::<Vec<_>>().join(", ")) };
                    st.message = Some(format!("Installed {name} from GitHub and inspected it: {accepts}. Check the form below, then Save. {}", inst.notes.join(" ")));
                }
                Err(e) => st.message = Some(format!("Could not install from GitHub: {e} (details in the Run log)")),
            }
        }
    }
    // Finished "Inspect and update" runs.
    let finished: Vec<(String, (bananalyst_core::inspect::Profile, String))> =
        st.updating.iter().filter_map(|(id, slot)| slot.lock().ok().and_then(|g| g.clone()).map(|r| (id.clone(), r))).collect();
    for (id, (profile, _)) in finished {
        st.updating.remove(&id);
        let Some(entry) = app.tools.entries.iter().find(|e| e.manifest.id == id).cloned() else { continue };
        if profile.kinds.is_empty() {
            st.message = Some(format!("{}: its help did not say what it accepts. Use Edit to choose the input types.", entry.manifest.name));
            continue;
        }
        let program = match &entry.status {
            ToolStatus::Installed(p) => Some(p.clone()),
            _ => None,
        };
        let mut f = NewTool::from_manifest(&entry.manifest, program.as_deref());
        f.apply(&profile);
        match f.manifest().and_then(|(m, _)| store_manifest(&m).map(|_| m)) {
            Ok(m) => {
                app.prefs.tools_inspected.insert(m.id.clone());
                app.prefs.save();
                let kinds: Vec<String> = m.input_kinds().iter().map(|k| k.label().to_lowercase()).collect();
                st.message = Some(format!("Updated {}: it now takes {}.", m.name, kinds.join(", ")));
                reload = true;
            }
            Err(e) => st.message = Some(format!("Could not update {}: {e}", entry.manifest.name)),
        }
    }
    if let Some(m) = &st.message {
        ui.add(egui::Label::new(RichText::new(m).color(c(p.text_muted))).wrap());
    }
    match st.tab {
        0 => {
            let about = if cfg!(windows) {
                "Install puts a Python tool and everything it needs in place, in its own environment. Nothing is installed until you press Install. Tools are also found on PATH, in the folders of Python and pipx, and in go\\bin."
            } else {
                "Install puts a tool and everything it needs in place (Python tools in their own environment, others with Homebrew or Go) and links it into ~/.local/bin for Terminal too. Nothing is installed until you press Install. Tools are also found on PATH, Homebrew, pipx and ~/go/bin."
            };
            ui.label(RichText::new(about).small().color(c(p.text_muted)));
            egui::ScrollArea::vertical().max_height(520.0).show(ui, |ui| {
                let entries = app.tools.entries.clone();
                for e in entries {
                    let m = &e.manifest;
                    style::inset(&p).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let mut on = e.enabled;
                            if ui.checkbox(&mut on, RichText::new(&m.name).strong()).on_hover_text("Offer this tool in lookup menus").changed() {
                                app.prefs.tool_enabled.insert(m.id.clone(), on);
                                app.prefs.save();
                                reload = true;
                            }
                            let (txt, col) = match &e.status {
                                ToolStatus::Installed(path) => (format!("{} installed: {}", icon::CHECK_CIRCLE, path.display()), p.text_muted),
                                ToolStatus::NotInstalled => (format!("{} not installed", icon::X_CIRCLE), p.text_muted),
                                ToolStatus::Broken(why) => (format!("{} broken: {why}", icon::WARNING), p.risk),
                            };
                            ui.label(RichText::new(txt).small().color(c(col)));
                            if !e.shipped {
                                ui.label(RichText::new("your tool").small().color(c(p.text_muted)));
                                if ui.small_button(format!("{} Edit", icon::PENCIL)).on_hover_text("Change its input types, arguments and output").clicked() {
                                    let program = match &e.status {
                                        ToolStatus::Installed(p) => Some(p.clone()),
                                        _ => None,
                                    };
                                    st.form = NewTool::from_manifest(m, program.as_deref());
                                    st.tab = 1;
                                }
                                if let ToolStatus::Installed(path) = &e.status {
                                    let busy_upd = st.updating.contains_key(&m.id);
                                    if ui
                                        .add_enabled(!busy_upd, egui::Button::new(format!("{} Inspect and update", icon::MAGNIFYING_GLASS)).small())
                                        .on_hover_text("Read its help and README again and set the input types it really accepts")
                                        .clicked()
                                    {
                                        let slot = spawn_inspect(path.clone(), m.binary.clone(), source_dir(&m.id, Some(path)), ui.ctx().clone());
                                        st.updating.insert(m.id.clone(), slot);
                                    }
                                    if busy_upd {
                                        ui.spinner();
                                    }
                                }
                            }
                        });
                        ui.label(RichText::new(&m.description).small());
                        let ins: Vec<String> = m.input_kinds().iter().map(|k| format!("{} {}", kind_icon(*k), k.label())).collect();
                        let outs: Vec<String> = m.outputs.iter().filter_map(|k| EntityKind::from_code(k)).map(|k| k.label().to_string()).collect();
                        ui.label(RichText::new(format!("{} {} {}", ins.join(", "), icon::ARROW_RIGHT, if outs.is_empty() { "items".to_string() } else { outs.join(", ") })).small());
                        if m.contacts_target {
                            ui.label(RichText::new(format!("{} Contacts the target: {}", icon::WARNING_CIRCLE, m.spec().contact_note)).small().color(c(p.text)));
                        } else {
                            ui.label(RichText::new(m.spec().contact_note).small().color(c(p.text_muted)));
                        }
                        if let Some(why) = case_proxy.as_deref().and_then(|x| m.refuses_proxy(x)) {
                            ui.label(RichText::new(format!("{} {why}", icon::SHIELD_CHECK)).small().color(c(p.text)));
                        }
                        ui.horizontal_wrapped(|ui| {
                            if cfg!(windows) && m.install.as_ref().is_some_and(|s| !s.works_here()) {
                                ui.label(RichText::new("Install it from its own website, then press Check again.").small());
                            } else if !m.install_hint.is_empty() {
                                ui.label(RichText::new(&m.install_hint).font(style::mono(style::text::FOOTNOTE)));
                                if ui.small_button(format!("{} Copy", icon::COPY)).on_hover_text("Copy the install command").clicked() {
                                    ui.ctx().copy_text(m.install_hint.clone());
                                    st.message = Some(format!("Copied: {}", m.install_hint));
                                }
                            }
                            if !m.docs.is_empty() && ui.small_button("Docs").on_hover_text(&m.docs).clicked() {
                                ui.ctx().copy_text(m.docs.clone());
                                st.message = Some(format!("Documentation address copied: {}", m.docs));
                            }
                        });
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("Runs: {}", m.command_line())).small().monospace().color(c(p.text_muted)));
                        });
                        if let Some(spec) = &m.key {
                            let sec_name = KeySpec::secret_name(&m.id);
                            let saved = app.prefs.saved_keys.contains(&sec_name) || app.loaded_keys.contains_key(&sec_name);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(format!("{} {}:", icon::KEY, spec.label)).small().strong());
                                ui.label(RichText::new(if saved { "saved in the Keychain" } else { "not saved yet" }).small().color(c(if saved { p.text_muted } else { p.risk })));
                                let typed = st.keys.entry(m.id.clone()).or_default();
                                ui.add(egui::TextEdit::singleline(typed).password(true).hint_text(if saved { "type a new key to replace it" } else { "paste your key" }).desired_width(220.0));
                                if ui.add_enabled(!typed.trim().is_empty(), egui::Button::new("Save key").small()).on_hover_text(format!("Kept in {}, never in the case or the log; {}", style::KEYRING_NAME, spec.describe())).clicked() {
                                    let program = match &e.status {
                                        ToolStatus::Installed(p) => Some(p.clone()),
                                        _ => None,
                                    };
                                    let val = typed.trim().to_string();
                                    st.message = Some(match save_key(m, program, &val, case_proxy.clone(), ui.ctx().clone()) {
                                        Ok(msg) => {
                                            app.loaded_keys.insert(sec_name.clone(), val);
                                            app.prefs.saved_keys.insert(sec_name.clone());
                                            app.prefs.save();
                                            msg
                                        }
                                        Err(err) => format!("Could not save the key: {err}"),
                                    });
                                    typed.clear();
                                    reload = true;
                                }
                                if saved && style::confirm_button(ui, &p, ("forget_key", m.id.as_str()), "Forget", &format!("Remove the key from {}? This can\u{2019}t be undone.", style::KEYRING_NAME), "Remove Key") {
                                    let _ = prefs::delete_secret(&sec_name);
                                    app.loaded_keys.remove(&sec_name);
                                    app.prefs.saved_keys.remove(&sec_name);
                                    app.prefs.save();
                                    st.message = Some(format!("The {} is no longer kept in the Keychain.", spec.label));
                                    reload = true;
                                }
                                if !spec.url.is_empty() && ui.small_button("Get a key").on_hover_text(&spec.url).clicked() {
                                    ui.ctx().open_url(egui::OpenUrl::new_tab(&spec.url));
                                }
                            });
                        }
                        ui.horizontal_wrapped(|ui| {
                            if let Some(spec) = m.install.as_ref().filter(|s| s.works_here()) {
                                let busy_install = st.installs.contains_key(&m.id);
                                let label = if matches!(e.status, ToolStatus::Installed(_)) { "Reinstall" } else { "Install" };
                                let tip = format!("{}. Fixes missing or broken dependencies. Output goes to the Run log.", spec.describe());
                                if ui.add_enabled(!busy_install, egui::Button::new(RichText::new(format!("{} {label}", icon::DOWNLOAD_SIMPLE)).strong())).on_hover_text(tip).clicked() {
                                    let slot = Arc::new(Mutex::new(None));
                                    st.installs.insert(m.id.clone(), slot.clone());
                                    let (id, bin, spec, ctx) = (m.id.clone(), m.binary.clone(), spec.clone(), ui.ctx().clone());
                                    let root = prefs::tools_root().unwrap_or_else(|| std::env::temp_dir().join("bananalyst-tools"));
                                    st.message = Some(format!("Installing {}\u{2026} (follow it in the Run log)", m.name));
                                    std::thread::spawn(move || {
                                        let inst = bananalyst_core::install::Installer::new(root, run_log());
                                        let r = guarded("The installation", || inst.install(&id, &bin, &spec));
                                        *slot.lock().expect("install slot") = Some(r);
                                        ctx.request_repaint();
                                    });
                                }
                                if busy_install {
                                    ui.spinner();
                                    ui.label(RichText::new("installing\u{2026}").small());
                                }
                            }
                            if ui.small_button(format!("{} Program path\u{2026}", icon::FOLDER_OPEN)).on_hover_text("Use a program in a custom place").clicked() {
                                if let Some(path) = rfd::FileDialog::new().pick_file() {
                                    app.prefs.tool_paths.insert(m.id.clone(), path);
                                    app.prefs.save();
                                    reload = true;
                                }
                            }
                            if app.prefs.tool_paths.contains_key(&m.id) && ui.small_button("Use PATH").clicked() {
                                app.prefs.tool_paths.remove(&m.id);
                                app.prefs.save();
                                reload = true;
                            }
                            let installed = matches!(e.status, ToolStatus::Installed(_));
                            let running = st.tests.get(&m.id).map(|r| r.lock().map(|g| g.is_none()).unwrap_or(false)).unwrap_or(false);
                            let tip = m.test.as_ref().map(|t: &TestSpec| format!("Run on the harmless sample \u{201c}{}\u{201d} and show the raw output", t.input)).unwrap_or_default();
                            if ui.add_enabled(installed && !running && m.test.is_some(), egui::Button::new(format!("{} Test", icon::PLAY))).on_hover_text(tip).clicked() {
                                if let ToolStatus::Installed(path) = &e.status {
                                    let slot = Arc::new(Mutex::new(None));
                                    st.tests.insert(m.id.clone(), slot.clone());
                                    st.shown_test = Some(m.id.clone());
                                    let t = tool_lookup(m, path);
                                    let (ctx, proxy) = (ui.ctx().clone(), case_proxy.clone());
                                    std::thread::spawn(move || {
                                        let r = guarded("The test", || t.test(proxy.as_deref()).map_err(|e| e.to_string()));
                                        *slot.lock().expect("test slot") = Some(r);
                                        ctx.request_repaint();
                                    });
                                }
                            }
                            if running {
                                ui.spinner();
                                ui.label("testing\u{2026}");
                            } else if st.tests.contains_key(&m.id) && ui.small_button("Show test output").clicked() {
                                st.shown_test = Some(m.id.clone());
                            }
                        });
                        if st.shown_test.as_deref() == Some(m.id.as_str()) {
                            if let Some(slot) = st.tests.get(&m.id) {
                                if let Some(r) = slot.lock().ok().and_then(|g| g.clone()) {
                                    let text = match r {
                                        Ok(o) => format!("$ {}\nexit status {}\n\n{}\n{}", o.command, o.status.map(|s| s.to_string()).unwrap_or("?".into()), bananalyst_core::util::sanitize_display(&String::from_utf8_lossy(&o.stdout)), if o.stderr.is_empty() { String::new() } else { format!("--- stderr ---\n{}", bananalyst_core::util::sanitize_display(&o.stderr)) }),
                                        Err(e) => format!("Test failed: {e}"),
                                    };
                                    egui::ScrollArea::vertical().id_salt(("test", &m.id)).max_height(180.0).show(ui, |ui| {
                                        ui.add(egui::Label::new(RichText::new(bananalyst_core::util::shorten(&text, 20_000)).font(style::mono(style::text::FOOTNOTE))).wrap());
                                    });
                                }
                            }
                        }
                    });
                    ui.add_space(style::tokens::SP1);
                }
                for (f, err) in &app.tools.broken {
                    ui.label(RichText::new(format!("{} {}: {err}", icon::WARNING, f.display())).color(c(p.risk)));
                }
            });
        }
        1 => {
            style::section(ui, &p, "Install from GitHub");
            let linked = if cfg!(windows) { "" } else { ", links it into ~/.local/bin for Terminal" };
            ui.label(format!("Paste a repository address: Bananalyst downloads it, installs it with all its dependencies (Python, Go or Rust projects){linked}, and fills in the form below."));
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut st.github_url).hint_text("https://github.com/owner/tool").desired_width(380.0));
            });
            let valid = bananalyst_core::install::parse_github(&st.github_url);
            ui.checkbox(&mut st.github_trust, "I trust this repository: download it and run its installer on this computer");
            ui.horizontal(|ui| {
                let busy_gh = st.github.is_some();
                if ui.add_enabled(valid.is_some() && st.github_trust && !busy_gh, egui::Button::new(format!("{} Install from GitHub", icon::DOWNLOAD_SIMPLE))).clicked() {
                    if let Some((_, repo)) = valid.clone() {
                        let slot = Arc::new(Mutex::new(None));
                        st.github = Some(slot.clone());
                        let (url, ctx) = (st.github_url.clone(), ui.ctx().clone());
                        let root = prefs::tools_root().unwrap_or_else(|| std::env::temp_dir().join("bananalyst-tools"));
                        let id = bananalyst_core::install::tool_id(&repo);
                        st.message = Some(format!("Installing {repo} from GitHub\u{2026} (follow it in the Run log)"));
                        std::thread::spawn(move || {
                            let installer = bananalyst_core::install::Installer::new(root.clone(), run_log());
                            let r = guarded("The installation", || {
                                let (inst, name) = installer.from_github(&url, &id)?;
                                run_log().push(format!("[inspect] reading the help and README of {name}"));
                                let (profile, _) = bananalyst_core::inspect::inspect_program(&inst.program, &name, Some(&root.join(&id).join("src")));
                                Ok((inst, name, profile))
                            });
                            *slot.lock().expect("github slot") = Some(r);
                            ctx.request_repaint();
                        });
                    }
                }
                if busy_gh {
                    ui.spinner();
                    ui.label("installing\u{2026}");
                }
                if !st.github_url.trim().is_empty() && valid.is_none() {
                    ui.label(RichText::new("Not a GitHub repository address").small().color(c(p.risk)));
                }
            });
            ui.label(RichText::new("Installing runs the repository's own setup code. Only install tools you trust.").small().color(c(p.text_muted)));
            style::section(ui, &p, "Describe the tool");
            ui.label("Make any command-line tool a lookup. Arguments are passed as a list, never through a shell. A tool can take several input types, each with its own arguments.");
            // Inspection finished?
            if let Some(slot) = st.inspecting.clone() {
                if let Some((profile, _help)) = slot.lock().ok().and_then(|g| g.clone()) {
                    st.inspecting = None;
                    st.form.apply(&profile);
                    st.message = Some(if profile.kinds.is_empty() {
                        "Inspected the tool's help: it did not say what it accepts. Choose the input types below.".into()
                    } else {
                        format!("Inspected the tool's help: it accepts {}. Check the arguments below, then Save.", profile.kinds.iter().map(|k| k.0.label().to_lowercase()).collect::<Vec<_>>().join(", "))
                    });
                }
            }
            let f = &mut st.form;
            let mut inspect_now = false;
            egui::Grid::new("newtool").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label("Name");
                ui.add(egui::TextEdit::singleline(&mut f.name).hint_text("e.g. My lookup tool").desired_width(360.0));
                ui.end_row();
                ui.label("Program");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut f.program).hint_text("program name, or a full path").desired_width(300.0).font(egui::TextStyle::Monospace));
                    if ui.small_button(format!("{} Choose\u{2026}", icon::FOLDER_OPEN)).clicked() {
                        if let Some(path) = rfd::FileDialog::new().pick_file() {
                            f.program = path.display().to_string();
                        }
                    }
                });
                ui.end_row();
                ui.label("");
                if ui
                    .add_enabled(!f.program.trim().is_empty(), egui::Button::new(format!("{} Inspect the tool's help", icon::MAGNIFYING_GLASS)))
                    .on_hover_text("Run its --help, read its README, and fill in the input types and arguments it supports")
                    .clicked()
                {
                    inspect_now = true;
                }
                ui.end_row();
                ui.label("Input types");
                ui.vertical(|ui| {
                    let mut drop: Option<usize> = None;
                    for (i, (k, args)) in f.inputs.iter_mut().enumerate() {
                        ui.horizontal(|ui| {
                            egui::ComboBox::from_id_salt(("nt_in", i)).width(150.0).selected_text(format!("{} {}", kind_icon(*k), k.label())).show_ui(ui, |ui| {
                                for kk in EntityKind::ALL {
                                    ui.selectable_value(k, kk, format!("{} {}", kind_icon(kk), kk.label()));
                                }
                            });
                            ui.add(egui::TextEdit::singleline(args).hint_text("arguments, e.g. email {input}").desired_width(220.0).font(egui::TextStyle::Monospace));
                            if { let r = ui.small_button(icon::X); style::name(&r, egui::WidgetType::Button, true, "Remove this input type"); r }.on_hover_text("Remove this input type").clicked() {
                                drop = Some(i);
                            }
                        });
                    }
                    if let Some(i) = drop {
                        f.inputs.remove(i);
                    }
                    if ui.small_button(format!("{} Add an input type", icon::PLUS)).clicked() {
                        f.inputs.push((EntityKind::Email, "{input}".into()));
                    }
                });
                ui.end_row();
                ui.label("Output format");
                egui::ComboBox::from_id_salt("nt_fmt").selected_text(FORMATS[f.format]).show_ui(ui, |ui| {
                    for (i, n) in FORMATS.iter().enumerate() {
                        ui.selectable_value(&mut f.format, i, *n);
                    }
                });
                ui.end_row();
                if f.format < 3 {
                    ui.label(if f.format == 2 { "Column" } else { "Field" });
                    ui.add(egui::TextEdit::singleline(&mut f.field).hint_text(if f.format == 2 { "column name (blank: first)" } else { "key name (blank: every value)" }).desired_width(200.0));
                    ui.end_row();
                }
                if f.format < 4 {
                    ui.label("Output type");
                    let label = f.output.map(|k| format!("{} {}", kind_icon(k), k.label())).unwrap_or_else(|| "Detect each value".into());
                    egui::ComboBox::from_id_salt("nt_out").selected_text(label).show_ui(ui, |ui| {
                        if f.format < 3 {
                            ui.selectable_value(&mut f.output, None, "Detect each value");
                        }
                        for k in EntityKind::ALL {
                            ui.selectable_value(&mut f.output, Some(k), format!("{} {}", kind_icon(k), k.label()));
                        }
                    });
                    ui.end_row();
                }
                ui.label("");
                ui.checkbox(&mut f.contacts_target, "It contacts the target directly (blocked in Quiet mode)");
                ui.end_row();
                ui.label("In a case with a proxy").on_hover_text("A tool that does not use the case's proxy or Tor shows this computer's own address.");
                ui.horizontal_wrapped(|ui| {
                    egui::ComboBox::from_id_salt("nt_proxy").width(230.0).selected_text(PROXY_USES[f.proxy_use]).show_ui(ui, |ui| {
                        for (i, n) in PROXY_USES.iter().enumerate() {
                            ui.selectable_value(&mut f.proxy_use, i, *n);
                        }
                    });
                    if f.proxy_use == 2 {
                        ui.add(egui::TextEdit::singleline(&mut f.proxy_args).hint_text("e.g. --proxy {proxy}").desired_width(200.0).font(egui::TextStyle::Monospace))
                            .on_hover_text("Leave this empty if the tool follows the HTTP_PROXY and ALL_PROXY variables on its own.");
                    }
                });
                ui.end_row();
            });
            if f.format == 4 {
                style::section(ui, &p, "Output fields");
                ui.label(RichText::new("Lines the tool prints as \u{201c}Label:  value\u{201d}. Each field becomes items of a type, linked to the searched item, or a property of it. A \u{201c}Ports\u{201d} field read as Service reads the 22/tcp lines under it as open ports. Indicators (addresses, emails, domains\u{2026}) anywhere in the output are always found.").small().color(c(p.text_muted)));
                let mut drop: Option<usize> = None;
                for (i, (label, kind)) in f.fields.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(label).desired_width(200.0));
                        let shown = EntityKind::from_code(kind).filter(|k| *k != EntityKind::Other).map(|k| format!("{} {}", kind_icon(k), k.label())).unwrap_or_else(|| "Property of the searched item".into());
                        egui::ComboBox::from_id_salt(("nt_field", i)).width(200.0).selected_text(shown).show_ui(ui, |ui| {
                            ui.selectable_value(kind, "property".to_string(), "Property of the searched item");
                            for k in EntityKind::ALL {
                                ui.selectable_value(kind, k.code().to_string(), format!("{} {}", kind_icon(k), k.label()));
                            }
                        });
                        if { let r = ui.small_button(icon::X); style::name(&r, egui::WidgetType::Button, true, "Do not read this field"); r }.on_hover_text("Do not read this field").clicked() {
                            drop = Some(i);
                        }
                    });
                }
                if let Some(i) = drop {
                    f.fields.remove(i);
                }
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut st.new_field).hint_text("another label, e.g. ASN").desired_width(200.0));
                    if ui.add_enabled(!st.new_field.trim().is_empty(), egui::Button::new(format!("{} Add a field", icon::PLUS)).small()).clicked() {
                        let l = st.new_field.trim().trim_end_matches(':').to_ascii_lowercase();
                        let k = tools::default_field_kind(&l).to_string();
                        f.fields.push((l, k));
                        st.new_field.clear();
                    }
                });
            }
            style::section(ui, &p, "API key");
            let mut needs = f.key.is_some();
            if ui.checkbox(&mut needs, "The tool needs an API key").changed() {
                f.key = if needs { Some(KeySpec { label: format!("{} API key", f.name.trim()), ..Default::default() }) } else { None };
            }
            if let Some(k) = f.key.as_mut() {
                let mut how = if k.env.is_some() { 0 } else if !k.args.is_empty() { 1 } else if !k.setup_args.is_empty() { 2 } else { 0 };
                let before = how;
                egui::Grid::new("nt_key").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                    ui.label("How it gets the key");
                    egui::ComboBox::from_id_salt("nt_key_how")
                        .selected_text(["In an environment variable", "As arguments on every run", "Once, with a setup command"][how])
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut how, 0, "In an environment variable");
                            ui.selectable_value(&mut how, 1, "As arguments on every run");
                            ui.selectable_value(&mut how, 2, "Once, with a setup command");
                        });
                    ui.end_row();
                    if how != before {
                        let name = f.name.trim().to_ascii_uppercase().replace(|c: char| !c.is_ascii_alphanumeric(), "_");
                        k.env = (how == 0).then(|| format!("{name}_API_KEY"));
                        k.args = if how == 1 { vec!["--api-key".into(), "{key}".into()] } else { Vec::new() };
                        k.setup_args = if how == 2 { vec!["init".into(), "{key}".into()] } else { Vec::new() };
                    }
                    match how {
                        0 => {
                            ui.label("Variable name");
                            let mut v = k.env.clone().unwrap_or_default();
                            if ui.add(egui::TextEdit::singleline(&mut v).desired_width(220.0).font(egui::TextStyle::Monospace)).changed() {
                                k.env = Some(v);
                            }
                        }
                        _ => {
                            ui.label(if how == 1 { "Arguments ({key} is the key)" } else { "Setup command ({key} is the key)" });
                            let list = if how == 1 { &mut k.args } else { &mut k.setup_args };
                            let mut v = list.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ");
                            if ui.add(egui::TextEdit::singleline(&mut v).desired_width(220.0).font(egui::TextStyle::Monospace)).changed() {
                                *list = split_command(&v);
                            }
                        }
                    }
                    ui.end_row();
                    ui.label("Key");
                    ui.add(egui::TextEdit::singleline(&mut f.key_value).password(true).hint_text("paste it here (kept in the Keychain)").desired_width(260.0));
                    ui.end_row();
                    if !k.url.is_empty() {
                        ui.label("Get a key at");
                        if ui.link(&k.url).clicked() {
                            ui.ctx().open_url(egui::OpenUrl::new_tab(&k.url));
                        }
                        ui.end_row();
                    }
                });
            }
            if !f.reasons.is_empty() {
                ui.label(RichText::new("What the inspection found:").small().strong());
                for r in &f.reasons {
                    ui.add(egui::Label::new(RichText::new(format!("\u{2022} {r}")).small().color(c(p.text_muted))).wrap());
                }
            }
            if !f.ignore.is_empty() {
                ui.add(egui::Label::new(RichText::new(format!("Left out of results (the tool's own addresses): {}", f.ignore.join(", "))).small().color(c(p.text_muted))).wrap());
            }
            if inspect_now {
                let prog = f.program.trim().trim_matches('"').to_string();
                let path = if tools::is_path(&prog) { Some(PathBuf::from(&prog)) } else { tools::find_program(&prog, None) };
                match path {
                    Some(path) => {
                        let binary = program_name(&path);
                        let src = source_dir(f.id.as_deref().unwrap_or(""), Some(&path));
                        st.inspecting = Some(spawn_inspect(path, binary, src, ui.ctx().clone()));
                        st.message = Some("Inspecting the tool's help\u{2026}".into());
                    }
                    None => st.message = Some(format!("{prog} was not found; choose its full path")),
                }
            }
            if st.inspecting.is_some() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Inspecting\u{2026}");
                });
            }
            let preview = st.form.manifest();
            match &preview {
                Ok((m, _)) => {
                    for k in m.input_kinds() {
                        ui.label(RichText::new(format!("{}: {} {}", k.label(), m.binary, m.args_for(k).join(" "))).small().monospace().color(c(p.text_muted)));
                    }
                }
                Err(e) => {
                    ui.label(RichText::new(e).small().color(c(p.text_muted)));
                }
            }
            ui.horizontal(|ui| {
                let label = if st.form.id.is_some() { "Save changes" } else { "Save tool" };
                if ui.add_enabled(preview.is_ok() && !st.form.name.trim().is_empty(), style::primary_button(&p, label)).clicked() {
                    if let Ok((m, custom)) = preview {
                        match store_manifest(&m) {
                            Ok(()) => {
                                if let Some(c) = custom.clone() {
                                    app.prefs.tool_paths.insert(m.id.clone(), c);
                                }
                                app.prefs.tool_enabled.insert(m.id.clone(), true);
                                // Saved from the form: the analyst's choice, never changed at start-up.
                                app.prefs.tools_inspected.insert(m.id.clone());
                                app.prefs.save();
                                let kinds: Vec<String> = m.input_kinds().iter().map(|k| k.label().to_lowercase()).collect();
                                let mut msg = format!("Saved \u{201c}{}\u{201d}. It is in the lookup menus for {} items.", m.name, kinds.join(", "));
                                if !st.form.key_value.trim().is_empty() {
                                    let program = custom.clone().or_else(|| tools::find_program(&m.binary, None));
                                    msg.push(' ');
                                    msg.push_str(&save_key(&m, program, &st.form.key_value, case_proxy.clone(), ui.ctx().clone()).unwrap_or_else(|e| format!("Could not save the key: {e}")));
                                }
                                st.message = Some(msg);
                                st.form = NewTool::default();
                                st.tab = 0;
                                reload = true;
                            }
                            Err(e) => st.message = Some(format!("Could not save the tool: {e}")),
                        }
                    }
                }
                if st.form.id.is_some() && ui.button("Cancel editing").clicked() {
                    st.form = NewTool::default();
                }
            });
        }
        2 => {
            let log = run_log();
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("Live output of tool runs and installs in this session. Click in the log, then {} and {} to copy.", style::cmd("A"), style::cmd("C"))).small().color(c(p.text_muted)));
            });
            ui.horizontal(|ui| {
                if ui.button(format!("{} Copy all", icon::COPY)).clicked() {
                    ui.ctx().copy_text(log.lines().join("\n"));
                    st.message = Some("Run log copied".into());
                }
                if ui.button(format!("{} Export\u{2026}", icon::DOWNLOAD_SIMPLE)).on_hover_text("Save the run log as a text file").clicked() {
                    let name = format!("bananalyst-run-log-{}.log", chrono::Local::now().format("%Y%m%d-%H%M%S"));
                    if let Some(path) = rfd::FileDialog::new().set_file_name(&name).save_file() {
                        st.message = Some(match std::fs::write(&path, log.lines().join("\n") + "\n") {
                            Ok(()) => format!("Run log saved to {}", path.display()),
                            Err(e) => format!("Could not save the run log: {e}"),
                        });
                    }
                }
                if ui.button("Clear").clicked() {
                    log.clear();
                }
            });
            run_log_view(ui, 480.0);
        }
        _ => {
            ui.label(RichText::new(format!("Plugins speaking the Bananalyst protocol are loaded from {}. See PLUGIN_PROTOCOL.md.", prefs::plugins_dir().map(|d| d.display().to_string()).unwrap_or_default())).small().color(c(p.text_muted)));
            for l in app.registry.all().iter().filter(|l| l.spec().id.starts_with("plugin:")) {
                let s = l.spec();
                ui.label(format!("{} {} v{} \u{2014} {}", icon::CHECK_CIRCLE, s.name, s.version, if s.contacts_target { "contacts the target" } else { "does not contact the target" }));
            }
            for m in &app.plugin_messages {
                ui.label(RichText::new(m).small().color(c(p.text_muted)));
            }
        }
    }
    if reload {
        let _ = ToolSet::load(&app.prefs, true);
        app.reload_tools();
        app.toast("Tools reloaded", Tone::Info);
    }
    keep
}

/// The run log, newest at the bottom.
pub fn run_log_view(ui: &mut egui::Ui, height: f32) {
    // A read-only text box: select with the mouse or \u{2318}A, copy with \u{2318}C.
    let text = run_log().lines().iter().map(|l| bananalyst_core::util::sanitize_display(l)).collect::<Vec<_>>().join("\n");
    let mut shown: &str = if text.is_empty() { "Nothing has run yet." } else { &text };
    egui::ScrollArea::vertical().id_salt("run_log").max_height(height).stick_to_bottom(true).auto_shrink([false, true]).show(ui, |ui| {
        ui.add(egui::TextEdit::multiline(&mut shown).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).desired_rows(20));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_split_without_a_shell() {
        assert_eq!(split_command("tool --json {input}"), vec!["tool", "--json", "{input}"]);
        assert_eq!(split_command("tool \"a b\" 'c d' {input}; rm"), vec!["tool", "a b", "c d", "{input};", "rm"]);
        let mut f = NewTool { name: "My Tool".into(), program: "/opt/x/mytool".into(), inputs: vec![(EntityKind::Domain, "-d {input}".into())], ..Default::default() };
        let (m, custom) = f.manifest().unwrap();
        assert_eq!(m.id, "my-tool");
        assert_eq!(m.binary, "mytool");
        assert_eq!(custom, Some(PathBuf::from("/opt/x/mytool")));
        assert_eq!(m.args, vec!["-d", "{input}"]);
        f.inputs[0].1 = "--nothing".into();
        assert!(f.manifest().is_err(), "the arguments need {{input}}");
    }

    #[test]
    fn a_tool_of_ones_own_is_kept_away_from_a_proxy_unless_the_form_says_otherwise() {
        let tor = "socks5h://127.0.0.1:9050";
        let mut f = NewTool { name: "My Tool".into(), program: "mytool".into(), ..Default::default() };
        assert!(f.manifest().unwrap().0.refuses_proxy(tor).is_some());
        for (choice, args) in [(1, ""), (2, "--proxy \"{proxy}\""), (2, "")] {
            (f.proxy_use, f.proxy_args) = (choice, args.into());
            let m = f.manifest().unwrap().0;
            assert_eq!(m.refuses_proxy(tor), None);
            // Editing the tool keeps the choice.
            let again = NewTool::from_manifest(&m, None).manifest().unwrap().0;
            assert_eq!((again.offline, &again.proxy), (m.offline, &m.proxy));
        }
        (f.proxy_use, f.proxy_args) = (2, "--use-tor".into());
        assert!(f.manifest().is_err(), "the arguments must say where the address goes");
        // Maigret is told only once: saving a changed copy must not add the variables.
        let maigret = tools::shipped().into_iter().find(|m| m.id == "maigret").unwrap();
        assert_eq!(NewTool::from_manifest(&maigret, None).manifest().unwrap().0.proxy, maigret.proxy);
    }

    #[test]
    fn inspection_fills_the_form_with_one_command_per_type() {
        // How Consensus describes itself: sub-commands for users, emails and phones.
        let help = "Usage: consensus [OPTIONS] COMMAND\n  --no-color  Plain output\n Username  consensus user \"YOUR_USERNAME\"\n Email  consensus email \"YOUR_EMAIL\"\n Phone  consensus phone \"+COUNTRY_CODE_NUMBER\"\n Website https://osint.ngo/\n";
        let profile = bananalyst_core::inspect::inspect_text("consensus", help, "");
        let mut f = NewTool { name: "Consensus-OSINT".into(), program: "/x/venv/bin/consensus".into(), ..Default::default() };
        f.apply(&profile);
        let (m, _) = f.manifest().unwrap();
        let kinds = m.input_kinds();
        assert!(kinds.contains(&EntityKind::Email) && kinds.contains(&EntityKind::Username) && kinds.contains(&EntityKind::PhoneNumber));
        assert!(!kinds.contains(&EntityKind::Domain), "not a domain tool");
        assert_eq!(m.args_for(EntityKind::Email), ["email", "{input}", "--no-color"]);
        assert_eq!(m.args_for(EntityKind::PhoneNumber), ["phone", "{input}", "--no-color"]);
        assert!(matches!(m.output, OutputSpec::Text { ref ignore, .. } if ignore == &vec!["https://osint.ngo/".to_string()]));
        // Editing an existing tool keeps its id and its commands.
        let again = NewTool::from_manifest(&m, None);
        assert_eq!(again.id.as_deref(), Some("consensus-osint"));
        assert_eq!(again.manifest().unwrap().0.args_by_kind, m.args_by_kind);
    }

    #[test]
    fn tools_saved_with_the_old_default_are_updated_once_inspected() {
        let help = " Username  consensus user \"YOUR_USERNAME\"\n Email  consensus email \"YOUR_EMAIL\"\n Phone  consensus phone \"+COUNTRY_CODE_NUMBER\"\n  --no-color  plain\n";
        let profile = bananalyst_core::inspect::inspect_text("consensus", help, "");
        // The analyst's Consensus as Phase 2.1 saved it: a domain tool reading lines.
        let old = NewTool { name: "consensus".into(), program: "consensus".into(), inputs: vec![(EntityKind::Domain, "{input}".into())], format: 3, output: Some(EntityKind::Domain), ..Default::default() };
        let (old, _) = old.manifest().unwrap();
        let new = auto_update(&old, None, &profile).expect("updated");
        assert_eq!(new.id, "consensus");
        let kinds = new.input_kinds();
        assert!(kinds.contains(&EntityKind::Username) && kinds.contains(&EntityKind::Email) && kinds.contains(&EntityKind::PhoneNumber));
        assert!(!kinds.contains(&EntityKind::Domain));
        assert_eq!(new.args_for(EntityKind::Username), ["user", "{input}", "--no-color"]);
        assert!(matches!(new.output, OutputSpec::Text { .. }), "free text, not one domain per line");
        // Already right: nothing to do.
        assert!(auto_update(&new, None, &profile).is_none());
        // Types chosen by hand beyond what the help shows are kept.
        let custom = NewTool { name: "consensus".into(), program: "consensus".into(), inputs: vec![(EntityKind::Email, "email {input}".into()), (EntityKind::Domain, "{input}".into())], ..Default::default() };
        assert!(auto_update(&custom.manifest().unwrap().0, None, &profile).is_none());
        // Nothing found: nothing changes.
        assert!(auto_update(&old, None, &bananalyst_core::inspect::Profile::default()).is_none());
    }
}

#[cfg(test)]
mod key_and_field_tests {
    use super::*;

    #[test]
    fn the_form_keeps_output_fields_and_the_key_method_but_never_the_key() {
        let mut profile = bananalyst_core::inspect::inspect_text(
            "shodan",
            "Commands:\n  host        View all available information for an IP address\n  init        Initialize the Shodan command-line\n\nUsage: shodan host [OPTIONS] <ip address>\n\nUsage: shodan init [OPTIONS] KEY\n",
            "Grab your API key from https://account.shodan.io",
        );
        profile.fields = vec![("hostnames".into(), "domain".into()), ("ports".into(), "service".into())];
        let mut f = NewTool { name: "shodan-python".into(), program: "/x/venv/bin/shodan".into(), ..Default::default() };
        f.apply(&profile);
        f.key_value = "SECRET-KEY-123".into();
        let (m, _) = f.manifest().unwrap();
        assert_eq!(m.binary, "shodan");
        assert_eq!(m.input_kinds(), vec![EntityKind::IpAddress]);
        assert_eq!(m.args_for(EntityKind::IpAddress), ["host", "{input}"]);
        let key = m.key.clone().expect("key");
        assert_eq!(key.setup_args, vec!["init", "{key}"]);
        assert!(matches!(&m.output, OutputSpec::Text { fields, .. } if fields.get("ports").map(String::as_str) == Some("service")));
        let json = serde_json::to_string(&m).unwrap();
        assert!(!json.contains("SECRET-KEY-123"), "the key never goes into the manifest");
        // Editing keeps them.
        let again = NewTool::from_manifest(&m, None);
        assert_eq!(again.fields.len(), 2);
        assert_eq!(again.key, m.key);
    }
}
