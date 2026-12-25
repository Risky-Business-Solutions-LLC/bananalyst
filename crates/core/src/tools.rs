//! Command-line OSINT tools as lookups.
//!
//! A tool manifest (`bananalyst-tool.json`, protocol `bananalyst-tool/1`)
//! says how to run an existing command-line program on one input and how to
//! read what it prints. Unlike plugins, tools do not speak Bananalyst's
//! protocol: their normal output is parsed, either by a built-in parser
//! written from the tool's own documentation and `--help` output, or by a
//! generic one (JSON, JSON Lines, CSV, one value per line).
//!
//! Safety, as for plugins: the program and its arguments are an array (never
//! a shell), the environment is cleared, each run gets its own empty working
//! folder (deleted afterwards), and there is a timeout and an output limit.
//! Installers are never run: the manifest only carries an install hint for
//! the analyst to copy.

use std::collections::VecDeque;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::detect;
use crate::extract::{self, ExtractOptions};
use crate::lookup::{case_proxy, input_ref, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::{rel, Direction, EntityKind, EntityRef, RunInput};
use crate::net::Net;
use crate::util::{home_dir, sha256_hex, shorten};

pub const TOOL_PROTOCOL: &str = "bananalyst-tool/1";
pub const TOOL_FILE: &str = "bananalyst-tool.json";
const MAX_LOG_LINES: usize = 3000;

/// How a tool's output is read.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum OutputSpec {
    /// A parser built into Bananalyst for a known tool.
    Builtin { parser: String },
    /// One JSON document. `field` picks the values (at any depth); without
    /// it every string is checked. `kind` gives their type; without it the
    /// type is detected and only certain values are kept.
    Json {
        #[serde(default)]
        field: Option<String>,
        #[serde(default)]
        kind: Option<String>,
    },
    /// One JSON value per line, read as for `json`.
    JsonLines {
        #[serde(default)]
        field: Option<String>,
        #[serde(default)]
        kind: Option<String>,
    },
    /// Comma-separated values with a header row; `column` names the column.
    Csv {
        #[serde(default)]
        column: Option<String>,
        #[serde(default)]
        kind: Option<String>,
    },
    /// One value per line, all of type `kind`.
    Lines { kind: String },
    /// Free text: every certain indicator in it (addresses, emails, phone
    /// numbers, domains...) except the `ignore` ones (e.g. the tool's own
    /// website in its banner). Addresses that contain the input value
    /// become possible accounts.
    Text {
        #[serde(default)]
        ignore: Vec<String>,
        /// Output fields printed as `Label:  value` (lower-case label, no
        /// colon) and what each becomes: an item type code (`domain`,
        /// `organisation`, `service` for a list of `22/tcp …` port lines…)
        /// or `property` (kept on the searched item).
        #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
        fields: std::collections::BTreeMap<String, String>,
    },
}

/// An API key a tool needs. The key itself is kept in the macOS Keychain
/// (under [`KeySpec::secret_name`]) and never written to the manifest, the
/// case or the run log.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct KeySpec {
    /// What to call it, e.g. "Shodan API key".
    pub label: String,
    /// Passed to every run in this environment variable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    /// Added to every run, with `{key}` replaced (e.g. `--api-key {key}`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Run once when the key is saved, e.g. `init {key}` (the tool then
    /// stores the key in its own settings).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setup_args: Vec<String>,
    /// Where to get a key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
}

impl KeySpec {
    pub fn secret_name(tool_id: &str) -> String {
        format!("tool:{tool_id}")
    }

    /// How the key reaches the tool, in plain words.
    pub fn describe(&self) -> String {
        if let Some(e) = &self.env {
            format!("passed in the environment variable {e}")
        } else if !self.args.is_empty() {
            format!("added to every run as {}", self.args.join(" "))
        } else if !self.setup_args.is_empty() {
            format!("given to the tool once with \u{201c}{}\u{201d}", self.setup_args.join(" "))
        } else {
            "not passed on (choose how below)".into()
        }
    }
}

/// How to send everything a tool does through the proxy of a case.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct ProxySpec {
    /// Put in front of the tool's other arguments, with `{proxy}` replaced by
    /// the proxy's address (e.g. `--proxy {proxy}`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Also set HTTP_PROXY, HTTPS_PROXY and ALL_PROXY, for the parts of a
    /// tool that follow these and not its own option.
    #[serde(default, skip_serializing_if = "is_false")]
    pub env: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct TestSpec {
    /// A harmless sample input.
    pub input: String,
    /// Arguments for the test run, if they differ from a normal run.
    #[serde(default)]
    pub args: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ToolManifest {
    pub protocol: String,
    pub id: String,
    pub name: String,
    /// Version of this manifest (not of the tool).
    pub version: String,
    #[serde(default)]
    pub description: String,
    /// The tool's public documentation.
    #[serde(default)]
    pub docs: String,
    /// What the analyst can run to install it (shown with a Copy button;
    /// Bananalyst never runs it).
    #[serde(default)]
    pub install_hint: String,
    /// Program name looked up on PATH and in common install folders.
    pub binary: String,
    pub inputs: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    pub contacts_target: bool,
    #[serde(default)]
    pub contact_note: String,
    #[serde(default = "yes")]
    pub enabled_by_default: bool,
    /// Arguments; `{input}` is replaced by the input value and
    /// `{input_file}` by the path of a file (for file tools).
    pub args: Vec<String>,
    /// Different arguments per input type (entity kind code), e.g.
    /// `{"email": ["email", "{input}"], "username": ["user", "{input}"]}`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub args_by_kind: std::collections::BTreeMap<String, Vec<String>>,
    pub output: OutputSpec,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
    #[serde(default = "default_max_output")]
    pub max_output_bytes: u64,
    #[serde(default)]
    pub test: Option<TestSpec>,
    #[serde(default)]
    pub suggested_grade: Option<String>,
    #[serde(default)]
    pub min_interval_ms: u64,
    /// How Bananalyst can install it (and its dependencies) on request.
    #[serde(default)]
    pub install: Option<crate::install::InstallSpec>,
    /// A quick check that the program found is really this tool (another
    /// program may have the same name).
    #[serde(default)]
    pub verify: Option<VerifySpec>,
    /// The API key the tool needs, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<KeySpec>,
    /// The program never uses the network, so a case's proxy does not matter.
    #[serde(default, skip_serializing_if = "is_false")]
    pub offline: bool,
    /// How to send it through a case's proxy. A tool that has neither this
    /// nor `offline` is not run in a case with a proxy: it could show the
    /// analyst's own address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxySpec>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct VerifySpec {
    pub args: Vec<String>,
    /// Any of these in the output (stdout or stderr, case-insensitive) passes.
    pub expect: Vec<String>,
}

/// Every executable called `binary` on PATH and in the common folders.
pub fn find_all_programs(binary: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for p in search_dirs().iter().filter_map(|d| program_in(d, binary)) {
        let canon = p.canonicalize().unwrap_or_else(|_| p.clone());
        if !out.iter().any(|o| o.canonicalize().unwrap_or_else(|_| o.clone()) == canon) {
            out.push(p);
        }
    }
    out
}

/// Whether `program` passes the manifest's identity check: it starts
/// (no Python error such as a missing or mismatched library) and its output
/// names the tool.
pub fn verify_program(program: &Path, v: &VerifySpec) -> bool {
    let key = (program.to_path_buf(), std::fs::metadata(program).and_then(|m| m.modified()).ok());
    if let Some(r) = VERIFIED.lock().expect("verify cache").get(&key) {
        return *r;
    }
    let ok = match run_process(program, &v.args, Duration::from_secs(30), 1024 * 1024, None, "verify") {
        Ok(o) => {
            let all = format!("{}\n{}", String::from_utf8_lossy(&o.stdout), o.stderr);
            let broken = all.contains("Traceback (most recent call last)") || all.contains("ImportError") || all.contains("ModuleNotFoundError");
            let lower = all.to_lowercase();
            !broken && v.expect.iter().any(|e| lower.contains(&e.to_lowercase()))
        }
        Err(_) => false,
    };
    VERIFIED.lock().expect("verify cache").insert(key, ok);
    ok
}

/// Identity checks already made this session (by program and its change time).
pub fn verified(program: &Path) -> Option<bool> {
    let key = (program.to_path_buf(), std::fs::metadata(program).and_then(|m| m.modified()).ok());
    VERIFIED.lock().expect("verify cache").get(&key).copied()
}

type VerifyKey = (PathBuf, Option<std::time::SystemTime>);
static VERIFIED: once_cell::sync::Lazy<Mutex<std::collections::HashMap<VerifyKey, bool>>> = once_cell::sync::Lazy::new(|| Mutex::new(std::collections::HashMap::new()));

fn yes() -> bool {
    true
}
fn is_false(b: &bool) -> bool {
    !b
}
fn default_timeout() -> u64 {
    300
}
fn default_max_output() -> u64 {
    32 * 1024 * 1024
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ToolError {
    #[error("invalid tool manifest: {0}")]
    Manifest(String),
    #[error("{0} is not installed (or not found on PATH)")]
    NotInstalled(String),
    #[error("the tool could not be started: {0}")]
    Start(String),
    #[error("the tool took longer than {0} seconds and was stopped")]
    Timeout(u64),
    #[error("the tool printed more than {0} bytes and was stopped")]
    TooMuchOutput(u64),
    #[error("{0}")]
    Input(String),
    #[error("{0}")]
    Proxy(String),
}

pub const BUILTIN_PARSERS: &[&str] = &[
    "sherlock", "maigret", "holehe", "theharvester", "subfinder", "amass", "httpx", "dnstwist",
    "exiftool", "whois", "dig", "nmap", "spiderfoot", "yt_dlp", "ghunt", "phoneinfoga",
];

impl ToolManifest {
    pub fn parse(text: &str) -> Result<ToolManifest, ToolError> {
        if text.len() > 256 * 1024 {
            return Err(ToolError::Manifest("the manifest is too large".into()));
        }
        let m: ToolManifest = serde_json::from_str(text).map_err(|e| ToolError::Manifest(e.to_string()))?;
        m.validate()?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<(), ToolError> {
        let bad = |s: &str| Err(ToolError::Manifest(s.to_string()));
        if self.protocol != TOOL_PROTOCOL {
            return bad(&format!("protocol must be \"{TOOL_PROTOCOL}\""));
        }
        let id_ok = !self.id.is_empty() && self.id.len() <= 64 && self.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
        if !id_ok {
            return bad("id must be 1-64 lowercase letters, digits, - or _");
        }
        if self.name.trim().is_empty() {
            return bad("name is required");
        }
        let bin_ok = !self.binary.is_empty() && !self.binary.contains(['/', '\\', '\0']) && !self.binary.starts_with('.');
        if !bin_ok {
            return bad("binary must be a program name (set a custom path in the Plugins screen instead)");
        }
        if self.inputs.is_empty() {
            return bad("inputs must list at least one entity kind");
        }
        for k in self.inputs.iter().chain(self.outputs.iter()) {
            if EntityKind::from_code(k).is_none() {
                return bad(&format!("unknown entity kind \"{k}\""));
            }
        }
        if self.args.len() > 64 || self.args.iter().any(|a| a.len() > 4096 || a.contains('\0')) {
            return bad("args must be at most 64 arguments of at most 4096 bytes");
        }
        if !self.args.iter().any(|a| a.contains("{input}") || a.contains("{input_file}")) {
            return bad("args must contain {input} or {input_file}");
        }
        for (k, a) in &self.args_by_kind {
            if EntityKind::from_code(k).is_none() {
                return bad(&format!("unknown entity kind \"{k}\" in args_by_kind"));
            }
            if a.len() > 64 || !a.iter().any(|x| x.contains("{input}") || x.contains("{input_file}")) {
                return bad(&format!("args_by_kind.{k} must contain {{input}}"));
            }
        }
        if self.timeout_seconds == 0 || self.timeout_seconds > 3600 {
            return bad("timeout_seconds must be 1-3600");
        }
        if self.max_output_bytes == 0 || self.max_output_bytes > 256 * 1024 * 1024 {
            return bad("max_output_bytes must be 1 byte to 256 MB");
        }
        match &self.output {
            OutputSpec::Builtin { parser } if !BUILTIN_PARSERS.contains(&parser.as_str()) => return bad(&format!("unknown built-in parser \"{parser}\"")),
            OutputSpec::Json { kind, .. } | OutputSpec::JsonLines { kind, .. } | OutputSpec::Csv { kind, .. } => {
                if let Some(k) = kind {
                    if EntityKind::from_code(k).is_none() {
                        return bad(&format!("unknown output kind \"{k}\""));
                    }
                }
            }
            OutputSpec::Lines { kind } if EntityKind::from_code(kind).is_none() => return bad(&format!("unknown output kind \"{kind}\"")),
            _ => {}
        }
        if let Some(g) = &self.suggested_grade {
            if crate::model::Grading::parse(g).is_none() {
                return bad("suggested_grade must be a letter A-F and a digit 1-6");
            }
        }
        if let Some(p) = &self.proxy {
            if p.args.len() > 16 || p.args.iter().any(|a| a.len() > 4096 || a.contains('\0')) {
                return bad("proxy.args must be at most 16 arguments of at most 4096 bytes");
            }
            if !p.env && !p.args.iter().any(|a| a.contains("{proxy}")) {
                return bad("proxy.args must contain {proxy}, or proxy.env must be true");
            }
        }
        Ok(())
    }

    /// Why the tool may not run in a case whose traffic goes through `proxy`
    /// (see [`Lookup::refuses_proxy`]).
    pub fn refuses_proxy(&self, proxy: &str) -> Option<String> {
        let through = crate::net::proxy_name(proxy);
        if self.offline {
            None
        } else if self.proxy.is_none() {
            Some(format!("This case uses {through}, and {} cannot be sent through it. It would show this computer's own address, so it is blocked.", self.name))
        } else if proxy.contains('@') {
            Some(format!("{} is blocked: it would show the user name and password of {through} to the other programs on this computer. Use a proxy without a password, such as a local one.", self.name))
        } else {
            None
        }
    }

    pub fn input_kinds(&self) -> Vec<EntityKind> {
        self.inputs.iter().filter_map(|k| EntityKind::from_code(k)).collect()
    }

    pub fn spec(&self) -> LookupSpec {
        LookupSpec {
            id: format!("tool:{}", self.id),
            name: self.name.clone(),
            version: self.version.clone(),
            description: self.description.clone(),
            accepts: self.input_kinds(),
            contacts_target: self.contacts_target,
            contact_note: if self.contact_note.is_empty() {
                if self.contacts_target { "This tool contacts the target directly.".into() } else { "Declared not to contact the target directly.".into() }
            } else {
                self.contact_note.clone()
            },
            source: format!("tool:{}", self.id),
            min_interval: Duration::from_millis(self.min_interval_ms),
            docs: self.docs.clone(),
            suggested_grade: self.suggested_grade.as_deref().and_then(crate::model::Grading::parse),
        }
    }

    /// The arguments for an input of this type.
    pub fn args_for(&self, kind: EntityKind) -> &[String] {
        self.args_by_kind.get(kind.code()).map(|v| v.as_slice()).unwrap_or(&self.args)
    }

    /// The command line as the analyst would type it (for display only).
    pub fn command_line(&self) -> String {
        std::iter::once(self.binary.clone()).chain(self.args.iter().cloned()).collect::<Vec<_>>().join(" ")
    }
}

/// The manifests shipped with Bananalyst, each written from the tool's own
/// public documentation and `--help` output (see REFERENCES.md).
pub fn shipped() -> Vec<ToolManifest> {
    const FILES: &[&str] = &[
        include_str!("../tools/sherlock.json"),
        include_str!("../tools/maigret.json"),
        include_str!("../tools/holehe.json"),
        include_str!("../tools/theharvester.json"),
        include_str!("../tools/subfinder.json"),
        include_str!("../tools/amass.json"),
        include_str!("../tools/httpx.json"),
        include_str!("../tools/dnstwist.json"),
        include_str!("../tools/exiftool.json"),
        include_str!("../tools/whois.json"),
        include_str!("../tools/dig.json"),
        include_str!("../tools/nmap.json"),
        include_str!("../tools/spiderfoot.json"),
        include_str!("../tools/yt-dlp.json"),
        include_str!("../tools/ghunt.json"),
        include_str!("../tools/phoneinfoga.json"),
    ];
    FILES.iter().map(|t| ToolManifest::parse(t).expect("shipped manifests are valid")).collect()
}

/// Folders searched for tools besides PATH: Homebrew, pipx and pip
/// `--user` (`~/.local/bin`), Go (`~/go/bin`), Cargo and the system folders;
/// on Windows also the folders of Python, which are often not on PATH.
pub fn search_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    if cfg!(windows) {
        for python in python_folders() {
            dirs.extend([python.join("Scripts"), python]);
        }
    } else {
        for d in ["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            dirs.push(PathBuf::from(d));
        }
    }
    if let Some(h) = home_dir() {
        for d in [".local/bin", "go/bin", ".cargo/bin", "bin"] {
            dirs.push(h.join(d));
        }
    }
    // Each folder once, on Windows without any "/" from above.
    let mut seen = std::collections::HashSet::new();
    dirs.iter().map(|d| d.components().collect::<PathBuf>()).filter(|d| seen.insert(d.clone())).collect()
}

/// Where Windows has Python and the programs of its packages: the Python
/// install manager and the older installer (for this user, for everyone),
/// `pip install --user` and the Microsoft Store.
/// See <https://docs.python.org/3/using/windows.html>.
fn python_folders() -> Vec<PathBuf> {
    let places = [("LOCALAPPDATA", "Python"), ("LOCALAPPDATA", "Programs/Python"), ("ProgramFiles", ""), ("APPDATA", "Python"), ("LOCALAPPDATA", "Packages")];
    let places: Vec<PathBuf> = places.iter().filter_map(|(var, folder)| Some(Path::new(&std::env::var_os(var)?).join(folder))).collect();
    python_folders_in(&places)
}

/// The folders of each version of Python in these places, the newest first.
pub fn python_folders_in(places: &[PathBuf]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in places.iter().filter_map(|place| std::fs::read_dir(place).ok()).flatten().flatten() {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        let prefix = ["pythoncore-", "pythonsoftwarefoundation.python.", "python"].into_iter().find(|p| name.starts_with(p));
        let Some(version) = prefix.map(|p| name[p.len()..].trim_start()) else { continue };
        let version = version.split(|c: char| !c.is_ascii_digit() && c != '.').next().unwrap_or("").replace('.', "");
        // 312 for "Python312-32", "Python 3.12", "pythoncore-3.12-64" and the Store's "...Python.3.12_xyz".
        let Ok(number) = version.parse::<u32>() else { continue };
        let mut folder = entry.path();
        if name.starts_with("pythons") {
            folder.extend(["LocalCache", "local-packages", &format!("Python{number}")]);
        }
        found.push((number, folder));
    }
    found.sort_by_key(|(number, _)| std::cmp::Reverse(*number));
    found.into_iter().map(|(_, folder)| folder).collect()
}

/// The program called `binary` in a folder. On Windows its file has an ending.
pub fn program_in(dir: &Path, binary: &str) -> Option<PathBuf> {
    let endings: &[&str] = if cfg!(windows) { &["", ".exe", ".cmd", ".bat"] } else { &[""] };
    endings.iter().map(|e| dir.join(format!("{binary}{e}"))).find(|p| is_executable(p))
}

/// Whether the analyst typed the place of a program (`/opt/x/tool`,
/// `C:\x\tool.exe`) and not only its name.
pub fn is_path(program: &str) -> bool {
    Path::new(program).components().count() > 1
}

pub fn is_executable(p: &Path) -> bool {
    match std::fs::metadata(p) {
        Ok(m) if m.is_file() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                m.permissions().mode() & 0o111 != 0
            }
            #[cfg(not(unix))]
            {
                p.extension().is_some_and(|e| ["exe", "com", "cmd", "bat"].iter().any(|x| e.eq_ignore_ascii_case(x)))
            }
        }
        _ => false,
    }
}

/// Find a tool's program: a custom path set by the analyst, else PATH and
/// the common install folders.
pub fn find_program(binary: &str, custom: Option<&Path>) -> Option<PathBuf> {
    if let Some(c) = custom {
        return is_executable(c).then(|| c.to_path_buf());
    }
    search_dirs().iter().find_map(|d| program_in(d, binary))
}

/// Lines a tool printed while it ran, for the run log panel.
#[derive(Default, Debug)]
pub struct RunLog {
    lines: Mutex<VecDeque<String>>,
    pub generation: std::sync::atomic::AtomicUsize,
}

impl RunLog {
    pub fn push(&self, line: impl Into<String>) {
        let mut l = self.lines.lock().expect("log lock");
        l.push_back(line.into());
        while l.len() > MAX_LOG_LINES {
            l.pop_front();
        }
        self.generation.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().expect("log lock").iter().cloned().collect()
    }
    pub fn clear(&self) {
        self.lines.lock().expect("log lock").clear();
    }
}

/// What a finished tool process produced.
#[derive(Debug, Clone)]
pub struct ProcessOutput {
    pub stdout: Vec<u8>,
    pub stderr: String,
    pub status: Option<i32>,
    pub command: String,
}

/// Run a program with arguments (no shell) in a fresh, empty working folder
/// with a cleared environment, a timeout and an output limit. Output lines
/// are streamed into `log` as they arrive.
pub fn run_process(program: &Path, args: &[String], timeout: Duration, max_bytes: u64, log: Option<&Arc<RunLog>>, label: &str) -> Result<ProcessOutput, ToolError> {
    run_process_with(program, args, timeout, max_bytes, log, label, &Extra::default())
}

/// What a run gets beyond the cleared environment: variables (an API key)
/// and secrets to hide wherever the command is shown or logged.
#[derive(Clone, Debug, Default)]
pub struct Extra {
    pub env: Vec<(String, String)>,
    pub secrets: Vec<String>,
}

impl Extra {
    pub fn hide(&self, s: &str) -> String {
        self.secrets.iter().filter(|x| x.len() >= 4).fold(s.to_string(), |acc, x| acc.replace(x.as_str(), "\u{2022}\u{2022}\u{2022}\u{2022}"))
    }

    /// Scrub any configured secret bytes from raw output. Returns `(bytes, true)`
    /// if any redaction occurred, or `(bytes, false)` untouched otherwise.
    pub fn redact_bytes(&self, bytes: Vec<u8>) -> (Vec<u8>, bool) {
        let secrets: Vec<&[u8]> = self.secrets.iter().filter(|s| s.len() >= 4).map(|s| s.as_bytes()).collect();
        if secrets.is_empty() || !secrets.iter().any(|needle| bytes.windows(needle.len()).any(|w| w == *needle)) {
            return (bytes, false);
        }
        let mut cur = bytes;
        for needle in secrets {
            let mut next = Vec::with_capacity(cur.len());
            let mut i = 0;
            while i < cur.len() {
                if i + needle.len() <= cur.len() && &cur[i..i + needle.len()] == needle {
                    next.extend_from_slice(b"[REDACTED]");
                    i += needle.len();
                } else {
                    next.push(cur[i]);
                    i += 1;
                }
            }
            cur = next;
        }
        (cur, true)
    }
}

fn create_private_work_dir() -> Result<PathBuf, ToolError> {
    let work = std::env::temp_dir().join(format!("bananalyst-tool-{}", crate::model::new_id()));
    std::fs::create_dir_all(&work).map_err(|e| ToolError::Start(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700));
    }
    Ok(work)
}

fn write_private_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf, ToolError> {
    use std::io::Write;
    let safe_name = Path::new(name)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.starts_with('.'))
        .unwrap_or("input.bin");
    let path = dir.join(safe_name);
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).map_err(|e| ToolError::Start(e.to_string()))?
    };
    #[cfg(not(unix))]
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&path).map_err(|e| ToolError::Start(e.to_string()))?;
    f.write_all(bytes).map_err(|e| ToolError::Start(e.to_string()))?;
    Ok(path)
}

/// A command that shows no window of its own. Windows opens a console for
/// every command-line program that a windowed app starts.
pub(crate) fn quiet_command(program: &Path) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::os::windows::process::CommandExt::creation_flags(&mut cmd, CREATE_NO_WINDOW);
    }
    cmd
}

/// Stop a program, on Windows with those it started: the program itself is
/// often only a .cmd file that waits for the real one.
fn stop(child: &mut Child) {
    #[cfg(windows)]
    let _ = quiet_command(Path::new("taskkill")).args(["/T", "/F", "/PID", &child.id().to_string()]).output();
    let _ = child.kill();
    let _ = child.wait();
}

pub fn run_process_with(program: &Path, args: &[String], timeout: Duration, max_bytes: u64, log: Option<&Arc<RunLog>>, label: &str, extra: &Extra) -> Result<ProcessOutput, ToolError> {
    let work = create_private_work_dir()?;
    let result = run_in(program, args, timeout, max_bytes, log, label, &work, extra);
    let _ = std::fs::remove_dir_all(&work);
    result
}

#[allow(clippy::too_many_arguments)]
fn run_in(program: &Path, args: &[String], timeout: Duration, max_bytes: u64, log: Option<&Arc<RunLog>>, label: &str, work: &Path, extra: &Extra) -> Result<ProcessOutput, ToolError> {
    let mut cmd = quiet_command(program);
    cmd.args(args).current_dir(work).env_clear().env("LANG", "C.UTF-8").env("PYTHONUTF8", "1").env("NO_COLOR", "1").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // The folder for temporary files, on a Mac and Linux and on Windows.
    cmd.envs(["TMPDIR", "TEMP", "TMP"].map(|name| (name, work)));
    for (k, v) in &extra.env {
        cmd.env(k, v);
    }
    // Tools written in Python and Go find their interpreter and settings
    // through PATH and the home folder, and Windows programs need to know
    // where Windows is; nothing else is passed on.
    let path = std::env::join_paths(search_dirs()).ok();
    if let Some(p) = path {
        cmd.env("PATH", p);
    }
    let kept: &[&str] = if cfg!(windows) { &["USERPROFILE", "APPDATA", "LOCALAPPDATA", "SystemRoot", "PATHEXT", "PROCESSOR_ARCHITECTURE"] } else { &["HOME"] };
    cmd.envs(kept.iter().filter_map(|name| Some((name, std::env::var_os(name)?))));
    let command = extra.hide(&format!("{} {}", program.display(), args.join(" ")));
    if let Some(l) = log {
        l.push(format!("[{label}] $ {command}"));
    }
    let mut child = cmd.spawn().map_err(|e| ToolError::Start(e.to_string()))?;
    let mut stdout = child.stdout.take().expect("piped");
    let mut stderr = child.stderr.take().expect("piped");
    let over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (o2, l2, lab2, x2) = (over.clone(), log.cloned(), label.to_string(), extra.clone());
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        let mut pending = Vec::new();
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(l) = &l2 {
                        pending.extend_from_slice(&chunk[..n]);
                        while let Some(pos) = pending.iter().position(|b| *b == b'\n') {
                            let line: Vec<u8> = pending.drain(..=pos).collect();
                            l.push(x2.hide(&format!("[{lab2}] {}", shorten(String::from_utf8_lossy(&line).trim_end(), 400))));
                        }
                    }
                    if buf.len() as u64 > max_bytes {
                        o2.store(true, std::sync::atomic::Ordering::SeqCst);
                        break;
                    }
                }
            }
        }
        buf
    });
    let (l3, lab3, x3) = (log.cloned(), label.to_string(), extra.clone());
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stderr).take(256 * 1024).read_to_end(&mut buf);
        let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        let text = String::from_utf8_lossy(&buf).into_owned();
        if let Some(l) = &l3 {
            for line in text.lines().take(200) {
                l.push(x3.hide(&format!("[{lab3}] (stderr) {}", shorten(line, 400))));
            }
        }
        text
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(e) => return Err(ToolError::Start(e.to_string())),
        }
        if Instant::now() >= deadline {
            stop(&mut child);
            if let Some(l) = log {
                l.push(format!("[{label}] stopped after {} seconds", timeout.as_secs()));
            }
            return Err(ToolError::Timeout(timeout.as_secs()));
        }
        if over.load(std::sync::atomic::Ordering::SeqCst) {
            stop(&mut child);
            return Err(ToolError::TooMuchOutput(max_bytes));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let out = reader.join().unwrap_or_default();
    let err = err_reader.join().unwrap_or_default();
    if over.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(ToolError::TooMuchOutput(max_bytes));
    }
    if let Some(l) = log {
        l.push(format!("[{label}] finished ({status})"));
    }
    Ok(ProcessOutput { stdout: out, stderr: err, status: status.code(), command })
}

/// Replace `{input}` and `{input_file}` in the arguments. Values starting
/// with "-" are refused, so an input can never be read as an option.
pub fn fill_args(args: &[String], input: &RunInput) -> Result<Vec<String>, ToolError> {
    if input.value.starts_with('-') {
        return Err(ToolError::Input("an input that starts with \"-\" could be read as an option and was refused".into()));
    }
    args.iter()
        .map(|a| {
            let mut s = a.replace("{input}", &input.value);
            if s.contains("{input_file}") {
                let f = input.file.as_deref().ok_or_else(|| ToolError::Input("this tool needs a file: capture or attach one to the item first".into()))?;
                s = s.replace("{input_file}", f);
            }
            Ok(s)
        })
        .collect()
}

/// A tool ready to run as a lookup.
pub struct ToolLookup {
    pub manifest: ToolManifest,
    pub manifest_sha256: String,
    pub program: PathBuf,
    spec: LookupSpec,
    log: Arc<RunLog>,
    /// The tool's API key, when it needs one and the analyst saved it.
    key: Option<String>,
}

impl ToolLookup {
    pub fn new(manifest: ToolManifest, program: PathBuf, log: Arc<RunLog>) -> ToolLookup {
        let sha = sha256_hex(serde_json::to_string(&manifest).unwrap_or_default().as_bytes());
        ToolLookup { spec: manifest.spec(), manifest, manifest_sha256: sha, program, log, key: None }
    }

    /// Give the tool its API key (read from the Keychain by the app).
    pub fn with_key(mut self, key: Option<String>) -> ToolLookup {
        self.key = key.filter(|k| !k.trim().is_empty());
        self
    }

    /// The arguments that send a run through the case's proxy, and the
    /// environment that does the same. An error when the tool cannot be sent
    /// through it, so that it never runs from the analyst's own address.
    fn routed(&self, proxy: Option<&str>) -> Result<(Vec<String>, Extra), ToolError> {
        let mut extra = Extra::default();
        let Some(proxy) = proxy else { return Ok((Vec::new(), extra)) };
        if let Some(why) = self.manifest.refuses_proxy(proxy) {
            return Err(ToolError::Proxy(why));
        }
        let Some(spec) = &self.manifest.proxy else { return Ok((Vec::new(), extra)) };
        if spec.env {
            for var in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                extra.env.push((var.into(), proxy.into()));
            }
        }
        Ok((spec.args.iter().map(|a| a.replace("{proxy}", proxy)).collect(), extra))
    }

    /// The arguments for an input, with those for the proxy and the key
    /// added, and the environment that carries the proxy and the key.
    fn prepared(&self, args: &[String], input: &RunInput, proxy: Option<&str>) -> Result<(Vec<String>, Extra), ToolError> {
        let (mut all, mut extra) = self.routed(proxy)?;
        all.extend(fill_args(args, input)?);
        if let (Some(spec), Some(key)) = (&self.manifest.key, &self.key) {
            if let Some(e) = &spec.env {
                extra.env.push((e.clone(), key.clone()));
            }
            all.extend(spec.args.iter().map(|a| a.replace("{key}", key)));
            extra.secrets.push(key.clone());
        }
        Ok((all, extra))
    }

    /// Give the tool its key once (`setup_args`, e.g. `shodan init {key}`).
    /// Most tools check the key online, so this follows the proxy too.
    pub fn setup_key(&self, proxy: Option<&str>) -> Result<ProcessOutput, ToolError> {
        let (Some(spec), Some(key)) = (&self.manifest.key, &self.key) else { return Err(ToolError::Input("no API key saved".into())) };
        if spec.setup_args.is_empty() {
            return Err(ToolError::Input("this tool takes its key on every run; nothing to set up".into()));
        }
        let (mut args, mut extra) = self.routed(proxy)?;
        args.extend(spec.setup_args.iter().map(|a| a.replace("{key}", key)));
        extra.secrets.push(key.clone());
        run_process_with(&self.program, &args, Duration::from_secs(60), 1024 * 1024, Some(&self.log), &format!("key {}", self.manifest.id), &extra)
    }

    /// Run on a harmless sample input and return the raw output. `proxy` is
    /// that of the open case.
    pub fn test(&self, proxy: Option<&str>) -> Result<ProcessOutput, ToolError> {
        let t = self.manifest.test.clone().ok_or_else(|| ToolError::Input("this tool has no test input".into()))?;
        let kind = self.manifest.input_kinds().first().copied().unwrap_or(EntityKind::Other);
        let mut input = RunInput::new(None, kind, t.input.clone());
        let needs_file = self.manifest.args.iter().any(|a| a.contains("{input_file}"))
            || t.args.as_deref().map(|a| a.iter().any(|s| s.contains("{input_file}"))).unwrap_or(false);
        if needs_file {
            input.file_blob = Some(("bananalyst-test.txt".into(), Arc::new(b"Bananalyst tool test file\n".to_vec())));
        }
        let work = create_private_work_dir()?;
        if let Some((name, bytes)) = &input.file_blob {
            match write_private_file(&work, name, bytes) {
                Ok(p) => input.file = Some(p.display().to_string()),
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&work);
                    return Err(e);
                }
            }
        }
        let prepared = self.prepared(t.args.as_deref().unwrap_or(self.manifest.args_for(kind)), &input, proxy);
        let r = match prepared {
            Ok((args, extra)) => run_in(&self.program, &args, Duration::from_secs(self.manifest.timeout_seconds.min(120)), self.manifest.max_output_bytes, Some(&self.log), &format!("test {}", self.manifest.id), &work, &extra),
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_dir_all(&work);
        r
    }
}

impl Lookup for ToolLookup {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn needs_api_key(&self) -> bool {
        self.manifest.key.as_ref().map(|k| k.env.is_some() || !k.args.is_empty()).unwrap_or(false) && self.key.is_none()
    }

    fn refuses_proxy(&self, proxy: &str) -> Option<String> {
        self.manifest.refuses_proxy(proxy)
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let proxy = case_proxy(self, net)?;
        // A key given once with a setup command lives in the tool's own settings.
        if self.manifest.key.as_ref().map(|k| k.env.is_some() || !k.args.is_empty()).unwrap_or(false) && self.key.is_none() {
            return Err(format!("{} needs an API key: add it in Plugins and tools", self.manifest.name));
        }
        let work = create_private_work_dir().map_err(|e| e.to_string())?;
        let mut effective_input = input.clone();
        if effective_input.file.is_none() {
            if let Some((name, bytes)) = &effective_input.file_blob {
                match write_private_file(&work, name, bytes) {
                    Ok(p) => effective_input.file = Some(p.display().to_string()),
                    Err(e) => {
                        let _ = std::fs::remove_dir_all(&work);
                        return Err(e.to_string());
                    }
                }
            }
        }
        let prepared = self.prepared(self.manifest.args_for(effective_input.kind), &effective_input, proxy.as_deref());
        let started = Utc::now();
        let run_res = match prepared {
            Ok((args, extra)) => {
                let res = run_in(&self.program, &args, Duration::from_secs(self.manifest.timeout_seconds), self.manifest.max_output_bytes, Some(&self.log), &self.manifest.id, &work, &extra);
                res.map(|p| (p, extra))
            }
            Err(e) => Err(e),
        };
        let _ = std::fs::remove_dir_all(&work);
        let (p, extra) = run_res.map_err(|e| e.to_string())?;
        let (stdout_bytes, redacted) = extra.redact_bytes(p.stdout);
        let mut out = parse_output(&self.manifest.output, &stdout_bytes, input);
        if out.results.is_empty() && p.status.unwrap_or(0) != 0 {
            let tail = extra.hide(&shorten(p.stderr.trim(), 300));
            return Err(format!("{} exited with status {}{}", self.manifest.name, p.status.unwrap_or(-1), if tail.is_empty() { String::new() } else { format!(": {tail}") }));
        }
        let mut headers = vec![
            ("command".into(), shorten(&p.command, 1000)),
            ("exit-status".into(), p.status.map(|s| s.to_string()).unwrap_or_default()),
        ];
        if redacted {
            headers.push(("secrets-redacted".into(), "true".into()));
            out.notes.push("API key occurrences in tool output were redacted before storing evidence.".into());
        }
        let ev = RawEvidence {
            title: format!("{} output for {}", self.manifest.name, shorten(&input.value, 80)),
            url: None,
            final_url: None,
            request_key: None,
            media_type: Some(media_type(&self.manifest.output).into()),
            bytes: stdout_bytes,
            http_status: None,
            headers,
            retrieved_at: started,
            from_cache: false,
        };
        let idx = out.add_evidence(ev);
        for d in &mut out.results {
            d.evidence.push(idx);
        }
        out.notes.push(format!("manifest_sha256={}", self.manifest_sha256));
        Ok(out)
    }
}

fn media_type(o: &OutputSpec) -> &'static str {
    match o {
        OutputSpec::Json { .. } => "application/json",
        OutputSpec::Text { .. } => "text/plain; charset=utf-8",
        OutputSpec::JsonLines { .. } => "application/x-ndjson",
        OutputSpec::Csv { .. } => "text/csv",
        OutputSpec::Builtin { parser } if matches!(parser.as_str(), "dnstwist" | "exiftool" | "yt_dlp") => "application/json",
        OutputSpec::Builtin { parser } if matches!(parser.as_str(), "subfinder" | "httpx") => "application/x-ndjson",
        _ => "text/plain; charset=utf-8",
    }
}

/// Read a tool's output (from a run, or a saved output file) into results
/// linked to the input.
pub fn parse_output(spec: &OutputSpec, bytes: &[u8], input: &RunInput) -> LookupOutput {
    let text = String::from_utf8_lossy(bytes);
    let text = strip_ansi(&text);
    match spec {
        OutputSpec::Builtin { parser } => parsers::parse(parser, &text, input),
        OutputSpec::Json { field, kind } => {
            let mut values = Vec::new();
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                collect_strings(&v, field.as_deref(), &mut values);
            }
            generic_values(values, kind.as_deref(), input)
        }
        OutputSpec::JsonLines { field, kind } => {
            let mut values = Vec::new();
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    collect_strings(&v, field.as_deref(), &mut values);
                }
            }
            generic_values(values, kind.as_deref(), input)
        }
        OutputSpec::Csv { column, kind } => {
            let rows = crate::import::parse_csv(&text);
            let mut values = Vec::new();
            if let Some(header) = rows.first() {
                let col = column.as_ref().and_then(|c| header.iter().position(|h| h.trim().eq_ignore_ascii_case(c.trim()))).unwrap_or(0);
                for r in rows.iter().skip(1) {
                    if let Some(v) = r.get(col) {
                        values.push(v.clone());
                    }
                }
            }
            generic_values(values, kind.as_deref(), input)
        }
        OutputSpec::Lines { kind } => generic_values(text.lines().map(str::to_string).collect(), Some(kind), input),
        OutputSpec::Text { ignore, fields } => {
            let mut out = text_indicators(&text, ignore, input);
            out.results.extend(text_fields(&text, fields, input));
            out
        }
    }
}

/// Remove terminal colour codes some tools print even when asked not to.
pub fn strip_ansi(s: &str) -> String {
    static ANSI: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| regex::Regex::new(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)").expect("regex"));
    ANSI.replace_all(s, "").into_owned()
}

/// Every certain indicator in free text, linked to the input.
pub fn text_indicators(text: &str, ignore: &[String], input: &RunInput) -> LookupOutput {
    let mut out = LookupOutput::default();
    let mut seen = std::collections::HashSet::new();
    let own = input.kind.normalise(&input.value).to_ascii_lowercase();
    let ignored = |v: &str| ignore.iter().any(|i| !i.is_empty() && (v.eq_ignore_ascii_case(i) || v.to_ascii_lowercase().starts_with(&i.to_ascii_lowercase())));
    for x in extract::extract(text) {
        let kind = x.found.entity_kind().refined(&x.value);
        if ignored(&x.value) || x.value.to_ascii_lowercase() == own || !seen.insert((kind, x.value.clone())) {
            continue;
        }
        // A link that carries the searched value is a possible account page.
        let account = kind == EntityKind::Url && matches!(input.kind, EntityKind::Username | EntityKind::Email | EntityKind::PhoneNumber) && x.value.to_ascii_lowercase().contains(&own);
        if account {
            let site = x.value.split("://").nth(1).and_then(|r| r.split('/').next()).unwrap_or("site").to_string();
            out.results.push(
                Draft::entity(EntityKind::OnlineAccount, &x.value)
                    .label(&format!("{site}: {}", input.value))
                    .prop("site", &site)
                    .prop("url", &x.value)
                    .prop("account.status", "possible (unconfirmed: check the page)")
                    .link("possible_account", Direction::Incoming, input_ref(input))
                    .quote(&x.quote),
            );
        } else if kind != EntityKind::Domain || !ignore.iter().any(|i| i.contains(&x.value)) {
            out.results.push(Draft::entity(kind, &x.value).link("found_by_tool", Direction::Incoming, input_ref(input)).quote(&x.quote));
        }
    }
    out
}

/// What a printed output field becomes when the manifest does not say:
/// host names are domains, an organisation is an organisation, a list of
/// `22/tcp …` lines is open ports, and anything else is kept as a property
/// of the searched item.
pub fn default_field_kind(label: &str) -> &'static str {
    let l = label.to_ascii_lowercase();
    let has = |w: &[&str]| w.iter().any(|x| l.split(|c: char| !c.is_ascii_alphanumeric()).any(|t| t == *x));
    if l.starts_with("number of") || l.starts_with("count") || l.starts_with("total") {
        "property"
    } else if has(&["hostnames", "hostname", "domains", "subdomains", "domain"]) {
        "domain"
    } else if has(&["organization", "organisation", "org", "isp", "company", "owner"]) {
        "organisation"
    } else if has(&["ports", "services"]) {
        "service"
    } else if has(&["vulnerabilities", "vulns", "cves", "cve"]) {
        "cve"
    } else if has(&["emails", "email"]) {
        "email"
    } else if has(&["ip", "ips", "addresses"]) {
        "ip_address"
    } else {
        "property"
    }
}

static FIELD_LINE: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| regex::Regex::new(r"^\s*(?:\|--\s*)?([A-Za-z][A-Za-z0-9 ()/_.'-]{0,40}?)\s*:\s*(.*?)\s*$").expect("regex"));
static PORT_LINE: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| regex::Regex::new(r"^\s*(\d{1,5})\s*/\s*(tcp|udp|sctp)\b\s*(.*?)\s*$").expect("regex"));

/// Read `Label:  value` lines for the output fields the manifest lists:
/// values become items of the field's type linked to the searched item, or
/// properties of it. A `Ports:` field reads the `22/tcp product (version)`
/// lines under it as open ports, with their `|-- Label: value` lines as the
/// port's properties.
pub fn text_fields(text: &str, fields: &std::collections::BTreeMap<String, String>, input: &RunInput) -> Vec<Draft> {
    let mut out = Vec::new();
    if fields.is_empty() {
        return out;
    }
    let host = input_ref(input);
    let mut props: Vec<(String, String)> = Vec::new();
    // Inside a ports list: the port drafts so far (sub-lines go to the last).
    let mut in_ports = false;
    let mut ports: Vec<Draft> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        if in_ports {
            if let Some(c) = PORT_LINE.captures(line) {
                let (port, proto, rest) = (&c[1], &c[2], c[3].trim());
                let (product, version) = match rest.rfind('(') {
                    Some(i) if rest.ends_with(')') => (rest[..i].trim(), rest[i + 1..rest.len() - 1].trim()),
                    _ => (rest, ""),
                };
                let mut d = Draft::entity(EntityKind::Service, &format!("{}:{port}/{proto}", input.value))
                    .label(format!("{port}/{proto} {product}").trim())
                    .prop("port", port)
                    .prop("protocol", proto)
                    .prop("state", "open");
                if !product.is_empty() {
                    d = d.prop("product", product);
                }
                if !version.is_empty() {
                    d = d.prop("version", version);
                }
                ports.push(d.link("open_port", Direction::Incoming, host.clone()).quote(line.trim()));
                continue;
            }
            if line.starts_with([' ', '\t']) || line.trim_start().starts_with("|--") {
                if let Some(c) = FIELD_LINE.captures(line).filter(|c| !c[2].trim().is_empty()) {
                    if let Some(last) = ports.pop() {
                        ports.push(last.prop(&c[1].trim().to_ascii_lowercase().replace(' ', "_"), c[2].trim()));
                    }
                }
                continue;
            }
            in_ports = false;
        }
        let Some(c) = FIELD_LINE.captures(line) else { continue };
        let label = c[1].trim().to_ascii_lowercase();
        let Some(kind) = fields.get(&label) else { continue };
        let value = c[2].trim();
        if kind == "service" {
            in_ports = true;
            // "Ports: 22, 80, 443" on one line.
            for p in value.split([',', ' ', ';']).filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())) {
                ports.push(Draft::entity(EntityKind::Service, &format!("{}:{p}/tcp", input.value)).label(&format!("{p}/tcp")).prop("port", p).prop("state", "open").link("open_port", Direction::Incoming, host.clone()).quote(line.trim()));
            }
            continue;
        }
        if value.is_empty() {
            continue;
        }
        let key = label.replace(' ', "_");
        match EntityKind::from_code(kind).filter(|k| *k != EntityKind::Other) {
            Some(k) => {
                // Organisations and places keep their commas; lists of names are split.
                let parts: Vec<&str> = if matches!(k, EntityKind::Organisation | EntityKind::Location | EntityKind::Person) { vec![value] } else { value.split([';', ',', '\t', ' ']).filter(|v| !v.is_empty()).collect() };
                for v in parts {
                    if v.eq_ignore_ascii_case(&input.value) {
                        continue;
                    }
                    let v = k.normalise(v);
                    out.push(Draft::entity(k, &v).link("found_by_tool", Direction::Incoming, host.clone()).quote(line.trim()));
                }
                props.push((key, value.to_string()));
            }
            None => props.push((key, value.to_string())),
        }
    }
    out.extend(ports);
    if !props.is_empty() {
        out.push(Draft::properties(host, props));
    }
    out
}

fn collect_strings(v: &Value, field: Option<&str>, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                match (field, x) {
                    (Some(f), Value::String(s)) if k == f => out.push(s.clone()),
                    (Some(f), Value::Array(a)) if k == f => a.iter().filter_map(|i| i.as_str()).for_each(|s| out.push(s.to_string())),
                    (None, Value::String(s)) => out.push(s.clone()),
                    _ => collect_strings(x, field, out),
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect_strings(x, field, out)),
        Value::String(s) if field.is_none() => out.push(s.clone()),
        _ => {}
    }
}

fn generic_values(values: Vec<String>, kind: Option<&str>, input: &RunInput) -> LookupOutput {
    let mut out = LookupOutput::default();
    let mut seen = std::collections::HashSet::new();
    let kind = kind.and_then(EntityKind::from_code);
    for v in values {
        let v = v.trim();
        if v.is_empty() || v.len() > 2048 {
            continue;
        }
        let (k, value) = match kind {
            Some(k) => (k, k.normalise(v)),
            None => {
                let c = detect::classify(v, &ExtractOptions::default());
                if !c.sure {
                    continue;
                }
                (c.kind, c.value)
            }
        };
        if value.is_empty() || (k == input.kind && value == input.kind.normalise(&input.value)) || !seen.insert((k, value.clone())) {
            continue;
        }
        out.results.push(Draft::entity(k, &value).link("found_by_tool", Direction::Incoming, input_ref(input)).quote(v));
    }
    out
}

/// Built-in parsers, one per shipped tool. Each reads the tool's normal
/// output as documented in its README and `--help`.
pub mod parsers {
    use super::*;

    pub fn parse(name: &str, text: &str, input: &RunInput) -> LookupOutput {
        match name {
            "sherlock" | "maigret" => username_sites(text, input, name),
            "holehe" => holehe(text, input),
            "theharvester" => theharvester(text, input),
            "subfinder" => subfinder(text, input),
            "amass" => amass(text, input),
            "httpx" => httpx(text, input),
            "dnstwist" => dnstwist(text, input),
            "spiderfoot" => spiderfoot(text, input),
            "exiftool" => exiftool(text, input),
            "whois" => whois(text, input),
            "dig" => dig(text, input),
            "nmap" => nmap(text, input),
            "yt_dlp" => yt_dlp(text, input),
            "ghunt" => ghunt(text, input),
            "phoneinfoga" => phoneinfoga(text, input),
            _ => LookupOutput::default(),
        }
    }

    fn possible_account(site: &str, url: &str, input: &RunInput, tool: &str, rel_kind: &str) -> Draft {
        let label = format!("{site}: {}", input.value);
        Draft::entity(EntityKind::OnlineAccount, url)
            .label(&label)
            .prop("site", site)
            .prop("url", url)
            .prop("account.status", "possible (unconfirmed: check the profile)")
            .prop("found_by", tool)
            .link(rel_kind, Direction::Incoming, input_ref(input))
            .quote(&format!("[+] {site}: {url}"))
    }

    /// Sherlock (`--print-found`) and Maigret print one found site per line:
    /// `[+] Site: https://profile.url`. Results are possible accounts.
    pub fn username_sites(text: &str, input: &RunInput, tool: &str) -> LookupOutput {
        let mut out = LookupOutput::default();
        let mut seen = std::collections::HashSet::new();
        for line in text.lines() {
            let l = line.trim();
            // Maigret still says "0 accounts" when it could not reach the
            // sites (a proxy that does not answer): that is not a result.
            if let Some(warning) = l.strip_prefix("[!]").map(str::trim).filter(|w| w.starts_with("Too many errors")) {
                out.notes.push(format!("Many sites could not be checked, so accounts may be missing. {tool} says: {}", shorten(warning, 200)));
            }
            let Some(rest) = l.strip_prefix("[+]").or_else(|| l.strip_prefix("[++]")) else { continue };
            let Some((site, url)) = rest.split_once(": ") else { continue };
            let url = url.split_whitespace().next().unwrap_or("").trim();
            if !(url.starts_with("http://") || url.starts_with("https://")) || !seen.insert(url.to_string()) {
                continue;
            }
            out.results.push(possible_account(site.trim(), url, input, tool, "possible_account"));
        }
        out
    }

    /// holehe prints `[+] site.com` for each site where the email address
    /// is registered (with `--only-used`, only those lines).
    pub fn holehe(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        for line in text.lines() {
            let Some(rest) = line.trim().strip_prefix("[+]") else { continue };
            let site = rest.split_whitespace().next().unwrap_or("").trim();
            // The legend line "[+] Email used" is not a site.
            if site.is_empty() || !site.contains('.') {
                continue;
            }
            let value = format!("{site}:{}", input.value);
            out.results.push(
                Draft::entity(EntityKind::OnlineAccount, &value)
                    .label(&format!("{site} account ({})", input.value))
                    .prop("site", site)
                    .prop("account.status", "possible (unconfirmed: the address is registered there)")
                    .prop("found_by", "holehe")
                    .link("registered_at", Direction::Incoming, input_ref(input))
                    .quote(line.trim()),
            );
        }
        out
    }

    /// theHarvester's console output has sections such as
    /// `[*] Hosts found: 12`, `[*] Emails found: 3`, `[*] IPs found: 2`,
    /// each followed by a line of dashes and one value per line. Hosts may
    /// be written `host:ip`. Its JSON report (`-f`) has `hosts`, `emails`
    /// and `ips` arrays; both are read.
    pub fn theharvester(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        let domain = input.value.to_ascii_lowercase();
        let add_host = |out: &mut LookupOutput, raw: &str| {
            let (host, ip) = match raw.split_once(':') {
                Some((h, i)) if i.parse::<std::net::IpAddr>().is_ok() || i.contains(',') => (h, Some(i)),
                _ => (raw, None),
            };
            let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() || host == domain || !host.contains('.') {
                return;
            }
            let link = if host.ends_with(&format!(".{domain}")) { rel::SUBDOMAIN_OF } else { "found_with" };
            out.results.push(Draft::entity(EntityKind::Domain, &host).link(link, Direction::Outgoing, input_ref(input)).prop("found_by", "theHarvester").quote(raw));
            for ip in ip.unwrap_or("").split(',').map(str::trim).filter(|i| i.parse::<std::net::IpAddr>().is_ok()) {
                out.results.push(Draft::entity(EntityKind::IpAddress, ip).link(rel::RESOLVES_TO, Direction::Incoming, EntityRef::Key { kind: EntityKind::Domain, value: host.clone() }));
            }
        };
        let add_email = |out: &mut LookupOutput, e: &str| {
            let e = e.trim().to_ascii_lowercase();
            if e.contains('@') && e.len() < 254 {
                out.results.push(Draft::entity(EntityKind::Email, &e).link("email_at", Direction::Outgoing, input_ref(input)).prop("found_by", "theHarvester").quote(&e));
            }
        };
        let add_ip = |out: &mut LookupOutput, ip: &str| {
            if let Ok(a) = ip.trim().parse::<std::net::IpAddr>() {
                out.results.push(Draft::entity(EntityKind::IpAddress, &a.to_string()).link("found_with", Direction::Incoming, input_ref(input)).prop("found_by", "theHarvester"));
            }
        };
        if let Ok(v) = serde_json::from_str::<Value>(text.trim()) {
            for h in v["hosts"].as_array().into_iter().flatten().filter_map(|x| x.as_str()) {
                add_host(&mut out, h);
            }
            for e in v["emails"].as_array().into_iter().flatten().filter_map(|x| x.as_str()) {
                add_email(&mut out, e);
            }
            for i in v["ips"].as_array().into_iter().flatten().filter_map(|x| x.as_str()) {
                add_ip(&mut out, i);
            }
            return out;
        }
        #[derive(PartialEq)]
        enum Sec {
            None,
            Hosts,
            Emails,
            Ips,
        }
        let mut sec = Sec::None;
        for line in text.lines() {
            let l = line.trim();
            let lower = l.to_ascii_lowercase();
            if l.starts_with("[*]") || l.starts_with("[-]") || l.starts_with("[!]") {
                sec = if lower.contains("hosts found") || lower.contains("subdomains found") {
                    Sec::Hosts
                } else if lower.contains("emails found") {
                    Sec::Emails
                } else if lower.contains("ips found") {
                    Sec::Ips
                } else {
                    Sec::None
                };
                continue;
            }
            if l.is_empty() || l.chars().all(|c| c == '-' || c == '*' || c == '=') {
                continue;
            }
            match sec {
                Sec::Hosts => add_host(&mut out, l),
                Sec::Emails => add_email(&mut out, l),
                Sec::Ips => add_ip(&mut out, l),
                Sec::None => {}
            }
        }
        out
    }

    /// subfinder with `-oJ` prints one JSON object per line:
    /// `{"host":"www.example.com","input":"example.com","source":"crtsh"}`.
    /// Plain `-silent` output (one host per line) is read too.
    pub fn subfinder(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        let mut seen = std::collections::HashSet::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (host, source) = match serde_json::from_str::<Value>(line) {
                Ok(v) => (v["host"].as_str().unwrap_or("").to_string(), v["source"].as_str().map(str::to_string)),
                Err(_) => (line.to_string(), None),
            };
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() || !host.contains('.') || host.contains(' ') || !seen.insert(host.clone()) {
                continue;
            }
            let mut d = Draft::entity(EntityKind::Domain, &host).link(rel::SUBDOMAIN_OF, Direction::Outgoing, input_ref(input)).prop("found_by", "subfinder");
            if let Some(s) = source {
                d = d.prop("subfinder.source", &s);
            }
            out.results.push(d.quote(line));
        }
        out
    }

    /// amass `enum` prints one name per line, or (newer versions) relations
    /// such as `www.example.com (FQDN) --> a_record --> 192.0.2.1 (IPAddress)`.
    pub fn amass(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        let domain = input.value.to_ascii_lowercase();
        let mut seen = std::collections::HashSet::new();
        let node = |s: &str| -> Option<(EntityKind, String)> {
            let s = s.trim();
            let (name, tag) = match s.rsplit_once(" (") {
                Some((n, t)) => (n.trim(), t.trim_end_matches(')')),
                None => (s, "FQDN"),
            };
            let kind = match tag {
                "FQDN" => EntityKind::Domain,
                "IPAddress" => EntityKind::IpAddress,
                "Netblock" => EntityKind::Network,
                "ASN" | "RIROrganization" => EntityKind::Organisation,
                _ => return None,
            };
            let v = kind.normalise(name);
            (!v.is_empty()).then_some((kind, v))
        };
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let parts: Vec<&str> = line.split(" --> ").collect();
            if parts.len() == 3 {
                let (Some(a), Some(b)) = (node(parts[0]), node(parts[2])) else { continue };
                for (k, v) in [&a, &b] {
                    if !(*k == EntityKind::Domain && *v == domain) && seen.insert((*k, v.clone())) {
                        let mut d = Draft::entity(*k, v).prop("found_by", "amass");
                        if *k == EntityKind::Domain && v.ends_with(&format!(".{domain}")) {
                            d = d.link(rel::SUBDOMAIN_OF, Direction::Outgoing, input_ref(input));
                        }
                        out.results.push(d.quote(line));
                    }
                }
                let kind = match parts[1].trim() {
                    "a_record" | "aaaa_record" => rel::RESOLVES_TO.to_string(),
                    "ns_record" => rel::HAS_NAME_SERVER.to_string(),
                    "mx_record" => rel::HAS_MAIL_SERVER.to_string(),
                    "cname_record" => rel::ALIAS_OF.to_string(),
                    "contains" => rel::WITHIN_NETWORK.to_string(),
                    other => other.to_string(),
                };
                let (from, to) = if parts[1].trim() == "contains" { (b, a) } else { (a, b) };
                let target = EntityRef::Key { kind: from.0, value: from.1.clone() };
                out.results.push(Draft::entity(to.0, &to.1).link(&kind, Direction::Incoming, target));
            } else if !line.contains(' ') && line.contains('.') {
                let v = line.trim_end_matches('.').to_ascii_lowercase();
                if v != domain && seen.insert((EntityKind::Domain, v.clone())) {
                    out.results.push(Draft::entity(EntityKind::Domain, &v).link(rel::SUBDOMAIN_OF, Direction::Outgoing, input_ref(input)).prop("found_by", "amass").quote(line));
                }
            }
        }
        out
    }

    /// httpx with `-json` prints one JSON object per probed URL, with keys
    /// such as `url`, `status_code`, `title`, `webserver`, `tech` and `a`.
    pub fn httpx(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        for line in text.lines().map(str::trim).filter(|l| l.starts_with('{')) {
            let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
            let Some(url) = v["url"].as_str() else { continue };
            let mut d = Draft::entity(EntityKind::Url, url).link(rel::HOSTED_ON, Direction::Outgoing, input_ref(input)).prop("found_by", "httpx");
            let status = v["status_code"].as_u64().or(v["status-code"].as_u64());
            if let Some(s) = status {
                d = d.prop("http.status", &s.to_string());
            }
            for (k, key) in [("title", "http.title"), ("webserver", "http.server"), ("content_type", "http.content_type")] {
                if let Some(x) = v[k].as_str() {
                    d = d.prop(key, x);
                }
            }
            let tech: Vec<String> = v["tech"].as_array().map(|a| a.iter().filter_map(|t| t.as_str().map(str::to_string)).collect()).unwrap_or_default();
            if !tech.is_empty() {
                d = d.prop("http.technologies", &tech.join(", "));
            }
            out.results.push(d.quote(&shorten(line, 240)));
            let ips: Vec<String> = v["a"].as_array().map(|a| a.iter().filter_map(|t| t.as_str().map(str::to_string)).collect()).unwrap_or_else(|| v["host_ip"].as_str().map(|s| vec![s.to_string()]).unwrap_or_default());
            for ip in ips.iter().filter(|i| i.parse::<std::net::IpAddr>().is_ok()) {
                out.results.push(Draft::entity(EntityKind::IpAddress, ip).link(rel::RESOLVES_TO, Direction::Incoming, input_ref(input)));
            }
        }
        out
    }

    /// dnstwist with `--format json` prints an array of permutations:
    /// `{"fuzzer": "...", "domain": "...", "dns_a": [...], "dns_mx": [...]}`;
    /// the first entry (fuzzer `*original`) is the input itself.
    pub fn dnstwist(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        let Ok(Value::Array(rows)) = serde_json::from_str::<Value>(text.trim()) else { return out };
        for r in rows {
            let fuzzer = r["fuzzer"].as_str().unwrap_or("");
            let Some(domain) = r["domain"].as_str() else { continue };
            if fuzzer.starts_with('*') || domain.eq_ignore_ascii_case(&input.value) {
                continue;
            }
            let registered = ["dns_a", "dns_aaaa", "dns_mx", "dns_ns"].iter().any(|k| r[*k].as_array().map(|a| !a.is_empty()).unwrap_or(false));
            let mut d = Draft::entity(EntityKind::Domain, domain)
                .link("lookalike_of", Direction::Outgoing, input_ref(input))
                .prop("lookalike.fuzzer", fuzzer)
                .prop("lookalike.registered", if registered { "yes" } else { "no answer" })
                .prop("found_by", "dnstwist");
            for k in ["dns_a", "dns_aaaa", "dns_mx", "dns_ns"] {
                let vals: Vec<&str> = r[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default();
                if !vals.is_empty() {
                    d = d.prop(&format!("dns.{}", &k[4..]), &vals.join(", "));
                }
            }
            out.results.push(d.quote(&format!("{fuzzer}: {domain}")));
            for ip in r["dns_a"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).filter(|i| i.parse::<std::net::IpAddr>().is_ok()) {
                out.results.push(Draft::entity(EntityKind::IpAddress, ip).link(rel::RESOLVES_TO, Direction::Incoming, EntityRef::Key { kind: EntityKind::Domain, value: domain.to_ascii_lowercase() }));
            }
        }
        out
    }

    /// SpiderFoot with `-o json` prints an array of events (`type`, `data`,
    /// `module`, `source`). Each known event type becomes an item linked to
    /// the target; raw records are skipped and other events give any certain
    /// indicators in their data. A scan cut short (no closing bracket) is
    /// read as far as it went.
    pub fn spiderfoot(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        let t = text.trim();
        let rows: Vec<Value> = match serde_json::from_str::<Value>(t) {
            Ok(Value::Array(a)) => a,
            _ => t.lines().filter_map(|l| serde_json::from_str::<Value>(l.trim().trim_start_matches('[').trim_end_matches([',', ']'])).ok()).collect(),
        };
        let mut seen = std::collections::HashSet::new();
        for r in rows {
            let (Some(ty), Some(data)) = (r["type"].as_str(), r["data"].as_str()) else { continue };
            let module = r["module"].as_str().unwrap_or("");
            let lower = ty.to_ascii_lowercase();
            if lower.starts_with("raw ") || lower == "root" || data.trim().is_empty() {
                continue;
            }
            let data = data.replace("<SFURL>", "").replace("</SFURL>", "");
            let kind = match lower.as_str() {
                t if t.contains("internet name") || t.starts_with("domain name") || t.contains("co-hosted site") || t.contains("similar domain") => Some(EntityKind::Domain),
                t if t.contains("ip address") || t.contains("ipv6 address") => Some(EntityKind::IpAddress),
                t if t.starts_with("email address") => Some(EntityKind::Email),
                t if t.starts_with("phone number") => Some(EntityKind::PhoneNumber),
                "username" => Some(EntityKind::Username),
                t if t.starts_with("account on external site") => Some(EntityKind::OnlineAccount),
                t if t.starts_with("human name") => Some(EntityKind::Person),
                t if t.starts_with("company name") => Some(EntityKind::Organisation),
                t if t.starts_with("physical address") => Some(EntityKind::Location),
                t if t.contains("bitcoin address") => Some(EntityKind::BitcoinAddress),
                t if t.contains("ethereum address") => Some(EntityKind::EthereumAddress),
                t if t.starts_with("linked url") => Some(EntityKind::Url),
                t if t.starts_with("netblock") => Some(EntityKind::Network),
                t if t.starts_with("open tcp port") || t.starts_with("open udp port") => Some(EntityKind::Service),
                t if t.starts_with("vulnerability - cve") => Some(EntityKind::Cve),
                _ => None,
            };
            let quote = format!("{ty}: {}", shorten(&data, 200));
            match kind {
                Some(EntityKind::OnlineAccount) => {
                    // "GitHub (Category: coding)\nhttps://…"
                    let site = data.lines().next().unwrap_or("").split(" (").next().unwrap_or("").trim().to_string();
                    let Some(url) = data.split_whitespace().find(|w| w.starts_with("http")) else { continue };
                    if seen.insert((EntityKind::OnlineAccount, url.to_string())) {
                        out.results.push(
                            Draft::entity(EntityKind::OnlineAccount, url)
                                .label(&format!("{site}: {}", input.value))
                                .prop("site", &site)
                                .prop("url", url)
                                .prop("account.status", "possible (unconfirmed: check the page)")
                                .prop("found_by", &format!("spiderfoot {module}"))
                                .link("possible_account", Direction::Incoming, input_ref(input))
                                .quote(&quote),
                        );
                    }
                }
                Some(EntityKind::Service) => {
                    let Some((host, port)) = data.rsplit_once(':') else { continue };
                    let proto = if lower.contains("udp") { "udp" } else { "tcp" };
                    if seen.insert((EntityKind::Service, data.clone())) {
                        out.results.push(
                            Draft::entity(EntityKind::Service, &format!("{host}:{port}/{proto}"))
                                .label(&format!("{port}/{proto}"))
                                .prop("port", port)
                                .prop("protocol", proto)
                                .prop("state", "open")
                                .prop("found_by", &format!("spiderfoot {module}"))
                                .link("open_port", Direction::Incoming, input_ref(input))
                                .quote(&quote),
                        );
                    }
                }
                Some(k) => {
                    let value = k.normalise(data.trim());
                    if value.eq_ignore_ascii_case(&input.value) || !seen.insert((k, value.clone())) {
                        continue;
                    }
                    out.results.push(Draft::entity(k, &value).prop("found_by", &format!("spiderfoot {module}")).prop("spiderfoot.event", ty).link("found_by_tool", Direction::Incoming, input_ref(input)).quote(&quote));
                }
                None => {
                    for x in extract::extract(&data) {
                        let k = x.found.entity_kind().refined(&x.value);
                        if x.value.eq_ignore_ascii_case(&input.value) || !seen.insert((k, x.value.clone())) {
                            continue;
                        }
                        out.results.push(Draft::entity(k, &x.value).prop("found_by", &format!("spiderfoot {module}")).prop("spiderfoot.event", ty).link("found_by_tool", Direction::Incoming, input_ref(input)).quote(&quote));
                    }
                }
            }
        }
        out
    }

    /// exiftool with `-json` prints an array with one object of tags per file.
    /// The tags become properties of the input; authors and GPS positions
    /// become items of their own.
    pub fn exiftool(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        let Ok(Value::Array(files)) = serde_json::from_str::<Value>(text.trim()) else { return out };
        for f in files {
            let Some(m) = f.as_object() else { continue };
            let mut props = Vec::new();
            for (k, v) in m {
                if k == "SourceFile" || k == "Directory" || k == "FileName" || k == "FilePermissions" {
                    continue;
                }
                let s = match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                props.push((format!("exif.{k}"), shorten(&s, 500)));
            }
            out.results.push(Draft::properties(input_ref(input), props));
            for key in ["Author", "Creator", "Artist", "LastModifiedBy", "Producer"] {
                if let Some(name) = m.get(key).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                    let kind = if key == "Producer" { EntityKind::Organisation } else { EntityKind::Person };
                    out.results.push(Draft::entity(kind, name).link(if key == "Producer" { "produced_with" } else { "author_of" }, Direction::Outgoing, input_ref(input)).prop("exif.tag", key).quote(&format!("{key}: {name}")));
                }
            }
            if let Some(pos) = m.get("GPSPosition").and_then(|v| v.as_str()) {
                out.results.push(Draft::entity(EntityKind::Location, pos).link("taken_at", Direction::Incoming, input_ref(input)).prop("exif.tag", "GPSPosition"));
            }
        }
        out
    }

    /// whois prints `Key: value` lines (registry, registrar and regional
    /// internet registry formats: ICANN `Registrant Street:`, ARIN
    /// `NetRange:`/`CIDR:`/`OrgName:`, RIPE `inetnum:`/`netname:`/`address:`).
    /// Every field is kept as a property of the input for review, and the
    /// fields that name something become items: name servers, WHOIS
    /// servers, registrars, organisations, networks (ranges and CIDR
    /// blocks, with their name and handle), postal addresses, phone and fax
    /// numbers, and email addresses. Redacted values are skipped.
    pub fn whois(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        let mut props: Vec<(String, String)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let redacted = |v: &str| {
            let l = v.to_ascii_lowercase();
            l.contains("redacted") || l.contains("data protected") || l.contains("privacy") || l.contains("not disclosed") || l.contains("withheld") || l == "n/a"
        };
        // Postal addresses are gathered per contact (Registrant, Admin, Tech, Org...).
        let mut addresses: Vec<(String, Vec<String>)> = Vec::new();
        let mut net_name: Option<String> = None;
        let mut net_handle: Option<String> = None;
        let mut networks: Vec<String> = Vec::new();
        let add = |out: &mut LookupOutput, seen: &mut std::collections::HashSet<(EntityKind, String)>, kind: EntityKind, value: &str, link: &str, dir: Direction, line: &str, field: &str| {
            let v = kind.normalise(value);
            if v.is_empty() || !seen.insert((kind, v.clone())) {
                return;
            }
            out.results.push(Draft::entity(kind, &v).link(link, dir, input_ref(input)).prop("whois.field", field).prop("found_by", "whois").quote(line));
        };
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('%') || t.starts_with('#') || t.starts_with(">>>") {
                continue;
            }
            let Some((k, v)) = t.split_once(':') else { continue };
            let (k, v) = (k.trim(), v.trim());
            if v.is_empty() || k.is_empty() || k.len() > 60 || redacted(v) {
                continue;
            }
            let key = k.to_ascii_lowercase();
            let pk = format!("whois.{}", key.replace([' ', '-'], "_"));
            match props.iter_mut().find(|(a, _)| *a == pk) {
                Some((_, existing)) => {
                    if !existing.split(" | ").any(|x| x == v) {
                        existing.push_str(" | ");
                        existing.push_str(v);
                    }
                }
                None => props.push((pk, v.to_string())),
            }
            let has = |w: &str| key.contains(w);
            if key == "name server" || key == "nserver" || key == "nameserver" || key == "name servers" {
                let ns = v.split_whitespace().next().unwrap_or(v).trim_end_matches('.').to_ascii_lowercase();
                add(&mut out, &mut seen, EntityKind::Domain, &ns, rel::HAS_NAME_SERVER, Direction::Incoming, t, k);
            } else if has("whois server") || key == "refer" || key == "whois" {
                add(&mut out, &mut seen, EntityKind::Domain, v.trim_end_matches('.'), "whois_server", Direction::Incoming, t, k);
            } else if key == "registrar" || key == "sponsoring registrar" {
                add(&mut out, &mut seen, EntityKind::Organisation, v, "registrar", Direction::Outgoing, t, k);
            } else if matches!(key.as_str(), "registrant organization" | "registrant organisation" | "registrant" | "org" | "orgname" | "org-name" | "organisation" | "organization" | "owner" | "registrant name" | "holder") {
                add(&mut out, &mut seen, EntityKind::Organisation, v, "registrant", Direction::Outgoing, t, k);
            } else if matches!(key.as_str(), "netrange" | "inetnum" | "inet6num" | "ip-network") {
                networks.push(v.to_string());
            } else if key == "cidr" || key == "route" || key == "route6" {
                for c in v.split(',').map(str::trim).filter(|c| !c.is_empty()) {
                    networks.push(c.to_string());
                }
            } else if key == "netname" || key == "net name" {
                net_name.get_or_insert_with(|| v.to_string());
            } else if key == "nethandle" || key == "net handle" || key == "nic-hdl" {
                net_handle.get_or_insert_with(|| v.to_string());
            } else if has("phone") || has("fax") {
                let digits: String = v.chars().filter(|c| c.is_ascii_digit()).collect();
                if digits.len() >= 7 {
                    let value = if v.trim_start().starts_with('+') { format!("+{digits}") } else { digits };
                    add(&mut out, &mut seen, EntityKind::PhoneNumber, &value, rel::CONTACT_PHONE, Direction::Incoming, t, k);
                }
            } else if has("street") || has("address") || has("city") || has("postal") || has("state") || has("province") || has("country") {
                // "Registrant Street" -> contact "registrant"; RIPE "address" -> "".
                let contact = ["street", "address", "city", "postal code", "postalcode", "postal", "state/province", "stateprov", "state", "province", "country"]
                    .iter()
                    .find_map(|w| key.strip_suffix(w))
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !(key.contains("email") || key.contains("abuse")) {
                    match addresses.iter_mut().find(|(c, _)| *c == contact) {
                        Some((_, parts)) => {
                            if !parts.iter().any(|p| p == v) {
                                parts.push(v.to_string());
                            }
                        }
                        None => addresses.push((contact, vec![v.to_string()])),
                    }
                }
            }
        }
        for (contact, parts) in addresses {
            if parts.len() < 2 && parts.iter().all(|p| p.len() <= 3) {
                // A lone country code is a property, not an address.
                continue;
            }
            let label = if contact.is_empty() { "address".to_string() } else { format!("{contact} address") };
            let value = parts.join(", ");
            if seen.insert((EntityKind::Location, value.clone())) {
                out.results.push(Draft::entity(EntityKind::Location, &value).prop("whois.contact", &label).prop("found_by", "whois").link("address_of", Direction::Outgoing, input_ref(input)).quote(&value));
            }
        }
        for n in networks {
            if !seen.insert((EntityKind::Network, n.clone())) {
                continue;
            }
            let mut d = Draft::entity(EntityKind::Network, &n).link(rel::WITHIN_NETWORK, Direction::Incoming, input_ref(input)).prop("found_by", "whois");
            if let Some(name) = &net_name {
                d = d.prop("net.name", name);
            }
            if let Some(h) = &net_handle {
                d = d.prop("net.handle", h);
            }
            out.results.push(d.quote(&n));
        }
        for x in extract::extract(text).into_iter().filter(|x| x.found == extract::Found::Email) {
            if seen.insert((EntityKind::Email, x.value.clone())) {
                out.results.push(Draft::entity(EntityKind::Email, &x.value).link(rel::CONTACT_EMAIL, Direction::Incoming, input_ref(input)).prop("found_by", "whois").quote(&x.quote));
            }
        }
        if !props.is_empty() {
            out.results.insert(0, Draft::properties(input_ref(input), props));
        }
        out
    }

    /// dig with `+noall +answer` prints zone-file lines:
    /// `name. TTL IN TYPE data`.
    pub fn dig(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        let mut txt = Vec::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(';')) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 5 || f[2] != "IN" {
                continue;
            }
            let owner = f[0].trim_end_matches('.').to_ascii_lowercase();
            let from = if owner == input.value.to_ascii_lowercase() { input_ref(input) } else { EntityRef::Key { kind: EntityKind::Domain, value: owner.clone() } };
            let data = f[4..].join(" ");
            match f[3] {
                "A" | "AAAA" => out.results.push(Draft::entity(EntityKind::IpAddress, f[4]).link(rel::RESOLVES_TO, Direction::Incoming, from).quote(line)),
                "CNAME" => out.results.push(Draft::entity(EntityKind::Domain, f[4].trim_end_matches('.')).link(rel::ALIAS_OF, Direction::Incoming, from).quote(line)),
                "NS" => out.results.push(Draft::entity(EntityKind::Domain, f[4].trim_end_matches('.')).link(rel::HAS_NAME_SERVER, Direction::Incoming, from).quote(line)),
                "MX" => {
                    let host = f.get(5).map(|h| h.trim_end_matches('.')).unwrap_or("");
                    // A "null MX" (RFC 7505) has "." as its host.
                    if !host.is_empty() {
                        out.results.push(Draft::entity(EntityKind::Domain, host).link(rel::HAS_MAIL_SERVER, Direction::Incoming, from).prop("dns.mx_preference", f[4]).quote(line));
                    }
                }
                "TXT" => txt.push(("dns.txt".to_string(), data.trim_matches('"').to_string())),
                _ => {}
            }
        }
        if !txt.is_empty() {
            out.results.push(Draft::properties(input_ref(input), txt));
        }
        out
    }

    /// nmap with `-oG -` (grepable output) prints one line per host:
    /// `Host: 192.0.2.1 (name)    Ports: 22/open/tcp//ssh///, 80/open/tcp//http///`.
    pub fn nmap(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        for line in text.lines().filter(|l| l.starts_with("Host:") && l.contains("Ports:")) {
            let host = line["Host:".len()..].split_whitespace().next().unwrap_or("").to_string();
            let name = line.split('(').nth(1).and_then(|s| s.split(')').next()).unwrap_or("").to_string();
            let ports = line.split("Ports:").nth(1).unwrap_or("").split('\t').next().unwrap_or("");
            let target = if host == input.value { input_ref(input) } else { EntityRef::Key { kind: EntityKind::IpAddress, value: host.clone() } };
            if host != input.value && host.parse::<std::net::IpAddr>().is_ok() {
                out.results.push(Draft::entity(EntityKind::IpAddress, &host).link(rel::RESOLVES_TO, Direction::Incoming, input_ref(input)));
            }
            let mut open = Vec::new();
            for p in ports.split(',') {
                // port/state/protocol/owner/service/rpc_info/version
                let f: Vec<&str> = p.trim().split('/').collect();
                if f.len() < 5 || f[1] != "open" {
                    continue;
                }
                open.push(format!("{}/{}", f[0], f[2]));
                let service = f[4];
                let version = f.get(6).copied().unwrap_or("");
                let label = format!("{}/{} {}", f[0], f[2], service).trim().to_string();
                let mut d = Draft::entity(EntityKind::Service, &format!("{host}:{}/{}", f[0], f[2]))
                    .label(&label)
                    .prop("port", f[0])
                    .prop("protocol", f[2])
                    .prop("state", "open")
                    .prop("found_by", "nmap");
                if !service.is_empty() {
                    d = d.prop("service", service);
                }
                if !version.is_empty() {
                    d = d.prop("version", version);
                }
                out.results.push(d.link("open_port", Direction::Incoming, target.clone()).quote(p.trim()));
            }
            if !open.is_empty() {
                out.results.push(Draft::properties(target.clone(), vec![("nmap.open_ports".into(), open.join(", "))]));
            }
            if !name.is_empty() && name != input.value {
                out.results.push(Draft::entity(EntityKind::Domain, &name).link(rel::REVERSE_DNS, Direction::Incoming, target));
            }
        }
        out
    }

    /// yt-dlp with `--dump-single-json --skip-download` outputs a JSON metadata
    /// object for a YouTube/TikTok/Instagram/X profile or media URL.
    pub fn yt_dlp(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        let trimmed = text.trim();
        let objects: Vec<Value> = if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            vec![v]
        } else {
            trimmed.lines().filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok()).collect()
        };
        let me = input_ref(input);
        let mut seen = std::collections::HashSet::new();
        for v in objects.into_iter().take(5) {
            let Some(m) = v.as_object() else { continue };
            let mut props = Vec::new();
            for (k, pk) in [
                ("extractor_key", "ytdlp.platform"),
                ("title", "ytdlp.title"),
                ("channel", "ytdlp.channel"),
                ("channel_id", "ytdlp.channel_id"),
                ("uploader", "ytdlp.uploader"),
                ("uploader_id", "ytdlp.uploader_id"),
                ("upload_date", "ytdlp.upload_date"),
                ("description", "ytdlp.description"),
            ] {
                if let Some(s) = m.get(k).and_then(|x| x.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                    props.push((pk.to_string(), shorten(s, 400)));
                }
            }
            for (k, pk) in [
                ("channel_follower_count", "ytdlp.followers"),
                ("view_count", "ytdlp.views"),
                ("like_count", "ytdlp.likes"),
            ] {
                if let Some(n) = m.get(k).and_then(|x| x.as_u64()) {
                    props.push((pk.to_string(), n.to_string()));
                }
            }
            if !props.is_empty() {
                out.results.push(Draft::properties(me.clone(), props).quote("yt-dlp metadata"));
            }

            let upload_ts = m.get("upload_date").and_then(|x| x.as_str()).and_then(|d| {
                (d.len() == 8 && d.chars().all(|c| c.is_ascii_digit()))
                    .then(|| format!("{}-{}-{}T00:00:00Z", &d[0..4], &d[4..6], &d[6..8]))
            });

            if let Some(uploader) = m
                .get("channel")
                .or_else(|| m.get("uploader"))
                .and_then(|x| x.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if seen.insert((EntityKind::Person, uploader.to_ascii_lowercase())) {
                    let mut d = Draft::entity(EntityKind::Person, uploader)
                        .link("channel_owner", Direction::Outgoing, me.clone())
                        .prop("found_by", "yt-dlp")
                        .quote(&format!("yt-dlp uploader: {uploader}"));
                    if let Some(ts) = &upload_ts {
                        if let crate::model::ProposedItem::Entity { links, .. } = &mut d.item {
                            if let Some(l) = links.last_mut() {
                                l.properties.push(("occurred_at".into(), ts.clone()));
                            }
                        }
                    }
                    out.results.push(d);
                }
            }

            for k in ["channel_url", "uploader_url", "webpage_url"] {
                if let Some(u) = m.get(k).and_then(|x| x.as_str()).and_then(|s| crate::lookup::identity::clean_http_url(s, false)) {
                    if u.eq_ignore_ascii_case(input.value.trim()) {
                        continue;
                    }
                    let kind = EntityKind::OnlineAccount.refined(&u);
                    if seen.insert((kind, u.to_ascii_lowercase())) {
                        out.results.push(
                            Draft::entity(kind, &u)
                                .link("linked_account", Direction::Incoming, me.clone())
                                .prop("found_by", "yt-dlp")
                                .quote(&format!("yt-dlp {k}: {u}")),
                        );
                    }
                }
            }

            if let Some(desc) = m.get("description").and_then(|x| x.as_str()) {
                for x in extract::extract(desc).into_iter().take(10) {
                    let k = x.found.entity_kind().refined(&x.value);
                    if (matches!(k, EntityKind::Url | EntityKind::Email | EntityKind::Domain) || k.is_platform_account())
                        && !x.value.eq_ignore_ascii_case(input.value.trim())
                        && seen.insert((k, x.value.to_ascii_lowercase()))
                    {
                        out.results.push(
                            Draft::entity(k, &x.value)
                                .link("mentioned_in_bio", Direction::Incoming, me.clone())
                                .prop("found_by", "yt-dlp")
                                .quote(&x.quote),
                        );
                    }
                }
            }
        }
        out
    }

    /// GHunt prints structured Google account fields (or JSON via `--json`):
    /// Gaia ID, display name, last profile edit, YouTube/Maps links and reviews.
    pub fn ghunt(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        let me = input_ref(input);
        let mut props = Vec::new();
        let mut seen = std::collections::HashSet::new();

        // JSON mode (if imported from `ghunt ... --json` output)
        if let Ok(v) = serde_json::from_str::<Value>(text.trim()) {
            let person = &v["PROFILE_CONTAINER"]["profile"];
            if let Some(gaia) = person["personId"].as_str().filter(|s| !s.trim().is_empty()) {
                props.push(("google.gaia_id".into(), gaia.to_string()));
                if seen.insert((EntityKind::GoogleAccount, gaia.to_string())) && gaia != input.value.trim() {
                    out.results.push(
                        Draft::entity(EntityKind::GoogleAccount, gaia)
                            .label(&format!("Google Gaia {gaia}"))
                            .link("google_account_of", Direction::Incoming, me.clone())
                            .prop("found_by", "ghunt")
                            .quote(&format!("GHunt Gaia ID: {gaia}")),
                    );
                }
            }
            if let Some(name) = person["names"]["PROFILE"]["fullname"].as_str().filter(|s| !s.trim().is_empty()) {
                props.push(("google.name".into(), name.to_string()));
                if seen.insert((EntityKind::Person, name.to_ascii_lowercase())) {
                    out.results.push(
                        Draft::entity(EntityKind::Person, name)
                            .link("account_of", Direction::Incoming, me.clone())
                            .prop("found_by", "ghunt")
                            .quote(&format!("GHunt display name: {name}")),
                    );
                }
            }
            if let Some(edit) = person["sourceIds"]["PROFILE"]["lastUpdated"].as_str() {
                props.push(("google.last_profile_edit".into(), edit.to_string()));
            }
            if !props.is_empty() {
                out.results.insert(0, Draft::properties(me.clone(), props).quote("GHunt JSON profile"));
            }
            return out;
        }

        // Standard console output (`ghunt email` / `ghunt gaia`)
        for raw in text.lines() {
            let line = raw.trim().trim_start_matches(['[', '+', '-', '*', '•', '▸', ' ']);
            let Some((k, v)) = line.split_once(':') else { continue };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if val.is_empty() || val.eq_ignore_ascii_case("not found") || val.eq_ignore_ascii_case("none") {
                continue;
            }
            match key.as_str() {
                "gaia id" => {
                    props.push(("google.gaia_id".into(), val.to_string()));
                    if val != input.value.trim() && val.chars().all(|c| c.is_ascii_digit()) && seen.insert((EntityKind::GoogleAccount, val.to_string())) {
                        out.results.push(
                            Draft::entity(EntityKind::GoogleAccount, val)
                                .label(&format!("Google Gaia {val}"))
                                .link("google_account_of", Direction::Incoming, me.clone())
                                .prop("found_by", "ghunt")
                                .quote(raw.trim()),
                        );
                    }
                }
                "name" => {
                    props.push(("google.name".into(), val.to_string()));
                    if seen.insert((EntityKind::Person, val.to_ascii_lowercase())) {
                        out.results.push(
                            Draft::entity(EntityKind::Person, val)
                                .link("account_of", Direction::Incoming, me.clone())
                                .prop("found_by", "ghunt")
                                .quote(raw.trim()),
                        );
                    }
                }
                "last profile edit" | "user types" | "activated google services" => {
                    props.push((format!("google.{}", key.replace(' ', "_")), val.to_string()));
                }
                _ => {}
            }
        }
        // Extract linked YouTube / Maps / profile URLs from console lines.
        for x in extract::extract(text).into_iter().take(15) {
            let k = x.found.entity_kind().refined(&x.value);
            if (k == EntityKind::Url || k.is_platform_account())
                && !x.value.contains("github.com/mxrch")
                && !x.value.eq_ignore_ascii_case(input.value.trim())
                && seen.insert((k, x.value.to_ascii_lowercase()))
            {
                out.results.push(
                    Draft::entity(k, &x.value)
                        .link("found_by_tool", Direction::Incoming, me.clone())
                        .prop("found_by", "ghunt")
                        .quote(&x.quote),
                );
            }
        }
        if !props.is_empty() {
            out.results.insert(0, Draft::properties(me, props).quote("GHunt Google account profile"));
        }
        out
    }

    /// PhoneInfoga (`phoneinfoga scan -n <number>`) prints structured key-value
    /// lines (Valid, Country, Carrier, Line type, E164, International, Local).
    pub fn phoneinfoga(text: &str, input: &RunInput) -> LookupOutput {
        let mut out = LookupOutput::default();
        let me = input_ref(input);
        let mut props = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for raw in text.lines() {
            let line = raw.trim();
            let Some((k, v)) = line.split_once(':') else { continue };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if val.is_empty() || val == "-" || val.eq_ignore_ascii_case("unknown") {
                continue;
            }
            match key.as_str() {
                "valid" | "raw local" | "local" | "e164" | "international" | "line type" | "location" => {
                    props.push((format!("phoneinfoga.{}", key.replace(' ', "_")), val.to_string()));
                }
                "country" => {
                    props.push(("phoneinfoga.country".into(), val.to_string()));
                    if seen.insert((EntityKind::Location, val.to_ascii_lowercase())) {
                        out.results.push(
                            Draft::entity(EntityKind::Location, val)
                                .link("phone_country", Direction::Incoming, me.clone())
                                .prop("found_by", "phoneinfoga")
                                .quote(line),
                        );
                    }
                }
                "carrier" => {
                    props.push(("phoneinfoga.carrier".into(), val.to_string()));
                    if seen.insert((EntityKind::Organisation, val.to_ascii_lowercase())) {
                        out.results.push(
                            Draft::entity(EntityKind::Organisation, val)
                                .link("telecom_carrier", Direction::Incoming, me.clone())
                                .prop("found_by", "phoneinfoga")
                                .quote(line),
                        );
                    }
                }
                _ => {}
            }
        }
        if !props.is_empty() {
            out.results.insert(0, Draft::properties(me, props).quote("PhoneInfoga phone scan"));
        }
        out
    }
}
