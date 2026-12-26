//! App preferences (non-secret, plain JSON) and API keys (macOS Keychain,
//! or the platform's credential store elsewhere — never a plain file).

use std::path::PathBuf;

use bananalyst_core::util::home_dir;
use serde::{Deserialize, Serialize};

const KEYCHAIN_SERVICE: &str = "org.bananalyst.api-keys";

/// API keys the app knows about (Settings, Sources).
pub const KNOWN_KEYS: &[(&str, &str)] = &[
    ("opensanctions", "OpenSanctions API key"),
    ("threatfox", "abuse.ch Auth-Key (ThreatFox, MalwareBazaar & URLhaus)"),
    ("uk_companies_house", "UK Companies House API key (free, Basic Auth)"),
    ("virustotal", "VirusTotal v3 API key (free tier: 4 req/min, passive GET only)"),
    ("gfw_token", "Global Fishing Watch API token (free, vessels)"),
    ("occrp_aleph", "OCCRP Aleph API key (free account, leaks & registries)"),
    ("abuseipdb", "AbuseIPDB API key (free tier: 1,000 IP checks/day)"),
    ("greynoise", "GreyNoise Community API key (free, IP noise/RIOT)"),
    ("alienvault_otx", "AlienVault OTX API key (free community threat pulses)"),
    ("urlscan", "urlscan.io API key (optional: higher passive search limits)"),
    ("tronscan", "TronScan API key (optional: higher limits)"),
    ("solscan", "Solscan API key (needed for Solana Pro lookups)"),
    ("openfec", "US OpenFEC api.data.gov key (optional: 1,000 req/hr vs DEMO_KEY)"),
    ("senate_lda", "US Senate LDA API key (optional: higher lobbying query limits)"),
    ("ai_openai", "OpenAI API key (optional: cloud AI assistant)"),
    ("ai_anthropic", "Anthropic API key (optional: cloud AI assistant)"),
    ("ai_gemini", "Google Gemini API key (optional: cloud AI assistant)"),
    ("ai_custom", "Custom OpenAI-compatible AI key (optional)"),
];

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Prefs {
    /// Kept for settings files from before `appearance` (dark → Dark;
    /// otherwise Match system), and written for older versions.
    #[serde(default)]
    pub dark: bool,
    /// Match system / Light / Dark. `None` in files from before this setting.
    #[serde(default)]
    pub appearance: Option<Appearance>,
    /// Turn off layout animation and fading highlights.
    #[serde(default)]
    pub reduce_motion: bool,
    #[serde(default)]
    pub analyst: String,
    /// The bottom panel (Review Queue and Run log) is open.
    #[serde(default)]
    pub show_queue: bool,
    #[serde(default)]
    pub hide_sidebar: bool,
    #[serde(default)]
    pub hide_inspector: bool,
    /// The case open when the app was last closed (reopened at start-up).
    #[serde(default)]
    pub last_case: Option<PathBuf>,
    /// Tools switched on or off by the analyst (by tool id).
    #[serde(default)]
    pub tool_enabled: std::collections::BTreeMap<String, bool>,
    /// Custom program paths for tools (by tool id).
    #[serde(default)]
    pub tool_paths: std::collections::BTreeMap<String, PathBuf>,
    /// The analyst's own tools whose help has been read (by inspection, or
    /// saved from the form). Others are inspected once at start-up.
    #[serde(default)]
    pub tools_inspected: std::collections::BTreeSet<String>,
    /// Cases last arranged with a hierarchical layout ("td" or "lr"), by file
    /// path, so Links: Auto keeps routing them after reopening. Kept here, not
    /// in the case file.
    #[serde(default)]
    pub hierarchy_cases: std::collections::BTreeMap<String, String>,
    /// Cases the analyst actually opened, newest first (Case > Open Recent).
    #[serde(default)]
    pub recent: Vec<PathBuf>,
    /// Interface text size (egui zoom factor). 0 means the default, 1.0.
    #[serde(default)]
    pub ui_zoom: f32,
    /// Non-secret AI assistant provider configuration (API keys live in Keychain).
    #[serde(default)]
    pub ai: bananalyst_core::ai::AiConfig,
    /// Optional explicit Chromium-family browser path for Rendered Web Archive
    /// (WACZ + screenshot) captures. When None, Bananalyst auto-detects Chrome,
    /// Brave, Chromium, Edge, or Vivaldi.
    #[serde(default)]
    pub capture_browser_path: Option<PathBuf>,
    /// Non-secret names of API keys that the analyst has saved in the OS
    /// credential store (e.g. "virustotal", "tool:shodan"). Kept here so
    /// Bananalyst never touches the Keychain at startup or when opening
    /// Settings; secrets are only read lazily when a lookup or tool runs.
    #[serde(default)]
    pub saved_keys: std::collections::BTreeSet<String>,
    /// Opt-in startup check against GitHub Releases (off by default for zero
    /// background network traffic; always skipped when Quiet mode is active).
    #[serde(default)]
    pub check_updates_on_startup: bool,
    /// Remembered window size, position, and maximized state across launches.
    #[serde(default)]
    pub window: Option<WindowBounds>,
    /// A copy made when the app ended and the case could not be saved. The
    /// analyst is told about it at the next start.
    #[serde(default)]
    pub kept_copy: Option<KeptCopy>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct KeptCopy {
    /// The case file that could not be saved.
    pub of: PathBuf,
    pub copy: PathBuf,
}

/// Last window size, position, and maximized state, saved across launches.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct WindowBounds {
    pub width: f32,
    pub height: f32,
    #[serde(default)]
    pub x: Option<f32>,
    #[serde(default)]
    pub y: Option<f32>,
    #[serde(default)]
    pub maximized: bool,
}

impl WindowBounds {
    /// Sanitize stored window bounds so an unplugged monitor or invalid value
    /// never opens Bananalyst off-screen or too small to use.
    pub fn validated(self) -> Option<WindowBounds> {
        if !self.width.is_finite() || !self.height.is_finite() {
            return None;
        }
        let width = self.width.clamp(1060.0, 7680.0);
        let height = self.height.clamp(660.0, 4320.0);
        let (x, y) = match (self.x, self.y) {
            (Some(px), Some(py))
                if px.is_finite() && py.is_finite() && (-3840.0..=7680.0).contains(&px) && (-2160.0..=4320.0).contains(&py) =>
            {
                (Some(px), Some(py))
            }
            _ => (None, None),
        };
        Some(WindowBounds {
            width,
            height,
            x,
            y,
            maximized: self.maximized,
        })
    }
}

/// Light, dark, or whatever the system uses.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

impl Appearance {
    pub const ALL: [Appearance; 3] = [Appearance::System, Appearance::Light, Appearance::Dark];
    pub fn label(self) -> &'static str {
        match self {
            Appearance::System => "Match system",
            Appearance::Light => "Light",
            Appearance::Dark => "Dark",
        }
    }
}

impl Prefs {
    /// The chosen appearance; a settings file that only says `dark: true`
    /// means Dark, anything older means Match system.
    pub fn appearance(&self) -> Appearance {
        self.appearance.unwrap_or(if self.dark { Appearance::Dark } else { Appearance::System })
    }

    pub fn set_appearance(&mut self, a: Appearance) {
        self.appearance = Some(a);
        self.dark = a == Appearance::Dark;
    }

    /// Dark or not, given what the system reports (None: unknown → light).
    pub fn wants_dark(&self, system_dark: Option<bool>) -> bool {
        match self.appearance() {
            Appearance::Light => false,
            Appearance::Dark => true,
            Appearance::System => system_dark.unwrap_or(false),
        }
    }

    /// Most recently opened cases that still exist; before any history
    /// exists, the newest files in the cases folder.
    pub fn recent_opened(&self, n: usize) -> Vec<PathBuf> {
        let opened: Vec<PathBuf> = self.recent.iter().filter(|p| p.exists()).take(n).cloned().collect();
        if opened.is_empty() {
            recent_cases(n)
        } else {
            opened
        }
    }

    /// Put `path` at the top of the recent list (at most 10).
    pub fn note_opened(&mut self, path: &std::path::Path) {
        self.recent.retain(|p| p != path);
        self.recent.insert(0, path.to_path_buf());
        self.recent.truncate(10);
    }

    pub fn text_size(&self) -> f32 {
        if self.ui_zoom > 0.0 {
            self.ui_zoom
        } else {
            1.0
        }
    }

    pub fn valid_window(&self) -> Option<WindowBounds> {
        self.window.and_then(WindowBounds::validated)
    }
}

/// Reveal a case file in the operating system's native file manager without
/// invoking a shell.
pub fn reveal_in_file_manager(path: &std::path::Path) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("File not found on disk: {}", path.display()));
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg("-R")
            .arg(path)
            .spawn()
            .map_err(|e| format!("Could not open Finder: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        let mut arg = std::ffi::OsString::from("/select,");
        arg.push(path.as_os_str());
        std::process::Command::new("explorer")
            .arg(arg)
            .spawn()
            .map_err(|e| format!("Could not open File Explorer: {e}"))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let target = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(path);
        std::process::Command::new("xdg-open")
            .arg(target)
            .spawn()
            .map_err(|e| format!("Could not open file manager: {e}"))?;
        Ok(())
    }
}

/// Build a sanitized, non-sensitive diagnostics block for bug reports
/// (contains zero case data, usernames, API keys, or local file paths).
pub fn system_info_summary(version: &str, appearance: Appearance, ui_zoom: f32) -> String {
    format!(
        "Bananalyst: v{version}\nOS: {} ({})\nAppearance: {}\nText scale: {:.0}%\n(No case data, usernames, keys, or file paths included.)",
        std::env::consts::OS,
        std::env::consts::ARCH,
        appearance.label(),
        ui_zoom * 100.0
    )
}

/// Per-user application folder.
pub fn app_dir() -> Option<PathBuf> {
    // Lets tests, demos and portable installs keep everything in one folder.
    if let Some(home) = std::env::var_os("BANANALYST_HOME") {
        return Some(PathBuf::from(home));
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support/Bananalyst"))
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("Bananalyst"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|d| d.join("bananalyst"))
    }
}

/// Where Bananalyst installs tools (each in its own folder).
pub fn tools_root() -> Option<PathBuf> {
    app_dir().map(|d| d.join("tools"))
}

pub fn plugins_dir() -> Option<PathBuf> {
    app_dir().map(|d| d.join("plugins"))
}

pub fn documents_dir() -> PathBuf {
    // On Windows, Documents can be moved to another drive or into OneDrive.
    #[cfg(windows)]
    let moved = known_folders::get_known_folder_path(known_folders::KnownFolder::Documents);
    #[cfg(not(windows))]
    let moved = None;
    moved.or_else(|| home_dir().map(|h| h.join("Documents"))).unwrap_or_else(|| PathBuf::from("."))
}

/// Where new cases are stored: "Bananalyst Cases" in the Documents folder (or
/// $BANANALYST_HOME/Cases for tests and portable installs).
pub fn cases_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("BANANALYST_HOME") {
        return PathBuf::from(home).join("Cases");
    }
    documents_dir().join("Bananalyst Cases")
}

/// `<dir>/<name>.bcase`, or `<name> 2.bcase` and so on if taken.
pub fn unique_path(dir: &std::path::Path, name: &str) -> PathBuf {
    let base = bananalyst_core::util::safe_file_name(name);
    let mut p = dir.join(format!("{base}.bcase"));
    let mut n = 2;
    while p.exists() {
        p = dir.join(format!("{base} {n}.bcase"));
        n += 1;
    }
    p
}

/// The most recently changed cases in the cases folder.
pub fn recent_cases(n: usize) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(cases_dir()) else { return Vec::new() };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().map(|e| e == "bcase").unwrap_or(false))
        .filter_map(|p| std::fs::metadata(&p).and_then(|m| m.modified()).ok().map(|t| (t, p)))
        .collect();
    files.sort_by_key(|a| std::cmp::Reverse(a.0));
    files.into_iter().take(n).map(|(_, p)| p).collect()
}

/// The analyst name to start with: the computer account's user name.
pub fn default_analyst() -> String {
    let user = std::env::var(if cfg!(windows) { "USERNAME" } else { "USER" });
    user.ok().filter(|u| !u.is_empty()).unwrap_or_else(|| "Analyst".into())
}

// ----- the master passphrase -------------------------------------------------

const MASTER_SERVICE: &str = "org.bananalyst.master-passphrase";
const MASTER_FILE: &str = "master-key.json";

/// The master key file (nothing secret in it: the wrapped key and its
/// parameters).
pub fn load_master_block() -> Option<bananalyst_core::casefile::MasterBlock> {
    let b = std::fs::read(app_dir()?.join(MASTER_FILE)).ok()?;
    serde_json::from_slice(&b).ok()
}

pub fn save_master_block(b: &bananalyst_core::casefile::MasterBlock) -> std::io::Result<()> {
    let d = app_dir().ok_or_else(|| std::io::Error::other("no application folder"))?;
    std::fs::create_dir_all(&d)?;
    std::fs::write(d.join(MASTER_FILE), serde_json::to_vec_pretty(b).unwrap_or_default())
}

/// The master passphrase in the macOS Keychain (unlocked with the login
/// session, so it is entered once per session at most).
pub fn get_master_passphrase() -> Option<String> {
    keyring::Entry::new(MASTER_SERVICE, "master").ok()?.get_password().ok()
}

pub fn set_master_passphrase(p: &str) -> Result<(), String> {
    keyring::Entry::new(MASTER_SERVICE, "master").map_err(|e| e.to_string())?.set_password(p).map_err(|e| e.to_string())
}

impl Prefs {
    pub fn load() -> Prefs {
        app_dir()
            .and_then(|d| std::fs::read(d.join("prefs.json")).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        // Tests share one home folder with the documentation screenshots.
        if cfg!(test) {
            return;
        }
        if let Some(d) = app_dir() {
            let _ = std::fs::create_dir_all(&d);
            let _ = std::fs::write(d.join("prefs.json"), serde_json::to_vec_pretty(self).unwrap_or_default());
        }
    }
}

pub fn set_secret(name: &str, value: &str) -> Result<(), String> {
    let e = keyring::Entry::new(KEYCHAIN_SERVICE, name).map_err(|e| e.to_string())?;
    e.set_password(value).map_err(|e| e.to_string())
}

pub fn get_secret(name: &str) -> Option<String> {
    keyring::Entry::new(KEYCHAIN_SERVICE, name).ok()?.get_password().ok()
}

pub fn delete_secret(name: &str) -> Result<(), String> {
    let e = keyring::Entry::new(KEYCHAIN_SERVICE, name).map_err(|e| e.to_string())?;
    e.delete_credential().map_err(|e| e.to_string())
}

/// Map a lookup id to the credential-store key name it reads, if any.
/// Used for lazy on-demand Keychain loading so startup never triggers OS
/// Keychain prompts.
pub fn lookup_key_name(lookup_id: &str) -> Option<String> {
    let name = match lookup_id {
        "opensanctions" => "opensanctions",
        "threatfox" | "malwarebazaar" | "urlhaus" => "threatfox",
        "uk-companies-house" => "uk_companies_house",
        "virustotal" => "virustotal",
        "gfw-vessels" => "gfw_token",
        "occrp-aleph" => "occrp_aleph",
        "abuseipdb" => "abuseipdb",
        "greynoise" => "greynoise",
        "alienvault-otx" => "alienvault_otx",
        "urlscan" => "urlscan",
        "tron-address" => "tronscan",
        "solana-address" => "solscan",
        "openfec" => "openfec",
        "senate-lda" => "senate_lda",
        id if id.starts_with("tool:") => {
            return Some(bananalyst_core::tools::KeySpec::secret_name(id.trim_start_matches("tool:")));
        }
        _ => return None,
    };
    Some(name.to_string())
}

// ----- optional Keychain storage of case passphrases (off by default) -----

const PASSPHRASE_SERVICE: &str = "org.bananalyst.case-passphrases";

/// Keychain account for a case file: its full path (the file's contents stay
/// encrypted; only the path is used as a label).
fn case_account(path: &std::path::Path) -> String {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf()).display().to_string()
}

pub fn set_case_passphrase(path: &std::path::Path, passphrase: &str) -> Result<(), String> {
    let e = keyring::Entry::new(PASSPHRASE_SERVICE, &case_account(path)).map_err(|e| e.to_string())?;
    e.set_password(passphrase).map_err(|e| e.to_string())
}

pub fn get_case_passphrase(path: &std::path::Path) -> Option<String> {
    keyring::Entry::new(PASSPHRASE_SERVICE, &case_account(path)).ok()?.get_password().ok()
}

pub fn forget_case_passphrase(path: &std::path::Path) -> Result<(), String> {
    let e = keyring::Entry::new(PASSPHRASE_SERVICE, &case_account(path)).map_err(|e| e.to_string())?;
    match e.delete_credential() {
        Ok(()) => Ok(()),
        Err(keyring::Error::NoEntry) => Ok(()),
        Err(err) => Err(err.to_string()),
    }
}

// ----- analyst Ed25519 signing identity --------------------------------------

const SIGNING_SERVICE: &str = "org.bananalyst.signing-key";
const SIGNING_ACCOUNT: &str = "ed25519-v1";
const SIGNING_META_FILE: &str = "signing-key.json";

/// Public metadata for the analyst's Ed25519 signing key (safe to store on disk).
pub fn load_signing_identity() -> Option<bananalyst_core::signing::SigningIdentity> {
    let bytes = std::fs::read(app_dir()?.join(SIGNING_META_FILE)).ok()?;
    let mut id: bananalyst_core::signing::SigningIdentity = serde_json::from_slice(&bytes).ok()?;
    if id.public_key_hex.len() == 64 && id.fingerprint.len() != 32 {
        let full = bananalyst_core::util::sha256_hex(&bananalyst_core::signing::decode_seed_hex(&id.public_key_hex).ok().map(|z| *z)?);
        id.fingerprint = full[..32].to_string();
    }
    Some(id)
}

/// Read the 32-byte Ed25519 private signing seed from the OS credential store
/// inside a zeroize-on-drop buffer.
pub fn get_signing_seed() -> Option<bananalyst_core::signing::Zeroizing<[u8; 32]>> {
    let hex_seed = bananalyst_core::signing::Zeroizing::new(
        keyring::Entry::new(SIGNING_SERVICE, SIGNING_ACCOUNT).ok()?.get_password().ok()?,
    );
    bananalyst_core::signing::decode_seed_hex(&hex_seed).ok()
}

/// Generate a fresh Ed25519 keypair, store its private seed in the OS credential
/// store, and save its public identity metadata to `signing-key.json`.
pub fn generate_signing_key(label: &str) -> Result<bananalyst_core::signing::SigningIdentity, String> {
    let (seed, id) = bananalyst_core::signing::generate_keypair(label);
    let seed_hex = bananalyst_core::signing::encode_seed_hex(&seed);
    let entry = keyring::Entry::new(SIGNING_SERVICE, SIGNING_ACCOUNT).map_err(|e| e.to_string())?;
    entry.set_password(&seed_hex).map_err(|e| e.to_string())?;
    let dir = app_dir().ok_or_else(|| "no application folder".to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let json = serde_json::to_vec_pretty(&id).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(SIGNING_META_FILE), json).map_err(|e| e.to_string())?;
    Ok(id)
}

/// Remove the analyst signing key from the OS credential store and delete its
/// public metadata file.
pub fn delete_signing_key() -> Result<(), String> {
    let entry = keyring::Entry::new(SIGNING_SERVICE, SIGNING_ACCOUNT).map_err(|e| e.to_string())?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => {}
        Err(e) => return Err(e.to_string()),
    }
    if let Some(dir) = app_dir() {
        let p = dir.join(SIGNING_META_FILE);
        if p.exists() {
            let _ = std::fs::remove_file(p);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_recent_keeps_the_newest_ten_without_repeats() {
        let mut p = Prefs::default();
        for i in 0..12 {
            p.note_opened(std::path::Path::new(&format!("/cases/{i}.bcase")));
        }
        p.note_opened(std::path::Path::new("/cases/5.bcase"));
        assert_eq!(p.recent.len(), 10);
        assert_eq!(p.recent[0], PathBuf::from("/cases/5.bcase"));
        assert_eq!(p.recent.iter().filter(|x| x.ends_with("5.bcase")).count(), 1);
        assert_eq!(p.recent[1], PathBuf::from("/cases/11.bcase"));
    }

    /// A path that is not absolute depends on where the app was started from.
    #[test]
    fn new_cases_go_to_the_documents_folder() {
        assert!(documents_dir().is_absolute(), "{:?}", documents_dir());
        assert!(!cfg!(windows) || default_analyst() != "Analyst");
    }

    #[test]
    fn appearance_migrates_from_the_old_dark_switch() {
        let old_dark: Prefs = serde_json::from_str(r#"{"dark": true}"#).unwrap();
        assert_eq!(old_dark.appearance(), Appearance::Dark);
        let old_light: Prefs = serde_json::from_str(r#"{"dark": false}"#).unwrap();
        assert_eq!(old_light.appearance(), Appearance::System, "an old 'not dark' may just be the default");
        let mut p = Prefs::default();
        assert_eq!(p.appearance(), Appearance::System);
        assert!(p.wants_dark(Some(true)) && !p.wants_dark(Some(false)) && !p.wants_dark(None));
        p.set_appearance(Appearance::Light);
        assert!(!p.wants_dark(Some(true)));
        let back: Prefs = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
        assert_eq!(back.appearance(), Appearance::Light);
    }

    #[test]
    fn text_size_defaults_to_one() {
        let mut p = Prefs::default();
        assert_eq!(p.text_size(), 1.0);
        p.ui_zoom = 1.3;
        assert_eq!(p.text_size(), 1.3);
    }

    #[test]
    fn update_check_defaults_off_and_window_bounds_validate() {
        let p = Prefs::default();
        assert!(!p.check_updates_on_startup);
        assert!(p.valid_window().is_none());

        let valid = WindowBounds { width: 1600.0, height: 950.0, x: Some(100.0), y: Some(80.0), maximized: false }
            .validated()
            .unwrap();
        assert_eq!(valid.width, 1600.0);
        assert_eq!(valid.x, Some(100.0));

        let offscreen = WindowBounds { width: 800.0, height: 500.0, x: Some(50_000.0), y: Some(50.0), maximized: false }
            .validated()
            .unwrap();
        assert_eq!(offscreen.width, 1060.0);
        assert_eq!(offscreen.height, 660.0);
        assert_eq!(offscreen.x, None);
        assert_eq!(offscreen.y, None);

        assert!(WindowBounds { width: f32::NAN, height: 900.0, x: None, y: None, maximized: false }.validated().is_none());
    }
}
