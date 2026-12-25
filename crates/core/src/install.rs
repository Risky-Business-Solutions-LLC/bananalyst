//! Installing command-line tools, with their dependencies, when the analyst
//! asks (the Install button, or a GitHub link in "Add your own tool").
//!
//! * Python tools go into their own virtual environment under the app's
//!   folder (`tools/<id>/venv`), and pip resolves every dependency there.
//!   One tool's libraries can never break another's, or the system Python.
//!   If no usable Python 3.9+ is found and Homebrew is present, Homebrew's
//!   Python is installed first. There is no Homebrew for Windows: what comes
//!   from there, the analyst installs from its website.
//! * Homebrew formulas with `brew install` (Homebrew installs their
//!   dependencies). Go modules with `go install` (Go itself through Homebrew
//!   when missing).
//! * A GitHub repository is cloned (`git clone --depth 1`) and installed by
//!   what it contains: a Python package (pyproject.toml, setup.py), a
//!   Python script with requirements.txt, a Go module or a Rust crate.
//!
//! Every program is started without a shell (argument arrays only), with the
//! output streamed to the run log. Installed programs are linked into
//! `~/.local/bin` (not on Windows), so they also work from Terminal when that
//! folder is on PATH. Nothing runs unless the analyst presses Install.

use std::env::consts::EXE_SUFFIX;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::tools::{find_program, is_executable, program_in, run_process, RunLog};
use crate::util::home_dir;

const STEP_TIMEOUT: Duration = Duration::from_secs(45 * 60);
const STEP_OUTPUT: u64 = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum InstallSpec {
    /// A Python package (a PyPI name, or a pip requirement such as a git URL).
    Python { package: String },
    /// A Homebrew formula.
    Brew { formula: String },
    /// A Go module path with a version, e.g. `github.com/x/y/cmd/y@latest`.
    Go { module: String },
    /// Part of macOS: nothing to install.
    System,
    /// A GitHub repository.
    Git { url: String },
}

impl InstallSpec {
    /// Plain-language summary for the Plugins screen.
    pub fn describe(&self) -> String {
        match self {
            InstallSpec::Python { package } => format!("Python package {package}, in its own environment with all its dependencies"),
            InstallSpec::Brew { formula } => format!("Homebrew formula {formula}"),
            InstallSpec::Go { module } => format!("Go module {module}"),
            InstallSpec::System => "part of macOS".into(),
            InstallSpec::Git { url } => format!("GitHub repository {url}"),
        }
    }

    /// Whether Bananalyst can do this by itself: there is no Homebrew for Windows.
    pub fn works_here(&self) -> bool {
        match self {
            InstallSpec::System => false,
            InstallSpec::Brew { .. } => !cfg!(windows),
            _ => true,
        }
    }
}

/// The result of an installation.
#[derive(Clone, Debug, PartialEq)]
pub struct Installed {
    pub program: PathBuf,
    /// Where the program was linked for Terminal use, if it was.
    pub linked: Option<PathBuf>,
    pub notes: Vec<String>,
}

/// `owner` and `repo` of a GitHub address.
pub fn parse_github(url: &str) -> Option<(String, String)> {
    let u = url.trim().trim_end_matches('/');
    let rest = u.strip_prefix("https://github.com/").or_else(|| u.strip_prefix("http://github.com/")).or_else(|| u.strip_prefix("github.com/"))?;
    let mut parts = rest.split('/');
    let owner = parts.next()?.to_string();
    let repo = parts.next()?.trim_end_matches(".git").to_string();
    let ok = |s: &str| !s.is_empty() && s.len() <= 100 && !s.starts_with('.') && !s.starts_with('-') && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    (ok(&owner) && ok(&repo)).then_some((owner, repo))
}

/// A tool id from a name: lowercase letters, digits and dashes.
pub fn tool_id(name: &str) -> String {
    let id: String = name.trim().to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    let id = id.trim_matches('-').to_string();
    if id.is_empty() { "tool".into() } else { id.chars().take(64).collect() }
}

/// A program installed by Bananalyst for this tool, if there is one.
pub fn managed_program(root: &Path, id: &str, binary: &str) -> Option<PathBuf> {
    [venv_bin(&root.join(id).join("venv")), root.join(id).join("bin")].iter().find_map(|d| program_in(d, binary))
}

/// The folder with the programs of a Python environment.
fn venv_bin(venv: &Path) -> PathBuf {
    venv.join(if cfg!(windows) { "Scripts" } else { "bin" })
}

fn venv_python(venv: &Path) -> PathBuf {
    venv_bin(venv).join(format!("python{EXE_SUFFIX}"))
}

/// What a program is called: the name of its file, without `.exe` on Windows.
pub fn program_name(p: &Path) -> String {
    let name = if cfg!(windows) { p.file_stem() } else { p.file_name() };
    name.map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

pub struct Installer {
    /// Where tools are installed (the app folder's `tools`).
    pub root: PathBuf,
    /// Where programs are linked for Terminal use (`~/.local/bin`).
    pub link_dir: Option<PathBuf>,
    pub log: Arc<RunLog>,
}

impl Installer {
    pub fn new(root: PathBuf, log: Arc<RunLog>) -> Installer {
        let link_dir = home_dir().filter(|_| cfg!(unix)).map(|h| h.join(".local/bin"));
        Installer { root, link_dir, log }
    }

    fn say(&self, s: impl Into<String>) {
        self.log.push(format!("[install] {}", s.into()));
    }

    fn run(&self, program: &Path, args: &[&str], label: &str) -> Result<String, String> {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let o = run_process(program, &args, STEP_TIMEOUT, STEP_OUTPUT, Some(&self.log), label).map_err(|e| e.to_string())?;
        if o.status != Some(0) {
            // pip's "[notice] A new release of pip" lines say nothing about the failure.
            let tail: Vec<&str> = o.stderr.lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with("[notice]")).rev().take(6).collect();
            let tail: Vec<&str> = tail.into_iter().rev().collect();
            return Err(format!("{} failed (exit status {}): {}", program_name(program), o.status.unwrap_or(-1), tail.join(" / ")));
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    }

    fn brew(&self) -> Result<PathBuf, String> {
        find_program("brew", None).ok_or_else(|| "Homebrew is not installed. Install it from https://brew.sh (it asks for your Mac password once), then press Install again.".to_string())
    }

    /// Pythons 3.9 or newer that can make virtual environments, most
    /// compatible first; Homebrew's Python is installed if there is none.
    pub fn pythons(&self) -> Result<Vec<PathBuf>, String> {
        let found = find_pythons();
        if !found.is_empty() {
            return Ok(found);
        }
        let brew = self.brew().map_err(|_| match cfg!(windows) {
            true => "No Python 3.9 or newer was found. Install it from https://www.python.org/downloads/, then press Install again.",
            false => "No Python 3.9 or newer was found, and Homebrew is not installed to add one. Install Homebrew from https://brew.sh, then press Install again.",
        })?;
        self.say("No usable Python found: installing Homebrew's Python first.");
        self.run(&brew, &["install", "python"], "brew")?;
        let found = find_pythons();
        if found.is_empty() { Err("Python was installed but could not be found; try again.".into()) } else { Ok(found) }
    }

    /// Install into a fresh environment, trying each Python in turn until
    /// one works (some tools need an older or a newer Python). `f` gets the
    /// environment and must leave a program that starts.
    fn with_python<T>(&self, id: &str, f: impl Fn(&Path) -> Result<T, String>) -> Result<T, String> {
        let mut errors = Vec::new();
        for py in self.pythons()? {
            let version = run_process(&py, &["--version".into()], Duration::from_secs(10), 4096, None, "python").map(|o| format!("{}{}", String::from_utf8_lossy(&o.stdout).trim(), o.stderr.trim())).unwrap_or_default();
            self.say(format!("Trying {} ({version})", py.display()));
            let r = self.make_venv_with(id, &py).and_then(|venv| f(&venv));
            match r {
                Ok(v) => return Ok(v),
                Err(e) => {
                    self.say(format!("Did not work with {version}: {e}"));
                    errors.push(format!("{version}: {e}"));
                }
            }
        }
        let tried = if errors.len() == 1 { "the Python on this computer".to_string() } else { format!("any of the {} Pythons on this computer", errors.len()) };
        Err(format!("It could not be installed with {tried}. Last attempt, {}", errors.last().cloned().unwrap_or_default()))
    }

    /// Check a newly installed program starts (its help runs without a
    /// Python error such as a missing or mismatched library).
    pub fn starts(&self, program: &Path) -> Result<(), String> {
        let o = run_process(program, &["--help".into()], Duration::from_secs(90), 4 * 1024 * 1024, Some(&self.log), "check").map_err(|e| e.to_string())?;
        let all = format!("{}\n{}", String::from_utf8_lossy(&o.stdout), o.stderr);
        if all.contains("Traceback (most recent call last)") || all.contains("ImportError") || all.contains("ModuleNotFoundError") {
            let last = all.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string();
            return Err(format!("it does not start: {last}"));
        }
        Ok(())
    }

    /// Check the program starts; when it stops at a missing Python module
    /// (`No module named 'pkg_resources'`, which newer setuptools no longer
    /// ships), install the package that provides it and check again.
    fn starts_or_repair(&self, venv: &Path, program: &Path) -> Result<(), String> {
        let mut tried: Vec<String> = Vec::new();
        loop {
            let err = match self.starts(program) {
                Ok(()) => return Ok(()),
                Err(e) => e,
            };
            let Some(module) = missing_module(&err) else { return Err(err) };
            let package = pip_name(&module);
            if tried.contains(&package) || tried.len() >= 4 {
                return Err(err);
            }
            self.say(format!("{} needs the Python module {module}: installing {package}", program_name(program)));
            self.run(&venv_python(venv), &["-m", "pip", "install", &package], "pip").map_err(|e| format!("{err} (and installing {package} failed: {e})"))?;
            tried.push(package);
        }
    }

    /// The programs (console scripts) of the package installed from `src`,
    /// read from its install record (PEP 610 `direct_url.json`).
    fn own_programs(&self, py: &Path, src: &Path) -> Vec<String> {
        let script = "import sys, importlib.metadata as m, urllib.parse as u\nsrc = sys.argv[1].replace('\\\\', '/').rstrip('/')\nfor d in m.distributions():\n    try:\n        du = u.unquote(d.read_text('direct_url.json') or '')\n    except Exception:\n        du = ''\n    if src in du:\n        for e in d.entry_points:\n            if e.group == 'console_scripts':\n                print(e.name)";
        let s = src.display().to_string();
        run_process(py, &["-c".into(), script.into(), s], Duration::from_secs(30), 1024 * 1024, None, "python")
            .map(|o| String::from_utf8_lossy(&o.stdout).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
            .unwrap_or_default()
    }

    /// Install a tool by its manifest's recipe.
    pub fn install(&self, id: &str, binary: &str, spec: &InstallSpec) -> Result<Installed, String> {
        std::fs::create_dir_all(&self.root).map_err(|e| e.to_string())?;
        self.say(format!("Installing {id}: {}", spec.describe()));
        let mut inst = match spec {
            InstallSpec::System => return Err(format!("{binary} is part of macOS; nothing to install.")),
            InstallSpec::Python { package } => {
                let (program, skipped) = self.with_python(id, |venv| {
                    let skipped = self.pip_install(venv, package)?;
                    let program = program_in(&venv_bin(venv), binary).ok_or_else(|| format!("{package} installed, but it has no program called {binary}"))?;
                    self.starts_or_repair(venv, &program)?;
                    Ok((program, skipped))
                })?;
                let mut notes = Vec::new();
                if !skipped.is_empty() {
                    notes.push(format!(
                        "Installed without these optional parts, which could not be built on this computer: {}. The tool works without them; only the features that need them are missing.",
                        skipped.join(", ")
                    ));
                }
                Installed { program, linked: None, notes }
            }
            InstallSpec::Brew { formula } => {
                let brew = self.brew()?;
                self.run(&brew, &["install", formula], "brew")?;
                let program = find_program(binary, None).ok_or_else(|| format!("{formula} installed, but {binary} was not found"))?;
                return Ok(Installed { program, linked: None, notes: vec!["Installed with Homebrew, so it is on your PATH.".into()] });
            }
            InstallSpec::Go { module } => {
                let go = self.go()?;
                // Go puts programs in ~/go/bin, which Bananalyst searches.
                self.run(&go, &["install", module], "go")?;
                let program = find_program(binary, None).ok_or_else(|| format!("{module} built, but {binary} was not found in ~/go/bin"))?;
                return Ok(Installed { program, linked: None, notes: vec!["Installed with Go into ~/go/bin.".into()] });
            }
            // Already linked under its real program name (not the manifest's, which may be out of date).
            InstallSpec::Git { url } => return self.from_github(url, id).map(|r| r.0),
        };
        inst.linked = self.link(&inst.program, binary, &mut inst.notes);
        self.say(format!("Installed {id}: {}", inst.program.display()));
        Ok(inst)
    }

    /// `pip install` a package. When it asks for optional extras
    /// (`dnstwist[full]`) and that fails, often because one optional library
    /// has to be compiled and cannot be here (py-tlsh needs a working
    /// C++ compiler), the package is installed on its own and each optional
    /// library is then added one at a time. Returns the ones that failed.
    fn pip_install(&self, venv: &Path, package: &str) -> Result<Vec<String>, String> {
        let py = venv_python(venv);
        let err = match self.run(&py, &["-m", "pip", "install", "--upgrade", package], "pip") {
            Ok(_) => return Ok(Vec::new()),
            Err(e) => e,
        };
        let Some((base, extras)) = split_extras(package) else { return Err(err) };
        self.say(format!("{package} did not install ({err}). Installing {base} on its own, then its optional parts one at a time."));
        self.run(&py, &["-m", "pip", "install", "--upgrade", &base], "pip")?;
        let script = "import sys, importlib.metadata as m\nfor r in (m.requires(sys.argv[1]) or []): print(r)";
        let listed = run_process(&py, &["-c".into(), script.into(), base.clone()], Duration::from_secs(30), 1024 * 1024, None, "python").map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
        let mut skipped = Vec::new();
        for req in optional_requirements(&listed, &extras) {
            if let Err(e) = self.run(&py, &["-m", "pip", "install", &req], "pip") {
                self.say(format!("Skipped the optional {req}: {e}"));
                skipped.push(req.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')).next().unwrap_or(&req).to_string());
            }
        }
        Ok(skipped)
    }

    fn go(&self) -> Result<PathBuf, String> {
        if let Some(g) = find_program("go", None) {
            return Ok(g);
        }
        let brew = self.brew().map_err(|_| match cfg!(windows) {
            true => "Go is not installed. Install it from https://go.dev/dl/, then try again.",
            false => "Go is not installed, and Homebrew is not there to add it. Install Homebrew from https://brew.sh first.",
        })?;
        self.say("Go is not installed: installing it with Homebrew first.");
        self.run(&brew, &["install", "go"], "brew")?;
        find_program("go", None).ok_or_else(|| "Go was installed but could not be found; try again.".into())
    }

    fn make_venv_with(&self, id: &str, python: &Path) -> Result<PathBuf, String> {
        let venv = self.root.join(id).join("venv");
        let v = venv.display().to_string();
        self.run(python, &["-m", "venv", "--clear", &v], "python")?;
        let py = venv_python(&venv);
        self.run(&py, &["-m", "pip", "install", "--upgrade", "pip", "setuptools", "wheel"], "pip")?;
        Ok(venv)
    }

    /// Link the program into `~/.local/bin` for Terminal use (never
    /// replacing a file Bananalyst did not put there).
    fn link(&self, #[allow(unused_variables)] program: &Path, binary: &str, notes: &mut Vec<String>) -> Option<PathBuf> {
        let dir = self.link_dir.as_ref()?;
        if std::fs::create_dir_all(dir).is_err() {
            return None;
        }
        let target = dir.join(binary);
        if let Ok(meta) = std::fs::symlink_metadata(&target) {
            let ours = meta.file_type().is_symlink() && std::fs::read_link(&target).map(|t| t.starts_with(&self.root)).unwrap_or(false);
            if !ours {
                notes.push(format!("{} already exists and was left alone; Bananalyst uses its own copy.", target.display()));
                return None;
            }
            let _ = std::fs::remove_file(&target);
        }
        #[cfg(unix)]
        {
            if std::os::unix::fs::symlink(program, &target).is_err() {
                return None;
            }
        }
        let on_path = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).any(|d| d == *dir)).unwrap_or(false);
        if !on_path {
            notes.push(format!("Linked as {}. To use it from Terminal, add that folder to your PATH.", target.display()));
        }
        Some(target)
    }

    /// Clone a GitHub repository and install it by what it contains.
    /// Returns the install and the program's name.
    pub fn from_github(&self, url: &str, id: &str) -> Result<(Installed, String), String> {
        let (owner, repo) = parse_github(url).ok_or("That is not a GitHub repository address (https://github.com/owner/repository).")?;
        let git = find_program("git", None).ok_or(match cfg!(windows) {
            true => "git is not installed. Install it from https://git-scm.com/downloads/win, then try again.",
            false => "git is not installed. Run \"xcode-select --install\" in Terminal (or install git with Homebrew), then try again.",
        })?;
        let dir = self.root.join(id);
        let src = dir.join("src");
        if src.exists() {
            std::fs::remove_dir_all(&src).map_err(|e| e.to_string())?;
        }
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let clone_url = format!("https://github.com/{owner}/{repo}.git");
        let s = src.display().to_string();
        self.say(format!("Downloading {clone_url}"));
        self.run(&git, &["clone", "--depth", "1", &clone_url, &s], "git")?;
        let has = |f: &str| src.join(f).exists();
        let mut notes = Vec::new();
        // A setup.cfg alone may only hold settings for other tools (SpiderFoot's is for flake8).
        let setup_cfg = std::fs::read_to_string(src.join("setup.cfg")).map(|t| t.contains("[metadata]") || t.contains("[options]")).unwrap_or(false);
        let (program, name) = if has("pyproject.toml") || has("setup.py") || setup_cfg {
            let (p, name, more) = self.with_python(id, |venv| {
                let py = venv_python(venv);
                let before = list_bin(&venv_bin(venv));
                if has("requirements.txt") {
                    let r = src.join("requirements.txt").display().to_string();
                    self.run(&py, &["-m", "pip", "install", "-r", &r], "pip")?;
                }
                self.run(&py, &["-m", "pip", "install", &s], "pip")?;
                let added: Vec<PathBuf> = list_bin(&venv_bin(venv)).into_iter().filter(|p| !before.contains(p)).collect();
                // The package's own programs, not those of libraries it pulled in
                // (shodan-python also installs "idna" and "tldextract").
                let own = self.own_programs(&py, &src);
                let pick = pick_program(&added, &own, &repo);
                let (p, name) = match pick {
                    Some(p) => {
                        let name = program_name(&p);
                        (p, name)
                    }
                    None => match (self.python_script(&src, venv, id, &repo), added.first()) {
                        (Ok(x), _) => x,
                        // Nothing better to go on: the first program it installed (the form shows it).
                        (Err(_), Some(p)) => (p.clone(), program_name(p)),
                        (Err(e), None) => return Err(e),
                    },
                };
                self.starts_or_repair(venv, &p)?;
                let names: Vec<String> = added.iter().map(|p| program_name(p)).collect();
                Ok((p, name, names))
            })?;
            if more.len() > 1 {
                notes.push(format!("The package installed several programs ({}); using {name}.", more.join(", ")));
            }
            (p, name)
        } else if has("go.mod") {
            let go = self.go()?;
            let bin = dir.join("bin");
            std::fs::create_dir_all(&bin).map_err(|e| e.to_string())?;
            let out = bin.join(format!("{repo}{EXE_SUFFIX}"));
            self.run(&go, &["-C", &s, "build", "-o", &out.display().to_string(), "."], "go")?;
            (out, repo.clone())
        } else if has("Cargo.toml") {
            let cargo = find_program("cargo", None).ok_or("This is a Rust project and cargo is not installed (https://rustup.rs).")?;
            let root = dir.display().to_string();
            self.run(&cargo, &["install", "--root", &root, "--path", &s], "cargo")?;
            let p = list_bin(&dir.join("bin")).into_iter().next().ok_or("cargo built nothing")?;
            let name = program_name(&p);
            (p, name)
        } else if has("requirements.txt") || std::fs::read_dir(&src).map(|rd| rd.flatten().any(|e| e.path().extension().map(|x| x == "py").unwrap_or(false))).unwrap_or(false) {
            self.with_python(id, |venv| {
                if has("requirements.txt") {
                    let r = src.join("requirements.txt").display().to_string();
                    self.run(&venv_python(venv), &["-m", "pip", "install", "-r", &r], "pip")?;
                }
                let (p, name) = self.python_script(&src, venv, id, &repo)?;
                self.starts_or_repair(venv, &p)?;
                Ok((p, name))
            })?
        } else {
            return Err("Bananalyst can install Python, Go and Rust projects; this repository is none of these. Install it yourself, then use Add your own tool with its program path.".into());
        };
        if !is_executable(&program) {
            return Err(format!("The installation finished, but {} cannot be run.", program.display()));
        }
        let mut inst = Installed { program: program.clone(), linked: None, notes };
        inst.linked = self.link(&program, &name, &mut inst.notes);
        self.say(format!("Installed {id} from GitHub: {}", program.display()));
        Ok((inst, name))
    }

    /// A Python script repository: a small launcher that runs the script
    /// with the tool's own Python.
    fn python_script(&self, src: &Path, venv: &Path, id: &str, repo: &str) -> Result<(PathBuf, String), String> {
        let lower = repo.to_lowercase();
        let candidates = [format!("{repo}.py"), format!("{lower}.py"), format!("{}.py", lower.replace('-', "_")), "main.py".into(), "cli.py".into(), "__main__.py".into()];
        let readme = ["README.md", "README.rst", "README.txt", "README"].iter().find_map(|f| std::fs::read_to_string(src.join(f)).ok()).unwrap_or_default();
        let script = candidates.iter().map(|c| src.join(c)).find(|p| p.is_file()).or_else(|| readme_script(&readme).map(|f| src.join(f)).filter(|p| p.is_file())).or_else(|| {
            let pys: Vec<PathBuf> = std::fs::read_dir(src).ok()?.flatten().map(|e| e.path()).filter(|p| p.extension().map(|x| x == "py").unwrap_or(false) && !p.file_name().map(|n| n.to_string_lossy().starts_with("setup")).unwrap_or(false)).collect();
            (pys.len() == 1).then(|| pys[0].clone())
        });
        let script = script.ok_or("Could not tell which Python file starts the tool. Install it yourself, then use Add your own tool with its program path.")?;
        let bin = self.root.join(id).join("bin");
        std::fs::create_dir_all(&bin).map_err(|e| e.to_string())?;
        let name = tool_id(repo);
        let (launcher, body) = if cfg!(windows) {
            // Places relative to the launcher: a .cmd file cannot name a folder in any script.
            let from_here = |p: &Path| p.strip_prefix(self.root.join(id)).unwrap_or(p).display().to_string();
            (bin.join(format!("{name}.cmd")), format!("@\"%~dp0..\\{}\" \"%~dp0..\\{}\" %*\r\n", from_here(&venv_python(venv)), from_here(&script)))
        } else {
            (bin.join(&name), format!("#!/bin/sh\nexec \"{}\" \"{}\" \"$@\"\n", venv_python(venv).display(), script.display()))
        };
        std::fs::write(&launcher, body).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        }
        Ok((launcher, name))
    }
}

/// The module a Python error says is missing (`No module named 'x.y'` gives `x`).
pub fn missing_module(err: &str) -> Option<String> {
    let rest = err.split("No module named ").nth(1)?;
    let name: String = rest.trim_start_matches(['\'', '"']).chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.').collect();
    let top = name.split('.').next()?.to_string();
    (!top.is_empty()).then_some(top)
}

/// The pip package that provides a module, where the names differ.
pub fn pip_name(module: &str) -> String {
    match module {
        // Removed from setuptools 81 and later; older tools still import it.
        "pkg_resources" => "setuptools<81",
        "yaml" => "pyyaml",
        "bs4" => "beautifulsoup4",
        "PIL" => "Pillow",
        "cv2" => "opencv-python",
        "sklearn" => "scikit-learn",
        "dateutil" => "python-dateutil",
        "dns" => "dnspython",
        "Crypto" => "pycryptodome",
        "OpenSSL" => "pyOpenSSL",
        "magic" => "python-magic",
        "docx" => "python-docx",
        "pptx" => "python-pptx",
        "jwt" => "PyJWT",
        "attr" => "attrs",
        "socks" => "PySocks",
        "whois" => "python-whois",
        "Levenshtein" => "python-Levenshtein",
        m => return m.replace('_', "-"),
    }
    .to_string()
}

/// Which installed program is the tool: one of the package's own programs
/// (named like the repository if several), else one named like it.
pub fn pick_program(added: &[PathBuf], own: &[String], repo: &str) -> Option<PathBuf> {
    let name = |p: &PathBuf| program_name(p).to_ascii_lowercase();
    let r = repo.to_ascii_lowercase();
    let stems: Vec<String> = [r.clone(), r.trim_end_matches("-python").trim_end_matches("-cli").trim_end_matches("-osint").into(), r.trim_start_matches("python-").trim_start_matches("py").into()].into_iter().filter(|s: &String| !s.is_empty()).collect();
    let like = |p: &PathBuf| stems.iter().any(|s| name(p) == *s);
    let mine: Vec<&PathBuf> = added.iter().filter(|p| own.iter().any(|o| o.eq_ignore_ascii_case(&name(p)))).collect();
    if let Some(p) = mine.iter().find(|p| like(p)).or(mine.first()) {
        return Some((*p).clone());
    }
    added.iter().find(|p| like(p)).cloned().or_else(|| if own.is_empty() && added.len() == 1 { added.first().cloned() } else { None })
}

/// The script a README tells you to run (`python3 ./sf.py -l …`), the one
/// it names most often.
pub fn readme_script(readme: &str) -> Option<String> {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for w in readme.split(|c: char| c.is_whitespace() || c == '`' || c == '"' || c == '\'') {
        let f = w.trim_start_matches("./");
        if f.ends_with(".py") && !f.contains('/') && f.len() > 3 && !f.starts_with("setup") && f.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
            match counts.iter_mut().find(|c| c.0 == f) {
                Some(c) => c.1 += 1,
                None => counts.push((f.to_string(), 1)),
            }
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.len().cmp(&b.0.len())));
    counts.into_iter().next().map(|c| c.0)
}

/// `name[extra1,extra2]` as the name and its extras.
pub fn split_extras(package: &str) -> Option<(String, Vec<String>)> {
    let (name, rest) = package.trim().split_once('[')?;
    let extras: Vec<String> = rest.strip_suffix(']')?.split(',').map(|e| e.trim().to_string()).filter(|e| !e.is_empty()).collect();
    (!name.is_empty() && !extras.is_empty()).then(|| (name.trim().to_string(), extras))
}

/// From a package's requirement lines (`importlib.metadata.requires`), the
/// ones that belong to the given extras, as pip arguments: `dnspython
/// (>=1.16.0) ; extra == 'full'` gives `dnspython>=1.16.0`.
pub fn optional_requirements(listed: &str, extras: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for line in listed.lines() {
        let Some((req, marker)) = line.split_once(';') else { continue };
        let wanted = marker.split("extra").skip(1).any(|part| {
            let v = part.trim_start().strip_prefix("==").map(|v| v.trim().trim_matches(|c| c == '"' || c == '\'').split(['"', '\'', ' ', ')']).next().unwrap_or(""));
            v.map(|v| extras.iter().any(|e| e.eq_ignore_ascii_case(v))).unwrap_or(false)
        });
        let req: String = req.chars().filter(|c| !c.is_whitespace() && *c != '(' && *c != ')').collect();
        if wanted && !req.is_empty() && !out.contains(&req) {
            out.push(req);
        }
    }
    out
}

fn list_bin(dir: &Path) -> Vec<PathBuf> {
    let skip = |n: &str| n.starts_with("python") || n.starts_with("pip") || n.starts_with("activate") || n.starts_with("Activate") || n == "wheel" || n.starts_with("easy_install") || n == "distro" || n == "normalizer";
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| is_executable(p) && !skip(&program_name(p))).collect())
        .unwrap_or_default();
    v.sort();
    v
}

/// Every Python 3.9+ with the venv module, most compatible first: recent
/// stable releases (3.12, 3.13, 3.11) before the newest, Homebrew's before
/// others, and copies under /Library/Frameworks (often built for another
/// processor) last.
pub fn find_pythons() -> Vec<PathBuf> {
    let mut cands: Vec<PathBuf> = Vec::new();
    for v in ["python3.12", "python3.13", "python3.11", "python3.14", "python3.10", "python3", "python"] {
        for p in [PathBuf::from("/opt/homebrew/bin").join(v), PathBuf::from("/usr/local/bin").join(v)] {
            cands.push(p);
        }
        cands.extend(crate::tools::find_all_programs(v));
    }
    cands.push(PathBuf::from("/usr/bin/python3"));
    cands.sort_by_key(|p| p.starts_with("/Library/Frameworks"));
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut versions: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for p in cands.into_iter().filter(|p| is_executable(p)) {
        let canon = p.canonicalize().unwrap_or_else(|_| p.clone());
        if seen.contains(&canon) {
            continue;
        }
        seen.push(canon);
        let ok = run_process(&p, &["-c".into(), "import sys, venv, platform; print(sys.version_info >= (3, 9), '%d.%d' % sys.version_info[:2], platform.machine())".into()], Duration::from_secs(20), 4096, None, "python");
        let Ok(o) = ok else { continue };
        let line = String::from_utf8_lossy(&o.stdout).trim().to_string();
        let mut f = line.split_whitespace();
        if f.next() != Some("True") {
            continue;
        }
        let version = f.next().unwrap_or("").to_string();
        // One interpreter per version is enough.
        if versions.contains(&version) {
            continue;
        }
        versions.push(version);
        out.push(p);
    }
    out
}

/// The first usable Python (see [`find_pythons`]).
pub fn find_python() -> Option<PathBuf> {
    find_pythons().into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_addresses() {
        assert_eq!(parse_github("https://github.com/sherlock-project/sherlock"), Some(("sherlock-project".into(), "sherlock".into())));
        assert_eq!(parse_github("https://github.com/owner/tool.git/"), Some(("owner".into(), "tool".into())));
        assert_eq!(parse_github("github.com/owner/tool/tree/main/src"), Some(("owner".into(), "tool".into())));
        assert_eq!(parse_github("https://gitlab.com/owner/tool"), None);
        assert_eq!(parse_github("https://github.com/owner/../etc"), None);
        assert_eq!(parse_github("https://github.com/-x/tool"), None);
        assert_eq!(tool_id("My Great Tool!"), "my-great-tool");
    }

    #[test]
    fn recipes_round_trip() {
        let s: InstallSpec = serde_json::from_str(r#"{"method":"python","package":"sherlock-project"}"#).unwrap();
        assert_eq!(s, InstallSpec::Python { package: "sherlock-project".into() });
        assert!(s.describe().contains("own environment"));
        let s: InstallSpec = serde_json::from_str(r#"{"method":"system"}"#).unwrap();
        assert_eq!(s, InstallSpec::System);
    }

    #[test]
    fn the_tools_own_program_and_missing_modules() {
        let bin = |n: &str| PathBuf::from(format!("/v/bin/{n}"));
        let added = vec![bin("idna"), bin("normalizer"), bin("shodan"), bin("tldextract")];
        // shodan-python: its own program is "shodan", never the first one alphabetically.
        assert_eq!(pick_program(&added, &["shodan".into()], "shodan-python"), Some(bin("shodan")));
        assert_eq!(pick_program(&added, &[], "shodan-python"), Some(bin("shodan")));
        assert_eq!(pick_program(&added, &[], "something-else"), None, "no guessing among library programs");
        assert_eq!(pick_program(&[bin("tool")], &[], "x"), Some(bin("tool")));
        assert_eq!(missing_module("it does not start: ModuleNotFoundError: No module named 'pkg_resources'"), Some("pkg_resources".into()));
        assert_eq!(missing_module("No module named 'google.protobuf'"), Some("google".into()));
        assert_eq!(pip_name("pkg_resources"), "setuptools<81");
        assert_eq!(pip_name("yaml"), "pyyaml");
        assert_eq!(pip_name("tld_extract"), "tld-extract");
        // SpiderFoot: five scripts, and the README says to run sf.py.
        assert_eq!(readme_script("Start it:\n\n```\npython3 ./sf.py -l 127.0.0.1:5001\n```\nOr: python3 ./sf.py -s x\nsfcli.py talks to it"), Some("sf.py".into()));
    }

    #[test]
    fn optional_parts_are_installed_one_by_one() {
        assert_eq!(split_extras("dnstwist[full]"), Some(("dnstwist".into(), vec!["full".into()])));
        assert_eq!(split_extras("sherlock-project"), None);
        assert_eq!(split_extras("x[]"), None);
        // dnstwist's own requirement lines (its "full" extra).
        let listed = "dnspython (>=1.16.0) ; extra == 'full'\ngeoip2 (>=4.0.0) ; extra == 'full'\npy-tlsh (>=4.5.0) ; extra == \"full\"\nrequests ; extra == 'web'\ncolorama\n";
        let reqs = optional_requirements(listed, &["full".to_string()]);
        assert_eq!(reqs, vec!["dnspython>=1.16.0", "geoip2>=4.0.0", "py-tlsh>=4.5.0"]);
        assert!(optional_requirements(listed, &["other".to_string()]).is_empty());
    }

    /// A script gets a launcher, which starts it with the tool's own Python
    /// and passes the arguments on as they are.
    #[test]
    fn a_script_runs_with_the_python_of_its_tool() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("ty\u{f6}kalut \u{5de5}\u{5177}");
        let inst = Installer::new(root.clone(), Arc::new(RunLog::default()));
        assert_eq!(inst.link_dir.is_some(), cfg!(unix), "there are no links on Windows");
        let (src, venv) = (root.join("x/src"), root.join("x/venv"));
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("x-tool.py"), "import sys\nprint(sys.prefix != sys.base_prefix, *sys.argv[1:], sep='|')\n").unwrap();
        let python = find_python().expect("Python 3.9 or newer on this computer");
        inst.run(&python, &["-m", "venv", "--without-pip", &venv.display().to_string()], "python").unwrap();
        let (launcher, name) = inst.python_script(&src, &venv, "x", "X-Tool").unwrap();
        assert_eq!(name, "x-tool");
        assert_eq!(managed_program(&root, "x", &name), Some(launcher.clone()));
        assert_eq!(inst.run(&launcher, &["a b", "c&d", "\u{5de5}\u{5177}"], "x").unwrap().trim(), "True|a b|c&d|\u{5de5}\u{5177}");

        // What pip leaves behind for a package installed from this folder.
        let record = "import json, pathlib, sys, sysconfig\nd = pathlib.Path(sysconfig.get_path('purelib'), 'x_tool-1.dist-info')\nd.mkdir()\n(d / 'METADATA').write_text('Name: x-tool\\nVersion: 1\\n')\n(d / 'entry_points.txt').write_text('[console_scripts]\\nxt = x:main\\n')\n(d / 'direct_url.json').write_text(json.dumps({'url': pathlib.Path(sys.argv[1]).as_uri()}))";
        inst.run(&venv_python(&venv), &["-c", record, &src.display().to_string()], "x").unwrap();
        assert_eq!(inst.own_programs(&venv_python(&venv), &src), ["xt"]);
    }

    #[cfg(unix)]
    #[test]
    fn managed_programs_win_and_links_never_replace_other_files() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("tools");
        let bin = root.join("x/venv/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let prog = bin.join("xtool");
        std::fs::write(&prog, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(managed_program(&root, "x", "xtool"), Some(prog.clone()));
        let mut inst = Installer::new(root.clone(), Arc::new(RunLog::default()));
        inst.link_dir = Some(d.path().join("localbin"));
        let mut notes = Vec::new();
        assert!(inst.link(&prog, "xtool", &mut notes).is_some());
        // Linking again replaces our own link.
        assert!(inst.link(&prog, "xtool", &mut notes).is_some());
        // Someone else's file is left alone.
        std::fs::write(d.path().join("localbin/other"), "x").unwrap();
        assert!(inst.link(&prog, "other", &mut notes).is_none());
        assert!(notes.iter().any(|n| n.contains("left alone")));
    }
}
