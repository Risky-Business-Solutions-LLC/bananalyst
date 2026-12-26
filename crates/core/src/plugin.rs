//! External plugins: separate processes that speak the JSON Lines protocol
//! in PLUGIN_PROTOCOL.md over stdin/stdout.
//!
//! The host never builds a shell command: the program and its arguments come
//! from the manifest as an array and are passed straight to the OS. Plugins
//! run with a cleared environment, a timeout and an output size limit, and
//! everything they return goes through the Review Queue like any lookup.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::lookup::{case_proxy, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::{Direction, EntityKind, EntityRef, ProposedItem, ProposedLink, RunInput};
use crate::net::Net;
use crate::tools::quiet_command;
use crate::util::sha256_hex;

pub const PROTOCOL: &str = "bananalyst-plugin/1";
pub const MANIFEST_FILE: &str = "bananalyst-plugin.json";
pub const MAX_TIMEOUT_SECS: u64 = 600;
pub const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RESULTS: usize = 20_000;
const MAX_STDERR: usize = 64 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RunSpec {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Manifest {
    pub protocol: String,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub inputs: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    pub contacts_target: bool,
    #[serde(default)]
    pub contact_note: String,
    /// Whether it uses the network at all. `false` is a promise that it does
    /// not, so a case's proxy does not matter to it.
    #[serde(default)]
    pub network: Option<bool>,
    /// It sends everything through the `proxy` in the request, when there is
    /// one. A plugin that promises neither is not run in a case with a proxy.
    #[serde(default)]
    pub proxy: bool,
    pub run: RunSpec,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
    #[serde(default = "default_max_output")]
    pub max_output_bytes: u64,
    #[serde(default)]
    pub min_interval_ms: u64,
    /// Names of Keychain secrets the plugin needs; sent in the request.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Suggested grade for what the plugin returns, e.g. "B2" (shown as
    /// unconfirmed until an analyst sets it).
    #[serde(default)]
    pub suggested_grade: Option<String>,
}

fn default_timeout() -> u64 {
    60
}
fn default_max_output() -> u64 {
    16 * 1024 * 1024
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum PluginError {
    #[error("invalid plugin manifest: {0}")]
    Manifest(String),
    #[error("the plugin could not be started: {0}")]
    Start(String),
    #[error("the plugin took longer than {0} seconds and was stopped")]
    Timeout(u64),
    #[error("the plugin sent more than {0} bytes and was stopped")]
    TooMuchOutput(u64),
    #[error("the plugin sent a message Bananalyst cannot read: {0}")]
    Protocol(String),
    #[error("the plugin reported an error: {0}")]
    Reported(String),
    #[error("{0}")]
    Proxy(String),
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Manifest, PluginError> {
        if text.len() > 256 * 1024 {
            return Err(PluginError::Manifest("the manifest is too large".into()));
        }
        let m: Manifest = serde_json::from_str(text).map_err(|e| PluginError::Manifest(e.to_string()))?;
        m.validate()?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<(), PluginError> {
        let bad = |s: &str| Err(PluginError::Manifest(s.to_string()));
        if self.protocol != PROTOCOL {
            return bad(&format!("protocol must be \"{PROTOCOL}\""));
        }
        let id_ok = !self.id.is_empty()
            && self.id.len() <= 64
            && self.id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
            && self.id.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false);
        if !id_ok {
            return bad("id must be 1-64 lowercase letters, digits, - or _");
        }
        if self.name.trim().is_empty() || self.version.trim().is_empty() {
            return bad("name and version are required");
        }
        if self.inputs.is_empty() {
            return bad("inputs must list at least one entity kind");
        }
        for k in self.inputs.iter().chain(self.outputs.iter()) {
            if EntityKind::from_code(k).is_none() {
                return bad(&format!("unknown entity kind \"{k}\""));
            }
        }
        if self.run.command.trim().is_empty() || self.run.command.contains('\0') {
            return bad("run.command is required");
        }
        if self.run.args.len() > 64 || self.run.args.iter().any(|a| a.len() > 4096 || a.contains('\0')) {
            return bad("run.args must be at most 64 arguments of at most 4096 bytes");
        }
        if self.timeout_seconds == 0 || self.timeout_seconds > MAX_TIMEOUT_SECS {
            return bad(&format!("timeout_seconds must be 1-{MAX_TIMEOUT_SECS}"));
        }
        if let Some(g) = &self.suggested_grade {
            if crate::model::Grading::parse(g).is_none() {
                return bad("suggested_grade must be a letter A-F and a digit 1-6, e.g. \"B2\"");
            }
        }
        if self.max_output_bytes == 0 || self.max_output_bytes > MAX_OUTPUT_BYTES {
            return bad(&format!("max_output_bytes must be 1-{MAX_OUTPUT_BYTES}"));
        }
        Ok(())
    }

    pub fn input_kinds(&self) -> Vec<EntityKind> {
        self.inputs.iter().filter_map(|k| EntityKind::from_code(k)).collect()
    }
}

/// A plugin ready to run, loaded from its folder.
pub struct PluginLookup {
    pub manifest: Manifest,
    pub manifest_sha256: String,
    pub dir: PathBuf,
    spec: LookupSpec,
    secrets: HashMap<String, String>,
}

impl PluginLookup {
    pub fn load(dir: &Path) -> Result<PluginLookup, PluginError> {
        let text = std::fs::read_to_string(dir.join(MANIFEST_FILE)).map_err(|e| PluginError::Manifest(e.to_string()))?;
        let manifest = Manifest::parse(&text)?;
        Ok(PluginLookup::new(manifest, sha256_hex(text.as_bytes()), dir.to_path_buf()))
    }

    pub fn new(manifest: Manifest, manifest_sha256: String, dir: PathBuf) -> PluginLookup {
        let spec = LookupSpec {
            id: format!("plugin:{}", manifest.id),
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            description: manifest.description.clone(),
            accepts: manifest.input_kinds(),
            contacts_target: manifest.contacts_target,
            contact_note: if manifest.contact_note.is_empty() {
                if manifest.contacts_target { "This plugin contacts the target directly.".into() } else { "Declared not to contact the target.".into() }
            } else {
                manifest.contact_note.clone()
            },
            source: format!("plugin:{}", manifest.id),
            min_interval: Duration::from_millis(manifest.min_interval_ms),
            docs: "PLUGIN_PROTOCOL.md".into(),
            suggested_grade: manifest.suggested_grade.as_deref().and_then(crate::model::Grading::parse),
        };
        PluginLookup { manifest, manifest_sha256, dir, spec, secrets: HashMap::new() }
    }

    /// Provide secret values (read from the Keychain by the app).
    pub fn with_secrets(mut self, secrets: HashMap<String, String>) -> PluginLookup {
        self.secrets = secrets.into_iter().filter(|(k, _)| self.manifest.secrets.contains(k)).collect();
        self
    }

    fn program(&self) -> Result<PathBuf, PluginError> {
        let cmd = &self.manifest.run.command;
        if let Some(rest) = cmd.strip_prefix("./") {
            let p = self.dir.join(rest);
            let canon = p.canonicalize().map_err(|e| PluginError::Start(format!("{cmd}: {e}")))?;
            let root = self.dir.canonicalize().map_err(|e| PluginError::Start(e.to_string()))?;
            if !canon.starts_with(&root) {
                return Err(PluginError::Start("the plugin program must be inside the plugin folder".into()));
            }
            Ok(canon)
        } else if cmd.contains('/') || cmd.contains('\\') {
            Err(PluginError::Start("run.command must be a program name or a ./path inside the plugin folder".into()))
        } else {
            Ok(PathBuf::from(cmd))
        }
    }

    /// Run the plugin process on some inputs. `proxy` is that of the open
    /// case: a plugin that does not say it follows it is refused.
    pub fn execute(&self, run_id: &str, inputs: &[RunInput], proxy: Option<&str>) -> Result<LookupOutput, PluginError> {
        if let Some(why) = proxy.and_then(|p| self.refuses_proxy(p)) {
            return Err(PluginError::Proxy(why));
        }
        let mut request = json!({
            "type": "run",
            "protocol": PROTOCOL,
            "run_id": run_id,
            "plugin_id": self.manifest.id,
            "inputs": inputs.iter().enumerate().map(|(i, x)| json!({"index": i, "kind": x.kind.code(), "value": x.value})).collect::<Vec<_>>(),
            "secrets": self.secrets,
            "limits": {"timeout_seconds": self.manifest.timeout_seconds, "max_output_bytes": self.manifest.max_output_bytes},
        });
        if let Some(p) = proxy {
            request["proxy"] = json!(p);
        }
        let mut cmd = quiet_command(&self.program()?);
        cmd.args(&self.manifest.run.args)
            .current_dir(&self.dir)
            .env_clear()
            .env("BANANALYST_PLUGIN_PROTOCOL", PROTOCOL)
            .env("LANG", "C.UTF-8")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", root);
        }
        let mut child = cmd.spawn().map_err(|e| PluginError::Start(e.to_string()))?;

        let mut stdin = child.stdin.take().expect("piped");
        let line = format!("{}\n", request);
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(line.as_bytes());
        });
        let limit = self.manifest.max_output_bytes;
        let mut stdout = child.stdout.take().expect("piped");
        let over_limit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let over_flag = over_limit.clone();
        let reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 64 * 1024];
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) => return (buf, false),
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() as u64 > limit {
                            over_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                            return (buf, true);
                        }
                    }
                    Err(_) => return (buf, false),
                }
            }
        });
        let mut stderr = child.stderr.take().expect("piped");
        let err_reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = (&mut stderr).take(MAX_STDERR as u64).read_to_end(&mut buf);
            // Drain the rest so the plugin never blocks on a full pipe.
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
            String::from_utf8_lossy(&buf).into_owned()
        });

        let deadline = Instant::now() + Duration::from_secs(self.manifest.timeout_seconds);
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) => {}
                Err(e) => return Err(PluginError::Start(e.to_string())),
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(PluginError::Timeout(self.manifest.timeout_seconds));
            }
            // The reader stops early only when the output limit is passed.
            if reader.is_finished() && over_limit.load(std::sync::atomic::Ordering::SeqCst) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(PluginError::TooMuchOutput(limit));
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let _ = writer.join();
        let (out, over) = reader.join().unwrap_or_default();
        let stderr_text = err_reader.join().unwrap_or_default();
        if over {
            return Err(PluginError::TooMuchOutput(limit));
        }
        let status = Some(status);
        let mut output = parse_output(&out, inputs)?;
        if let Some(s) = status {
            if !s.success() && output.results.is_empty() {
                let tail = crate::util::shorten(stderr_text.trim(), 300);
                return Err(PluginError::Reported(format!("exited with {s}{}", if tail.is_empty() { String::new() } else { format!(": {tail}") })));
            }
        }
        output.notes.push(format!("manifest_sha256={}", self.manifest_sha256));
        Ok(output)
    }
}

fn entity_ref(v: &Value, inputs: &[RunInput]) -> Result<EntityRef, PluginError> {
    if let Some(i) = v["input"].as_u64() {
        let input = inputs.get(i as usize).ok_or_else(|| PluginError::Protocol(format!("input {i} does not exist")))?;
        return Ok(crate::lookup::input_ref(input));
    }
    let kind = v["kind"].as_str().and_then(EntityKind::from_code).ok_or_else(|| PluginError::Protocol("reference needs input or kind".into()))?;
    let value = v["value"].as_str().ok_or_else(|| PluginError::Protocol("reference needs a value".into()))?;
    Ok(EntityRef::Key { kind, value: kind.normalise(value) })
}

fn str_props(v: &Value) -> Vec<(String, String)> {
    v.as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| (crate::util::shorten(k, 128), match v {
                    Value::String(s) => crate::util::shorten(s, 8192),
                    other => crate::util::shorten(&other.to_string(), 8192),
                }))
                .collect()
        })
        .unwrap_or_default()
}

/// Parse a plugin's stdout (JSON Lines) into a lookup output.
pub fn parse_output(bytes: &[u8], inputs: &[RunInput]) -> Result<LookupOutput, PluginError> {
    let text = std::str::from_utf8(bytes).map_err(|_| PluginError::Protocol("output is not UTF-8".into()))?;
    let mut out = LookupOutput::default();
    let mut refs: HashMap<String, usize> = HashMap::new();
    let mut done = false;
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line).map_err(|e| PluginError::Protocol(format!("line {}: {e}", n + 1)))?;
        match v["type"].as_str() {
            Some("log") => {
                if let Some(m) = v["message"].as_str() {
                    out.notes.push(crate::util::shorten(m, 500));
                }
            }
            Some("evidence") => {
                let data = base64::engine::general_purpose::STANDARD
                    .decode(v["data_base64"].as_str().unwrap_or(""))
                    .map_err(|e| PluginError::Protocol(format!("line {}: data_base64: {e}", n + 1)))?;
                if let Some(claimed) = v["sha256"].as_str() {
                    if claimed.to_ascii_lowercase() != sha256_hex(&data) {
                        return Err(PluginError::Protocol(format!("line {}: evidence sha256 does not match its data", n + 1)));
                    }
                }
                let retrieved_at = v["retrieved_at"]
                    .as_str()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(Utc::now);
                let headers = v["headers"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|h| Some((h[0].as_str()?.to_string(), h[1].as_str()?.to_string()))).collect())
                    .unwrap_or_default();
                let idx = out.add_evidence(RawEvidence {
                    title: crate::util::shorten(v["title"].as_str().unwrap_or("Plugin evidence"), 200),
                    url: v["url"].as_str().map(str::to_string),
                    final_url: None,
                    request_key: None,
                    media_type: v["media_type"].as_str().map(str::to_string),
                    bytes: data,
                    http_status: v["http_status"].as_u64().map(|s| s as u16),
                    headers,
                    retrieved_at,
                    from_cache: false,
                });
                if let Some(r) = v["ref"].as_str() {
                    refs.insert(r.to_string(), idx);
                }
            }
            Some("entity") | Some("properties") => {
                if out.results.len() >= MAX_RESULTS {
                    out.notes.push(format!("The plugin sent more than {MAX_RESULTS} results; the rest were dropped."));
                    continue;
                }
                let evidence: Vec<usize> = v["evidence"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|r| r.as_str().and_then(|r| refs.get(r).copied())).collect())
                    .unwrap_or_default();
                let item = if v["type"] == "entity" {
                    let kind = v["kind"].as_str().and_then(EntityKind::from_code).ok_or_else(|| PluginError::Protocol(format!("line {}: unknown kind", n + 1)))?;
                    let value = v["value"].as_str().filter(|s| !s.trim().is_empty()).ok_or_else(|| PluginError::Protocol(format!("line {}: value required", n + 1)))?;
                    let mut links = Vec::new();
                    for l in v["links"].as_array().cloned().unwrap_or_default() {
                        let direction = match l["direction"].as_str().unwrap_or("outgoing") {
                            "incoming" => Direction::Incoming,
                            _ => Direction::Outgoing,
                        };
                        links.push(ProposedLink {
                            kind: crate::util::shorten(l["kind"].as_str().unwrap_or("related_to"), 64),
                            direction,
                            other: entity_ref(&l["to"], inputs)?,
                            properties: str_props(&l["properties"]),
                        });
                    }
                    ProposedItem::Entity {
                        kind,
                        value: kind.normalise(&crate::util::shorten(value, 2048)),
                        label: v["label"].as_str().map(|s| crate::util::shorten(s, 200)),
                        properties: str_props(&v["properties"]),
                        links,
                    }
                } else {
                    ProposedItem::Properties { target: entity_ref(&v["target"], inputs)?, properties: str_props(&v["properties"]) }
                };
                out.results.push(Draft {
                    item,
                    evidence,
                    existing_evidence: Vec::new(),
                    quote: v["quote"].as_str().map(|q| crate::util::shorten(q, 240)),
                    span: None,
                });
            }
            Some("done") => {
                done = true;
                if v["status"].as_str() == Some("error") {
                    return Err(PluginError::Reported(v["message"].as_str().unwrap_or("unknown error").to_string()));
                }
            }
            other => return Err(PluginError::Protocol(format!("line {}: unknown message type {:?}", n + 1, other))),
        }
    }
    if !done {
        out.notes.push("The plugin did not send a \"done\" message; its output may be incomplete.".into());
    }
    Ok(out)
}

impl Lookup for PluginLookup {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }
    fn refuses_proxy(&self, proxy: &str) -> Option<String> {
        if self.manifest.proxy || self.manifest.network == Some(false) {
            return None;
        }
        Some(format!(
            "This case uses {}, and the plugin {} does not say that it follows it. It could show this computer's own address, so it is blocked.",
            crate::net::proxy_name(proxy),
            self.manifest.name
        ))
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let proxy = case_proxy(self, net)?;
        self.execute(&crate::model::new_id().to_string(), std::slice::from_ref(input), proxy.as_deref()).map_err(|e| e.to_string())
    }
}

/// Load every plugin in the sub-folders of `root`. Returns the plugins that
/// loaded and a message for each that did not.
pub fn load_all(root: &Path) -> (Vec<Arc<PluginLookup>>, Vec<String>) {
    let mut ok = Vec::new();
    let mut errors = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else { return (ok, errors) };
    for e in entries.flatten() {
        let p = e.path();
        if p.join(MANIFEST_FILE).is_file() {
            match PluginLookup::load(&p) {
                Ok(pl) => ok.push(Arc::new(pl)),
                Err(err) => errors.push(format!("{}: {err}", p.display())),
            }
        }
    }
    (ok, errors)
}
