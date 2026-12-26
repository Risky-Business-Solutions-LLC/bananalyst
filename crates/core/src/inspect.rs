//! Working out what a newly installed command-line tool accepts.
//!
//! Bananalyst reads the tool's own `--help` output (and the help of each
//! sub-command it lists), its README and, when it has the tool's source, the
//! labels its code prints. It looks for the ways the tool is meant to be
//! called: usage lines such as `consensus email "YOUR_EMAIL"` or
//! `shodan host [OPTIONS] <ip address>`, options such as `--username
//! USERNAME` or `-s TARGET`, sub-command lists such as `{user,email,phone}`,
//! lists of what it can target ("You can target: IP address, E-mail address
//! …") and, when there is nothing more precise, what its description says it
//! searches. Each finding maps to one of Bananalyst's item types with the
//! arguments to use for it. It also notices an API key the tool needs, and
//! the output fields it prints (`Hostnames:`, `Organization:`, `Ports:` …).
//! The analyst sees the result in the form and can change anything.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use once_cell::sync::Lazy;
use regex::Regex;

use crate::model::EntityKind;
use crate::tools::{default_field_kind, run_process, KeySpec};

/// What inspection found.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Profile {
    /// Each accepted type with the arguments for it (containing `{input}`),
    /// strongest first.
    pub kinds: Vec<(EntityKind, Vec<String>)>,
    /// Options that make the output plainer (e.g. `--no-color`), added to every call.
    pub plain_flags: Vec<String>,
    /// Why each type was chosen (the line it came from), for the form.
    pub reasons: Vec<String>,
    /// Addresses printed in the tool's own banner and help, ignored in results.
    pub ignore: Vec<String>,
    /// The API key it needs, and how it takes it.
    pub key: Option<KeySpec>,
    /// Output fields it prints (lower-case label) and what each becomes
    /// (an item type code or `property`).
    pub fields: Vec<(String, String)>,
}

/// The item type a word or placeholder stands for.
pub fn kind_from_word(word: &str) -> Option<EntityKind> {
    let w: String = word.trim_matches(|c: char| !c.is_ascii_alphanumeric()).to_ascii_lowercase();
    let w = w.strip_prefix("your").unwrap_or(&w).trim_start_matches('_');
    let parts: Vec<&str> = w.split(['_', '-']).filter(|p| !p.is_empty()).collect();
    for part in parts.iter().rev().chain(std::iter::once(&w)) {
        let p = part.strip_suffix("es").filter(|s| s.ends_with("ss") || s.ends_with("sh")).unwrap_or(part);
        let p = p.strip_suffix('s').filter(|s| s.len() > 2).unwrap_or(p);
        let k = match p {
            "user" | "username" | "handle" | "nick" | "nickname" | "login" | "alias" | "screenname" => EntityKind::Username,
            "email" | "mail" | "e-mail" | "emailaddres" => EntityKind::Email,
            "phone" | "tel" | "telephone" | "mobile" | "msisdn" | "phonenumber" | "cell" => EntityKind::PhoneNumber,
            "domain" | "hostname" | "host" | "subdomain" | "fqdn" | "dns" => EntityKind::Domain,
            "url" | "uri" | "link" | "website" | "webpage" => EntityKind::Url,
            "ip" | "ipv4" | "ipv6" | "ipaddr" | "ipaddres" => EntityKind::IpAddress,
            "eth" | "ethereum" | "evm" => EntityKind::EthereumAddress,
            "btc" | "bitcoin" => EntityKind::BitcoinAddress,
            "usdt" | "tether" => EntityKind::TetherAddress,
            "sol" | "solana" => EntityKind::SolanaAddress,
            "tron" | "trx" => EntityKind::TronAddress,
            "xmr" | "monero" => EntityKind::MoneroAddress,
            "wallet" | "crypto" => EntityKind::CryptoAddress,
            "hash" | "md5" | "sha1" | "sha256" => EntityKind::Hash,
            "person" | "fullname" | "realname" | "people" => EntityKind::Person,
            "company" | "org" | "organization" | "organisation" | "business" => EntityKind::Organisation,
            "file" | "image" | "photo" | "pdf" | "document" | "filepath" => EntityKind::Document,
            "cve" => EntityKind::Cve,
            "iban" => EntityKind::Iban,
            "subnet" | "cidr" | "netblock" | "network" => EntityKind::Network,
            _ => continue,
        };
        return Some(k);
    }
    None
}

/// The item type of a phrase such as "IP address", "E-mail address",
/// "Person's name" or "Domain/sub-domain name": its first word that names one.
pub fn kind_from_phrase(phrase: &str) -> Option<EntityKind> {
    let words: Vec<String> = phrase.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_').filter(|w| !w.is_empty()).map(|w| w.to_ascii_lowercase()).collect();
    if words.len() <= 1 {
        return kind_from_word(phrase);
    }
    // "person's name", "human name", "full name".
    if words.iter().any(|w| w == "person" || w == "human" || w == "full") && words.iter().any(|w| w == "name") {
        return Some(EntityKind::Person);
    }
    words.iter().find_map(|w| kind_from_word(w))
}

/// Placeholders that stand for "any value" (the tool works out its type).
fn is_generic(word: &str) -> bool {
    let w = word.trim_matches(|c: char| !c.is_ascii_alphanumeric()).to_ascii_lowercase();
    let w = w.strip_prefix("your_").unwrap_or(&w);
    ["target", "query", "search", "term", "keyword", "input", "value", "identifier", "search query", "seed", "subject"].iter().any(|g| w == *g || w.ends_with(&format!(" {g}")) || w.ends_with(&format!("_{g}")))
}

/// Placeholders that introduce more sub-commands, not a value.
fn is_group(word: &str) -> bool {
    let w = word.trim_matches(|c: char| !c.is_ascii_alphanumeric()).to_ascii_lowercase();
    matches!(w.as_str(), "command" | "commands" | "args" | "arguments" | "subcommand" | "options" | "option" | "action")
}

fn is_key_word(word: &str) -> bool {
    let w = clean(word).trim_start_matches('-').to_ascii_lowercase().replace([' ', '_'], "-");
    let w = w.strip_prefix("your-").unwrap_or(&w);
    matches!(w, "key" | "apikey" | "token" | "secret") || w.ends_with("-key") || w.ends_with("-token") || w.starts_with("api-key")
}

fn is_placeholder(raw: &str) -> bool {
    let t = raw.trim_matches(|c: char| c == ',' || c == ';' || c == '`');
    t.starts_with('"') || t.starts_with('\'') || t.starts_with('<') || t.starts_with('[') || t.starts_with('{') || (t.chars().any(|c| c.is_ascii_uppercase()) && t.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c == '-' || c.is_ascii_digit()))
}

fn clean(raw: &str) -> String {
    raw.trim_matches(|c: char| matches!(c, '"' | '\'' | '<' | '>' | '[' | ']' | '{' | '}' | '`' | ',' | ';' | '(' | ')' | '.')).to_string()
}

/// After a program's name in a usage line: an optional sub-command, an
/// optional option, and the value placeholder (joining `<ip address>`),
/// skipping `[OPTIONS]` and `[-x VALUE]` groups.
fn read_usage(rest: &[&str]) -> Option<(Option<String>, Option<String>, String)> {
    let mut i = 0;
    let mut sub = None;
    let mut flag = None;
    if let Some(a) = rest.first() {
        let c = clean(a);
        if !a.starts_with('-') && !is_placeholder(a) && !c.is_empty() && c.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_') {
            sub = Some(c);
            i = 1;
        }
    }
    while i < rest.len() {
        let t = rest[i];
        if t.starts_with('[') {
            // An optional group: skip to its end.
            let mut j = i;
            while j < rest.len() && !rest[j].ends_with(']') && !rest[j].ends_with("]...") {
                j += 1;
            }
            i = j + 1;
            continue;
        }
        if t.starts_with('-') {
            if flag.is_some() {
                return None;
            }
            flag = Some(clean(t));
            i += 1;
            continue;
        }
        if is_placeholder(t) {
            let mut ph = t.to_string();
            if t.starts_with('<') && !t.ends_with('>') {
                let mut j = i + 1;
                while j < rest.len() {
                    ph.push(' ');
                    ph.push_str(rest[j]);
                    if rest[j].ends_with('>') {
                        break;
                    }
                    j += 1;
                }
            }
            return Some((sub, flag, clean(&ph)));
        }
        return None;
    }
    None
}

static OPTION: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?:^|[\s,\[])(--?[A-Za-z][\w-]*)(?:[ =]<?([A-Za-z][\w-]*)>?)?([\s,\]]|$)").expect("regex"));
static SUBCOMMANDS: Lazy<Regex> = Lazy::new(|| Regex::new(r"\{([a-z][\w-]*(?:,[a-z][\w-]*)+)\}").expect("regex"));
static URL: Lazy<Regex> = Lazy::new(|| Regex::new(r#"https?://[^\s"'<>)\]│]+"#).expect("regex"));
static ENV_KEY: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:API_KEY|APIKEY|KEY|TOKEN|API_TOKEN))\b").expect("regex"));
static COMMAND_ROW: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\s{1,8}([a-z][\w-]*)\s{2,}(\S.*)$").expect("regex"));
static BULLET: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\s*(?:[-*+•]|\d+[.)])\s+(.{2,60}?)\s*$").expect("regex"));

const PLAIN_FLAGS: &[&str] = &["--no-color", "--no-colour", "--nocolor", "--no-banner", "--no-progressbar", "--no-progress"];

/// The sub-commands a help text lists under "Commands:", with their descriptions.
pub fn listed_commands(help: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in help.lines() {
        let t = line.trim();
        let low = t.to_ascii_lowercase();
        if low == "commands:" || low == "available commands:" || low == "subcommands:" {
            inside = true;
            continue;
        }
        if inside {
            if t.is_empty() {
                if !out.is_empty() {
                    inside = false;
                }
                continue;
            }
            match COMMAND_ROW.captures(line) {
                Some(c) => out.push((c[1].to_string(), c[2].trim().to_string())),
                None if !line.starts_with(' ') => inside = false,
                None => {}
            }
        }
    }
    out
}

/// Inspect help and README text for a program called `binary`.
pub fn inspect_text(binary: &str, help: &str, readme: &str) -> Profile {
    let mut found: BTreeMap<EntityKind, (i32, Vec<String>, String)> = BTreeMap::new();
    let add = |found: &mut BTreeMap<EntityKind, (i32, Vec<String>, String)>, k: EntityKind, score: i32, args: Vec<String>, why: &str| {
        let e = found.entry(k).or_insert((i32::MIN, args.clone(), why.to_string()));
        // A more specific way to call it (a sub-command or option) wins over a bare value.
        if score > e.0 {
            *e = (score, args, why.to_string());
        }
    };
    let bin = binary.to_ascii_lowercase();
    let commands = listed_commands(help);
    let mut generic: Option<(i32, Vec<String>)> = None;
    let mut key_setup: Option<Vec<String>> = None;
    let mut key_args: Option<Vec<String>> = None;
    for (text, weight) in [(help, 2i32), (readme, 1i32)] {
        for line in text.lines() {
            let l = line.trim().trim_start_matches(['$', '>', '#', '*', '-', ' ']).trim();
            let l = l.strip_prefix("Usage:").or_else(|| l.strip_prefix("usage:")).map(str::trim).unwrap_or(l);
            let toks: Vec<&str> = l.split_whitespace().collect();
            // Usage lines: `binary sub "PLACEHOLDER"`, `binary --flag VALUE`, `binary <value>`.
            for (i, t) in toks.iter().enumerate() {
                let name = clean(t).to_ascii_lowercase();
                if !(name == bin || name.ends_with(&format!("/{bin}"))) {
                    continue;
                }
                let Some((sub, flag, ph)) = read_usage(&toks[i + 1..]) else { continue };
                if is_group(&ph) {
                    continue;
                }
                // Commands that convert, manage or download are not lookups.
                let desc = sub.as_deref().and_then(|s| commands.iter().find(|c| c.0 == s)).map(|c| c.1.to_ascii_lowercase()).unwrap_or_default();
                if ["convert", "manage", "download", "upload", "stream", "parse", "export", "import", "install", "update", "version"].iter().any(|w| desc.split(|c: char| !c.is_ascii_alphabetic()).any(|x| x == *w)) {
                    continue;
                }
                let mut args: Vec<String> = Vec::new();
                args.extend(sub.clone());
                args.extend(flag.clone());
                // A sub-command that takes a key: the tool's own key setup (`shodan init KEY`).
                if is_key_word(&ph) && (sub.is_some() || flag.is_some()) {
                    args.push("{key}".into());
                    if flag.is_some() && sub.is_none() {
                        key_args.get_or_insert(args);
                    } else {
                        key_setup.get_or_insert(args);
                    }
                    continue;
                }
                args.push("{input}".into());
                let kind = kind_from_phrase(&ph).or_else(|| flag.as_deref().and_then(kind_from_word)).or_else(|| if is_generic(&ph) { None } else { sub.as_deref().and_then(kind_from_word) });
                let base = if sub.is_some() { 40 } else if flag.is_some() { 30 } else { 20 };
                // Prefer the command that shows everything over a narrower one.
                let bonus = if ["all available", "information", "details", "look up", "lookup"].iter().any(|w| desc.contains(w)) {
                    5
                } else if ["whether", "honeypot", "count", "number of", "download", "stream"].iter().any(|w| desc.contains(w)) {
                    -5
                } else {
                    0
                };
                match kind {
                    Some(k) => add(&mut found, k, base * weight + bonus, args, l),
                    None if is_generic(&ph) => {
                        let s = base * weight + bonus;
                        if generic.as_ref().map(|g| s > g.0).unwrap_or(true) {
                            generic = Some((s, args));
                        }
                    }
                    None => {}
                }
            }
            // Options documented in help: `-e EMAIL, --email EMAIL  search an email`, `-s TARGET`.
            if weight == 2 {
                for c in OPTION.captures_iter(l) {
                    let flag = &c[1];
                    if PLAIN_FLAGS.contains(&flag) || flag == "-h" || flag == "--help" {
                        continue;
                    }
                    let meta = c.get(2).map(|m| m.as_str()).filter(|m| m.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_'));
                    let Some(meta) = meta else { continue };
                    if is_key_word(flag) || is_key_word(meta) {
                        key_args.get_or_insert(vec![flag.to_string(), "{key}".into()]);
                        continue;
                    }
                    let long = flag.starts_with("--");
                    match kind_from_word(flag).filter(|_| long).or_else(|| kind_from_word(meta)) {
                        // A long option reads better in the command than its short form.
                        Some(k) => add(&mut found, k, 25 * weight + i32::from(long), vec![flag.to_string(), "{input}".into()], l),
                        None if is_generic(meta) => {
                            let s = 25 * weight;
                            if generic.as_ref().map(|g| s > g.0).unwrap_or(true) {
                                generic = Some((s, vec![flag.to_string(), "{input}".into()]));
                            }
                        }
                        None => {}
                    }
                }
                for c in SUBCOMMANDS.captures_iter(l) {
                    for sub in c[1].split(',') {
                        if let Some(k) = kind_from_word(sub) {
                            add(&mut found, k, 15 * weight, vec![sub.to_string(), "{input}".into()], l);
                        }
                    }
                }
            }
        }
    }
    // "You can target the following:" followed by a list of types.
    let targets = target_list(&format!("{help}\n{readme}"));
    let any_args = generic.as_ref().map(|g| g.1.clone()).unwrap_or_else(|| vec!["{input}".into()]);
    for (k, line) in &targets {
        add(&mut found, *k, 10, any_args.clone(), line);
    }
    // Nothing structural: what the description says it searches.
    if found.is_empty() {
        let prose = format!("{help}\n{readme}").to_ascii_lowercase();
        for w in prose.split(|c: char| !c.is_ascii_alphanumeric() && c != '-').filter(|w| w.len() > 2) {
            if let Some(k) = kind_from_word(w) {
                let e = found.entry(k).or_insert((0, any_args.clone(), format!("the description mentions \u{201c}{w}\u{201d}")));
                e.0 += 1;
            }
        }
        found.retain(|_, e| e.0 >= 2);
    }
    let mut kinds: Vec<(EntityKind, i32, Vec<String>, String)> = found.into_iter().map(|(k, (s, a, w))| (k, s, a, w)).collect();
    kinds.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    kinds.truncate(10);
    let plain_flags = plain_flags_for(&bin, help, &kinds.iter().map(|k| k.2.clone()).collect::<Vec<_>>());
    let mut ignore: Vec<String> = URL.find_iter(help).map(|m| m.as_str().trim_end_matches(['.', ',']).to_string()).collect();
    ignore.sort();
    ignore.dedup();
    Profile {
        reasons: kinds.iter().map(|(k, _, args, why)| format!("{}: {} \u{2190} {}", k.label(), args.join(" "), crate::util::shorten(why, 90))).collect(),
        kinds: kinds.into_iter().map(|(k, _, a, _)| (k, a)).collect(),
        plain_flags,
        ignore,
        key: find_key(binary, help, readme, key_setup, key_args),
        fields: Vec::new(),
    }
}

/// Plain-output options every chosen command accepts: an option counts for a
/// sub-command only when that command's own help (from its `Usage:` line to
/// the next) lists it, or, without its own help, when the main help does.
fn plain_flags_for(bin: &str, help: &str, all_args: &[Vec<String>]) -> Vec<String> {
    let has = |text: &str, f: &str| text.split(|c: char| c.is_whitespace() || c == ',' || c == '[' || c == ']' || c == '/').any(|w| w == f);
    // Sections: (sub-command of its usage line, text).
    let mut sections: Vec<(Option<String>, String)> = vec![(None, String::new())];
    for line in help.lines() {
        let t = line.trim();
        if t.to_ascii_lowercase().starts_with("usage:") {
            let toks: Vec<&str> = t[6..].split_whitespace().collect();
            let sub = toks.iter().position(|x| clean(x).to_ascii_lowercase() == bin).and_then(|i| toks.get(i + 1)).filter(|x| !x.starts_with('[') && !x.starts_with('-') && !is_placeholder(x)).map(|x| clean(x));
            sections.push((sub, String::new()));
        }
        let last = sections.last_mut().expect("one section");
        last.1.push_str(line);
        last.1.push('\n');
    }
    let main: String = sections.iter().filter(|s| s.0.is_none()).map(|s| s.1.as_str()).collect();
    let subs: Vec<Option<&String>> = all_args.iter().map(|a| a.first().filter(|x| !x.starts_with('-') && !x.contains('{'))).collect();
    PLAIN_FLAGS
        .iter()
        .filter(|f| {
            if subs.iter().all(|s| s.is_none()) {
                return has(help, f);
            }
            subs.iter().all(|s| match s.and_then(|s| sections.iter().find(|x| x.0.as_ref() == Some(s))) {
                Some(sec) => has(&sec.1, f),
                None => has(&main, f),
            })
        })
        .map(|f| f.to_string())
        .collect()
}

/// Types listed under a line that says what the tool can target, search or
/// accept ("You can target the following entities:", "Supported inputs:").
fn target_list(text: &str) -> Vec<(EntityKind, String)> {
    let mut out: Vec<(EntityKind, String)> = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    for (i, l) in lines.iter().enumerate() {
        let low = l.trim().to_ascii_lowercase();
        let intro = low.ends_with(':') && ["target", "input", "search for", "look up", "accepts", "supports", "supported", "lookup types", "query types"].iter().any(|w| low.contains(w));
        if !intro {
            continue;
        }
        let mut n = 0;
        for next in lines.iter().skip(i + 1).take(30) {
            if next.trim().is_empty() {
                if n > 0 {
                    break;
                }
                continue;
            }
            let Some(c) = BULLET.captures(next) else { break };
            n += 1;
            if let Some(k) = kind_from_phrase(&c[1]) {
                if !out.iter().any(|o| o.0 == k) {
                    out.push((k, format!("{} {}", l.trim(), c[1].trim())));
                }
            }
        }
    }
    out
}

/// The API key the tool needs: an environment variable it reads, an option
/// that takes the key, or a sub-command that stores it; plus where to get one.
fn find_key(binary: &str, help: &str, readme: &str, setup: Option<Vec<String>>, args: Option<Vec<String>>) -> Option<KeySpec> {
    let all = format!("{help}\n{readme}");
    let env = ENV_KEY.captures_iter(&all).map(|c| c[1].to_string()).find(|e| !e.starts_with("GITHUB_") && !e.contains("SSH"));
    let low_help = help.to_ascii_lowercase();
    let mentioned = ["api key", "api_key", "apikey", "api-key"].iter().any(|w| low_help.contains(w));
    if env.is_none() && args.is_none() && setup.is_none() && !mentioned {
        return None;
    }
    let url = all
        .lines()
        .filter(|l| {
            let l = l.to_ascii_lowercase();
            l.contains("api key") || l.contains("api_key") || l.contains("apikey") || l.contains("account")
        })
        .find_map(|l| URL.find(l).map(|m| m.as_str().trim_end_matches(['.', ',', ')']).to_string()))
        .unwrap_or_default();
    let mut name = binary.to_string();
    if let Some(f) = name.get_mut(0..1) {
        f.make_ascii_uppercase();
    }
    let mut spec = KeySpec { label: format!("{name} API key"), url, ..Default::default() };
    if let Some(e) = env {
        spec.env = Some(e);
    } else if let Some(a) = args {
        spec.args = a;
    } else if let Some(s) = setup {
        spec.setup_args = s;
    }
    Some(spec)
}

static LABEL: Lazy<Regex> = Lazy::new(|| Regex::new(r#"['"]\s*([A-Z][A-Za-z0-9 /()'-]{1,30}?):\s*(?:\{|['"])"#).expect("regex"));

/// Output fields a tool prints, read from its source: labels such as
/// `'Hostnames:'` in print and echo calls. With sub-commands, only the code
/// for the ones Bananalyst calls (a file named after the command, or its
/// functions) is read, so labels of unrelated commands are left out.
pub fn output_fields(dirs: &[PathBuf], commands: &[String]) -> Vec<(String, String)> {
    let mut files: Vec<PathBuf> = Vec::new();
    for d in dirs {
        collect_py(d, 0, &mut files);
    }
    let mut labels: Vec<String> = Vec::new();
    let skip = ["error", "warning", "usage", "note", "notice", "file", "saving", "loading", "writing", "created", "creating", "download", "scan id", "alert", "query credits", "example"];
    for f in files.iter().take(400) {
        let Ok(text) = std::fs::read_to_string(f) else { continue };
        if text.len() > 2_000_000 {
            continue;
        }
        let stem = f.file_stem().map(|s| s.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        let parts: Vec<String> = if commands.is_empty() || commands.contains(&stem) {
            vec![text]
        } else {
            functions(&text, commands)
        };
        for part in parts {
            for line in part.lines().filter(|l| ["echo(", "print(", "format(", "write(", "secho("].iter().any(|w| l.contains(w))) {
                for c in LABEL.captures_iter(line) {
                    let label = c[1].trim().to_string();
                    let low = label.to_ascii_lowercase();
                    if skip.iter().any(|s| low.contains(s)) || labels.iter().any(|l| l.eq_ignore_ascii_case(&label)) {
                        continue;
                    }
                    labels.push(label);
                }
            }
        }
    }
    labels.truncate(40);
    labels.into_iter().map(|l| {
        let kind = default_field_kind(&l).to_string();
        (l.to_ascii_lowercase(), kind)
    }).collect()
}

fn collect_py(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 4 || out.len() > 400 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        let name = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        if p.is_dir() {
            if !["test", "tests", "docs", "doc", "examples", "build", "dist", "venv", ".git", "__pycache__", "node_modules"].contains(&name.as_str()) {
                collect_py(&p, depth + 1, out);
            }
        } else if name.ends_with(".py") {
            out.push(p);
        }
    }
}

/// The bodies of top-level functions named after a command (`def host(`,
/// `def domain_info(`).
fn functions(text: &str, commands: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let top = !line.starts_with([' ', '\t']) && !line.trim().is_empty();
        if top {
            if let Some(body) = current.take() {
                out.push(body);
            }
            if let Some(name) = line.strip_prefix("def ").and_then(|r| r.split('(').next()) {
                let name = name.trim().to_ascii_lowercase();
                if commands.iter().any(|c| name == *c || name.starts_with(&format!("{c}_"))) {
                    current = Some(String::new());
                }
            }
            continue;
        }
        if let Some(body) = current.as_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    out.extend(current);
    out
}

fn run_help(program: &Path, args: &[&str]) -> Option<String> {
    let a: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let o = run_process(program, &a, Duration::from_secs(25), 2 * 1024 * 1024, None, "inspect").ok()?;
    let text = crate::tools::strip_ansi(&format!("{}\n{}", String::from_utf8_lossy(&o.stdout), o.stderr));
    (text.trim().len() > 40 && !text.contains("Traceback (most recent call last)")).then_some(text)
}

/// Run the program's help (`--help`, then `-h`, then `help`) and the help of
/// each sub-command it lists, read its README from the downloaded source,
/// then inspect them all, and read output fields from its source code.
pub fn inspect_program(program: &Path, binary: &str, src: Option<&Path>) -> (Profile, String) {
    let mut help = [vec!["--help"], vec!["-h"], vec!["help"]].iter().find_map(|a| run_help(program, a)).unwrap_or_default();
    for (cmd, _) in listed_commands(&help).into_iter().take(30) {
        if let Some(h) = run_help(program, &[cmd.as_str(), "--help"]) {
            help.push_str("\n\n");
            help.push_str(&h);
        }
    }
    let readme = src
        .and_then(|s| ["README.md", "README.rst", "README.txt", "README", "readme.md"].iter().map(|f| s.join(f)).find(|p| p.is_file()))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|t| crate::util::shorten(&t, 200_000))
        .unwrap_or_default();
    let mut profile = inspect_text(binary, &help, &readme);
    // The tool's code: its downloaded source, or its package in its own environment.
    let mut dirs: Vec<PathBuf> = src.map(|s| vec![s.to_path_buf()]).unwrap_or_default();
    if let Some(venv) = program.canonicalize().ok().and_then(|p| p.parent().and_then(|b| b.parent()).map(Path::to_path_buf)) {
        // lib/python3.12/site-packages, on Windows Lib/site-packages.
        let lib = venv.join("lib");
        for lib in std::fs::read_dir(&lib).into_iter().flatten().flatten().map(|py| py.path()).chain([lib]) {
            let pkg = lib.join("site-packages").join(binary.replace('-', "_"));
            if pkg.is_dir() && dirs.iter().all(|d| !pkg.starts_with(d)) {
                dirs.push(pkg);
            }
        }
    }
    let commands: Vec<String> = profile.kinds.iter().filter_map(|(_, a)| a.first().filter(|x| !x.starts_with('-') && !x.contains('{')).cloned()).collect();
    profile.fields = output_fields(&dirs, &commands);
    (profile, help)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_to_types() {
        assert_eq!(kind_from_word("YOUR_USERNAME"), Some(EntityKind::Username));
        assert_eq!(kind_from_word("\"YOUR_EMAIL\""), Some(EntityKind::Email));
        assert_eq!(kind_from_word("phone"), Some(EntityKind::PhoneNumber));
        assert_eq!(kind_from_word("--domain"), Some(EntityKind::Domain));
        assert_eq!(kind_from_word("emails"), Some(EntityKind::Email));
        assert_eq!(kind_from_word("addresses"), None);
        assert_eq!(kind_from_word("scan"), None);
        assert_eq!(kind_from_phrase("ip address"), Some(EntityKind::IpAddress));
        assert_eq!(kind_from_phrase("E-mail address"), Some(EntityKind::Email));
        assert_eq!(kind_from_phrase("Person's name"), Some(EntityKind::Person));
        assert_eq!(kind_from_phrase("Network subnet (CIDR)"), Some(EntityKind::Network));
        assert_eq!(kind_from_phrase("Domain/sub-domain name"), Some(EntityKind::Domain));
        assert_eq!(kind_from_phrase("ASN"), None);
    }

    #[test]
    fn sub_commands_from_usage_lines() {
        // The way the Consensus tool lists its commands at the end of a run.
        let help = r#"Usage: consensus [OPTIONS] COMMAND [ARGS]...
  Reverse lookup platform for emails, usernames and phone numbers.
Options:
  --no-color   Plain output
  --help       Show this message and exit.
 Username       consensus user "YOUR_USERNAME"
 Email          consensus email "YOUR_EMAIL"
 Phone          consensus phone "+COUNTRY_CODE_NUMBER"
 Website  https://osint.ngo/
"#;
        let p = inspect_text("consensus", help, "");
        let kinds: Vec<EntityKind> = p.kinds.iter().map(|k| k.0).collect();
        assert!(kinds.contains(&EntityKind::Username) && kinds.contains(&EntityKind::Email) && kinds.contains(&EntityKind::PhoneNumber), "{p:?}");
        assert!(!kinds.contains(&EntityKind::Domain));
        let email = p.kinds.iter().find(|k| k.0 == EntityKind::Email).unwrap();
        assert_eq!(email.1, vec!["email", "{input}"]);
        assert_eq!(p.plain_flags, vec!["--no-color"]);
        assert_eq!(p.ignore, vec!["https://osint.ngo/"]);
        assert_eq!(p.key, None);
    }

    #[test]
    fn options_and_positional_values() {
        let help = "usage: finder [-h] [-e EMAIL] [-u USERNAME] [--json]\n  -e EMAIL, --email EMAIL   email to search\n  -u USERNAME, --username USERNAME  username";
        let p = inspect_text("finder", help, "");
        assert_eq!(p.kinds.iter().find(|k| k.0 == EntityKind::Email).unwrap().1, vec!["--email", "{input}"]);
        assert_eq!(p.kinds.iter().find(|k| k.0 == EntityKind::Username).unwrap().1, vec!["--username", "{input}"]);
        let p = inspect_text("lookup", "usage: lookup <domain>\n", "");
        assert_eq!(p.kinds, vec![(EntityKind::Domain, vec!["{input}".into()])]);
        // A README example counts too.
        let p = inspect_text("tool", "", "Run it:\n\n    $ tool --phone \"+447700900123\"\n");
        assert_eq!(p.kinds.first().map(|k| k.0), Some(EntityKind::PhoneNumber));
        // Nothing to go on: no types, so the analyst chooses.
        assert!(inspect_text("x", "does things", "").kinds.is_empty());
    }

    /// The Shodan command line: a "Commands:" list, then each command's own
    /// help (as `inspect_program` gathers it).
    const SHODAN: &str = "Usage: shodan [OPTIONS] COMMAND [ARGS]...\n\nOptions:\n  -h, --help  Show this message and exit.\n\nCommands:\n  alert       Manage the network alerts for your account\n  domain      View all available information for a domain\n  honeyscore  Check whether the IP is a honeypot or not.\n  host        View all available information for an IP address\n  init        Initialize the Shodan command-line\n  org         Manage your organization's access to Shodan\n  search      Search the Shodan database\n\n\nUsage: shodan domain [OPTIONS] <domain>\n\n  View all available information for a domain\n\n\nUsage: shodan honeyscore [OPTIONS] <ip address>\n\n\nUsage: shodan host [OPTIONS] <ip address>\n\n  View all available information for an IP address\n\nOptions:\n  --format [pretty|tsv]  The output format.\n  --history              Show the complete history of the host.\n  -O, --filename TEXT    Save the host information in the given file.\n\n\nUsage: shodan init [OPTIONS] KEY\n\n  Initialize the Shodan command-line\n\n\nUsage: shodan org [OPTIONS] COMMAND [ARGS]...\n\n\nUsage: shodan search [OPTIONS] <search query>\n\nOptions:\n  --color / --no-color\n  --fields TEXT  List of properties to show.\n";

    #[test]
    fn shodan_takes_ip_addresses_and_domains_and_a_key() {
        let p = inspect_text("shodan", SHODAN, "Grab your API key from https://account.shodan.io\n");
        let ip = p.kinds.iter().find(|k| k.0 == EntityKind::IpAddress).expect("IP addresses");
        assert_eq!(ip.1, vec!["host", "{input}"], "host shows everything; honeyscore only one check");
        assert_eq!(p.kinds.iter().find(|k| k.0 == EntityKind::Domain).unwrap().1, vec!["domain", "{input}"]);
        assert!(!p.kinds.iter().any(|k| k.0 == EntityKind::Organisation), "org manages an account, it does not take one");
        assert!(p.plain_flags.is_empty(), "only search takes --no-color, not host or domain");
        let key = p.key.expect("needs a key");
        assert_eq!(key.setup_args, vec!["init", "{key}"]);
        assert_eq!(key.url, "https://account.shodan.io");
        assert_eq!(key.label, "Shodan API key");
    }

    #[test]
    fn target_lists_and_generic_options() {
        // SpiderFoot: one option takes any target, and the README lists the types.
        let help = "usage: sf.py [-h] [-l IP:port] [-s TARGET] [-o {tab,csv,json}]\n  -l IP:port            IP and port to listen on.\n  -s TARGET             Target for the scan.\n";
        let readme = "You can target the following entities in a SpiderFoot scan:\n\n - IP address\n - Domain/sub-domain name\n - Network subnet (CIDR)\n - ASN\n - E-mail address\n - Phone number\n - Username\n - Person's name\n - Bitcoin address\n \nSpiderFoot's modules...";
        let p = inspect_text("sf.py", help, readme);
        let kinds: Vec<EntityKind> = p.kinds.iter().map(|k| k.0).collect();
        for k in [EntityKind::IpAddress, EntityKind::Domain, EntityKind::Network, EntityKind::Email, EntityKind::PhoneNumber, EntityKind::Username, EntityKind::Person, EntityKind::BitcoinAddress] {
            assert!(kinds.contains(&k), "{k:?} in {kinds:?}");
        }
        assert!(p.kinds.iter().all(|k| k.1 == vec!["-s", "{input}"]), "every type through -s, never the listen option: {:?}", p.kinds);
        // A key in an environment variable.
        let p = inspect_text("vt", "usage: vt <hash>\nSet VT_API_KEY to your key.", "");
        assert_eq!(p.key.unwrap().env.as_deref(), Some("VT_API_KEY"));
        let p = inspect_text("x", "usage: x [--api-key KEY] <domain>\n  --api-key KEY  your key", "");
        assert_eq!(p.key.unwrap().args, vec!["--api-key", "{key}"]);
    }

    #[test]
    fn output_fields_from_the_commands_source() {
        let d = tempfile::tempdir().unwrap();
        let cli = d.path().join("cli");
        std::fs::create_dir_all(&cli).unwrap();
        std::fs::write(
            cli.join("host.py"),
            "def host_print_pretty(host):\n    click.echo(u'{:25s}{}'.format('Hostnames:', ';'.join(host['hostnames'])))\n    click.echo(u'{:25s}{}'.format('City:', host['city']))\n    click.echo(u'{:25s}{}'.format('Organization:', host['org']))\n    click.echo('Ports:')\n    click.echo('Saving results to file: {}'.format(x))\n",
        )
        .unwrap();
        std::fs::write(d.path().join("main.py"), "def alert_info():\n    click.echo('{:20s}{}'.format('Alert ID:', 1))\n\ndef domain_info(d):\n    click.secho(u' Ports: {}'.format(1))\n").unwrap();
        let f = output_fields(&[d.path().to_path_buf()], &["host".into(), "domain".into()]);
        let get = |l: &str| f.iter().find(|x| x.0 == l).map(|x| x.1.as_str());
        assert_eq!(get("hostnames"), Some("domain"));
        assert_eq!(get("organization"), Some("organisation"));
        assert_eq!(get("city"), Some("property"));
        assert_eq!(get("ports"), Some("service"));
        assert_eq!(get("alert id"), None, "another command's output");
        assert_eq!(get("saving results to file"), None);
    }
}
