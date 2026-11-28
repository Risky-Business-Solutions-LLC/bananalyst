//! Public profile and email identity zero-key passive lookups:
//!
//! * **Public profiles (GitHub & Bluesky)** (`public-profiles`): Checks public
//!   JSON profile APIs on GitHub (`api.github.com/users/<handle>`) and Bluesky
//!   (`public.api.bsky.app/xrpc/app.bsky.actor.getProfile`) for a `username`
//!   or `online_account`.
//! * **Email profiles (Gravatar & PGP)** (`email-profiles`): Checks Gravatar
//!   v3 using ONLY a local SHA-256 hash of the email (plaintext email is never
//!   sent to Gravatar) and queries the Ubuntu HKP PGP keyserver for published
//!   PGP fingerprints, creation dates and linked alias UIDs.

use std::time::Duration;

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::chain::rfc3339_from_unix;
use super::{input_ref, parse_json, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::model::*;
use crate::net::{encode_component, Net};

#[allow(clippy::too_many_arguments)]
fn spec(id: &str, name: &str, desc: &str, accepts: Vec<EntityKind>, note: &str, source: &str, ms: u64, docs: &str, grade: Option<Grading>) -> LookupSpec {
    LookupSpec {
        id: id.into(),
        name: name.into(),
        version: "1".into(),
        description: desc.into(),
        accepts,
        contacts_target: false,
        contact_note: note.into(),
        source: source.into(),
        min_interval: Duration::from_millis(ms),
        docs: docs.into(),
        suggested_grade: grade,
    }
}

fn non_empty_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    let s = v[key].as_str()?.trim();
    (!s.is_empty()).then_some(s)
}

/// Validate that a profile link is a clean `http://` or `https://` URL with a
/// real domain host (rejecting `javascript:`, `file:`, `data:`, control chars,
/// and bare single-word hosts). When `allow_bare_host` is true (e.g. GitHub
/// `blog`), a scheme-less domain such as `example.org/blog` gets `https://`.
pub fn clean_http_url(raw: &str, allow_bare_host: bool) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let candidate = if s.len() >= 7 && s[..7].eq_ignore_ascii_case("http://") {
        format!("http://{}", &s[7..])
    } else if s.len() >= 8 && s[..8].eq_ignore_ascii_case("https://") {
        format!("https://{}", &s[8..])
    } else if allow_bare_host && !s.contains(':') {
        format!("https://{s}")
    } else {
        return None;
    };
    let uri: ureq::http::Uri = candidate.parse().ok()?;
    let host = uri.host()?.trim_matches(['[', ']']);
    if host.is_empty() || (!host.contains('.') && host.parse::<std::net::IpAddr>().is_err()) {
        return None;
    }
    Some(candidate)
}

pub const EMAIL_COMBINED_ID: &str = "email-profiles";
pub const GRAVATAR_ID: &str = "gravatar";
pub const PGP_ID: &str = "pgp-keyserver";

// ---------------------------------------------------------------------------
// 1. Public Profiles (GitHub & Bluesky)
// ---------------------------------------------------------------------------

pub struct PublicProfiles {
    spec: LookupSpec,
}

impl PublicProfiles {
    pub fn new() -> PublicProfiles {
        PublicProfiles {
            spec: spec(
                "public-profiles",
                "Public profiles (GitHub & Bluesky)",
                "Checks public JSON profile APIs on GitHub and Bluesky for a username or handle (display name, bio, company, location, website, linked X account, custom domain and creation date).",
                vec![EntityKind::Username, EntityKind::OnlineAccount],
                "Contacts the public GitHub and Bluesky APIs, not the target.",
                "public-profiles",
                1500,
                "https://docs.github.com/en/rest/users, https://docs.bsky.app/docs/api/app-bsky-actor-get-profile",
                Some(Grading::new(Reliability::C, Credibility::PossiblyTrue)),
            ),
        }
    }
}

impl Default for PublicProfiles {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract a clean handle from a username or a GitHub/Bluesky profile URL.
pub fn extract_handle(raw: &str) -> (Option<String>, Option<String>) {
    let v = raw.trim().trim_start_matches('@');
    if let Some(rest) = v.strip_prefix("https://").or_else(|| v.strip_prefix("http://")) {
        let lower = rest.to_ascii_lowercase();
        let parts: Vec<&str> = rest.split(['?', '#']).next().unwrap_or("").split('/').filter(|s| !s.is_empty()).collect();
        if lower.starts_with("github.com/") && parts.len() >= 2 {
            return (Some(parts[1].to_string()), None);
        }
        if (lower.starts_with("bsky.app/profile/") || lower.starts_with("www.bsky.app/profile/")) && parts.len() >= 3 {
            return (None, Some(parts[2].to_string()));
        }
        return (None, None);
    }
    if v.starts_with("did:") {
        return (None, Some(v.to_string()));
    }
    if v.contains('.') {
        // Looks like a Bluesky handle (e.g. alice.bsky.social or custom domain).
        let gh_part = v.split('.').next().filter(|s| is_valid_github_user(s)).map(str::to_string);
        return (gh_part, Some(v.to_string()));
    }
    let gh = is_valid_github_user(v).then(|| v.to_string());
    let bsky = is_valid_github_user(v).then(|| format!("{v}.bsky.social"));
    (gh, bsky)
}

fn is_valid_github_user(s: &str) -> bool {
    !s.is_empty() && s.len() <= 39 && !s.starts_with('-') && !s.ends_with('-') && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

pub fn github_user_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let Some(login) = non_empty_str(v, "login").filter(|l| is_valid_github_user(l)) else { return Vec::new() };
    let me = input_ref(input);
    let mut out = Vec::new();
    let html_url = non_empty_str(v, "html_url")
        .and_then(|u| clean_http_url(u, false))
        .unwrap_or_else(|| format!("https://github.com/{login}"));
    let acct_ref = EntityRef::Key { kind: EntityKind::OnlineAccount, value: html_url.clone() };

    let mut acct = Draft::entity(EntityKind::OnlineAccount, &html_url)
        .label(&format!("GitHub: {login}"))
        .link("possible_account", Direction::Incoming, me)
        .prop("platform", "GitHub")
        .prop("github.login", login)
        .prop("source", "GitHub API")
        .quote(&format!("GitHub user {login} ({html_url})"));
    if let Some(id) = v["id"].as_u64() {
        acct = acct.prop("github.id", &id.to_string());
    }
    for (k, pk) in [
        ("name", "profile.name"),
        ("bio", "profile.bio"),
        ("company", "profile.company"),
        ("location", "profile.location"),
        ("blog", "profile.website"),
        ("created_at", "profile.created_at"),
    ] {
        if let Some(s) = non_empty_str(v, k) {
            acct = acct.prop(pk, s);
        }
    }
    for (k, pk) in [("public_repos", "github.public_repos"), ("followers", "github.followers"), ("following", "github.following")] {
        if let Some(n) = v[k].as_u64() {
            acct = acct.prop(pk, &n.to_string());
        }
    }
    if let Some(created) = non_empty_str(v, "created_at") {
        if let ProposedItem::Entity { links, .. } = &mut acct.item {
            if let Some(l) = links.last_mut() {
                l.properties.push(("occurred_at".into(), created.to_string()));
            }
        }
    }
    out.push(acct);

    if let Some(name) = non_empty_str(v, "name") {
        out.push(Draft::entity(EntityKind::Person, name).link("account_of", Direction::Incoming, acct_ref.clone()).prop("source", "GitHub API").quote(&format!("GitHub display name: {name}")));
    }
    if let Some(comp) = non_empty_str(v, "company") {
        let clean = comp.trim_start_matches('@').trim();
        if !clean.is_empty() {
            out.push(Draft::entity(EntityKind::Organisation, clean).link("affiliated_with", Direction::Incoming, acct_ref.clone()).prop("source", "GitHub API"));
        }
    }
    if let Some(loc) = non_empty_str(v, "location") {
        out.push(Draft::entity(EntityKind::Location, loc).link("located_in", Direction::Incoming, acct_ref.clone()).prop("source", "GitHub API"));
    }
    if let Some(email) = non_empty_str(v, "email").filter(|e| e.contains('@')) {
        out.push(Draft::entity(EntityKind::Email, email).link(rel::CONTACT_EMAIL, Direction::Incoming, acct_ref.clone()).prop("source", "GitHub API"));
    }
    if let Some(tw) = non_empty_str(v, "twitter_username") {
        let tw_clean = tw.trim_start_matches('@');
        if !tw_clean.is_empty() && tw_clean.len() <= 15 && tw_clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            let x_url = format!("https://x.com/{tw_clean}");
            out.push(Draft::entity(EntityKind::XAccount, &x_url).link("linked_account", Direction::Incoming, acct_ref.clone()).prop("source", "GitHub API"));
        }
    }
    if let Some(blog) = non_empty_str(v, "blog") {
        if let Some(url) = clean_http_url(blog, true) {
            out.push(Draft::entity(EntityKind::Url, &url).link("website_of", Direction::Incoming, acct_ref).prop("source", "GitHub API"));
        }
    }
    out
}

pub fn bluesky_profile_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let (Some(did), Some(handle)) = (non_empty_str(v, "did"), non_empty_str(v, "handle")) else { return Vec::new() };
    let me = input_ref(input);
    let mut out = Vec::new();
    let profile_url = format!("https://bsky.app/profile/{handle}");
    let acct_ref = EntityRef::Key { kind: EntityKind::OnlineAccount, value: profile_url.clone() };

    let mut acct = Draft::entity(EntityKind::OnlineAccount, &profile_url)
        .label(&format!("Bluesky: @{handle}"))
        .link("possible_account", Direction::Incoming, me)
        .prop("platform", "Bluesky")
        .prop("bluesky.did", did)
        .prop("bluesky.handle", handle)
        .prop("source", "Bluesky Public API")
        .quote(&format!("Bluesky @{handle} ({did})"));
    for (k, pk) in [("displayName", "profile.name"), ("description", "profile.bio"), ("createdAt", "profile.created_at")] {
        if let Some(s) = non_empty_str(v, k) {
            acct = acct.prop(pk, &crate::util::shorten(s, 300));
        }
    }
    for (k, pk) in [("followersCount", "bluesky.followers"), ("followsCount", "bluesky.follows"), ("postsCount", "bluesky.posts")] {
        if let Some(n) = v[k].as_u64() {
            acct = acct.prop(pk, &n.to_string());
        }
    }
    if let Some(created) = non_empty_str(v, "createdAt") {
        if let ProposedItem::Entity { links, .. } = &mut acct.item {
            if let Some(l) = links.last_mut() {
                l.properties.push(("occurred_at".into(), created.to_string()));
            }
        }
    }
    out.push(acct);

    // Custom-domain Bluesky handles verify DNS/HTTPS ownership of that domain!
    if handle.contains('.') && !handle.ends_with(".bsky.social") {
        out.push(
            Draft::entity(EntityKind::Domain, handle)
                .link("verified_handle_domain", Direction::Incoming, acct_ref.clone())
                .prop("source", "Bluesky Public API")
                .quote(&format!("Bluesky custom domain handle: {handle}")),
        );
    }
    if let Some(name) = non_empty_str(v, "displayName") {
        if !name.eq_ignore_ascii_case(handle) {
            out.push(Draft::entity(EntityKind::Person, name).link("account_of", Direction::Incoming, acct_ref).prop("source", "Bluesky Public API"));
        }
    }
    out
}

impl Lookup for PublicProfiles {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let (gh_user, bsky_actor) = extract_handle(&input.value);
        if gh_user.is_none() && bsky_actor.is_none() {
            return Err("enter a username, Bluesky handle/DID, or GitHub/Bluesky profile URL".into());
        }
        let mut out = LookupOutput::default();
        let mut checked_any = false;

        if let Some(user) = gh_user {
            let url = format!("https://api.github.com/users/{}", encode_component(&user));
            match net.get("public-profiles:github", &url, "application/vnd.github+json", Duration::from_millis(1500)) {
                Ok(r) if r.status == 200 => {
                    if let Ok(v) = parse_json(&r, "GitHub") {
                        let ev = out.add_evidence(RawEvidence::from_http(&format!("GitHub profile for {user}"), &r));
                        for d in github_user_parse(&v, input) {
                            out.results.push(d.evidence(ev));
                        }
                    }
                    checked_any = true;
                }
                Ok(r) if r.status == 404 => {
                    out.add_evidence(RawEvidence::from_http(&format!("GitHub lookup for {user} (not found)"), &r));
                    out.notes.push(format!("GitHub: no user '{user}'."));
                    checked_any = true;
                }
                Ok(r) => out.notes.push(format!("GitHub returned HTTP {} (anonymous limit is 60 req/hr).", r.status)),
                Err(e) => out.notes.push(format!("GitHub unavailable: {e}")),
            }
        }

        if let Some(actor) = bsky_actor {
            let url = format!("https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={}", encode_component(&actor));
            match net.get("public-profiles:bluesky", &url, "application/json", Duration::from_millis(500)) {
                Ok(r) if r.status == 200 => {
                    if let Ok(v) = parse_json(&r, "Bluesky") {
                        let ev = out.add_evidence(RawEvidence::from_http(&format!("Bluesky profile for {actor}"), &r));
                        for d in bluesky_profile_parse(&v, input) {
                            out.results.push(d.evidence(ev));
                        }
                    }
                    checked_any = true;
                }
                Ok(r) if r.status == 400 || r.status == 404 => {
                    out.add_evidence(RawEvidence::from_http(&format!("Bluesky lookup for {actor} (not found)"), &r));
                    out.notes.push(format!("Bluesky: no profile '{actor}'."));
                    checked_any = true;
                }
                Ok(r) => out.notes.push(format!("Bluesky returned HTTP {}.", r.status)),
                Err(e) => out.notes.push(format!("Bluesky unavailable: {e}")),
            }
        }

        if !checked_any {
            return Err("neither GitHub nor Bluesky could be reached".into());
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 2. Email Profiles (Gravatar v3 hashed SHA-256 + Ubuntu HKP PGP Keyserver)
// ---------------------------------------------------------------------------

pub struct EmailProfiles {
    spec: LookupSpec,
}

impl EmailProfiles {
    pub fn new() -> EmailProfiles {
        EmailProfiles {
            spec: spec(
                "email-profiles",
                "Email profiles (Gravatar & PGP)",
                "Checks Gravatar public profiles (sending only a local SHA-256 hash of the email) and the Ubuntu HKP PGP keyserver for published keys, creation dates and linked alias UIDs.",
                vec![EntityKind::Email],
                "Sends only the local SHA-256 hash to Gravatar (api.gravatar.com), and queries the public Ubuntu HKP keyserver (keyserver.ubuntu.com) with the email address. Never contacts the email server.",
                "email-profiles",
                1000,
                "https://docs.gravatar.com/api/profiles/json/, https://datatracker.ietf.org/doc/html/draft-shaw-openpgp-hkp-00",
                Some(Grading::new(Reliability::C, Credibility::PossiblyTrue)),
            ),
        }
    }
}

impl Default for EmailProfiles {
    fn default() -> Self {
        Self::new()
    }
}

/// Canonical Gravatar v3 SHA-256 hash of a trimmed, lower-cased email.
pub fn gravatar_sha256(email: &str) -> String {
    let norm = email.trim().to_ascii_lowercase();
    hex::encode(Sha256::digest(norm.as_bytes()))
}

pub fn gravatar_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    if !v.is_object() || non_empty_str(v, "hash").is_none() {
        return Vec::new();
    }
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = vec![("gravatar.found".into(), "yes".into())];
    for (k, pk) in [
        ("display_name", "gravatar.display_name"),
        ("profile_url", "gravatar.profile_url"),
        ("location", "gravatar.location"),
        ("job_title", "gravatar.job_title"),
        ("company", "gravatar.company"),
        ("description", "gravatar.bio"),
    ] {
        if let Some(s) = non_empty_str(v, k) {
            props.push((pk.to_string(), crate::util::shorten(s, 300)));
        }
    }
    let disp = non_empty_str(v, "display_name").unwrap_or("Gravatar profile");
    out.push(Draft::properties(me.clone(), props).quote(&format!("Gravatar profile: {disp}")));

    if let Some(name) = non_empty_str(v, "display_name") {
        out.push(Draft::entity(EntityKind::Person, name).link("email_of", Direction::Outgoing, me.clone()).prop("source", "Gravatar").quote(&format!("Gravatar display name: {name}")));
    }
    if let Some(comp) = non_empty_str(v, "company") {
        out.push(Draft::entity(EntityKind::Organisation, comp).link("affiliated_with", Direction::Incoming, me.clone()).prop("source", "Gravatar"));
    }
    if let Some(loc) = non_empty_str(v, "location") {
        out.push(Draft::entity(EntityKind::Location, loc).link("located_in", Direction::Incoming, me.clone()).prop("source", "Gravatar"));
    }
    if let Some(purl) = non_empty_str(v, "profile_url").and_then(|u| clean_http_url(u, false)) {
        out.push(Draft::entity(EntityKind::OnlineAccount, &purl).label(&format!("Gravatar: {disp}")).link("has_account", Direction::Incoming, me.clone()).prop("platform", "Gravatar").prop("source", "Gravatar"));
    }
    for acc in v["verified_accounts"].as_array().into_iter().flatten() {
        if acc["is_hidden"].as_bool() == Some(true) {
            continue;
        }
        let Some(url) = non_empty_str(acc, "url").and_then(|u| clean_http_url(u, false)) else { continue };
        let label = non_empty_str(acc, "service_label").unwrap_or("Account");
        let kind = EntityKind::OnlineAccount.refined(&url);
        out.push(
            Draft::entity(kind, &url)
                .link("verified_account", Direction::Incoming, me.clone())
                .prop("platform", label)
                .prop("source", "Gravatar (verified account)")
                .quote(&format!("Gravatar verified {label}: {url}")),
        );
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(val) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(val);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse machine-readable HKP (`op=index&options=mr`) output from an OpenPGP
/// keyserver (`pub:<fp>:<algo>:<bits>:<created>:<expires>:<flags>` and
/// `uid:<uid>:<created>:<expires>:<flags>`).
pub fn hkp_parse(text: &str, input: &RunInput) -> Vec<Draft> {
    let me = input_ref(input);
    let input_email = input.value.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    let mut fingerprints = Vec::new();
    let mut seen_emails = Vec::new();
    let mut seen_names = Vec::new();

    for line in text.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        match parts.first().copied() {
            Some("pub") if parts.len() >= 5 => {
                let fp = parts[1].trim();
                if fp.is_empty() || !fp.chars().all(|c| c.is_ascii_hexdigit()) {
                    continue;
                }
                let fp_short: String = fp.chars().take(16).collect();
                let bits = parts.get(3).copied().unwrap_or("");
                let created = parts.get(4).and_then(|s| s.parse::<i64>().ok()).and_then(rfc3339_from_unix);
                let expires = parts.get(5).and_then(|s| s.parse::<i64>().ok()).and_then(rfc3339_from_unix);
                let flags = parts.get(6).copied().unwrap_or("");
                fingerprints.push(fp.to_string());
                let mut d = Draft::entity(EntityKind::Certificate, fp)
                    .label(&format!("PGP key {fp_short}..."))
                    .link("pgp_key_of", Direction::Outgoing, me.clone())
                    .prop("pgp.fingerprint", fp)
                    .prop("pgp.key_bits", bits)
                    .prop("source", "Ubuntu HKP keyserver")
                    .quote(&format!("PGP key {fp} ({bits}-bit)"));
                if let Some(c) = &created {
                    d = d.prop("pgp.created", c);
                    if let ProposedItem::Entity { links, .. } = &mut d.item {
                        if let Some(l) = links.last_mut() {
                            l.properties.push(("occurred_at".into(), c.clone()));
                        }
                    }
                }
                if let Some(e) = &expires {
                    d = d.prop("pgp.expires", e);
                }
                if flags.contains('r') {
                    d = d.prop("pgp.revoked", "true");
                }
                out.push(d);
            }
            Some("uid") if parts.len() >= 2 => {
                let uid = percent_decode(parts[1].trim());
                if let (Some(lt), Some(gt)) = (uid.rfind('<'), uid.rfind('>')) {
                    if gt > lt + 1 {
                        let email = uid[lt + 1..gt].trim().to_ascii_lowercase();
                        let name = uid[..lt].trim().trim_end_matches(['(', ' ']).trim();
                        if email.contains('@') && email != input_email && !seen_emails.contains(&email) {
                            seen_emails.push(email.clone());
                            out.push(
                                Draft::entity(EntityKind::Email, &email)
                                    .link("shared_pgp_key", Direction::Incoming, me.clone())
                                    .prop("source", "Ubuntu HKP keyserver")
                                    .quote(&format!("Co-listed PGP UID: {uid}")),
                            );
                        }
                        if !name.is_empty() && !name.contains('@') && !seen_names.iter().any(|n: &String| n.eq_ignore_ascii_case(name)) {
                            seen_names.push(name.to_string());
                            out.push(
                                Draft::entity(EntityKind::Person, name)
                                    .link("pgp_uid_name", Direction::Outgoing, me.clone())
                                    .prop("source", "Ubuntu HKP keyserver")
                                    .quote(&format!("PGP UID: {uid}")),
                            );
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if !fingerprints.is_empty() {
        out.insert(
            0,
            Draft::properties(me, vec![("pgp.keys_found".into(), fingerprints.len().to_string()), ("pgp.fingerprints".into(), fingerprints.join(", "))])
                .quote(&format!("{} PGP key(s) published on Ubuntu HKP", fingerprints.len())),
        );
    }
    out
}

fn validate_email_input(raw: &str) -> Result<String, String> {
    let email = raw.trim().to_ascii_lowercase();
    if !email.contains('@') || email.contains(char::is_whitespace) {
        return Err("not a valid email address".into());
    }
    Ok(email)
}

fn query_gravatar(source_key: &str, email: &str, input: &RunInput, net: &Net, out: &mut LookupOutput) -> bool {
    let sha = gravatar_sha256(email);
    let grav_url = format!("https://api.gravatar.com/v3/profiles/{sha}");
    match net.get(source_key, &grav_url, "application/json", Duration::from_millis(500)) {
        Ok(r) if r.status == 200 => {
            if let Ok(v) = parse_json(&r, "Gravatar") {
                let ev = out.add_evidence(RawEvidence::from_http(&format!("Gravatar profile for SHA-256 {}", &sha[..12]), &r));
                for d in gravatar_parse(&v, input) {
                    out.results.push(d.evidence(ev));
                }
            }
            true
        }
        Ok(r) if r.status == 404 => {
            out.add_evidence(RawEvidence::from_http(&format!("Gravatar lookup for SHA-256 {} (not found)", &sha[..12]), &r));
            out.notes.push("Gravatar: no public profile for this email hash.".into());
            true
        }
        Ok(r) => {
            out.notes.push(format!("Gravatar returned HTTP {}.", r.status));
            false
        }
        Err(e) => {
            out.notes.push(format!("Gravatar unavailable: {e}"));
            false
        }
    }
}

fn query_ubuntu_hkp(source_key: &str, email: &str, input: &RunInput, net: &Net, out: &mut LookupOutput) -> bool {
    let hkp_url = format!("https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search={}", encode_component(email));
    match net.get(source_key, &hkp_url, "text/plain", Duration::from_millis(1000)) {
        Ok(r) if r.status == 200 => {
            let text = String::from_utf8_lossy(&r.body).into_owned();
            let ev = out.add_evidence(RawEvidence::from_http(&format!("Ubuntu HKP PGP lookup for {email}"), &r));
            for d in hkp_parse(&text, input) {
                out.results.push(d.evidence(ev));
            }
            true
        }
        Ok(r) if r.status == 404 => {
            out.add_evidence(RawEvidence::from_http(&format!("Ubuntu HKP PGP lookup for {email} (not found)"), &r));
            out.notes.push("Ubuntu HKP keyserver: no published PGP keys for this email.".into());
            true
        }
        Ok(r) => {
            out.notes.push(format!("Ubuntu HKP returned HTTP {}.", r.status));
            false
        }
        Err(e) => {
            out.notes.push(format!("Ubuntu HKP unavailable: {e}"));
            false
        }
    }
}

impl Lookup for EmailProfiles {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let email = validate_email_input(&input.value)?;
        let mut out = LookupOutput::default();
        let ok_grav = query_gravatar("email-profiles:gravatar", &email, input, net, &mut out);
        let ok_hkp = query_ubuntu_hkp("email-profiles:ubuntu-hkp", &email, input, net, &mut out);
        if !ok_grav && !ok_hkp {
            return Err("neither Gravatar nor Ubuntu HKP could be reached".into());
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 3. Optional Split Email Lookups (Gravatar hash-only vs. PGP keyserver)
// ---------------------------------------------------------------------------

pub struct GravatarProfile {
    spec: LookupSpec,
}

impl GravatarProfile {
    pub fn new() -> GravatarProfile {
        GravatarProfile {
            spec: spec(
                GRAVATAR_ID,
                "Email profile (Gravatar, hash only)",
                "Checks Gravatar public profiles by sending ONLY a local SHA-256 hash of the email address (the plaintext email never leaves this computer).",
                vec![EntityKind::Email],
                "Sends only the local SHA-256 hash of the email to Gravatar (api.gravatar.com). Never sends the plaintext email or contacts the email server.",
                "gravatar",
                500,
                "https://docs.gravatar.com/api/profiles/json/",
                Some(Grading::new(Reliability::C, Credibility::PossiblyTrue)),
            ),
        }
    }
}

impl Default for GravatarProfile {
    fn default() -> Self {
        Self::new()
    }
}

impl Lookup for GravatarProfile {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let email = validate_email_input(&input.value)?;
        let mut out = LookupOutput::default();
        if !query_gravatar(&self.spec.source, &email, input, net, &mut out) {
            return Err("Gravatar could not be reached".into());
        }
        Ok(out)
    }
}

pub struct PgpKeyserver {
    spec: LookupSpec,
}

impl PgpKeyserver {
    pub fn new() -> PgpKeyserver {
        PgpKeyserver {
            spec: spec(
                PGP_ID,
                "PGP keyserver (Ubuntu HKP)",
                "Queries the public Ubuntu HKP OpenPGP keyserver for published PGP fingerprints, creation dates and linked alias UIDs.",
                vec![EntityKind::Email],
                "Queries the public Ubuntu HKP keyserver (keyserver.ubuntu.com) with the email address. Never contacts the email server.",
                "pgp-keyserver",
                1000,
                "https://datatracker.ietf.org/doc/html/draft-shaw-openpgp-hkp-00",
                Some(Grading::new(Reliability::C, Credibility::PossiblyTrue)),
            ),
        }
    }
}

impl Default for PgpKeyserver {
    fn default() -> Self {
        Self::new()
    }
}

impl Lookup for PgpKeyserver {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let email = validate_email_input(&input.value)?;
        let mut out = LookupOutput::default();
        if !query_ubuntu_hkp(&self.spec.source, &email, input, net, &mut out) {
            return Err("Ubuntu HKP keyserver could not be reached".into());
        }
        Ok(out)
    }
}
