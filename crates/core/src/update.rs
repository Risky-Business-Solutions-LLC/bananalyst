//! Privacy-respecting update checker against GitHub Releases.
//!
//! Bananalyst never contacts the network automatically unless the analyst
//! explicitly clicks "Check for Updates..." or opts into startup checks in
//! Settings (off by default, and always skipped when Quiet mode is active).

use std::time::Duration;

use crate::net::Net;
use crate::util::sanitize_display;

pub const GITHUB_REPO: &str = "Risky-Business-Solutions-LLC/bananalyst";
pub const REPO_URL: &str = "https://github.com/Risky-Business-Solutions-LLC/bananalyst";
pub const RELEASES_URL: &str = "https://github.com/Risky-Business-Solutions-LLC/bananalyst/releases";
pub const ISSUES_URL: &str = "https://github.com/Risky-Business-Solutions-LLC/bananalyst/issues";
pub const DOCS_URL: &str = "https://github.com/Risky-Business-Solutions-LLC/bananalyst#readme";
pub const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/Risky-Business-Solutions-LLC/bananalyst/releases/latest";

const MAX_RELEASE_BYTES: u64 = 512 * 1024;
const MAX_NOTES_CHARS: usize = 2_400;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    pub release_url: String,
    pub release_notes: String,
    pub published_at: Option<String>,
    pub is_newer: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Option<String>,
}

fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let without_build = trimmed.split('+').next()?;
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p.to_string()).filter(|s| !s.is_empty())),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(SemVer { major, minor, patch, prerelease: pre })
}

/// Returns true when `latest` represents a strictly newer semantic version
/// than `current`. Pre-release tags (e.g. `1.2.0-beta.1`) sort below the
/// corresponding final release (`1.2.0`).
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let (Some(cur), Some(lat)) = (parse_semver(current), parse_semver(latest)) else {
        return false;
    };
    let core_cmp = (lat.major, lat.minor, lat.patch).cmp(&(cur.major, cur.minor, cur.patch));
    match core_cmp {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match (&cur.prerelease, &lat.prerelease) {
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => false,
            (Some(a), Some(b)) => b > a,
        },
    }
}

/// Validate that a release URL points to Bananalyst's own GitHub repository.
fn trusted_release_url(candidate: Option<&str>) -> String {
    match candidate.map(str::trim) {
        Some(u) if u.starts_with(RELEASES_URL) || u.starts_with(REPO_URL) => u.to_string(),
        _ => RELEASES_URL.to_string(),
    }
}

fn clean_release_notes(raw: &str) -> String {
    let sanitized = sanitize_display(raw);
    let trimmed = sanitized.trim();
    if trimmed.chars().count() <= MAX_NOTES_CHARS {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(MAX_NOTES_CHARS).collect();
    out.push_str("\n...");
    out
}

/// Parse a GitHub Releases `/releases/latest` JSON payload into [`UpdateInfo`].
pub fn parse_release_json(body: &[u8], current_version: &str) -> Result<UpdateInfo, String> {
    let v: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| format!("Could not read release information from GitHub: {e}"))?;
    let tag = v
        .get("tag_name")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "GitHub release response did not include a version tag.".to_string())?;
    let latest = tag.trim_start_matches(['v', 'V']).to_string();
    let current = current_version.trim().trim_start_matches(['v', 'V']).to_string();
    let release_url = trusted_release_url(v.get("html_url").and_then(|s| s.as_str()));
    let release_notes = clean_release_notes(v.get("body").and_then(|s| s.as_str()).unwrap_or(""));
    let published_at = v
        .get("published_at")
        .and_then(|s| s.as_str())
        .map(|s| s.split('T').next().unwrap_or(s).to_string())
        .filter(|s| !s.is_empty());
    let is_newer = is_newer_version(&current, &latest);
    Ok(UpdateInfo {
        current,
        latest,
        release_url,
        release_notes,
        published_at,
        is_newer,
    })
}

/// Query GitHub Releases for the latest published Bananalyst version using the
/// shared [`Net`] client (inheriting any configured Tor/SOCKS5h proxy).
pub fn check_latest_release(net: &Net, current_version: &str) -> Result<UpdateInfo, String> {
    let resp = net
        .fetch(
            "update-check",
            LATEST_RELEASE_API,
            "application/vnd.github+json",
            Duration::from_millis(500),
            MAX_RELEASE_BYTES,
        )
        .map_err(|e| format!("Could not reach GitHub Releases: {e}"))?;
    if resp.status == 404 {
        return Err("No published release was found yet on GitHub.".into());
    }
    if resp.status == 403 || resp.status == 429 {
        return Err("GitHub rate-limited the update check. Try again in a few minutes or open the Releases page directly.".into());
    }
    if !(200..=299).contains(&resp.status) {
        return Err(format!("GitHub Releases returned HTTP {}.", resp.status));
    }
    parse_release_json(&resp.body, current_version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_tags_and_prereleases() {
        assert!(is_newer_version("1.1.0", "1.1.1"));
        assert!(is_newer_version("1.1.0", "v1.2.0"));
        assert!(is_newer_version("1.1.0", "2.0.0"));
        assert!(is_newer_version("1.2.0-beta.1", "1.2.0"));
        assert!(!is_newer_version("1.1.0", "1.1.0"));
        assert!(!is_newer_version("1.1.0", "v1.1.0"));
        assert!(!is_newer_version("1.2.0", "1.1.9"));
        assert!(!is_newer_version("1.2.0", "1.2.0-rc.1"));
        assert!(!is_newer_version("1.1.0", "not-a-version"));
    }

    #[test]
    fn release_json_rejects_untrusted_redirect_urls() {
        let json = br#"{
            "tag_name": "v1.2.0",
            "html_url": "https://evil.example/download",
            "body": "Bug fixes and improvements.",
            "published_at": "2026-12-01T12:00:00Z"
        }"#;
        let info = parse_release_json(json, "1.1.0").unwrap();
        assert!(info.is_newer);
        assert_eq!(info.latest, "1.2.0");
        assert_eq!(info.release_url, RELEASES_URL);
        assert_eq!(info.published_at.as_deref(), Some("2026-12-01"));
    }

    #[test]
    fn release_json_preserves_official_release_url() {
        let json = br#"{
            "tag_name": "v1.1.0",
            "html_url": "https://github.com/Risky-Business-Solutions-LLC/bananalyst/releases/tag/v1.1.0",
            "body": "Initial release."
        }"#;
        let info = parse_release_json(json, "1.1.0").unwrap();
        assert!(!info.is_newer);
        assert_eq!(
            info.release_url,
            "https://github.com/Risky-Business-Solutions-LLC/bananalyst/releases/tag/v1.1.0"
        );
    }

    #[test]
    fn offline_net_refuses_update_check() {
        let net = Net::offline();
        let err = check_latest_release(&net, "1.1.0").unwrap_err();
        assert!(err.contains("network access is disabled"));
    }
}
