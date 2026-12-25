//! Passive open-source web & news search across major public search engines.
//!
//! Zero external crate dependencies: queries public, no-key endpoints
//! (Google News RSS, Bing News RSS, Yahoo News RSS, Bing Web RSS, DuckDuckGo
//! HTML/Lite, GDELT 2.0 Doc API, and Wikipedia Search API) strictly through
//! [`Net`] so per-case Tor/SOCKS5h proxy, rate limits, and offline-test
//! guarantees are always honored.

use std::fmt::Write as _;
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::net::{Net, DESKTOP_USER_AGENT};
use crate::util::{rfc3339, sanitize_display, shorten, truncate_utf8};

const BROWSER_HEADERS: &[(&str, &str)] = &[
    ("User-Agent", DESKTOP_USER_AGENT),
    ("Accept-Language", "en-US,en;q=0.9"),
];

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum SearchKind {
    #[default]
    News,
    Web,
    Background,
}

impl SearchKind {
    pub fn label(self) -> &'static str {
        match self {
            SearchKind::News => "Major news engines (Google News, Bing News, Yahoo News, GDELT)",
            SearchKind::Web => "Major web engines (Bing, DuckDuckGo, Google News, Wikipedia)",
            SearchKind::Background => "Background & web (Wikipedia, Bing, Google News)",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "news" | "recent_news" | "articles" | "press" => SearchKind::News,
            "background" | "wiki" | "wikipedia" | "encyclopedia" | "curated" => SearchKind::Background,
            _ => SearchKind::Web,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SearchQuery {
    pub kind: SearchKind,
    pub query: String,
    #[serde(default)]
    pub recent_only: bool,
    #[serde(default)]
    pub rationale: String,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SearchHit {
    pub tag: String,
    pub source: String,
    pub title: String,
    pub url: String,
    pub published: Option<String>,
    pub snippet: String,
}

#[derive(Clone, Debug)]
pub struct SearchBundle {
    pub queries: Vec<SearchQuery>,
    pub hits: Vec<SearchHit>,
    pub warnings: Vec<String>,
    /// Per-engine transparency breakdown (e.g. `"Google News: 8"`, `"Bing News: 6"`).
    pub engine_stats: Vec<String>,
    /// Canonical plain-text evidence document stored byte-for-byte in `case.blobs`
    /// so every AI quote extracted from search hits verifies verbatim against it.
    pub evidence_text: String,
    pub source_urls: Vec<String>,
}

struct EngineOutcome {
    url: String,
    stat: String,
    warning: Option<String>,
    hits: Vec<SearchHit>,
}

/// Percent-encode a query string component (RFC 3986).
pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push_str("%20");
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn fetch_google_news(net: &Net, query: &str, limit: usize) -> EngineOutcome {
    let url = format!(
        "https://news.google.com/rss/search?q={}&hl=en-US&gl=US&ceid=US:en",
        url_encode(query)
    );
    match net.get_with("google_news", &url, "application/rss+xml, application/xml, text/xml", BROWSER_HEADERS, Duration::from_millis(500)) {
        Ok(resp) if (200..=299).contains(&resp.status) => {
            let hits = parse_google_news_rss(&String::from_utf8_lossy(&resp.body), limit);
            EngineOutcome { url, stat: format!("Google News: {}", hits.len()), warning: None, hits }
        }
        Ok(resp) => EngineOutcome {
            url,
            stat: format!("Google News: HTTP {}", resp.status),
            warning: Some(format!("Google News RSS answered HTTP {}", resp.status)),
            hits: Vec::new(),
        },
        Err(e) => EngineOutcome {
            url,
            stat: "Google News: error".into(),
            warning: Some(format!("Google News RSS failed: {e}")),
            hits: Vec::new(),
        },
    }
}

fn fetch_bing_news(net: &Net, query: &str, limit: usize) -> EngineOutcome {
    let url = format!("https://www.bing.com/news/search?q={}&format=rss", url_encode(query));
    match net.get_with("bing_news", &url, "application/rss+xml, application/xml, text/xml", BROWSER_HEADERS, Duration::from_millis(500)) {
        Ok(resp) if (200..=299).contains(&resp.status) => {
            let hits = parse_bing_news_rss(&String::from_utf8_lossy(&resp.body), limit);
            EngineOutcome { url, stat: format!("Bing News: {}", hits.len()), warning: None, hits }
        }
        Ok(resp) => EngineOutcome {
            url,
            stat: format!("Bing News: HTTP {}", resp.status),
            warning: Some(format!("Bing News RSS answered HTTP {}", resp.status)),
            hits: Vec::new(),
        },
        Err(e) => EngineOutcome {
            url,
            stat: "Bing News: error".into(),
            warning: Some(format!("Bing News RSS failed: {e}")),
            hits: Vec::new(),
        },
    }
}

fn fetch_yahoo_news(net: &Net, query: &str, limit: usize) -> EngineOutcome {
    let url = format!("https://news.search.yahoo.com/rss?p={}", url_encode(query));
    match net.get_with("yahoo_news", &url, "application/rss+xml, application/xml, text/xml", BROWSER_HEADERS, Duration::from_millis(500)) {
        Ok(resp) if (200..=299).contains(&resp.status) => {
            let hits = parse_yahoo_news_rss(&String::from_utf8_lossy(&resp.body), limit);
            EngineOutcome { url, stat: format!("Yahoo News: {}", hits.len()), warning: None, hits }
        }
        Ok(resp) => EngineOutcome {
            url,
            stat: format!("Yahoo News: HTTP {}", resp.status),
            warning: Some(format!("Yahoo News RSS answered HTTP {}", resp.status)),
            hits: Vec::new(),
        },
        Err(e) => EngineOutcome {
            url,
            stat: "Yahoo News: error".into(),
            warning: Some(format!("Yahoo News RSS failed: {e}")),
            hits: Vec::new(),
        },
    }
}

fn fetch_bing_web(net: &Net, query: &str, limit: usize) -> EngineOutcome {
    let url = format!("https://www.bing.com/search?q={}&format=rss", url_encode(query));
    match net.get_with("bing_web", &url, "application/rss+xml, application/xml, text/xml", BROWSER_HEADERS, Duration::from_millis(500)) {
        Ok(resp) if (200..=299).contains(&resp.status) => {
            let hits = parse_bing_web_rss(&String::from_utf8_lossy(&resp.body), limit);
            EngineOutcome { url, stat: format!("Bing Web: {}", hits.len()), warning: None, hits }
        }
        Ok(resp) => EngineOutcome {
            url,
            stat: format!("Bing Web: HTTP {}", resp.status),
            warning: Some(format!("Bing Web RSS answered HTTP {}", resp.status)),
            hits: Vec::new(),
        },
        Err(e) => EngineOutcome {
            url,
            stat: "Bing Web: error".into(),
            warning: Some(format!("Bing Web RSS failed: {e}")),
            hits: Vec::new(),
        },
    }
}

fn fetch_duckduckgo(net: &Net, query: &str, limit: usize) -> EngineOutcome {
    let url = format!("https://html.duckduckgo.com/html/?q={}", url_encode(query));
    match net.get_with("ddg_html", &url, "text/html", BROWSER_HEADERS, Duration::from_millis(800)) {
        Ok(resp) if (200..=299).contains(&resp.status) => {
            let hits = parse_ddg_html(&String::from_utf8_lossy(&resp.body), limit);
            if !hits.is_empty() {
                return EngineOutcome { url, stat: format!("DuckDuckGo: {}", hits.len()), warning: None, hits };
            }
            // Fall back to DuckDuckGo Lite if the main HTML page returned a bot-check or 0 items.
            let lite_url = format!("https://lite.duckduckgo.com/lite/?q={}", url_encode(query));
            if let Ok(r2) = net.get_with("ddg_lite", &lite_url, "text/html", BROWSER_HEADERS, Duration::from_millis(800)) {
                if (200..=299).contains(&r2.status) {
                    let h2 = parse_ddg_lite(&String::from_utf8_lossy(&r2.body), limit);
                    return EngineOutcome { url: lite_url, stat: format!("DuckDuckGo: {}", h2.len()), warning: None, hits: h2 };
                }
            }
            EngineOutcome { url, stat: "DuckDuckGo: 0".into(), warning: None, hits: Vec::new() }
        }
        Ok(resp) => EngineOutcome {
            url,
            stat: format!("DuckDuckGo: HTTP {}", resp.status),
            warning: Some(format!("DuckDuckGo answered HTTP {}", resp.status)),
            hits: Vec::new(),
        },
        Err(e) => EngineOutcome {
            url,
            stat: "DuckDuckGo: error".into(),
            warning: Some(format!("DuckDuckGo failed: {e}")),
            hits: Vec::new(),
        },
    }
}

fn fetch_wikipedia(net: &Net, query: &str, limit: usize) -> EngineOutcome {
    let url = format!(
        "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={}&srlimit={limit}&format=json",
        url_encode(query)
    );
    match net.get("wikipedia", &url, "application/json", Duration::from_millis(500)) {
        Ok(resp) if (200..=299).contains(&resp.status) => {
            let hits = parse_wikipedia_json(&String::from_utf8_lossy(&resp.body), limit);
            EngineOutcome { url, stat: format!("Wikipedia: {}", hits.len()), warning: None, hits }
        }
        Ok(resp) => EngineOutcome {
            url,
            stat: format!("Wikipedia: HTTP {}", resp.status),
            warning: Some(format!("Wikipedia answered HTTP {}", resp.status)),
            hits: Vec::new(),
        },
        Err(e) => EngineOutcome {
            url,
            stat: "Wikipedia: error".into(),
            warning: Some(format!("Wikipedia failed: {e}")),
            hits: Vec::new(),
        },
    }
}

fn fetch_gdelt(net: &Net, query: &str, recent_only: bool, limit: usize) -> EngineOutcome {
    let timespan = if recent_only { "&timespan=3m" } else { "" };
    let url = format!(
        "https://api.gdeltproject.org/api/v2/doc/doc?query={}&mode=artlist&maxrecords={limit}&format=json{timespan}",
        url_encode(&format!("\"{query}\""))
    );
    match net.get("gdelt", &url, "application/json", Duration::from_millis(1000)) {
        Ok(resp) if (200..=299).contains(&resp.status) => {
            let hits = parse_gdelt_json(&String::from_utf8_lossy(&resp.body), limit);
            EngineOutcome { url, stat: format!("GDELT: {}", hits.len()), warning: None, hits }
        }
        Ok(resp) => EngineOutcome {
            url,
            stat: format!("GDELT: HTTP {}", resp.status),
            warning: Some(format!("GDELT answered HTTP {}", resp.status)),
            hits: Vec::new(),
        },
        Err(e) => EngineOutcome {
            url,
            stat: "GDELT: limited".into(),
            warning: Some(format!("GDELT skipped: {e}")),
            hits: Vec::new(),
        },
    }
}

/// Run up to 3 passive OSINT search queries concurrently across major search
/// engines over [`Net`] and assemble a single citable plain-text evidence
/// document for storage in `case.blobs`.
pub fn run_queries(net: &Net, queries: &[SearchQuery]) -> SearchBundle {
    let mut hits: Vec<SearchHit> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut engine_stats: Vec<String> = Vec::new();
    let mut source_urls: Vec<String> = Vec::new();
    let mut seen_urls: Vec<String> = Vec::new();
    let mut seen_titles: Vec<String> = Vec::new();

    for q in queries.iter().take(3) {
        let query = q.query.trim();
        if query.is_empty() {
            continue;
        }
        let recent_only = q.recent_only;
        let outcomes: Vec<EngineOutcome> = std::thread::scope(|s| match q.kind {
            SearchKind::News => {
                let g = s.spawn(|| fetch_google_news(net, query, 8));
                let b = s.spawn(|| fetch_bing_news(net, query, 8));
                let y = s.spawn(|| fetch_yahoo_news(net, query, 6));
                let gd = s.spawn(|| fetch_gdelt(net, query, recent_only, 6));
                [g.join(), b.join(), y.join(), gd.join()]
                    .into_iter()
                    .filter_map(Result::ok)
                    .collect()
            }
            SearchKind::Web => {
                let bw = s.spawn(|| fetch_bing_web(net, query, 8));
                let ddg = s.spawn(|| fetch_duckduckgo(net, query, 8));
                let gn = s.spawn(|| fetch_google_news(net, query, 6));
                let wk = s.spawn(|| fetch_wikipedia(net, query, 4));
                [bw.join(), ddg.join(), gn.join(), wk.join()]
                    .into_iter()
                    .filter_map(Result::ok)
                    .collect()
            }
            SearchKind::Background => {
                let wk = s.spawn(|| fetch_wikipedia(net, query, 6));
                let bw = s.spawn(|| fetch_bing_web(net, query, 6));
                let gn = s.spawn(|| fetch_google_news(net, query, 6));
                [wk.join(), bw.join(), gn.join()]
                    .into_iter()
                    .filter_map(Result::ok)
                    .collect()
            }
        });

        for outcome in outcomes {
            source_urls.push(outcome.url);
            engine_stats.push(outcome.stat);
            if let Some(w) = outcome.warning {
                warnings.push(w);
            }
            for mut hit in outcome.hits {
                let norm_url = hit.url.trim().to_string();
                let norm_title: String = hit
                    .title
                    .to_ascii_lowercase()
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .take(64)
                    .collect();
                if norm_url.is_empty()
                    || seen_urls.contains(&norm_url)
                    || (!norm_title.is_empty() && seen_titles.contains(&norm_title))
                {
                    continue;
                }
                seen_urls.push(norm_url);
                if !norm_title.is_empty() {
                    seen_titles.push(norm_title);
                }
                hit.tag = format!("S{}", hits.len() + 1);
                hits.push(hit);
                if hits.len() >= 24 {
                    break;
                }
            }
        }
    }

    let evidence_text = format_evidence_document(queries, &hits, &engine_stats, &warnings);
    SearchBundle {
        queries: queries.to_vec(),
        hits,
        warnings,
        engine_stats,
        evidence_text,
        source_urls,
    }
}

pub fn format_evidence_document(
    queries: &[SearchQuery],
    hits: &[SearchHit],
    engine_stats: &[String],
    warnings: &[String],
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Bananalyst Passive Web & News Search Capture");
    let _ = writeln!(out, "Captured at: {}", rfc3339(&Utc::now()));
    for q in queries {
        let _ = writeln!(out, "Query ({}): {}", q.kind.label(), sanitize_display(&q.query));
    }
    if !engine_stats.is_empty() {
        let _ = writeln!(out, "Engines: {}", engine_stats.join(" | "));
    }
    if !warnings.is_empty() {
        let _ = writeln!(out, "Source notes: {}", warnings.join("; "));
    }
    let _ = writeln!(out);
    if hits.is_empty() {
        let _ = writeln!(out, "No search results were returned by the queried engines.");
    } else {
        for h in hits {
            let _ = writeln!(out, "[{}] {} ({})", h.tag, sanitize_display(&h.title), sanitize_display(&h.source));
            if let Some(pub_dt) = &h.published {
                let _ = writeln!(out, "Published: {}", sanitize_display(pub_dt));
            }
            let _ = writeln!(out, "URL: {}", sanitize_display(&h.url));
            if !h.snippet.is_empty() {
                let _ = writeln!(out, "Excerpt: {}", sanitize_display(&h.snippet));
            }
            let _ = writeln!(out);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Zero-dependency parsers (tested offline against real fixtures)
// ---------------------------------------------------------------------------

pub fn parse_google_news_rss(xml: &str, limit: usize) -> Vec<SearchHit> {
    parse_rss_feed(xml, limit, "Google News", &["source"], false)
}

pub fn parse_bing_news_rss(xml: &str, limit: usize) -> Vec<SearchHit> {
    parse_rss_feed(xml, limit, "Bing News", &["news:Source", "source"], true)
}

pub fn parse_bing_web_rss(xml: &str, limit: usize) -> Vec<SearchHit> {
    parse_rss_feed(xml, limit, "Bing Web", &["source"], true)
}

pub fn parse_yahoo_news_rss(xml: &str, limit: usize) -> Vec<SearchHit> {
    parse_rss_feed(xml, limit, "Yahoo News", &["source"], false)
}

fn parse_rss_feed(
    xml: &str,
    limit: usize,
    default_source: &str,
    source_tags: &[&str],
    unwrap_bing_click: bool,
) -> Vec<SearchHit> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<item>") {
        let after = &rest[start + 6..];
        let Some(end) = after.find("</item>") else { break };
        let block = &after[..end];
        rest = &after[end + 7..];

        let title = xml_tag_text(block, "title")
            .map(|s| decode_html_entities(&strip_html(&s)))
            .unwrap_or_default();
        let raw_url = xml_tag_text(block, "link")
            .map(|s| decode_html_entities(s.trim()))
            .unwrap_or_default();
        let url = if unwrap_bing_click {
            clean_bing_redirect(&raw_url)
        } else {
            raw_url
        };
        let pub_date = xml_tag_text(block, "pubDate")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let source = source_tags
            .iter()
            .find_map(|tag| {
                xml_tag_text(block, tag)
                    .map(|s| decode_html_entities(&strip_html(&s)))
                    .map(|s| collapse_spaces(&s))
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| default_source.into());
        let desc = xml_tag_text(block, "description")
            .map(|s| shorten(&collapse_spaces(&decode_html_entities(&strip_html(&decode_html_entities(&s)))), 320))
            .unwrap_or_default();
        if !title.is_empty() && (url.starts_with("http://") || url.starts_with("https://")) {
            out.push(SearchHit {
                tag: String::new(),
                source,
                title: shorten(&collapse_spaces(&title), 220),
                url,
                published: pub_date,
                snippet: desc,
            });
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

pub fn parse_gdelt_json(body: &str, limit: usize) -> Vec<SearchHit> {
    let Ok(v) = serde_json::from_str::<Value>(body) else { return Vec::new() };
    let Some(arr) = v.get("articles").and_then(Value::as_array) else { return Vec::new() };
    let mut out = Vec::new();
    for a in arr.iter().take(limit) {
        let title = a.get("title").and_then(Value::as_str).map(str::trim).unwrap_or("");
        let url = a.get("url").and_then(Value::as_str).map(str::trim).unwrap_or("");
        if title.is_empty() || !(url.starts_with("http://") || url.starts_with("https://")) {
            continue;
        }
        let domain = a.get("domain").and_then(Value::as_str).unwrap_or("GDELT News");
        let seen = a.get("seendate").and_then(Value::as_str).map(str::to_string);
        let country = a.get("sourcecountry").and_then(Value::as_str).unwrap_or("");
        let lang = a.get("language").and_then(Value::as_str).unwrap_or("");
        let snippet = match (country.is_empty(), lang.is_empty()) {
            (false, false) => format!("Reported by {domain} ({country}, {lang}): {title}"),
            (false, true) => format!("Reported by {domain} ({country}): {title}"),
            _ => format!("Reported by {domain}: {title}"),
        };
        out.push(SearchHit {
            tag: String::new(),
            source: domain.to_string(),
            title: shorten(&collapse_spaces(title), 220),
            url: url.to_string(),
            published: seen,
            snippet: shorten(&snippet, 320),
        });
    }
    out
}

pub fn parse_wikipedia_json(body: &str, limit: usize) -> Vec<SearchHit> {
    let Ok(v) = serde_json::from_str::<Value>(body) else { return Vec::new() };
    let Some(arr) = v.get("query").and_then(|q| q.get("search")).and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr.iter().take(limit) {
        let title = item.get("title").and_then(Value::as_str).map(str::trim).unwrap_or("");
        if title.is_empty() {
            continue;
        }
        let slug = url_encode(&title.replace(' ', "_"));
        let url = format!("https://en.wikipedia.org/wiki/{slug}");
        let ts = item.get("timestamp").and_then(Value::as_str).map(str::to_string);
        let snippet = item
            .get("snippet")
            .and_then(Value::as_str)
            .map(|s| shorten(&collapse_spaces(&decode_html_entities(&strip_html(s))), 320))
            .unwrap_or_default();
        out.push(SearchHit {
            tag: String::new(),
            source: "Wikipedia".into(),
            title: title.to_string(),
            url,
            published: ts,
            snippet,
        });
    }
    out
}

pub fn parse_ddg_html(html: &str, limit: usize) -> Vec<SearchHit> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(pos) = rest.find("class=\"result__a\"") {
        let after_marker = &rest[pos..];
        let tag_start = rest[..pos].rfind('<').unwrap_or(pos);
        let anchor_slice = &rest[tag_start..];
        let Some(gt) = anchor_slice.find('>') else { break };
        let open_tag = &anchor_slice[..gt];
        let after_gt = &anchor_slice[gt + 1..];
        let Some(close_a) = after_gt.find("</a>") else { break };
        let title = collapse_spaces(&decode_html_entities(&strip_html(&after_gt[..close_a])));
        let href = extract_attr(open_tag, "href")
            .map(|h| clean_ddg_redirect(&decode_html_entities(&h)))
            .unwrap_or_default();

        let region = match after_marker[17..].find("class=\"result__a\"") {
            Some(i) => &after_marker[..i + 17],
            None => truncate_utf8(after_marker, 2000),
        };
        let snippet = region
            .find("class=\"result__snippet\"")
            .and_then(|sp| {
                let s = &region[sp..];
                let gt2 = s.find('>')?;
                let inner = &s[gt2 + 1..];
                let end2 = inner.find("</a>").or_else(|| inner.find("</div>"))?;
                Some(shorten(&collapse_spaces(&decode_html_entities(&strip_html(&inner[..end2]))), 320))
            })
            .unwrap_or_default();

        rest = &after_marker[17..];
        if !title.is_empty() && (href.starts_with("http://") || href.starts_with("https://")) {
            out.push(SearchHit {
                tag: String::new(),
                source: "DuckDuckGo Web".into(),
                title: shorten(&title, 220),
                url: href,
                published: None,
                snippet,
            });
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

pub fn parse_ddg_lite(html: &str, limit: usize) -> Vec<SearchHit> {
    let mut out = Vec::new();
    let mut rest = html;
    let marker = "class='result-link'";
    let marker_dq = "class=\"result-link\"";
    while let Some((pos, mlen)) = rest
        .find(marker)
        .map(|p| (p, marker.len()))
        .or_else(|| rest.find(marker_dq).map(|p| (p, marker_dq.len())))
    {
        let after_marker = &rest[pos..];
        let tag_start = rest[..pos].rfind('<').unwrap_or(pos);
        let anchor_slice = &rest[tag_start..];
        let Some(gt) = anchor_slice.find('>') else { break };
        let open_tag = &anchor_slice[..gt];
        let after_gt = &anchor_slice[gt + 1..];
        let Some(close_a) = after_gt.find("</a>") else { break };
        let title = collapse_spaces(&decode_html_entities(&strip_html(&after_gt[..close_a])));
        let href = extract_attr(open_tag, "href")
            .map(|h| clean_ddg_redirect(&decode_html_entities(&h)))
            .unwrap_or_default();

        let region = match after_marker[mlen..].find("result-link") {
            Some(i) => &after_marker[..i + mlen],
            None => truncate_utf8(after_marker, 2000),
        };
        let snippet = region
            .find("result-snippet")
            .and_then(|sp| {
                let s = &region[sp..];
                let gt2 = s.find('>')?;
                let inner = &s[gt2 + 1..];
                let end2 = inner.find("</td>")?;
                Some(shorten(&collapse_spaces(&decode_html_entities(&strip_html(&inner[..end2]))), 320))
            })
            .unwrap_or_default();

        rest = &after_marker[mlen..];
        if !title.is_empty() && (href.starts_with("http://") || href.starts_with("https://")) {
            out.push(SearchHit {
                tag: String::new(),
                source: "DuckDuckGo Web".into(),
                title: shorten(&title, 220),
                url: href,
                published: None,
                snippet,
            });
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

fn xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut rest = xml;
    while let Some(start) = rest.find(&open_prefix) {
        let after_open = &rest[start + open_prefix.len()..];
        let next_ch = after_open.chars().next();
        if !matches!(next_ch, Some('>') | Some(' ') | Some('\t') | Some('\n') | Some('\r') | Some('/')) {
            rest = after_open;
            continue;
        }
        let gt = after_open.find('>')?;
        if after_open[..gt].trim_end().ends_with('/') {
            rest = &after_open[gt + 1..];
            continue;
        }
        let body = &after_open[gt + 1..];
        let end = body.find(&close)?;
        let content = body[..end].trim();
        let stripped = content
            .strip_prefix("<![CDATA[")
            .and_then(|c| c.strip_suffix("]]>"))
            .unwrap_or(content);
        return Some(stripped.to_string());
    }
    None
}

fn extract_attr(tag: &str, attr: &str) -> Option<String> {
    for quote in ['"', '\''] {
        let needle = format!("{attr}={quote}");
        if let Some(pos) = tag.find(&needle) {
            let start = pos + needle.len();
            if let Some(end) = tag[start..].find(quote) {
                return Some(tag[start..start + end].to_string());
            }
        }
    }
    None
}

fn clean_ddg_redirect(href: &str) -> String {
    if let Some(pos) = href.find("uddg=") {
        let encoded = href[pos + 5..].split('&').next().unwrap_or("");
        return percent_decode(encoded);
    }
    if href.starts_with("//") {
        return format!("https:{href}");
    }
    href.to_string()
}

fn clean_bing_redirect(href: &str) -> String {
    if let Some(pos) = href.find("&url=").or_else(|| href.find("?url=")) {
        let encoded = href[pos + 5..].split('&').next().unwrap_or("");
        let decoded = percent_decode(encoded);
        if decoded.starts_with("http://") || decoded.starts_with("https://") {
            return decoded;
        }
    }
    href.to_string()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Ok(hi), Ok(lo)) = (
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 2]).unwrap_or(""), 16),
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 2..i + 3]).unwrap_or(""), 16),
            ) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn strip_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

fn decode_html_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
}

fn collapse_spaces(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_major_news_and_web_engines() {
        let gnews = r#"<rss><channel><item><title><![CDATA[Harbor Lane Ltd linked to port inquiry - Maritime Daily]]></title><link>https://news.example/harbor-1</link><pubDate>Tue, 24 Nov 2026 10:00:00 GMT</pubDate><source url="https://news.example">Maritime Daily</source><description>&lt;a href="https://news.example/harbor-1"&gt;Investigators named J. Okafor &amp;amp; Northstar Shipping.&lt;/a&gt;</description></item></channel></rss>"#;
        let news = parse_google_news_rss(gnews, 5);
        assert_eq!(news.len(), 1);
        assert_eq!(news[0].source, "Maritime Daily");
        assert!(news[0].title.contains("Harbor Lane Ltd"));
        assert!(news[0].snippet.contains("J. Okafor & Northstar Shipping"));

        let bing_news = r#"<rss xmlns:news="http://www.bing.com:80/news/search"><channel><item><title>Nvidia CEO Jensen Huang Unveils Next-Gen AI Chips</title><link>https://www.bing.com/news/apiclick.aspx?ref=FexRss&amp;aid=&amp;tid=123&amp;url=https%3a%2f%2fwww.reuters.com%2ftech%2fnvidia-huang&amp;c=1</link><description>Jensen Huang spoke with TSMC and Foxconn leaders about Blackwell production.</description><pubDate>Tue, 24 Nov 2026 14:00:00 GMT</pubDate><news:Source>Reuters</news:Source></item></channel></rss>"#;
        let bn = parse_bing_news_rss(bing_news, 5);
        assert_eq!(bn.len(), 1);
        assert_eq!(bn[0].source, "Reuters");
        assert_eq!(bn[0].url, "https://www.reuters.com/tech/nvidia-huang");
        assert!(bn[0].snippet.contains("TSMC"));

        let yahoo_news = r#"<rss><channel><item><title>Jensen Huang visits Taiwan supply chain partners</title><link>https://finance.yahoo.com/news/jensen-huang-taiwan-123.html</link><pubDate>Tue, 24 Nov 2026 12:00:00 GMT</pubDate><source>Bloomberg</source><description>Nvidia chief met with suppliers in Taipei.</description></item></channel></rss>"#;
        let yn = parse_yahoo_news_rss(yahoo_news, 5);
        assert_eq!(yn.len(), 1);
        assert_eq!(yn[0].source, "Bloomberg");
        assert_eq!(yn[0].url, "https://finance.yahoo.com/news/jensen-huang-taiwan-123.html");

        let bing_web = r#"<rss><channel><item><title>Icinova Official Website</title><link>https://icinova.com/</link><description>Icinova provides industrial sensor analytics.</description></item></channel></rss>"#;
        let bw = parse_bing_web_rss(bing_web, 5);
        assert_eq!(bw.len(), 1);
        assert_eq!(bw[0].source, "Bing Web");
        assert_eq!(bw[0].url, "https://icinova.com/");

        let gdelt = r#"{"articles":[{"title":"Sanctions review cites Harbor Lane","url":"https://press.example/a1","domain":"press.example","seendate":"20261120T090000Z","sourcecountry":"United Kingdom","language":"English"}]}"#;
        let g = parse_gdelt_json(gdelt, 5);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].url, "https://press.example/a1");

        let wiki = r#"{"query":{"search":[{"title":"Jensen Huang","snippet":"<span class=\"searchmatch\">Jensen Huang</span> is co-founder and CEO of Nvidia","timestamp":"2026-11-01T00:00:00Z"}]}}"#;
        let w = parse_wikipedia_json(wiki, 5);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].url, "https://en.wikipedia.org/wiki/Jensen_Huang");
        assert!(w[0].snippet.contains("CEO of Nvidia"));

        let ddg = r##"<a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.org%2Freport&rut=abc">Harbor Lane Registry Report</a><a class="result__snippet" href="#">Corporate filing showing directors.</a>"##;
        let d = parse_ddg_html(ddg, 5);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].url, "https://example.org/report");
        assert!(d[0].snippet.contains("Corporate filing"));

        let ddg_lite = r#"<a rel="nofollow" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Ficinova.com%2Fabout" class='result-link'>About Icinova</a></td></tr><tr><td class='result-snippet'>Company overview and leadership team.</td>"#;
        let dl = parse_ddg_lite(ddg_lite, 5);
        assert_eq!(dl.len(), 1);
        assert_eq!(dl[0].url, "https://icinova.com/about");
        assert!(dl[0].snippet.contains("leadership team"));
    }

    /// The last result is read up to 2,000 bytes ahead. That point can fall
    /// inside a character, which must not stop the search.
    #[test]
    fn long_last_result_in_another_script_is_read() {
        let text = "日本語".repeat(400);
        for pad in ["", "x", "xx"] {
            let page = format!(r##"<a class="result__a" href="https://example.org/jp">{pad}日本</a><a class="result__snippet" href="#">short</a><p>{text}</p>"##);
            let hits = parse_ddg_html(&page, 5);
            assert_eq!((hits.len(), hits[0].snippet.as_str()), (1, "short"));
            let page = format!(r#"<a href="https://example.org/jp" class='result-link'>{pad}日本</a><td class='result-snippet'>short</td><p>{text}</p>"#);
            let hits = parse_ddg_lite(&page, 5);
            assert_eq!((hits.len(), hits[0].snippet.as_str()), (1, "short"));
        }
    }
}
