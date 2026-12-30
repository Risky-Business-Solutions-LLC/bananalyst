//! Deterministic name matching: finds existing case entities that a newly
//! proposed name probably refers to ("Игорь Валентинович Лазарев" and
//! "Igor Lazarev", "ООО «Северный Путь»" and "Severny Put LLC",
//! "J. Okafor" and "John Okafor").
//!
//! It only ever *suggests* a match for the analyst to confirm in the Review
//! Queue; nothing is merged automatically. No model is involved, so it works
//! the same with every AI provider and with none.
//!
//! Handled: letter case, punctuation and quote marks, word order, common legal
//! forms (LLC, Ltd, ООО, 有限公司, شركة …), Cyrillic written in Latin letters,
//! spelling variants of transliteration (kh/h, y/i/j, ts/c …), initials,
//! patronymics and other extra words, and Chinese names that contain one
//! another. Not handled: Chinese or Arabic written in Latin letters (that
//! needs a pronunciation dictionary).

use std::collections::{HashMap, HashSet};

use crate::case::Case;
use crate::model::{EntityKind, Id, PossibleMatch, ReviewStatus};

/// Most suggestions shown for one proposed entity.
pub const MAX_MATCHES: usize = 3;

/// Entity types whose values are free-form names, where spelling varies.
/// Identifiers (emails, addresses, numbers) already match exactly.
pub fn is_name_kind(kind: EntityKind) -> bool {
    matches!(
        kind,
        EntityKind::Person
            | EntityKind::Organisation
            | EntityKind::Location
            | EntityKind::Vessel
            | EntityKind::Aircraft
            | EntityKind::RealEstate
            | EntityKind::Event
            | EntityKind::Other
    )
}

/// Words that say what kind of corporate body something is, not which one.
/// Only stripped for organisations (or untyped `Other`), never from people's names.
const ORG_LEGAL_FORMS: &[&str] = &[
    // English and international
    "llc", "ltd", "limited", "inc", "incorporated", "corp", "corporation", "co", "company", "plc", "lp", "llp", "gmbh", "ag", "sa", "sarl",
    "srl", "spa", "bv", "nv", "oy", "ab", "as", "pte", "pty", "fze", "fzco", "fzc", "jsc", "ojsc", "cjsc", "pjsc", "group", "holding", "holdings",
    // Russian and Ukrainian, after transliteration (ООО, АО, ПАО, ЗАО, ОАО, ИП, ТОВ, ПрАТ)
    "ooo", "ao", "pao", "zao", "oao", "ip", "tov", "prat",
];

/// Vessel prefixes removed when comparing vessel names.
const VESSEL_PREFIXES: &[&str] = &["mv", "ms", "mt", "ss"];

/// Short joining words removed across all name types.
const JOINING_WORDS: &[&str] = &["the", "and", "of"];

/// Chinese and Arabic words for legal forms, removed before comparing organisations.
const SCRIPT_LEGAL_FORMS: &[&str] = &["股份有限公司", "有限责任公司", "有限公司", "集团", "公司", "شركة", "مؤسسة", "مجموعة"];

fn cyrillic_to_latin(c: char) -> Option<&'static str> {
    Some(match c {
        'а' => "a", 'б' => "b", 'в' => "v", 'г' => "g", 'ґ' => "g", 'д' => "d", 'е' => "e", 'ё' => "e", 'є' => "e", 'ж' => "zh", 'з' => "z",
        'и' => "i", 'і' => "i", 'ї' => "i", 'й' => "i", 'к' => "k", 'л' => "l", 'м' => "m", 'н' => "n", 'о' => "o", 'п' => "p", 'р' => "r",
        'с' => "s", 'т' => "t", 'у' => "u", 'ф' => "f", 'х' => "kh", 'ц' => "ts", 'ч' => "ch", 'ш' => "sh", 'щ' => "shch", 'ъ' => "", 'ы' => "y",
        'ь' => "", 'э' => "e", 'ю' => "yu", 'я' => "ya",
        _ => return None,
    })
}

fn is_cjk(c: char) -> bool {
    matches!(c as u32, 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF | 0x20000..=0x2A6DF)
}

/// Invisible zero-width/bidi characters and combining diacritical marks (Latin
/// NFD marks, Arabic tashkeel/harakat, tatweel) that should be dropped WITHOUT
/// splitting words.
fn is_ignorable_in_word(c: char) -> bool {
    crate::util::is_stripped_display_char(c)
        || matches!(
            c,
            '\u{0300}'..='\u{036F}' // Combining Diacritical Marks (NFD Latin/Cyrillic accents)
                | '\u{0640}'        // Arabic tatweel (kashida)
                | '\u{064B}'..='\u{065F}' // Arabic tashkeel / harakat vowel marks
                | '\u{0670}'        // Arabic superscript alef
                | '\u{200B}'..='\u{200D}' // ZWSP / ZWNJ / ZWJ
                | '\u{FEFF}'        // BOM / ZWNBSP
        )
}

/// Fold precomposed Latin diacritics and Arabic letter variants (Alef, Yeh,
/// Teh Marbuta) so NFC and NFD forms (`Café` vs `Cafe\u{0301}`) and Arabic
/// spelling variants (`أحمد` vs `احمد`, `شركة` vs `شركه`) normalize identically.
fn fold_char(c: char) -> Option<&'static str> {
    Some(match c {
        'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' | 'ā' | 'ă' | 'ą' => "a",
        'é' | 'è' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
        'í' | 'ì' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => "i",
        'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' | 'ō' | 'ŏ' | 'ő' => "o",
        'ú' | 'ù' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
        'ý' | 'ÿ' => "y",
        'ñ' | 'ń' | 'ň' | 'ņ' => "n",
        'ç' | 'ć' | 'č' | 'ĉ' | 'ċ' => "c",
        'š' | 'ś' | 'ş' | 'ŝ' => "s",
        'ž' | 'ź' | 'ż' => "z",
        'ł' | 'ĺ' | 'ľ' | 'ļ' => "l",
        'ř' | 'ŕ' => "r",
        'đ' | 'ð' | 'ď' => "d",
        'ť' | 'ţ' => "t",
        'ğ' | 'ĝ' | 'ģ' => "g",
        'ß' => "ss",
        'أ' | 'إ' | 'آ' | 'ٱ' => "ا",
        'ى' => "ي",
        'ة' => "ه",
        'ؤ' => "و",
        'ئ' => "ي",
        _ => return None,
    })
}

/// Collapse spelling variants that different transliteration systems produce,
/// so "Khodorkovsky", "Hodorkovskiy" and "Chodorkowski" come out close.
fn squash(token: &str) -> String {
    let mut s = token.to_string();
    for (from, to) in [("shch", "sh"), ("kh", "h"), ("ts", "c"), ("tz", "c"), ("ch", "c"), ("zh", "z"), ("yu", "u"), ("ya", "a"), ("ph", "f"), ("w", "v")] {
        s = s.replace(from, to);
    }
    let s: String = s.chars().map(|c| if c == 'y' || c == 'j' { 'i' } else { c }).collect();
    // Collapse doubled letters ("Mellnik" vs "Melnik", "ii" from "-iy").
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if !out.ends_with(c) {
            out.push(c);
        }
    }
    // Arabic definite article on each word ("الخطيب" / "خطيب").
    out.strip_prefix("ال").filter(|r| r.chars().count() >= 2).map(str::to_string).unwrap_or(out)
}

/// The words of a name, normalised for comparison (treating the name as an
/// untyped `Other` so corporate legal forms and vessel prefixes are stripped).
pub fn name_tokens(name: &str) -> Vec<String> {
    name_tokens_for(EntityKind::Other, name)
}

/// The words of a name, normalised for a specific entity kind so corporate
/// abbreviations (e.g. `Ip`, `Sa`, `Co`) are never stripped from people's names.
pub fn name_tokens_for(kind: EntityKind, name: &str) -> Vec<String> {
    let strip_org = matches!(kind, EntityKind::Organisation | EntityKind::Other);
    let strip_vessel = matches!(kind, EntityKind::Vessel | EntityKind::Other);
    // Drop zero-width/bidi/combining marks and fold Arabic/Latin variants BEFORE
    // checking script legal forms so Arabic `شركه` / tashkeel forms are stripped too.
    let mut pre = String::with_capacity(name.len());
    for c in name.to_lowercase().chars() {
        if is_ignorable_in_word(c) {
            continue;
        }
        if let Some(folded) = fold_char(c) {
            pre.push_str(folded);
        } else {
            pre.push(c);
        }
    }
    if strip_org {
        for form in SCRIPT_LEGAL_FORMS {
            let folded_form: String = form
                .chars()
                .filter(|c| !is_ignorable_in_word(*c))
                .map(|c| fold_char(c).map(str::to_string).unwrap_or_else(|| c.to_string()))
                .collect();
            pre = pre.replace(&folded_form, " ");
        }
    }
    let mut latin = String::with_capacity(pre.len());
    for c in pre.chars() {
        if let Some(t) = cyrillic_to_latin(c) {
            latin.push_str(t);
        } else if c.is_alphanumeric() {
            // Split Chinese from neighbouring Latin text.
            if is_cjk(c) != latin.chars().last().is_some_and(is_cjk) && !latin.ends_with(' ') {
                latin.push(' ');
            }
            latin.push(c);
        } else {
            latin.push(' ');
        }
    }
    latin
        .split_whitespace()
        .filter(|t| {
            !JOINING_WORDS.contains(t)
                && !(strip_org && ORG_LEGAL_FORMS.contains(t))
                && !(strip_vessel && VESSEL_PREFIXES.contains(t))
        })
        .map(squash)
        .filter(|t| !t.is_empty())
        .collect()
}

fn levenshtein(a: &[char], b: &[char]) -> usize {
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + usize::from(ca != cb));
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

#[derive(Clone, Debug)]
struct TokenEntry {
    text: String,
    chars: Vec<char>,
    is_cjk: bool,
}

impl TokenEntry {
    fn new(text: String) -> Self {
        let chars: Vec<char> = text.chars().collect();
        let is_cjk = !chars.is_empty() && chars.iter().all(|c| is_cjk(*c));
        Self { text, chars, is_cjk }
    }
}

fn tokenize_entries(kind: EntityKind, name: &str) -> Vec<TokenEntry> {
    name_tokens_for(kind, name).into_iter().map(TokenEntry::new).collect()
}

/// How two pre-tokenised words relate: equal, a spelling variant, or an initial.
fn token_entry_match(a: &TokenEntry, b: &TokenEntry) -> Option<&'static str> {
    if a.text == b.text {
        return Some("same");
    }
    let (ca, cb) = (&a.chars, &b.chars);
    // "J" (from "J.") against "John".
    if (ca.len() == 1 && cb.len() > 1 && cb[0] == ca[0]) || (cb.len() == 1 && ca.len() > 1 && ca[0] == cb[0]) {
        return Some("initial");
    }
    // Chinese: one name contained in the other ("恒远贸易" in "深圳市恒远贸易").
    if a.is_cjk && b.is_cjk {
        let (short, long) = if ca.len() <= cb.len() { (&a.text, &b.text) } else { (&b.text, &a.text) };
        let short_len = ca.len().min(cb.len());
        return (short_len >= 2 && long.contains(short.as_str())).then_some("contained");
    }
    let min_len = ca.len().min(cb.len());
    if min_len < 4 {
        return None;
    }
    let longest = ca.len().max(cb.len());
    // Fast lower bound: edit distance is at least the length difference.
    if ca.len().abs_diff(cb.len()) * 5 > longest {
        return None;
    }
    // One edit per five letters.
    (levenshtein(ca, cb) * 5 <= longest).then_some("spelling")
}

/// Whether two names probably refer to the same thing, and why.
pub fn compare_names(a: &str, b: &str) -> Option<String> {
    compare_names_for(EntityKind::Other, a, b)
}

/// Kind-aware name comparison (avoids stripping corporate legal forms from people's names).
pub fn compare_names_for(kind: EntityKind, a: &str, b: &str) -> Option<String> {
    let ta = tokenize_entries(kind, a);
    let tb = tokenize_entries(kind, b);
    compare_token_entries(&ta, &tb)
}

fn compare_token_entries(ta: &[TokenEntry], tb: &[TokenEntry]) -> Option<String> {
    if ta.is_empty() || tb.is_empty() {
        return None;
    }
    let (short, long) = if ta.len() <= tb.len() { (ta, tb) } else { (tb, ta) };
    // A single non-CJK word must not match a multi-word name ("John" must not
    // suggest every "John <surname>", nor "Moscow" every "Moscow Shipping Ltd").
    if short.len() == 1 && long.len() > 1 && !short[0].is_cjk {
        return None;
    }
    // Match in priority order (exact, then spelling/contained, then initial) so
    // an initial like "j" cannot greedily steal "john" from an exact "john" token.
    let mut matched_short: Vec<Option<&'static str>> = vec![None; short.len()];
    let mut used = vec![false; long.len()];
    for allowed in ["same", "contained", "spelling", "initial"] {
        for (si, s) in short.iter().enumerate() {
            if matched_short[si].is_some() {
                continue;
            }
            if let Some((li, how)) = long.iter().enumerate().find_map(|(i, l)| {
                if used[i] {
                    return None;
                }
                let h = token_entry_match(s, l)?;
                (h == allowed).then_some((i, h))
            }) {
                used[li] = true;
                matched_short[si] = Some(how);
            }
        }
    }
    let mut initials = 0;
    let mut variants = 0;
    let mut contained = 0;
    for m in matched_short {
        match m? {
            "initial" => initials += 1,
            "spelling" => variants += 1,
            "contained" => contained += 1,
            _ => {}
        }
    }
    // Every word must be more than an initial ("J. O." alone is too weak),
    // and a single word must be long enough not to be a common one.
    if initials == short.len() || (short.len() == 1 && short[0].chars.len() < 4 && !short[0].is_cjk) {
        return None;
    }
    let mut parts = Vec::new();
    if short.len() == long.len() && initials == 0 && variants == 0 && contained == 0 {
        parts.push("same name after removing legal forms, punctuation and script differences".to_string());
    } else {
        if variants > 0 {
            parts.push("spelling or transliteration variant".to_string());
        }
        if contained > 0 {
            parts.push("one name contains the other".to_string());
        }
        if initials > 0 {
            parts.push("initials match".to_string());
        }
        if short.len() < long.len() {
            parts.push(format!("{} of {} words match", short.len(), long.len()));
        }
    }
    Some(parts.join("; "))
}

/// Entity types that may hold the same thing: a model sometimes files an
/// organisation under "other".
pub fn kinds_compatible(a: EntityKind, b: EntityKind) -> bool {
    a == b || a == EntityKind::Other || b == EntityKind::Other
}

/// Collect lossless posting-list keys for a token so any spelling variant within
/// 1 edit per 5 characters (`levenshtein <= max_len / 5`) shares at least one
/// exact key (prefix-2, suffix-2, or 3-gram).
fn index_token_keys(tok: &TokenEntry, exact: &mut HashMap<String, Vec<usize>>, prefix2: &mut HashMap<(char, char), Vec<usize>>, suffix2: &mut HashMap<(char, char), Vec<usize>>, trigrams: &mut HashMap<(char, char, char), Vec<usize>>, cjk_bucket: &mut Vec<usize>, idx: usize) {
    let push_uniq = |v: &mut Vec<usize>, i: usize| {
        if v.last().copied() != Some(i) {
            v.push(i);
        }
    };
    push_uniq(exact.entry(tok.text.clone()).or_default(), idx);
    if tok.is_cjk {
        push_uniq(cjk_bucket, idx);
        return;
    }
    let c = &tok.chars;
    if c.len() >= 4 {
        push_uniq(prefix2.entry((c[0], c[1])).or_default(), idx);
        push_uniq(suffix2.entry((c[c.len() - 2], c[c.len() - 1])).or_default(), idx);
    }
    if c.len() >= 8 {
        for w in c.windows(3) {
            push_uniq(trigrams.entry((w[0], w[1], w[2])).or_default(), idx);
        }
    }
}

struct IndexedEntity {
    id: Id,
    kind: EntityKind,
    label: String,
    raw_names: Vec<String>,
    /// Pre-tokenised name variants under `self.kind`.
    token_sets: Vec<Vec<TokenEntry>>,
}

/// Pre-tokenised inverted index of a case's non-rejected name entities so batch
/// lookup runs (`complete_run`, AI extractions) compute `possible_matches` in
/// near-linear time instead of re-tokenising the entire case per result.
pub struct NameIndex {
    entries: Vec<IndexedEntity>,
    exact: HashMap<String, Vec<usize>>,
    prefix2: HashMap<(char, char), Vec<usize>>,
    suffix2: HashMap<(char, char), Vec<usize>>,
    trigrams: HashMap<(char, char, char), Vec<usize>>,
    cjk_entries: Vec<usize>,
}

impl NameIndex {
    pub fn new(case: &Case) -> Self {
        let mut entries = Vec::new();
        let mut exact: HashMap<String, Vec<usize>> = HashMap::new();
        let mut prefix2: HashMap<(char, char), Vec<usize>> = HashMap::new();
        let mut suffix2: HashMap<(char, char), Vec<usize>> = HashMap::new();
        let mut trigrams: HashMap<(char, char, char), Vec<usize>> = HashMap::new();
        let mut cjk_entries: Vec<usize> = Vec::new();

        for e in &case.entities {
            if e.review.status == ReviewStatus::Rejected || !is_name_kind(e.kind) {
                continue;
            }
            let mut raw_names: Vec<String> = Vec::new();
            for cand in [e.value.as_str(), e.label.as_str()]
                .into_iter()
                .chain(e.properties.iter().filter(|p| p.key == "alias").map(|p| p.value.as_str()))
            {
                let trimmed = cand.trim();
                if !trimmed.is_empty() && !raw_names.iter().any(|r| r == trimmed) {
                    raw_names.push(trimmed.to_string());
                }
            }
            if raw_names.is_empty() {
                continue;
            }
            let idx = entries.len();
            let mut token_sets: Vec<Vec<TokenEntry>> = Vec::with_capacity(raw_names.len());
            for name in &raw_names {
                let toks = tokenize_entries(e.kind, name);
                if toks.is_empty() {
                    continue;
                }
                for tok in &toks {
                    index_token_keys(tok, &mut exact, &mut prefix2, &mut suffix2, &mut trigrams, &mut cjk_entries, idx);
                }
                // For `Other` entities, also index tokens under `Person` (no org/vessel
                // stripping) so a query typed as `Person` still finds candidates.
                if e.kind == EntityKind::Other {
                    for tok in tokenize_entries(EntityKind::Person, name) {
                        index_token_keys(&tok, &mut exact, &mut prefix2, &mut suffix2, &mut trigrams, &mut cjk_entries, idx);
                    }
                }
                token_sets.push(toks);
            }
            if !token_sets.is_empty() {
                entries.push(IndexedEntity {
                    id: e.id,
                    kind: e.kind,
                    label: e.label.clone(),
                    raw_names,
                    token_sets,
                });
            }
        }
        Self { entries, exact, prefix2, suffix2, trigrams, cjk_entries }
    }

    pub fn possible_matches(&self, case: &Case, kind: EntityKind, value: &str, label: Option<&str>) -> Vec<PossibleMatch> {
        if !is_name_kind(kind) || self.entries.is_empty() {
            return Vec::new();
        }
        let exact_id: Option<Id> = case.find_entity(kind, value).map(|e| e.id);
        let raw_queries: Vec<&str> = [Some(value), label]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if raw_queries.is_empty() {
            return Vec::new();
        }

        // Tokenise query once for `kind`; if `kind == Other`, we may also need
        // `Person` tokens when comparing against `Person` entries, so index-query
        // with both to guarantee zero missed candidates.
        let query_sets: Vec<Vec<TokenEntry>> = raw_queries
            .iter()
            .map(|q| tokenize_entries(kind, q))
            .filter(|t| !t.is_empty())
            .collect();
        if query_sets.is_empty() {
            return Vec::new();
        }

        let mut candidate_ids: HashSet<usize> = HashSet::new();
        let mut collect_for_tokens = |toks: &[TokenEntry]| {
            for tok in toks {
                if let Some(list) = self.exact.get(&tok.text) {
                    candidate_ids.extend(list.iter().copied());
                }
                if tok.is_cjk {
                    candidate_ids.extend(self.cjk_entries.iter().copied());
                    continue;
                }
                let c = &tok.chars;
                if c.len() >= 4 {
                    if let Some(list) = self.prefix2.get(&(c[0], c[1])) {
                        candidate_ids.extend(list.iter().copied());
                    }
                    if let Some(list) = self.suffix2.get(&(c[c.len() - 2], c[c.len() - 1])) {
                        candidate_ids.extend(list.iter().copied());
                    }
                }
                if c.len() >= 8 {
                    for w in c.windows(3) {
                        if let Some(list) = self.trigrams.get(&(w[0], w[1], w[2])) {
                            candidate_ids.extend(list.iter().copied());
                        }
                    }
                }
            }
        };
        for qs in &query_sets {
            collect_for_tokens(qs);
        }
        if kind == EntityKind::Other {
            for q in &raw_queries {
                let pt = tokenize_entries(EntityKind::Person, q);
                collect_for_tokens(&pt);
            }
        }

        let mut out: Vec<(usize, PossibleMatch)> = Vec::new();
        for idx in candidate_ids {
            let entry = &self.entries[idx];
            if Some(entry.id) == exact_id || !kinds_compatible(kind, entry.kind) {
                continue;
            }
            let effective_kind = if kind != EntityKind::Other { kind } else { entry.kind };
            let q_toks_storage: Option<Vec<Vec<TokenEntry>>> = if effective_kind != kind {
                Some(raw_queries.iter().map(|q| tokenize_entries(effective_kind, q)).collect())
            } else {
                None
            };
            let q_toks = q_toks_storage.as_deref().unwrap_or(&query_sets);

            let e_toks_storage: Option<Vec<Vec<TokenEntry>>> = if effective_kind != entry.kind {
                Some(entry.raw_names.iter().map(|n| tokenize_entries(effective_kind, n)).collect())
            } else {
                None
            };
            let e_toks = e_toks_storage.as_deref().unwrap_or(&entry.token_sets);

            let best = q_toks
                .iter()
                .flat_map(|qt| e_toks.iter().filter_map(move |et| compare_token_entries(qt, et)))
                .min_by_key(|r| r.matches(';').count() + usize::from(r.contains("words match")) * 2);
            if let Some(reason) = best {
                let rank = reason.matches(';').count() + usize::from(reason.contains("words match")) * 2;
                out.push((rank, PossibleMatch { entity_id: entry.id, label: entry.label.clone(), reason }));
            }
        }
        out.sort_by_key(|(rank, m)| (*rank, m.entity_id));
        out.into_iter().take(MAX_MATCHES).map(|(_, m)| m).collect()
    }
}

/// Existing, non-rejected entities in `case` that a proposed name probably
/// refers to, best first. Exact matches are left out: the Review Queue
/// already merges those on accept.
pub fn possible_matches(case: &Case, kind: EntityKind, value: &str, label: Option<&str>) -> Vec<PossibleMatch> {
    if !is_name_kind(kind) {
        return Vec::new();
    }
    NameIndex::new(case).possible_matches(case, kind, value, label)
}

fn mention_token_entry_matches(hay: &TokenEntry, needle: &TokenEntry) -> bool {
    if hay.text == needle.text {
        return true;
    }
    if hay.is_cjk && needle.is_cjk {
        return needle.chars.len() >= 2 && hay.chars.len() >= needle.chars.len() && hay.text.contains(&needle.text);
    }
    let min_len = hay.chars.len().min(needle.chars.len());
    if min_len < 4 {
        return false;
    }
    let longest = hay.chars.len().max(needle.chars.len());
    if hay.chars.len().abs_diff(needle.chars.len()) * 5 > longest {
        return false;
    }
    levenshtein(&hay.chars, &needle.chars) * 5 <= longest
}

/// Pre-indexed free-text haystack so scanning hundreds of case entities against
/// a large (24–200 KB) document compares each distinct word once and inspects
/// only tight windows around actual token hits.
pub struct MentionIndex {
    /// Index into `distinct` for each position in the tokenised haystack.
    token_ids: Vec<usize>,
    /// Distinct normalised tokens present in the text.
    distinct: Vec<TokenEntry>,
    /// Positions in `token_ids` for each distinct token ID.
    positions: Vec<Vec<usize>>,
    /// Exact lookup: normalised token text -> distinct token ID.
    exact: HashMap<String, usize>,
    prefix2: HashMap<(char, char), Vec<usize>>,
    suffix2: HashMap<(char, char), Vec<usize>>,
    trigrams: HashMap<(char, char, char), Vec<usize>>,
    cjk_ids: Vec<usize>,
}

impl MentionIndex {
    pub fn new(haystack: &str) -> Self {
        let raw_tokens = text_tokens_for_mention(haystack);
        Self::from_tokens(&raw_tokens)
    }

    pub fn from_tokens(raw_tokens: &[String]) -> Self {
        let mut token_ids = Vec::with_capacity(raw_tokens.len());
        let mut distinct: Vec<TokenEntry> = Vec::new();
        let mut positions: Vec<Vec<usize>> = Vec::new();
        let mut exact: HashMap<String, usize> = HashMap::new();
        let mut prefix2: HashMap<(char, char), Vec<usize>> = HashMap::new();
        let mut suffix2: HashMap<(char, char), Vec<usize>> = HashMap::new();
        let mut trigrams: HashMap<(char, char, char), Vec<usize>> = HashMap::new();
        let mut cjk_ids: Vec<usize> = Vec::new();

        for (pos, tok_str) in raw_tokens.iter().enumerate() {
            let id = if let Some(&existing) = exact.get(tok_str) {
                existing
            } else {
                let id = distinct.len();
                let entry = TokenEntry::new(tok_str.clone());
                if entry.is_cjk {
                    cjk_ids.push(id);
                } else {
                    let c = &entry.chars;
                    if c.len() >= 4 {
                        prefix2.entry((c[0], c[1])).or_default().push(id);
                        suffix2.entry((c[c.len() - 2], c[c.len() - 1])).or_default().push(id);
                    }
                    if c.len() >= 8 {
                        for w in c.windows(3) {
                            trigrams.entry((w[0], w[1], w[2])).or_default().push(id);
                        }
                    }
                }
                exact.insert(tok_str.clone(), id);
                distinct.push(entry);
                positions.push(Vec::new());
                id
            };
            positions[id].push(pos);
            token_ids.push(id);
        }

        Self { token_ids, distinct, positions, exact, prefix2, suffix2, trigrams, cjk_ids }
    }

    /// All distinct token IDs in this haystack that match `needle`.
    fn matching_distinct_ids(&self, needle: &TokenEntry) -> Vec<usize> {
        let mut out = Vec::new();
        if let Some(&id) = self.exact.get(&needle.text) {
            out.push(id);
        }
        if needle.is_cjk {
            for &id in &self.cjk_ids {
                if !out.contains(&id) && mention_token_entry_matches(&self.distinct[id], needle) {
                    out.push(id);
                }
            }
            return out;
        }
        let c = &needle.chars;
        if c.len() < 4 {
            return out;
        }
        let mut seen: HashSet<usize> = out.iter().copied().collect();
        let mut check_bucket = |bucket: Option<&Vec<usize>>| {
            let Some(list) = bucket else { return };
            for &id in list {
                if seen.insert(id) && mention_token_entry_matches(&self.distinct[id], needle) {
                    out.push(id);
                }
            }
        };
        check_bucket(self.prefix2.get(&(c[0], c[1])));
        check_bucket(self.suffix2.get(&(c[c.len() - 2], c[c.len() - 1])));
        if c.len() >= 8 {
            for w in c.windows(3) {
                check_bucket(self.trigrams.get(&(w[0], w[1], w[2])));
            }
        }
        out
    }

    pub fn mentions_name(&self, kind: EntityKind, needle: &str) -> bool {
        if !is_name_kind(kind) || self.token_ids.is_empty() {
            return false;
        }
        let needle_tokens = tokenize_entries(kind, needle);
        if needle_tokens.is_empty() {
            return false;
        }
        if needle_tokens.len() == 1 {
            let tok = &needle_tokens[0];
            let min_len = if tok.is_cjk { 2 } else { 4 };
            if tok.chars.len() < min_len {
                return false;
            }
            return if tok.is_cjk {
                self.cjk_ids.iter().any(|&id| mention_token_entry_matches(&self.distinct[id], tok))
            } else {
                self.exact.contains_key(&tok.text)
            };
        }

        // For multi-token names, find matching distinct token IDs for each
        // needle token. If any token has zero hits in the text, bail out in O(1).
        let mut matches_per_needle: Vec<Vec<usize>> = Vec::with_capacity(needle_tokens.len());
        let mut anchor_idx = 0usize;
        let mut anchor_pos_count = usize::MAX;
        for (ni, nt) in needle_tokens.iter().enumerate() {
            let ids = self.matching_distinct_ids(nt);
            if ids.is_empty() {
                return false;
            }
            let pos_count: usize = ids.iter().map(|&id| self.positions[id].len()).sum();
            if pos_count < anchor_pos_count {
                anchor_pos_count = pos_count;
                anchor_idx = ni;
            }
            matches_per_needle.push(ids);
        }

        let win_len = (needle_tokens.len() + 2).min(self.token_ids.len());
        let max_start = self.token_ids.len().saturating_sub(win_len);
        let mut used = vec![false; win_len];

        for &anchor_tok_id in &matches_per_needle[anchor_idx] {
            for &pos in &self.positions[anchor_tok_id] {
                let lo = pos.saturating_sub(win_len - 1);
                let hi = pos.min(max_start);
                for start in lo..=hi {
                    let window = &self.token_ids[start..start + win_len];
                    used.fill(false);
                    let mut all_found = true;
                    for m_ids in &matches_per_needle {
                        if let Some(w_i) = window.iter().enumerate().position(|(i, tid)| !used[i] && m_ids.contains(tid)) {
                            used[w_i] = true;
                        } else {
                            all_found = false;
                            break;
                        }
                    }
                    if all_found {
                        return true;
                    }
                }
            }
        }
        false
    }
}

/// Tokenise a free-text haystack once for repeated [`text_tokens_mention_name`]
/// checks without stripping corporate words from surrounding prose.
pub fn text_tokens_for_mention(haystack: &str) -> Vec<String> {
    name_tokens_for(EntityKind::Person, haystack)
}

/// Check whether pre-tokenised text (`text_tokens_for_mention(haystack)`)
/// contains a cross-script / folded / legal-form-normalised mention of `needle`.
pub fn text_tokens_mention_name(hay_tokens: &[String], kind: EntityKind, needle: &str) -> bool {
    if !is_name_kind(kind) || hay_tokens.is_empty() {
        return false;
    }
    MentionIndex::from_tokens(hay_tokens).mentions_name(kind, needle)
}

/// Convenience wrapper for single-shot cross-script mention checks (e.g. quote verification).
pub fn text_mentions_name(kind: EntityKind, haystack: &str, needle: &str) -> bool {
    if !is_name_kind(kind) {
        return false;
    }
    MentionIndex::new(haystack).mentions_name(kind, needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_across_scripts_legal_forms_order_and_initials() {
        for (a, b) in [
            ("Игорь Лазарев", "Igor Lazarev"),
            ("Игорь Валентинович Лазарев", "Igor Lazarev"),
            ("ООО «Северный Путь»", "Severny Put LLC"),
            ("Lazarev, Igor", "Igor Lazarev"),
            ("J. Okafor", "John Okafor"),
            ("J. John", "John Jones"),
            ("MV Silver Heron", "Silver Heron"),
            ("Ходорковский", "Khodorkovsky"),
            ("Жуков", "Zhukov"),
            ("深圳市恒远贸易有限公司", "恒远贸易"),
            ("سامر الخطيب", "سامر خطيب"),
            ("سَامِر الخَطِيب", "سامر الخطيب"),
            ("أحمد الخطيب", "احمد الخطيب"),
            ("سا\u{200E}مر الخطيب", "سامر الخطيب"),
            ("Cafe\u{0301} Meridian", "Café Meridian"),
            ("Northgate Shipping Ltd", "Northgate Shipping Limited"),
        ] {
            assert!(compare_names(a, b).is_some(), "{a} vs {b} should match");
        }
    }

    #[test]
    fn rejects_different_names_and_weak_evidence() {
        for (a, b) in [
            ("Igor Lazarev", "Ruslan Akhmetov"),
            ("J. O.", "John Okafor"),
            ("John", "John Okafor"),
            ("Smith", "Jane Smith"),
            ("Moscow", "Moscow Logistics Ltd"),
            ("Женя", "Iena"),
            ("Calder Freight LLC", "Northgate Shipping Ltd"),
            ("Ltd", "Acme Ltd"),
            ("陈国栋", "刘美玲"),
            ("Ivan", "Ivanov Holdings"),
        ] {
            assert!(compare_names(a, b).is_none(), "{a} vs {b} should not match");
        }
        // `zh` preserves its consonant (`z`) rather than collapsing through `j` -> `i`.
        assert_eq!(name_tokens("Жуков"), vec!["zukov"]);
        // Corporate abbreviations like `Ip` must never be stripped from people's names.
        assert_eq!(name_tokens_for(EntityKind::Person, "Donnie Ip"), vec!["donie", "ip"]);
        assert!(compare_names_for(EntityKind::Person, "Donnie Ip", "Donnie Yen").is_none());
    }

    #[test]
    fn text_mentions_name_handles_cross_script_patronymics_and_rejects_scattered_words() {
        assert!(text_mentions_name(
            EntityKind::Person,
            "По данным реестра, Игорь Валентинович Лазарев является директором ООО «Северный Путь».",
            "Igor Lazarev"
        ));
        assert!(text_mentions_name(
            EntityKind::Organisation,
            "По данным реестра, Игорь Валентинович Лазарев является директором ООО «Северный Путь».",
            "Severny Put LLC"
        ));
        assert!(text_mentions_name(
            EntityKind::Person,
            "أكد سَامِر الخَطِيب تحويل المبلغ أمس.",
            "سامر الخطيب"
        ));
        assert!(text_mentions_name(
            EntityKind::Organisation,
            "深圳市恒远贸易有限公司 signed the customs declaration.",
            "恒远贸易"
        ));
        // Scattered words separated by many unrelated words must NOT falsely match.
        assert!(!text_mentions_name(
            EntityKind::Person,
            "Igor walked into the building while five completely unrelated consultants reviewed a report by Lazarev.",
            "Igor Lazarev"
        ));
        // Short 3-letter single-word names must not match casually.
        assert!(!text_mentions_name(EntityKind::Organisation, "The red fox jumped.", "Fox"));
    }
}
