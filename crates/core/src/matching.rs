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

/// How two words relate: equal, a spelling variant, or an initial.
fn token_match(a: &str, b: &str) -> Option<&'static str> {
    if a == b {
        return Some("same");
    }
    let (ca, cb): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    // "J" (from "J.") against "John".
    if (ca.len() == 1 && cb.len() > 1 && cb[0] == ca[0]) || (cb.len() == 1 && ca.len() > 1 && ca[0] == cb[0]) {
        return Some("initial");
    }
    // Chinese: one name contained in the other ("恒远贸易" in "深圳市恒远贸易").
    if ca.iter().all(|c| is_cjk(*c)) && cb.iter().all(|c| is_cjk(*c)) {
        let (short, long) = if ca.len() <= cb.len() { (a, b) } else { (b, a) };
        return (short.chars().count() >= 2 && long.contains(short)).then_some("contained");
    }
    let longest = ca.len().max(cb.len());
    if ca.len().min(cb.len()) < 4 {
        return None;
    }
    // One edit per five letters.
    (levenshtein(&ca, &cb) * 5 <= longest).then_some("spelling")
}

/// Whether two names probably refer to the same thing, and why.
pub fn compare_names(a: &str, b: &str) -> Option<String> {
    compare_names_for(EntityKind::Other, a, b)
}

/// Kind-aware name comparison (avoids stripping corporate legal forms from people's names).
pub fn compare_names_for(kind: EntityKind, a: &str, b: &str) -> Option<String> {
    let (ta, tb) = (name_tokens_for(kind, a), name_tokens_for(kind, b));
    if ta.is_empty() || tb.is_empty() {
        return None;
    }
    let (short, long) = if ta.len() <= tb.len() { (&ta, &tb) } else { (&tb, &ta) };
    // A single non-CJK word must not match a multi-word name ("John" must not
    // suggest every "John <surname>", nor "Moscow" every "Moscow Shipping Ltd").
    if short.len() == 1 && long.len() > 1 && !short[0].chars().all(is_cjk) {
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
                let h = token_match(s, l)?;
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
    if initials == short.len() || (short.len() == 1 && short[0].chars().count() < 4 && !short[0].chars().any(is_cjk)) {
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

/// Existing, non-rejected entities in `case` that a proposed name probably
/// refers to, best first. Exact matches are left out: the Review Queue
/// already merges those on accept.
pub fn possible_matches(case: &Case, kind: EntityKind, value: &str, label: Option<&str>) -> Vec<PossibleMatch> {
    if !is_name_kind(kind) {
        return Vec::new();
    }
    let exact: Option<Id> = case.find_entity(kind, value).map(|e| e.id);
    let names: Vec<&str> = [Some(value), label].into_iter().flatten().filter(|s| !s.trim().is_empty()).collect();
    let mut out: Vec<(usize, PossibleMatch)> = Vec::new();
    for e in &case.entities {
        if Some(e.id) == exact || e.review.status == ReviewStatus::Rejected || !kinds_compatible(kind, e.kind) {
            continue;
        }
        let effective_kind = if kind != EntityKind::Other { kind } else { e.kind };
        let aliases = e.properties.iter().filter(|p| p.key == "alias").map(|p| p.value.as_str());
        let theirs: Vec<&str> = [e.value.as_str(), e.label.as_str()].into_iter().chain(aliases).collect();
        let best = names
            .iter()
            .flat_map(|n| theirs.iter().filter_map(move |t| compare_names_for(effective_kind, n, t)))
            // Prefer the reason with fewest caveats.
            .min_by_key(|r| r.matches(';').count() + usize::from(r.contains("words match")) * 2);
        if let Some(reason) = best {
            let rank = reason.matches(';').count() + usize::from(reason.contains("words match")) * 2;
            out.push((rank, PossibleMatch { entity_id: e.id, label: e.label.clone(), reason }));
        }
    }
    out.sort_by_key(|(rank, _)| *rank);
    out.into_iter().take(MAX_MATCHES).map(|(_, m)| m).collect()
}

fn mention_token_matches(hay_tok: &str, needle_tok: &str) -> bool {
    if hay_tok == needle_tok {
        return true;
    }
    let (ha, na): (Vec<char>, Vec<char>) = (hay_tok.chars().collect(), needle_tok.chars().collect());
    if ha.iter().all(|c| is_cjk(*c)) && na.iter().all(|c| is_cjk(*c)) {
        return na.len() >= 2 && ha.len() >= na.len() && hay_tok.contains(needle_tok);
    }
    if ha.len().min(na.len()) < 4 {
        return false;
    }
    let longest = ha.len().max(na.len());
    levenshtein(&ha, &na) * 5 <= longest
}

/// Tokenise a free-text haystack once for repeated [`text_tokens_mention_name`]
/// checks without stripping corporate words from surrounding prose.
pub fn text_tokens_for_mention(haystack: &str) -> Vec<String> {
    name_tokens_for(EntityKind::Person, haystack)
}

/// Check whether pre-tokenised text (`text_tokens_for_mention(haystack)`)
/// contains a cross-script / folded / legal-form-normalised mention of `needle`.
///
/// Requires either:
/// - a single CJK token of ≥2 characters,
/// - a single non-CJK token of ≥4 characters (exact folded token match only), or
/// - a multi-token name where every token of `needle` matches a distinct token
///   within a tight sliding window (`needle_tokens.len() + 2`) of the text
///   (so `"Игорь Валентинович Лазарев"` matches `"Igor Lazarev"` and
///   `"ООО «Северный Путь»"` matches `"Severny Put LLC"` without matching
///   unrelated words scattered paragraphs apart).
pub fn text_tokens_mention_name(hay_tokens: &[String], kind: EntityKind, needle: &str) -> bool {
    if !is_name_kind(kind) || hay_tokens.is_empty() {
        return false;
    }
    let needle_tokens = name_tokens_for(kind, needle);
    if needle_tokens.is_empty() {
        return false;
    }
    if needle_tokens.len() == 1 {
        let tok = &needle_tokens[0];
        let is_cjk_tok = tok.chars().all(is_cjk);
        let min_len = if is_cjk_tok { 2 } else { 4 };
        if tok.chars().count() < min_len {
            return false;
        }
        return hay_tokens.iter().any(|h| {
            if is_cjk_tok {
                mention_token_matches(h, tok)
            } else {
                h == tok
            }
        });
    }
    let win_len = (needle_tokens.len() + 2).min(hay_tokens.len());
    let mut used = vec![false; win_len];
    for start in 0..=hay_tokens.len().saturating_sub(win_len) {
        let window = &hay_tokens[start..start + win_len];
        used.fill(false);
        let mut all_found = true;
        for nt in &needle_tokens {
            if let Some(pos) = window.iter().enumerate().position(|(i, ht)| !used[i] && mention_token_matches(ht, nt)) {
                used[pos] = true;
            } else {
                all_found = false;
                break;
            }
        }
        if all_found {
            return true;
        }
    }
    false
}

/// Convenience wrapper for single-shot cross-script mention checks (e.g. quote verification).
pub fn text_mentions_name(kind: EntityKind, haystack: &str, needle: &str) -> bool {
    if !is_name_kind(kind) {
        return false;
    }
    let hay_tokens = text_tokens_for_mention(haystack);
    text_tokens_mention_name(&hay_tokens, kind, needle)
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
