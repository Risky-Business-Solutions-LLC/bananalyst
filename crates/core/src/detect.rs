//! What a pasted or typed value is.
//!
//! One value ("harborlane.example", "+44 20 7946 0958", "@harbor_ops",
//! "Harbor Lane Holdings Ltd") is classified as a single item. A block of
//! text with several values yields a list of candidates for the analyst to
//! tick. Checksummed and well-formed indicators (emails, URLs, IPs, IBANs,
//! crypto addresses, hashes, CVE IDs) come from [`crate::extract`] and are
//! certain; names and usernames are guesses, marked `sure: false` so the app
//! makes the type one click to change.

use once_cell::sync::Lazy;
use regex::Regex;

use crate::extract::{self, ExtractOptions, Found};
use crate::model::EntityKind;

#[derive(Clone, Debug, PartialEq)]
pub struct Candidate {
    pub kind: EntityKind,
    pub value: String,
    pub label: Option<String>,
    /// False when the type is a guess (names, plain words).
    pub sure: bool,
    /// For a national-format phone number: the country assumed.
    pub assumed_country: Option<String>,
    pub properties: Vec<(String, String)>,
}

impl Candidate {
    fn new(kind: EntityKind, value: &str, sure: bool) -> Candidate {
        Candidate { kind, value: kind.normalise(value), label: None, sure, assumed_country: None, properties: Vec::new() }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Pasted {
    Nothing,
    One(Candidate),
    Many(Vec<Candidate>),
}

/// Legal-form words that mark an organisation name. The list covers common
/// English, European and Asian forms; matching is on whole words.
const COMPANY_SUFFIXES: &[&str] = &[
    "ltd", "ltd.", "limited", "llc", "l.l.c.", "llp", "lp", "inc", "inc.", "incorporated", "corp", "corp.", "corporation", "co.", "plc",
    "gmbh", "ag", "kg", "se", "sa", "s.a.", "sas", "sarl", "s.a.r.l.", "srl", "s.r.l.", "spa", "s.p.a.", "bv", "b.v.", "nv", "n.v.", "oy", "ab",
    "as", "a/s", "aps", "pty", "pte", "bhd", "sdn", "kk", "k.k.", "fze", "fzco", "fzc", "dmcc", "ooo", "jsc", "pjsc", "zao", "oao", "sp.", "z.o.o.",
];

/// Words that suggest an organisation without proving it.
const COMPANY_WORDS: &[&str] = &[
    "holdings", "holding", "group", "trading", "capital", "partners", "foundation", "ministry", "university", "association", "company",
    "bank", "trust", "fund", "ventures", "investments", "industries", "international", "services", "solutions", "consulting", "logistics",
    "enterprises", "agency", "council", "institute", "exchange", "labs", "technologies", "systems",
];

static USERNAME_AT: Lazy<Regex> = Lazy::new(|| Regex::new(r"^@([A-Za-z0-9_.]{1,40})$").expect("regex"));
static USERNAME_IN_TEXT: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?:^|[\s(\[,;])@([A-Za-z0-9_]{2,30})\b").expect("regex"));
static PLAIN_TOKEN: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[A-Za-z0-9_.\-]{2,40}$").expect("regex"));
static NAME_WORD: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\p{Lu}[\p{L}'’\-.]*$").expect("regex"));

/// Classify one value. Always returns a candidate: the most likely type,
/// with `sure` saying whether it is certain.
pub fn classify(text: &str, opts: &ExtractOptions) -> Candidate {
    let t = text.trim();
    let refanged = extract::refang(t);
    let r = refanged.trim();
    // An indicator that covers the whole value.
    let finds = extract::extract_with(r, opts);
    let whole = |x: &&extract::Extracted| x.span.0 == 0 && r[x.span.1..].trim_matches(|c: char| ".,;:!?)'\"".contains(c)).is_empty();
    let priority = [Found::Url, Found::Email, Found::Iban, Found::Card, Found::Lei, Found::Isin, Found::Ifsc, Found::Imo, Found::Bitcoin, Found::Ethereum, Found::Tron, Found::Monero, Found::Solana, Found::Vin, Found::Cashtag, Found::Cve, Found::Sha512, Found::Sha256, Found::Sha1, Found::Md5, Found::Ipv6, Found::Ipv4, Found::Phone, Found::Domain];
    for f in priority {
        if let Some(x) = finds.iter().filter(whole).find(|x| x.found == f) {
            // No checksum (Solana, VIN, $cashtag): the type is offered as a guess.
            let mut c = Candidate::new(f.entity_kind().refined(&x.value), &x.value, !matches!(f, Found::Solana | Found::Vin | Found::Cashtag));
            c.assumed_country = x.assumed_country.clone();
            if let Some(cc) = &x.assumed_country {
                c.properties.push(("phone.format".into(), "national".into()));
                c.properties.push(("phone.country_assumed".into(), format!("{cc} (unconfirmed: check the country)")));
                c.sure = false;
            }
            c.properties.extend(extract::extra_props(f, &x.value));
            return c;
        }
    }
    if let Some(m) = USERNAME_AT.captures(r) {
        return Candidate::new(EntityKind::Username, &m[1], true);
    }
    let words: Vec<&str> = r.split_whitespace().collect();
    let lower: Vec<String> = words.iter().map(|w| w.to_lowercase().trim_matches(',').to_string()).collect();
    if words.len() >= 2 && lower.iter().skip(1).any(|w| COMPANY_SUFFIXES.contains(&w.as_str())) {
        return Candidate::new(EntityKind::Organisation, r, true);
    }
    if words.len() >= 2 && lower.iter().any(|w| COMPANY_WORDS.contains(&w.as_str())) {
        return Candidate::new(EntityKind::Organisation, r, false);
    }
    if (2..=4).contains(&words.len()) && words.iter().all(|w| NAME_WORD.is_match(w)) {
        return Candidate::new(EntityKind::Person, r, false);
    }
    if words.len() == 1 && PLAIN_TOKEN.is_match(r) && r.chars().any(|c| c.is_ascii_alphabetic()) {
        return Candidate::new(EntityKind::Username, r, false);
    }
    if words.len() >= 2 && words.len() <= 8 && r.len() <= 80 {
        return Candidate::new(EntityKind::Organisation, r, false);
    }
    Candidate::new(EntityKind::Other, &crate::util::shorten(r, 200), false)
}

/// ISO 17442 LEI check digits (ISO 7064 mod 97-10, as for IBANs).
pub fn lei_valid(lei: &str) -> bool {
    if lei.len() != 20 || !lei.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
        return false;
    }
    let mut rem: u32 = 0;
    for c in lei.chars() {
        let digits = if c.is_ascii_digit() { (c as u32 - '0' as u32).to_string() } else { (c as u32 - 'A' as u32 + 10).to_string() };
        for d in digits.chars() {
            rem = (rem * 10 + d.to_digit(10).unwrap_or(0)) % 97;
        }
    }
    rem == 1
}

/// What a paste contains: nothing, one value, or a list of candidates.
pub fn detect(text: &str, opts: &ExtractOptions) -> Pasted {
    let t = text.trim();
    if t.is_empty() {
        return Pasted::Nothing;
    }
    let single_line = !t.contains('\n');
    if single_line && t.len() <= 200 {
        let c = classify(t, opts);
        // A guess is only used when the line holds no indicators; a sentence
        // with indicators in it is a block.
        if c.sure || extract::extract_with(t, opts).is_empty() && !USERNAME_IN_TEXT.is_match(t) {
            return Pasted::One(c);
        }
    }
    let mut out: Vec<Candidate> = Vec::new();
    let push = |c: Candidate, out: &mut Vec<Candidate>| {
        if !c.value.is_empty() && !out.iter().any(|o| o.kind == c.kind && o.value == c.value) {
            out.push(c);
        }
    };
    for x in extract::extract_with(t, opts) {
        let mut c = Candidate::new(x.found.entity_kind().refined(&x.value), &x.value, x.assumed_country.is_none() && !matches!(x.found, Found::Solana | Found::Vin | Found::Cashtag));
        c.properties.extend(extract::extra_props(x.found, &x.value));
        if let Some(cc) = &x.assumed_country {
            c.assumed_country = Some(cc.clone());
            c.properties.push(("phone.format".into(), "national".into()));
            c.properties.push(("phone.country_assumed".into(), format!("{cc} (unconfirmed: check the country)")));
        }
        push(c, &mut out);
    }
    for m in USERNAME_IN_TEXT.captures_iter(t) {
        push(Candidate::new(EntityKind::Username, &m[1], true), &mut out);
    }
    // A list with one value per line: names, companies and usernames too.
    if !single_line {
        for line in t.lines().map(str::trim).filter(|l| !l.is_empty() && l.len() <= 80).take(2000) {
            if !extract::extract_with(line, opts).is_empty() || line.starts_with('@') {
                continue;
            }
            let c = classify(line, opts);
            if c.kind != EntityKind::Other {
                push(c, &mut out);
            }
        }
    }
    match out.len() {
        0 => Pasted::Nothing,
        1 => Pasted::One(out.remove(0)),
        _ => Pasted::Many(out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(s: &str) -> Candidate {
        match detect(s, &ExtractOptions::default()) {
            Pasted::One(c) => c,
            other => panic!("{s}: expected one value, got {other:?}"),
        }
    }

    #[test]
    fn lei_check_digits() {
        // ISO 17442 example from the GLEIF documentation format.
        assert!(lei_valid("5493001KJTIIGC8Y1R12"));
        assert!(!lei_valid("5493001KJTIIGC8Y1R13"));
    }

    #[test]
    fn single_values() {
        assert_eq!(one("harborlane.example").kind, EntityKind::Domain);
        assert_eq!(one("ops@harborlane.example").kind, EntityKind::Email);
        assert_eq!(one("https://harborlane.example/about").kind, EntityKind::Url);
        assert_eq!(one("hxxps://harborlane[.]example").kind, EntityKind::Url);
        assert_eq!(one("192.0.2.7").kind, EntityKind::IpAddress);
        assert_eq!(one("+44 20 7946 0958").kind, EntityKind::PhoneNumber);
        assert_eq!(one("CVE-2024-3094").kind, EntityKind::Cve);
        assert_eq!(one("GB82 WEST 1234 5698 7654 32").kind, EntityKind::Iban);
        assert_eq!(one("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq").kind, EntityKind::BitcoinAddress);
        assert_eq!(one("d41d8cd98f00b204e9800998ecf8427e").kind, EntityKind::Hash);
        let u = one("@harbor_ops");
        assert_eq!((u.kind, u.value.as_str(), u.sure), (EntityKind::Username, "harbor_ops", true));
        let org = one("Harbor Lane Holdings Ltd");
        assert_eq!((org.kind, org.sure), (EntityKind::Organisation, true));
        let person = one("Jane Okafor");
        assert_eq!((person.kind, person.sure), (EntityKind::Person, false));
        let handle = one("harbor_ops");
        assert_eq!((handle.kind, handle.sure), (EntityKind::Username, false));
    }

    #[test]
    fn national_number_needs_country_and_is_unsure() {
        let c = classify("020 7946 0958", &ExtractOptions { default_country: Some("GB".into()) });
        assert_eq!(c.kind, EntityKind::PhoneNumber);
        assert_eq!(c.value, "+442079460958");
        assert!(!c.sure);
    }

    #[test]
    fn blocks_give_candidates() {
        let text = "Contact ops@harborlane.example or call +44 20 7946 0958.\nWallet: bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\nTwitter: @harbor_ops";
        let Pasted::Many(c) = detect(text, &ExtractOptions::default()) else { panic!("expected many") };
        let kinds: Vec<EntityKind> = c.iter().map(|c| c.kind).collect();
        for k in [EntityKind::Email, EntityKind::PhoneNumber, EntityKind::BitcoinAddress, EntityKind::Username, EntityKind::Domain] {
            assert!(kinds.contains(&k), "missing {k:?} in {kinds:?}");
        }
        // A list of names, one per line.
        let Pasted::Many(names) = detect("Jane Okafor\nHarbor Lane Holdings Ltd\n@harbor_ops", &ExtractOptions::default()) else { panic!() };
        assert_eq!(names.len(), 3);
        assert!(matches!(detect("   ", &ExtractOptions::default()), Pasted::Nothing));
    }
}
