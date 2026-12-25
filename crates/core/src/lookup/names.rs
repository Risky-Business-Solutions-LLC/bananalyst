//! Comparing names, so that a lookup never hands one organisation's or
//! person's details to another.
//!
//! A register searched by name answers with whatever comes close, and some
//! answer with documents that only mention the name. A record belongs to the
//! searched item only when it carries the same name and no other record in the
//! answer does. Everything else is proposed as a possible match: an item of
//! its own, which the analyst can confirm or reject.
//!
//! The comparison is strict on purpose. A missed match costs the analyst one
//! click; a wrong one puts a stranger's tax number in the case.

use crate::model::EntityKind;

/// Legal endings, and the form each one stands for. Two spellings of one form
/// are equal ("Limited" and "Ltd"). Two different forms are not ("Ltd" and
/// "Inc"): those are different companies.
const LEGAL_FORMS: &[(&str, &str)] = &[
    ("inc", "inc"),
    ("incorporated", "inc"),
    ("corp", "corp"),
    ("corporation", "corp"),
    ("co", "co"),
    ("company", "co"),
    ("ltd", "ltd"),
    ("limited", "ltd"),
    ("llc", "llc"),
    ("llp", "llp"),
    ("lp", "lp"),
    ("plc", "plc"),
    ("sa", "sa"),
    ("sas", "sas"),
    ("sasu", "sasu"),
    ("sarl", "sarl"),
    ("srl", "srl"),
    ("spa", "spa"),
    ("ag", "ag"),
    ("gmbh", "gmbh"),
    ("kg", "kg"),
    ("se", "se"),
    ("nv", "nv"),
    ("bv", "bv"),
    ("ab", "ab"),
    ("as", "as"),
    ("asa", "asa"),
    ("aps", "aps"),
    ("oy", "oy"),
    ("oyj", "oyj"),
    ("pty", "pty"),
    ("pte", "pte"),
    ("kk", "kk"),
    ("ooo", "ooo"),
];

/// Titles that say nothing about who a person is.
const TITLES: &[&str] = &["mr", "mrs", "ms", "miss", "dr", "prof"];

/// Lower-case a letter and drop its accent: registers often write names in
/// plain capitals ("SOCIETE GENERALE").
fn fold_into(out: &mut String, c: char) {
    for c in c.to_lowercase() {
        out.push_str(match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => "a",
            'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
            'ď' | 'đ' | 'ð' => "d",
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
            'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
            'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => "i",
            'ĺ' | 'ļ' | 'ľ' | 'ł' => "l",
            'ñ' | 'ń' | 'ņ' | 'ň' => "n",
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => "o",
            'ŕ' | 'ŗ' | 'ř' => "r",
            'ś' | 'ŝ' | 'ş' | 'š' | 'ș' => "s",
            'ţ' | 'ť' | 'ț' => "t",
            'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
            'ý' | 'ÿ' => "y",
            'ź' | 'ż' | 'ž' => "z",
            'æ' => "ae",
            'œ' => "oe",
            'ß' => "ss",
            // The dot that lower-casing "İ" leaves behind.
            '\u{307}' => "",
            c => {
                out.push(c);
                continue;
            }
        });
    }
}

/// The words of a name in lower case, without accents or punctuation. Dots
/// and apostrophes join ("S.A." is "sa", "McDonald's" is "mcdonalds"); other
/// marks separate. Single letters in a row are one word ("L. P." is "lp").
fn words(name: &str) -> Vec<String> {
    let mut raw: Vec<String> = vec![String::new()];
    for c in name.chars() {
        match c {
            '&' | '+' => raw.extend(["and".to_string(), String::new()]),
            '.' | '\'' | '\u{2019}' | '\u{b4}' | '`' => {}
            c if c.is_alphanumeric() || c == '\u{307}' => fold_into(raw.last_mut().expect("never empty"), c),
            _ => raw.push(String::new()),
        }
    }
    let mut out: Vec<String> = Vec::new();
    let mut joining = false;
    for w in raw.into_iter().filter(|w| !w.is_empty()) {
        let single = w.chars().count() == 1;
        match out.last_mut() {
            Some(last) if joining && single => last.push_str(&w),
            _ => out.push(w),
        }
        joining = single;
    }
    out
}

/// A name split into what identifies the organisation and its legal ending.
fn organisation_parts(name: &str) -> (String, Vec<&'static str>) {
    let mut w = words(name);
    if w.len() > 1 && w[0] == "the" {
        w.remove(0);
    }
    if w.len() > 1 && w.last().is_some_and(|l| l == "the") {
        w.pop();
    }
    let all = w.concat();
    let mut forms = Vec::new();
    while let Some(last) = w.last() {
        if let Some((_, form)) = LEGAL_FORMS.iter().find(|(s, _)| s == last) {
            forms.insert(0, *form);
        } else if last != "and" || forms.is_empty() {
            break;
        }
        w.pop();
    }
    // A name made of nothing but legal words ("The Limited") is kept whole.
    if w.is_empty() { (all, Vec::new()) } else { (w.concat(), forms) }
}

/// True when two names are the same organisation's: equal apart from case,
/// accents, punctuation, spacing and how the legal ending is spelled. An
/// ending that only one of the names has does not count against it.
pub fn same_organisation(a: &str, b: &str) -> bool {
    let ((core_a, forms_a), (core_b, forms_b)) = (organisation_parts(a), organisation_parts(b));
    !core_a.is_empty() && core_a == core_b && (forms_a == forms_b || forms_a.is_empty() || forms_b.is_empty())
}

/// The words of a person's name in the order they are spoken: "SMITH, JOHN A"
/// is "john a smith". Titles are dropped.
fn person_key(name: &str) -> String {
    let ordered = match name.split_once(',') {
        Some((last, first)) if words(first).iter().any(|w| !matches!(w.as_str(), "jr" | "sr" | "ii" | "iii" | "iv")) => format!("{first} {last}"),
        _ => name.to_string(),
    };
    words(&ordered).into_iter().filter(|w| !TITLES.contains(&w.as_str())).collect()
}

/// True when two names are written the same apart from order ("SMITH, JOHN"
/// and "John Smith"), case, accents, punctuation and titles. Two people can
/// still share a name, so check that only one record carries it.
pub fn same_person(a: &str, b: &str) -> bool {
    let (a, b) = (person_key(a), person_key(b));
    !a.is_empty() && a == b
}

/// True when two ship names are equal apart from case, accents, spacing and
/// punctuation. A ship has no legal ending: "NORTH STAR CO" is another ship
/// than "NORTH STAR".
pub fn same_ship(a: &str, b: &str) -> bool {
    let (a, b) = (words(a).concat(), words(b).concat());
    !a.is_empty() && a == b
}

/// How to compare the names of two items of this kind.
pub fn same_name(kind: EntityKind) -> fn(&str, &str) -> bool {
    if kind == EntityKind::Person { same_person } else { same_organisation }
}

/// True when every word of `searched` starts a word of `name`: how registers
/// match a search ("John Smith" finds "John Allen Smithson").
pub fn name_within(searched: &str, name: &str) -> bool {
    let (searched, name) = (words(searched), words(name));
    !searched.is_empty() && searched.iter().all(|s| name.iter().any(|n| n.starts_with(s.as_str())))
}

/// What a search by name came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Found<T> {
    /// One record carries the searched name: its details belong to the item.
    One(T),
    /// None does, or several do (`same` of them). The candidates become
    /// possible matches: those with the name if there are any, else all.
    Unsettled { candidates: Vec<T>, same: usize },
}

/// Pick the record a name search is about, if the answer settles it.
pub fn settle<T>(records: Vec<T>, is_same: impl Fn(&T) -> bool) -> Found<T> {
    let (mut same, others): (Vec<T>, Vec<T>) = records.into_iter().partition(|r| is_same(r));
    match same.len() {
        1 => Found::One(same.remove(0)),
        0 => Found::Unsettled { candidates: others, same: 0 },
        n => Found::Unsettled { candidates: same, same: n },
    }
}

/// What to tell the analyst when a search settled nothing: `same` records
/// carry the name (or number), and `listed` of `total` are proposed as possible
/// matches.
pub fn unsettled_note(register: &str, name: &str, same: usize, listed: usize, total: usize) -> String {
    let what = if name.chars().all(|c| c.is_ascii_digit()) { "number" } else { "name" };
    let found = match same {
        0 => format!("{register} has no record under exactly the {what} '{name}'."),
        n => format!("{register} has {n} records under the {what} '{name}'."),
    };
    let which = if listed < total { format!("The first {listed} of {total} it returned") } else { "Those it returned".into() };
    format!("{found} {which} are listed as possible matches, and none of their details were added to this item.")
}

/// The name of a record's item. In a case, items with equal names are one
/// item, so when `taken` (the names that have to stay apart, this one included)
/// holds the name twice, `mark` is added: a register number or a place.
pub fn own_name(name: &str, mark: &str, taken: &[&str], same: fn(&str, &str) -> bool) -> String {
    if mark.is_empty() || taken.iter().filter(|t| same(t, name)).count() < 2 {
        name.to_string()
    } else {
        format!("{name} ({mark})")
    }
}

/// A name and the mark that [`own_name`] added to it, if any.
pub fn split_mark(value: &str) -> (&str, Option<&str>) {
    let v = value.trim();
    match v.strip_suffix(')').and_then(|s| s.rsplit_once('(')) {
        Some((name, mark)) if !name.trim().is_empty() => (name.trim_end(), Some(mark)),
        _ => (v, None),
    }
}

/// The register number that [`own_name`] added to a name, so that a lookup run
/// on such an item opens the right record: "0000320193" for "Apple Inc. (CIK
/// 0000320193)" and the prefix "CIK ".
pub fn number_in_name<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    split_mark(value).1?.strip_prefix(prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spelling_differences_do_not_matter() {
        for (a, b) in [
            ("NVIDIA CORPORATION", "Nvidia Corp"),
            ("NVIDIA", "NVIDIA CORP"),
            ("Harbor Lane Limited", "HARBOR LANE LTD."),
            ("The Coca-Cola Company", "COCA COLA CO"),
            ("Amazon.com, Inc.", "AMAZON COM INC"),
            ("JPMorgan Chase", "JPMORGAN CHASE & CO"),
            ("AT&T Inc.", "AT & T INC"),
            ("Société Générale S.A.", "SOCIETE GENERALE SA"),
            ("Blackstone L.P.", "BLACKSTONE L P"),
            ("Huawei Technologies Co., Ltd.", "HUAWEI TECHNOLOGIES CO LTD"),
            ("McDonald's Corporation", "MCDONALDS CORP"),
            ("Hope Foundation", "HOPE FOUNDATION INC"),
            ("ООО Ромашка", "ооо ромашка"),
            ("İstanbul Gaz A.Ş.", "ISTANBUL GAZ AS"),
            ("株式会社サンプル", "株式会社サンプル"),
        ] {
            assert!(same_organisation(a, b) && same_organisation(b, a), "{a:?} and {b:?} are the same");
        }
    }

    #[test]
    fn different_organisations_stay_apart() {
        for (a, b) in [
            ("Harbor Lane Ltd", "Apple Inc."),
            ("Harbor Lane Ltd", "Harbor Lane Inc"),
            ("Harbor Lane Ltd", "Harbor Lane Holdings Ltd"),
            ("Hope Foundation", "HOPE FOUNDATION OF OHIO"),
            ("Hope Foundation", "NEW HOPE FOUNDATION"),
            ("Apple", "Applebee's International Inc"),
            ("The Limited", "Limited Partnership Co"),
            ("", ""),
            ("...", "---"),
        ] {
            assert!(!same_organisation(a, b) && !same_organisation(b, a), "{a:?} and {b:?} are not the same");
        }
    }

    #[test]
    fn people_are_compared_in_any_order() {
        for (a, b) in [
            ("Jen-Hsun Huang", "HUANG, JEN-HSUN"),
            ("Jen-Hsun Huang", "HUANG, JEN HSUN"),
            ("Dr. José Núñez", "NUNEZ, JOSE"),
            ("John A. Smith", "SMITH, JOHN A MR."),
            ("John Smith Jr.", "John Smith, Jr"),
        ] {
            assert!(same_person(a, b) && same_person(b, a), "{a:?} and {b:?} are written the same");
        }
        for (a, b) in [("John Smith", "SMITH, JOHN A"), ("John Smith", "SMITH, JOHNATHAN"), ("John Smith", "John Smith Jr."), ("John Smith", "SMITH, JANE"), ("", ",")] {
            assert!(!same_person(a, b) && !same_person(b, a), "{a:?} and {b:?} are not");
        }
    }

    #[test]
    fn ships_are_compared_by_their_whole_name() {
        for (a, b) in [("DON TITO", "DONTITO"), ("Ever Given", "EVER GIVEN"), ("Ocean Star 7", "OCEAN STAR-7"), ("São Jorge", "SAO JORGE")] {
            assert!(same_ship(a, b) && same_ship(b, a), "{a:?} and {b:?} are the same");
        }
        for (a, b) in [("OCEAN STAR", "OCEAN STAR 7"), ("NORTH STAR", "NORTH STAR CO"), ("LUCKY", "LUCKY LADY"), ("", "")] {
            assert!(!same_ship(a, b) && !same_ship(b, a), "{a:?} and {b:?} are not the same");
        }
    }

    #[test]
    fn a_search_is_settled_by_one_record_only() {
        let run = |records: &[&'static str]| settle(records.to_vec(), |r| same_organisation(r, "Hope Foundation"));
        assert_eq!(run(&["Hope Foundation of Ohio", "HOPE FOUNDATION INC"]), Found::One("HOPE FOUNDATION INC"));
        assert_eq!(run(&["Hope Foundation of Ohio", "Hope House"]), Found::Unsettled { candidates: vec!["Hope Foundation of Ohio", "Hope House"], same: 0 });
        assert_eq!(
            run(&["Hope Foundation", "Hope Foundation of Ohio", "HOPE FOUNDATION INC"]),
            Found::Unsettled { candidates: vec!["Hope Foundation", "HOPE FOUNDATION INC"], same: 2 }
        );
        assert_eq!(run(&[]), Found::Unsettled { candidates: vec![], same: 0 });
    }

    #[test]
    fn records_with_one_name_stay_apart() {
        let taken = ["Hope Foundation", "HOPE FOUNDATION", "Hope House"];
        let marked = own_name("HOPE FOUNDATION", "EIN 12-3456789", &taken, same_organisation);
        assert_eq!(marked, "HOPE FOUNDATION (EIN 12-3456789)");
        assert_eq!(split_mark(&marked), ("HOPE FOUNDATION", Some("EIN 12-3456789")));
        assert_eq!(number_in_name(&marked, "EIN "), Some("12-3456789"));
        assert_eq!(own_name("Hope House", "EIN 98-7654321", &taken, same_organisation), "Hope House");
        for plain in ["Hope House", "Hope House (Ohio)", "EIN 12-3456789", "(EIN 12-3456789)", "(", ")"] {
            assert_eq!(number_in_name(plain, "EIN "), None);
        }
    }
}
