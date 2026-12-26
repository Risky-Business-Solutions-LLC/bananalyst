//! Offline extractors: pull indicators out of pasted text.
//!
//! Supports emails, URLs, domains, IPv4/IPv6 addresses, international phone
//! numbers, IBANs (ISO 13616, mod-97 checked), Bitcoin addresses (Base58Check
//! and Bech32/Bech32m checked, BIP 173/350), Ethereum addresses (EIP-55
//! checked when mixed-case), MD5/SHA-1/SHA-256/SHA-512 hashes and CVE IDs.
//! Common "defanged" forms (`hxxp`, `[.]`, `(.)`, `[@]`) are read as well.
//! Nothing here touches the network.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use once_cell::sync::Lazy;
use regex::Regex;
use sha2::{Digest, Sha256};
use sha3::Keccak256;

use crate::lookup::{Draft, LookupOutput, LookupSpec};
use crate::model::{rel, Direction, EntityKind, EntityRef, Id};

pub const EXTRACTOR_ID: &str = "extract.text";
pub const EXTRACTOR_VERSION: &str = "1";

/// The pseudo-lookup spec used for extraction runs in the Review Queue.
pub fn spec() -> LookupSpec {
    LookupSpec {
        id: EXTRACTOR_ID.into(),
        name: "Text extraction".into(),
        version: EXTRACTOR_VERSION.into(),
        description: "Find emails, URLs, domains, IPs, phone numbers, IBANs, crypto addresses, hashes and CVE IDs in text.".into(),
        accepts: vec![EntityKind::Document],
        contacts_target: false,
        contact_note: "Runs on this computer only.".into(),
        source: "local".into(),
        min_interval: std::time::Duration::ZERO,
        docs: "ISO 13616, BIP 173, BIP 350, EIP-55".into(),
        suggested_grade: None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Found {
    Email,
    Url,
    Domain,
    Ipv4,
    Ipv6,
    Phone,
    Iban,
    Bitcoin,
    Ethereum,
    Tron,
    Monero,
    /// No checksum: offered as a guess.
    Solana,
    Card,
    Lei,
    Isin,
    /// 17-character format only (no universal check digit): a guess.
    Vin,
    Imo,
    Mmsi,
    Bic,
    Aba,
    SortCode,
    Bsb,
    Ifsc,
    CompanyNo,
    TaxId,
    TailNumber,
    /// Cash App $cashtag: could also be a ticker or currency, so a guess.
    Cashtag,
    Md5,
    Sha1,
    Sha256,
    Sha512,
    Cve,
}

impl Found {
    pub fn entity_kind(self) -> EntityKind {
        match self {
            Found::Email => EntityKind::Email,
            Found::Url => EntityKind::Url,
            Found::Domain => EntityKind::Domain,
            Found::Ipv4 | Found::Ipv6 => EntityKind::IpAddress,
            Found::Phone => EntityKind::PhoneNumber,
            Found::Iban => EntityKind::Iban,
            Found::Bitcoin => EntityKind::BitcoinAddress,
            Found::Ethereum => EntityKind::EthereumAddress,
            Found::Tron => EntityKind::TronAddress,
            Found::Monero => EntityKind::MoneroAddress,
            Found::Solana => EntityKind::SolanaAddress,
            Found::Card => EntityKind::PaymentCard,
            Found::Lei => EntityKind::Lei,
            Found::Isin => EntityKind::Security,
            Found::Vin => EntityKind::Vehicle,
            Found::Imo | Found::Mmsi => EntityKind::Vessel,
            Found::Bic => EntityKind::SwiftBic,
            Found::Aba | Found::SortCode | Found::Bsb | Found::Ifsc => EntityKind::BankCode,
            Found::CompanyNo => EntityKind::CompanyNumber,
            Found::TaxId => EntityKind::TaxId,
            Found::TailNumber => EntityKind::Aircraft,
            Found::Cashtag => EntityKind::PaymentAccount,
            Found::Md5 | Found::Sha1 | Found::Sha256 | Found::Sha512 => EntityKind::Hash,
            Found::Cve => EntityKind::Cve,
        }
    }
    fn extra(self) -> Option<(&'static str, &'static str)> {
        match self {
            Found::Bitcoin => Some(("chain", "bitcoin")),
            Found::Ethereum => Some(("chain", "ethereum")),
            Found::Tron => Some(("chain", "tron")),
            Found::Monero => Some(("chain", "monero")),
            Found::Solana => Some(("chain", "solana")),
            Found::Aba => Some(("bank_code.scheme", "US routing number (ABA)")),
            Found::SortCode => Some(("bank_code.scheme", "UK sort code")),
            Found::Bsb => Some(("bank_code.scheme", "AU BSB")),
            Found::Ifsc => Some(("bank_code.scheme", "IN IFSC")),
            Found::Imo => Some(("vessel.id", "IMO number")),
            Found::Mmsi => Some(("vessel.id", "MMSI")),
            Found::Cashtag => Some(("service", "Cash App")),
            Found::Md5 => Some(("algorithm", "MD5")),
            Found::Sha1 => Some(("algorithm", "SHA-1")),
            Found::Sha256 => Some(("algorithm", "SHA-256")),
            Found::Sha512 => Some(("algorithm", "SHA-512")),
            Found::Ipv4 => Some(("ip.version", "4")),
            Found::Ipv6 => Some(("ip.version", "6")),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Extracted {
    pub found: Found,
    /// Normalised value.
    pub value: String,
    /// Byte span in the (refanged) text.
    pub span: (usize, usize),
    /// The surrounding text, for the Review Queue and provenance.
    pub quote: String,
    /// How many times it occurs.
    pub count: usize,
    /// For a national-format phone number: the country assumed (unconfirmed).
    pub assumed_country: Option<String>,
}

/// Options for [`extract_with`].
#[derive(Clone, Debug, Default)]
pub struct ExtractOptions {
    /// ISO 3166 alpha-2 country used to read national-format phone numbers.
    pub default_country: Option<String>,
}

/// How national numbers are written in a country.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Dialling {
    pub calling_code: &'static str,
    /// Numbers start with a trunk prefix "0", dropped in international form.
    pub trunk_zero: bool,
    /// North American Numbering Plan: 10 digits, optional leading 1.
    pub nanp: bool,
    /// Digits in the national number (with the trunk 0, if any).
    pub digits: (usize, usize),
}

/// Calling codes (ITU-T E.164 assignments) for the countries whose
/// national formats Bananalyst can read.
pub fn calling_code(country: &str) -> Option<Dialling> {
    let t = |cc, lo, hi| Dialling { calling_code: cc, trunk_zero: true, nanp: false, digits: (lo, hi) };
    let n = |cc, lo, hi| Dialling { calling_code: cc, trunk_zero: false, nanp: false, digits: (lo, hi) };
    Some(match country.to_ascii_uppercase().as_str() {
        "US" | "CA" => Dialling { calling_code: "1", trunk_zero: false, nanp: true, digits: (10, 11) },
        "GB" => t("44", 10, 11),
        "IE" => t("353", 9, 11),
        "DE" => t("49", 9, 12),
        "FR" => t("33", 10, 10),
        "NL" => t("31", 10, 10),
        "BE" => t("32", 9, 10),
        "CH" => t("41", 10, 10),
        "AT" => t("43", 9, 13),
        "SE" => t("46", 8, 11),
        "FI" => t("358", 8, 11),
        "AU" => t("61", 10, 10),
        "NZ" => t("64", 9, 11),
        "IN" => t("91", 11, 11),
        "ZA" => t("27", 10, 10),
        "NG" => t("234", 11, 11),
        "KE" => t("254", 10, 10),
        "JP" => t("81", 10, 11),
        "TR" => t("90", 11, 11),
        "IL" => t("972", 9, 10),
        "AE" => t("971", 9, 10),
        "SA" => t("966", 10, 10),
        "CN" => t("86", 11, 12),
        "PK" => t("92", 11, 11),
        "EG" => t("20", 10, 11),
        "UA" => t("380", 10, 10),
        "IT" => n("39", 9, 11),
        "ES" => n("34", 9, 9),
        "PT" => n("351", 9, 9),
        "NO" => n("47", 8, 8),
        "DK" => n("45", 8, 8),
        "PL" => n("48", 9, 9),
        "SG" => n("65", 8, 8),
        "HK" => n("852", 8, 8),
        _ => return None,
    })
}

static NATIONAL: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?:\(\d{1,5}\)|\b\d)[\d \t().\-]{5,18}\d\b").unwrap());
static DATE_LIKE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\d{4}[-./]\d{1,2}[-./]\d{1,2}$|^\d{1,2}[-./]\d{1,2}[-./]\d{2,4}$").unwrap());

/// Read a national-format number for a country; returns E.164 form.
pub fn national_to_e164(raw: &str, d: &Dialling) -> Option<String> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    let separated = raw.chars().any(|c| matches!(c, ' ' | '-' | '.' | '(' | ')'));
    if DATE_LIKE.is_match(raw.trim()) || !(d.digits.0..=d.digits.1).contains(&digits.len()) {
        return None;
    }
    if d.nanp {
        let core = if digits.len() == 11 { digits.strip_prefix('1')? } else { digits.as_str() };
        if core.len() != 10 || !separated || matches!(core.as_bytes()[0], b'0' | b'1') || matches!(core.as_bytes()[3], b'0' | b'1') {
            return None;
        }
        return Some(format!("+1{core}"));
    }
    if d.trunk_zero {
        let rest = digits.strip_prefix('0')?;
        if rest.starts_with('0') {
            return None;
        }
        return Some(format!("+{}{rest}", d.calling_code));
    }
    if digits.starts_with('0') || !separated {
        return None;
    }
    Some(format!("+{}{digits}", d.calling_code))
}

/// Undo common defanging so indicators can be read.
pub fn refang(text: &str) -> String {
    static HXXP: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bhxxp(s?)(\[:\]|:)//").unwrap());
    static DOT: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)").unwrap());
    static AT: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\[@\]|\(@\)|\[at\]|\(at\)").unwrap());
    let t = HXXP.replace_all(text, "http$1://");
    let t = DOT.replace_all(&t, ".");
    AT.replace_all(&t, "@").into_owned()
}

static EMAIL: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\b[a-z0-9._%+\-]{1,64}@(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b").unwrap());
static URL: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?i)\b(?:https?|ftp)://[^\s<>"'`{}|\\^\[\]]+"#).unwrap());
static DOMAIN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9\-]{0,22}[a-z0-9]\b").unwrap());
static IPV4: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b").unwrap());
static IPV6: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:%[0-9a-z]+)?").unwrap());
static PHONE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\+\d[\d \t().\-]{5,22}\d").unwrap());
static IBAN: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,32}\b").unwrap());
static BTC_B58: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[13][1-9A-HJ-NP-Za-km-z]{24,33}\b").unwrap());
static BTC_BECH32: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bbc1[02-9ac-hj-np-z]{8,87}\b").unwrap());
static ETH: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b0x[0-9a-fA-F]{40}\b").unwrap());
static TRON: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b").unwrap());
static MONERO: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[48][1-9A-HJ-NP-Za-km-z]{94}(?:[1-9A-HJ-NP-Za-km-z]{11})?\b").unwrap());
static CARD: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(?:\d[ -]?){11,18}\d\b").unwrap());
static LEI_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-Z0-9]{18}[0-9]{2}\b").unwrap());
static ISIN_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-Z]{2}[A-Z0-9]{9}[0-9]\b").unwrap());
static VIN_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-HJ-NPR-Z0-9]{17}\b").unwrap());
static IMO_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bIMO[ :#-]*(\d{7})\b").unwrap());
static IFSC_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-Z]{4}0[A-Z0-9]{6}\b").unwrap());
// Identifiers without a check digit are only read next to their label.
static BIC_CTX: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\b(?:swift|bic)(?:[ /-]?(?:bic|code))?\s*[:#]?\s*([A-Za-z]{6}[A-Za-z0-9]{2}(?:[A-Za-z0-9]{3})?)\b").unwrap());
static ABA_CTX: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\b(?:routing|aba|rtn)(?:\s*(?:transit\s*)?(?:number|no\.?|#))?\s*[:#]?\s*(\d{9})\b").unwrap());
static SORT_CTX: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bsort[ -]?code\s*[:#]?\s*(\d{2}[- ]?\d{2}[- ]?\d{2})\b").unwrap());
static BSB_CTX: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bBSB(?:\s*(?:number|no\.?))?\s*[:#]?\s*(\d{3}[- ]?\d{3})\b").unwrap());
static COMPANY_CTX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(?:(?:company|registration|registered)\s+(?:no\.?|number|#)|reg\.\s*no\.?|CRN)\s*[:#]?\s*([A-Z]{0,3}\d[0-9A-Z]{3,11})\b").unwrap()
});
static TAX_CTX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(?:VAT(?:\s*(?:reg(?:istration)?\.?\s*)?(?:no\.?|number|id))?|EIN|TIN|tax\s*(?:id|identification\s*number|number|no\.?))\s*[:#]?\s*([A-Z]{0,2}\s?\d[\d .\-]{4,16}[\dA-Z])\b").unwrap()
});
static MMSI_CTX: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bMMSI\s*[:#]?\s*(\d{9})\b").unwrap());
static TAIL_CTX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(?:tail\s*(?:number|no\.?|#)|aircraft\s*reg(?:istration)?\.?)\s*[:#]?\s*([A-Z0-9]{1,2}-?[A-Z0-9]{1,5})\b").unwrap()
});
static CASHTAG: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?:^|[\s(,;])(\$[A-Za-z][A-Za-z0-9_]{0,19})\b").unwrap());
static SOLANA: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b").unwrap());
static HEX: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[0-9a-fA-F]{32,128}\b").unwrap());
static CVE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\bCVE-\d{4}-\d{4,7}\b").unwrap());

/// Endings that look like top-level domains but are almost always file names.
const FILE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jar", "py", "sh", "txt", "log", "csv", "json", "xml", "html", "htm", "php",
    "asp", "aspx", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "jpg", "jpeg", "png", "gif", "bmp", "svg", "zip", "rar",
    "7z", "gz", "tar", "tmp", "dat", "bin", "iso", "img", "msi", "lnk", "md", "yml", "yaml", "ini", "cfg", "conf", "db", "sql", "bak",
];

fn quote_around(text: &str, start: usize, end: usize) -> String {
    let mut s = start.saturating_sub(48);
    while !text.is_char_boundary(s) {
        s -= 1;
    }
    let mut e = (end + 48).min(text.len());
    while !text.is_char_boundary(e) {
        e += 1;
    }
    let mut q = text[s..e].replace(['\n', '\r', '\t'], " ");
    if s > 0 {
        q.insert(0, '\u{2026}');
    }
    if e < text.len() {
        q.push('\u{2026}');
    }
    q
}

fn byte_before(text: &str, i: usize) -> Option<u8> {
    (i > 0).then(|| text.as_bytes()[i - 1])
}
fn byte_at(text: &str, i: usize) -> Option<u8> {
    text.as_bytes().get(i).copied()
}

pub fn iban_valid(iban: &str) -> bool {
    let s: String = iban.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase();
    if s.len() < 15 || s.len() > 34 || !s.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    if let Some(len) = iban_length(&s[..2]) {
        if s.len() != len {
            return false;
        }
    }
    let rearranged = format!("{}{}", &s[4..], &s[..4]);
    let mut rem: u32 = 0;
    for c in rearranged.chars() {
        let v = if c.is_ascii_digit() { c as u32 - '0' as u32 } else { c as u32 - 'A' as u32 + 10 };
        rem = if v >= 10 { (rem * 100 + v) % 97 } else { (rem * 10 + v) % 97 };
    }
    rem == 1
}

/// IBAN lengths from the ISO 13616 registry (a selection of common countries;
/// other countries are checked by checksum and the 15–34 length range).
fn iban_length(cc: &str) -> Option<usize> {
    Some(match cc {
        "AD" => 24, "AE" => 23, "AL" => 28, "AT" => 20, "AZ" => 28, "BA" => 20, "BE" => 16, "BG" => 22, "BH" => 22, "BR" => 29,
        "CH" => 21, "CR" => 22, "CY" => 28, "CZ" => 24, "DE" => 22, "DK" => 18, "DO" => 28, "EE" => 20, "EG" => 29, "ES" => 24,
        "FI" => 18, "FO" => 18, "FR" => 27, "GB" => 22, "GE" => 22, "GI" => 23, "GL" => 18, "GR" => 27, "GT" => 28, "HR" => 21,
        "HU" => 28, "IE" => 22, "IL" => 23, "IQ" => 23, "IS" => 26, "IT" => 27, "JO" => 30, "KW" => 30, "KZ" => 20, "LB" => 28,
        "LI" => 21, "LT" => 20, "LU" => 20, "LV" => 21, "MC" => 27, "MD" => 24, "ME" => 22, "MK" => 19, "MR" => 27, "MT" => 31,
        "MU" => 30, "NL" => 18, "NO" => 15, "PK" => 24, "PL" => 28, "PS" => 29, "PT" => 25, "QA" => 29, "RO" => 24, "RS" => 22,
        "SA" => 24, "SE" => 24, "SI" => 19, "SK" => 24, "SM" => 27, "TN" => 24, "TR" => 26, "UA" => 29, "VG" => 24, "XK" => 20,
        _ => return None,
    })
}

const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_decode(s: &str) -> Option<Vec<u8>> {
    let mut bytes: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let mut carry = B58.iter().position(|&b| b == c)? as u32;
        for b in bytes.iter_mut().rev() {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&c| c == b'1').count();
    let mut out = vec![0u8; zeros];
    out.extend(bytes);
    Some(out)
}

/// Bitcoin P2PKH (version 0x00) or P2SH (0x05) Base58Check address.
pub fn btc_base58_valid(s: &str) -> bool {
    let Some(d) = base58_decode(s) else { return false };
    if d.len() != 25 || !(d[0] == 0x00 || d[0] == 0x05) {
        return false;
    }
    let check = Sha256::digest(Sha256::digest(&d[..21]));
    check[..4] == d[21..]
}

/// Tron mainnet address: Base58Check, 25 bytes, version byte 0x41 ("T…").
pub fn tron_valid(s: &str) -> bool {
    let s = s.trim();
    if s.len() != 34 || !s.starts_with('T') {
        return false;
    }
    let Some(d) = base58_decode(s) else { return false };
    if d.len() != 25 || d[0] != 0x41 {
        return false;
    }
    let check = Sha256::digest(Sha256::digest(&d[..21]));
    check[..4] == d[21..]
}

/// Monero's Base58: 8-byte blocks encoded as 11 characters each, the last
/// block shorter.
fn monero_base58_decode(s: &str) -> Option<Vec<u8>> {
    // Encoded length of a block of n bytes, n = 0..=8.
    const ENC: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
    let b = s.as_bytes();
    let last_bytes = ENC.iter().position(|&e| e == b.len() % 11)?;
    let mut out = Vec::with_capacity(b.len() / 11 * 8 + last_bytes);
    for chunk in b.chunks(11) {
        let n = if chunk.len() == 11 { 8 } else { last_bytes };
        let mut num: u128 = 0;
        for &c in chunk {
            num = num * 58 + B58.iter().position(|&x| x == c)? as u128;
        }
        if num >> (8 * n) != 0 {
            return None;
        }
        out.extend_from_slice(&num.to_be_bytes()[16 - n..]);
    }
    Some(out)
}

/// Monero mainnet address (standard 4…, subaddress 8…, integrated 4…, 106
/// characters), with its Keccak-256 checksum.
pub fn monero_valid(s: &str) -> bool {
    let s = s.trim();
    if !(s.len() == 95 || s.len() == 106) || !(s.starts_with('4') || s.starts_with('8')) {
        return false;
    }
    let Some(d) = monero_base58_decode(s) else { return false };
    if !(d.len() == 69 || d.len() == 77) || ![18u8, 19, 42].contains(&d[0]) {
        return false;
    }
    let (body, check) = d.split_at(d.len() - 4);
    Keccak256::digest(body)[..4] == *check
}

/// Luhn (mod 10) over a string of digits.
pub fn luhn_valid(digits: &str) -> bool {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    for (i, b) in digits.bytes().rev().enumerate() {
        let mut d = (b - b'0') as u32;
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum.is_multiple_of(10)
}

/// The card network a number belongs to, if its prefix and length match one
/// and it passes the Luhn check. Prefix ranges follow the networks' published
/// IIN tables.
pub fn card_brand(number: &str) -> Option<&'static str> {
    let d: String = number.chars().filter(|c| c.is_ascii_digit()).collect();
    let n = d.len();
    let p = |k: usize| d.get(..k).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    let brand = if d.starts_with('4') && [13, 16, 19].contains(&n) {
        "Visa"
    } else if ((51..=55).contains(&p(2)) || (2221..=2720).contains(&p(4))) && n == 16 {
        "Mastercard"
    } else if [34, 37].contains(&p(2)) && n == 15 {
        "American Express"
    } else if (p(4) == 6011 || p(2) == 65 || (644..=649).contains(&p(3)) || (622126..=622925).contains(&p(6))) && (16..=19).contains(&n) {
        "Discover"
    } else if (3528..=3589).contains(&p(4)) && (16..=19).contains(&n) {
        "JCB"
    } else if ((300..=305).contains(&p(3)) || [36, 38, 39].contains(&p(2))) && (14..=19).contains(&n) {
        "Diners Club"
    } else if p(2) == 62 && (16..=19).contains(&n) {
        "UnionPay"
    } else if [5018, 5020, 5038, 5893, 6304, 6759, 6761, 6762, 6763].contains(&p(4)) && (12..=19).contains(&n) {
        "Maestro"
    } else {
        return None;
    };
    luhn_valid(&d).then_some(brand)
}

/// The card number with only the first 6 and last 4 digits showing
/// ("411111XXXXXX1111"), as payment-card rules allow for display.
pub fn mask_card(number: &str) -> String {
    let d: String = number.chars().filter(|c| c.is_ascii_digit()).collect();
    if d.len() < 12 {
        return d;
    }
    format!("{}{}{}", &d[..6], "X".repeat(d.len() - 10), &d[d.len() - 4..])
}

/// Whether a number is written as an international phone number: after a "+"
/// and with at most 15 digits (E.164). One in ten German mobile numbers passes
/// for a Visa card otherwise. A "+" right after a letter or a digit stands for
/// a space, as in the web address "?q=card+4111...".
fn is_international_phone(text: &str, number: regex::Match) -> bool {
    let digits = number.as_str().bytes().filter(u8::is_ascii_digit).count();
    let before = text[..number.start()].strip_suffix('+');
    digits <= 15 && before.is_some_and(|b| !b.ends_with(char::is_alphanumeric))
}

/// The payment card numbers in a text, with or without spaces or dashes: digit
/// runs for which a card network's prefix, length and Luhn check all match.
fn cards_in(text: &str) -> impl Iterator<Item = regex::Match<'_>> {
    CARD.find_iter(text).filter(|m| card_brand(m.as_str()).is_some() && !is_international_phone(text, *m))
}

/// Every payment card number in `text` replaced by its masked form. Other digit
/// runs are left alone.
pub fn mask_cards_in(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    for m in cards_in(text) {
        out.push_str(&text[done..m.start()]);
        out.push_str(&mask_card(m.as_str()));
        done = m.end();
    }
    out + &text[done..]
}

/// ISIN (ISO 6166): two letters, nine characters, a Luhn check digit over
/// the letters written as numbers (A = 10 … Z = 35).
pub fn isin_valid(s: &str) -> bool {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() != 12 || !b[..2].iter().all(u8::is_ascii_uppercase) || !b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
        return false;
    }
    let digits: String = s.chars().map(|c| if c.is_ascii_digit() { c.to_string() } else { (c as u32 - 'A' as u32 + 10).to_string() }).collect();
    luhn_valid(&digits)
}

/// IMO ship number: 7 digits, the last a weighted check digit.
pub fn imo_valid(digits: &str) -> bool {
    let d: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    d.len() == 7 && (0..6).map(|i| d[i] * (7 - i as u32)).sum::<u32>() % 10 == d[6]
}

/// US ABA routing number: 9 digits with a 3-7-1 weighted checksum.
pub fn aba_valid(digits: &str) -> bool {
    let d: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    d.len() == 9 && digits.len() == 9 && (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + d[2] + d[5] + d[8]).is_multiple_of(10)
}

/// ISO 3166-1 alpha-2 country codes (for SWIFT/BIC).
const COUNTRIES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW";

/// SWIFT/BIC (ISO 9362): bank (4 letters), country (ISO 3166), location (2),
/// optional branch (3). No check digit, so it is only read next to its label.
pub fn bic_valid(s: &str) -> bool {
    let s = s.trim();
    s.is_ascii()
        && (s.len() == 8 || s.len() == 11)
        && s[..4].chars().all(|c| c.is_ascii_uppercase())
        && COUNTRIES.split(' ').any(|c| c == &s[4..6])
        && s[6..].chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// Indian IFSC: 4 letters, a zero, 6 letters or digits.
pub fn ifsc_valid(s: &str) -> bool {
    let b = s.trim().as_bytes();
    b.len() == 11 && b[..4].iter().all(|c| c.is_ascii_uppercase()) && b[4] == b'0' && b[5..].iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// Shaped like a VIN (ISO 3779): 17 characters without I, O or Q, with
/// letters and digits. No universal check digit, so a likely match.
pub fn vin_shaped(s: &str) -> bool {
    let s = s.trim();
    s.len() == 17
        && s.chars().all(|c| (c.is_ascii_uppercase() && !"IOQ".contains(c)) || c.is_ascii_digit())
        && s.chars().any(|c| c.is_ascii_digit())
        && s.chars().filter(|c| c.is_ascii_alphabetic()).count() >= 2
}

/// Shaped like a Solana address: Base58 that decodes to exactly 32 bytes.
/// Solana addresses carry no checksum, so this is a likely match, not proof.
pub fn solana_shaped(s: &str) -> bool {
    let s = s.trim();
    (32..=44).contains(&s.len()) && base58_decode(s).map(|d| d.len() == 32).unwrap_or(false)
}

const BECH32_CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for v in values {
        let b = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ (*v as u32);
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// Bitcoin mainnet segwit address (BIP 173 Bech32 for v0, BIP 350 Bech32m for v1+).
pub fn btc_bech32_valid(s: &str) -> bool {
    if s.chars().any(|c| c.is_ascii_lowercase()) && s.chars().any(|c| c.is_ascii_uppercase()) {
        return false;
    }
    let s = s.to_ascii_lowercase();
    let Some(pos) = s.rfind('1') else { return false };
    let (hrp, data) = (&s[..pos], &s[pos + 1..]);
    if hrp != "bc" || data.len() < 6 || s.len() > 90 {
        return false;
    }
    let mut values: Vec<u8> = Vec::new();
    for c in data.bytes() {
        match BECH32_CHARSET.iter().position(|&x| x == c) {
            Some(v) => values.push(v as u8),
            None => return false,
        }
    }
    let mut expanded: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    expanded.push(0);
    expanded.extend(hrp.bytes().map(|b| b & 31));
    expanded.extend(&values);
    let pm = bech32_polymod(&expanded);
    let witness_version = values[0];
    match witness_version {
        0 => pm == 1,
        1..=16 => pm == 0x2bc830a3,
        _ => false,
    }
}

/// Encode a version-0 witness program as a mainnet Bech32 address (BIP 173).
pub fn btc_bech32_encode_v0(program: &[u8]) -> String {
    let mut data: Vec<u8> = vec![0];
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in program {
        acc = (acc << 8) | *b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data.push(((acc << (5 - bits)) & 31) as u8);
    }
    let mut values: Vec<u8> = vec![3, 3, 0, 2, 3];
    values.extend(&data);
    values.extend([0u8; 6]);
    let pm = bech32_polymod(&values) ^ 1;
    let mut out = String::from("bc1");
    for v in &data {
        out.push(BECH32_CHARSET[*v as usize] as char);
    }
    for i in 0..6 {
        out.push(BECH32_CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    out
}

/// Ethereum address: all-lowercase or all-uppercase hex is accepted as is;
/// mixed case must match its EIP-55 checksum.
pub fn eth_valid(s: &str) -> bool {
    let Some(hex_part) = s.get(2..) else { return false };
    if hex_part.len() != 40 || !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let has_lower = hex_part.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = hex_part.chars().any(|c| c.is_ascii_uppercase());
    if !(has_lower && has_upper) {
        return true;
    }
    let lower = hex_part.to_ascii_lowercase();
    let hash = Keccak256::digest(lower.as_bytes());
    for (i, c) in hex_part.chars().enumerate() {
        if c.is_ascii_alphabetic() {
            let nibble = (hash[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0x0f;
            if (nibble >= 8) != c.is_ascii_uppercase() {
                return false;
            }
        }
    }
    true
}

/// Extract everything from `text`. Results are de-duplicated by kind and
/// value, in the order first seen.
pub fn extract(text: &str) -> Vec<Extracted> {
    extract_with(text, &ExtractOptions::default())
}

/// Extract with options (e.g. a default country for phone numbers).
pub fn extract_with(text: &str, opts: &ExtractOptions) -> Vec<Extracted> {
    let text = refang(text);
    let t = text.as_str();
    let mut found: Vec<Extracted> = Vec::new();
    // Spans already claimed by a more specific match.
    let mut claimed: Vec<(usize, usize)> = Vec::new();
    let overlaps = |claimed: &Vec<(usize, usize)>, s: usize, e: usize| claimed.iter().any(|(a, b)| s < *b && e > *a);

    let push = |found: &mut Vec<Extracted>, f: Found, value: String, s: usize, e: usize| {
        if let Some(x) = found.iter_mut().find(|x| x.found == f && x.value == value) {
            x.count += 1;
            return;
        }
        found.push(Extracted { found: f, value, span: (s, e), quote: quote_around(t, s, e), count: 1, assumed_country: None });
    };

    // URLs first: their hosts, paths and parameters are not separate finds.
    for m in URL.find_iter(t) {
        let raw = m.as_str().trim_end_matches(['.', ',', ';', ':', '!', '?', ')', '\'', '"']);
        let (s, e) = (m.start(), m.start() + raw.len());
        push(&mut found, Found::Url, raw.to_string(), s, e);
        claimed.push((s, e));
        if let Some(host) = raw.split("://").nth(1).and_then(|r| r.split(['/', '?', '#']).next()) {
            let host = host.rsplit('@').next().unwrap_or(host);
            let host = if host.starts_with('[') { host } else { host.split(':').next().unwrap_or(host) };
            let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
            if host.parse::<Ipv4Addr>().is_ok() {
                push(&mut found, Found::Ipv4, host, s, e);
            } else if host.parse::<Ipv6Addr>().is_ok() {
                push(&mut found, Found::Ipv6, host, s, e);
            } else if DOMAIN.is_match(&host) {
                push(&mut found, Found::Domain, host, s, e);
            }
        }
    }
    for m in EMAIL.find_iter(t) {
        if overlaps(&claimed, m.start(), m.end()) {
            continue;
        }
        let v = m.as_str().to_ascii_lowercase();
        let domain = v.rsplit('@').next().unwrap_or("").to_string();
        push(&mut found, Found::Email, v, m.start(), m.end());
        push(&mut found, Found::Domain, domain, m.start(), m.end());
        claimed.push((m.start(), m.end()));
    }
    for m in CVE.find_iter(t) {
        push(&mut found, Found::Cve, m.as_str().to_ascii_uppercase(), m.start(), m.end());
        claimed.push((m.start(), m.end()));
    }
    for m in ETH.find_iter(t) {
        if eth_valid(m.as_str()) {
            push(&mut found, Found::Ethereum, m.as_str().to_ascii_lowercase(), m.start(), m.end());
        }
        claimed.push((m.start(), m.end()));
    }
    for m in BTC_BECH32.find_iter(t) {
        if btc_bech32_valid(m.as_str()) {
            push(&mut found, Found::Bitcoin, m.as_str().to_ascii_lowercase(), m.start(), m.end());
            claimed.push((m.start(), m.end()));
        }
    }
    for m in BTC_B58.find_iter(t) {
        if btc_base58_valid(m.as_str()) {
            push(&mut found, Found::Bitcoin, m.as_str().to_string(), m.start(), m.end());
            claimed.push((m.start(), m.end()));
        }
    }
    for m in TRON.find_iter(t) {
        if !overlaps(&claimed, m.start(), m.end()) && tron_valid(m.as_str()) {
            push(&mut found, Found::Tron, m.as_str().to_string(), m.start(), m.end());
            claimed.push((m.start(), m.end()));
        }
    }
    for m in MONERO.find_iter(t) {
        if !overlaps(&claimed, m.start(), m.end()) && monero_valid(m.as_str()) {
            push(&mut found, Found::Monero, m.as_str().to_string(), m.start(), m.end());
            claimed.push((m.start(), m.end()));
        }
    }
    // Last, and only where nothing else matched: no checksum to confirm it.
    for m in SOLANA.find_iter(t) {
        if !overlaps(&claimed, m.start(), m.end()) && solana_shaped(m.as_str()) {
            push(&mut found, Found::Solana, m.as_str().to_string(), m.start(), m.end());
            claimed.push((m.start(), m.end()));
        }
    }
    for m in IBAN.find_iter(t) {
        // The pattern may run into a following word; take the longest
        // prefix that is a valid IBAN.
        let raw = m.as_str();
        let mut best = None;
        for end in (15..=raw.len()).rev() {
            if !raw.is_char_boundary(end) {
                continue;
            }
            let cand = raw[..end].trim_end();
            if iban_valid(cand) {
                best = Some(cand.len());
                break;
            }
        }
        if let Some(len) = best {
            let v: String = raw[..len].chars().filter(|c| !c.is_whitespace()).collect();
            push(&mut found, Found::Iban, v, m.start(), m.start() + len);
            claimed.push((m.start(), m.start() + len));
        }
    }
    for m in HEX.find_iter(t) {
        if overlaps(&claimed, m.start(), m.end()) {
            continue;
        }
        let f = match m.as_str().len() {
            32 => Found::Md5,
            40 => Found::Sha1,
            64 => Found::Sha256,
            128 => Found::Sha512,
            _ => continue,
        };
        // A run of digits only is far more likely a number than a hash.
        if m.as_str().chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        push(&mut found, f, m.as_str().to_ascii_lowercase(), m.start(), m.end());
        claimed.push((m.start(), m.end()));
    }
    for m in IPV4.find_iter(t) {
        if overlaps(&claimed, m.start(), m.end()) {
            continue;
        }
        // Not part of a longer dotted number such as a version "1.2.3.4.5".
        let before = byte_before(t, m.start());
        let after = byte_at(t, m.end());
        let after2 = byte_at(t, m.end() + 1);
        if before == Some(b'.') || (after == Some(b'.') && after2.map(|c| c.is_ascii_digit()).unwrap_or(false)) {
            continue;
        }
        if let Ok(ip) = m.as_str().parse::<Ipv4Addr>() {
            push(&mut found, Found::Ipv4, ip.to_string(), m.start(), m.end());
            claimed.push((m.start(), m.end()));
        }
    }
    // Payment cards, before phone numbers can take their digits.
    for m in cards_in(t) {
        if !overlaps(&claimed, m.start(), m.end()) {
            let d: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
            push(&mut found, Found::Card, d, m.start(), m.end());
            claimed.push((m.start(), m.end()));
        }
    }
    type CheckedExtractor<'a> = (&'a Lazy<Regex>, Found, fn(&str) -> bool);
    let checked: [CheckedExtractor<'_>; 4] = [
        (&LEI_RE, Found::Lei, crate::detect::lei_valid),
        (&ISIN_RE, Found::Isin, isin_valid),
        (&IFSC_RE, Found::Ifsc, ifsc_valid),
        (&VIN_RE, Found::Vin, vin_shaped),
    ];
    for (re, f, ok) in checked {
        for m in re.find_iter(t) {
            if !overlaps(&claimed, m.start(), m.end()) && ok(m.as_str()) {
                push(&mut found, f, m.as_str().to_string(), m.start(), m.end());
                claimed.push((m.start(), m.end()));
            }
        }
    }
    // Labelled identifiers: the value is the capture after the label.
    let labelled: [(&Lazy<Regex>, Found); 9] = [
        (&IMO_RE, Found::Imo),
        (&BIC_CTX, Found::Bic),
        (&ABA_CTX, Found::Aba),
        (&SORT_CTX, Found::SortCode),
        (&BSB_CTX, Found::Bsb),
        (&COMPANY_CTX, Found::CompanyNo),
        (&TAX_CTX, Found::TaxId),
        (&MMSI_CTX, Found::Mmsi),
        (&TAIL_CTX, Found::TailNumber),
    ];
    for (re, f) in labelled {
        for c in re.captures_iter(t) {
            let Some(g) = c.get(1) else { continue };
            if overlaps(&claimed, g.start(), g.end()) {
                continue;
            }
            let raw = g.as_str();
            let value = match f {
                Found::Imo if imo_valid(raw) => format!("IMO {raw}"),
                Found::Bic if bic_valid(&raw.to_ascii_uppercase()) => raw.to_ascii_uppercase(),
                Found::Aba if aba_valid(raw) => raw.to_string(),
                Found::TailNumber if raw.chars().any(|c| c.is_ascii_alphabetic()) => raw.to_ascii_uppercase(),
                Found::SortCode | Found::Bsb | Found::CompanyNo | Found::TaxId | Found::Mmsi => raw.trim().to_string(),
                _ => continue,
            };
            push(&mut found, f, value, g.start(), g.end());
            claimed.push((g.start(), g.end()));
        }
    }
    for c in CASHTAG.captures_iter(t) {
        let g = c.get(1).expect("group");
        if !overlaps(&claimed, g.start(), g.end()) {
            push(&mut found, Found::Cashtag, g.as_str().to_string(), g.start(), g.end());
            claimed.push((g.start(), g.end()));
        }
    }
    for m in IPV6.find_iter(t) {
        if overlaps(&claimed, m.start(), m.end()) || m.as_str().matches(':').count() < 2 {
            continue;
        }
        let candidate = m.as_str().split('%').next().unwrap_or("");
        if !candidate.chars().any(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        if let Ok(ip) = candidate.parse::<Ipv6Addr>() {
            push(&mut found, Found::Ipv6, ip.to_string(), m.start(), m.end());
            claimed.push((m.start(), m.end()));
        }
    }
    for m in PHONE.find_iter(t) {
        if overlaps(&claimed, m.start(), m.end()) {
            continue;
        }
        let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
        // E.164 numbers have at most 15 digits; fewer than 8 is too short.
        if !(8..=15).contains(&digits.len()) {
            continue;
        }
        push(&mut found, Found::Phone, format!("+{digits}"), m.start(), m.end());
        claimed.push((m.start(), m.end()));
    }
    // National-format phone numbers, read with the case's default country.
    // They are marked as assumed so the analyst checks them.
    if let Some((country, d)) = opts.default_country.as_deref().and_then(|c| calling_code(c).map(|d| (c.to_ascii_uppercase(), d))) {
        for m in NATIONAL.find_iter(t) {
            let raw = m.as_str().trim_end_matches([' ', '\t', '.', '-', '(']);
            let (s, e) = (m.start(), m.start() + raw.len());
            if overlaps(&claimed, s, e) || byte_before(t, s) == Some(b'+') {
                continue;
            }
            if let Some(v) = national_to_e164(raw, &d) {
                let before = found.len();
                push(&mut found, Found::Phone, v, s, e);
                if found.len() > before {
                    found.last_mut().expect("pushed").assumed_country = Some(country.clone());
                }
                claimed.push((s, e));
            }
        }
    }
    for m in DOMAIN.find_iter(t) {
        if overlaps(&claimed, m.start(), m.end()) {
            continue;
        }
        let v = m.as_str().to_ascii_lowercase();
        let tld = v.rsplit('.').next().unwrap_or("");
        if FILE_EXTENSIONS.contains(&tld) || tld.chars().all(|c| c.is_ascii_digit()) || v.parse::<Ipv4Addr>().is_ok() {
            continue;
        }
        // Skip a name directly followed by "(" (a function call in code).
        if byte_at(t, m.end()) == Some(b'(') {
            continue;
        }
        push(&mut found, Found::Domain, v, m.start(), m.end());
    }
    found
}

/// Turn extraction results into Review Queue drafts. Each draft cites the
/// pasted-text evidence and the quote it came from; email addresses link to
/// their domain and URLs to their host.
pub fn to_output(items: &[Extracted], evidence_id: Id) -> LookupOutput {
    let mut out = LookupOutput::default();
    let mut seen: HashSet<(EntityKind, String)> = HashSet::new();
    // Domains first so links from emails and URLs resolve when accepted together.
    let mut ordered: Vec<&Extracted> = items.iter().filter(|x| x.found == Found::Domain).collect();
    ordered.extend(items.iter().filter(|x| x.found != Found::Domain));
    for x in ordered {
        let kind = x.found.entity_kind().refined(&x.value);
        if !seen.insert((kind, x.value.clone())) {
            continue;
        }
        let mut d = Draft::entity(kind, &x.value).quote(&x.quote);
        d.span = Some(x.span);
        d.existing_evidence.push(evidence_id);
        for (k, v) in extra_props(x.found, &x.value) {
            d = d.prop(&k, &v);
        }
        if let Some(cc) = &x.assumed_country {
            d = d
                .prop("phone.format", "national")
                .prop("phone.country_assumed", &format!("{cc} (unconfirmed: check the country)"))
                .quote(&format!("[national format, country assumed {cc}, unconfirmed] {}", x.quote));
        }
        if x.count > 1 {
            d = d.prop("extract.occurrences", &x.count.to_string());
        }
        match x.found {
            Found::Email => {
                if let Some(domain) = x.value.rsplit('@').next() {
                    d = d.link("email_at", Direction::Outgoing, EntityRef::Key { kind: EntityKind::Domain, value: domain.to_string() });
                }
            }
            Found::Url => {
                if let Some(host) = x.value.split("://").nth(1).and_then(|r| r.split(['/', '?', '#', ':']).next()) {
                    let host = host.rsplit('@').next().unwrap_or(host).to_ascii_lowercase();
                    let kind = if host.parse::<std::net::IpAddr>().is_ok() { EntityKind::IpAddress } else { EntityKind::Domain };
                    d = d.link(rel::HOSTED_ON, Direction::Outgoing, EntityRef::Key { kind, value: host });
                }
            }
            _ => {}
        }
        out.results.push(d);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(text: &str, f: Found) -> Vec<String> {
        extract(text).into_iter().filter(|x| x.found == f).map(|x| x.value).collect()
    }

    #[test]
    fn emails_and_their_domains() {
        let t = "Contact J.Okafor@HarborLane.example or billing@pay.harborlane.example.";
        assert_eq!(values(t, Found::Email), vec!["j.okafor@harborlane.example", "billing@pay.harborlane.example"]);
        assert!(values(t, Found::Domain).contains(&"pay.harborlane.example".to_string()));
    }

    #[test]
    fn urls_trim_punctuation_and_yield_hosts() {
        let t = "See (https://harborlane.example/about?x=1), and http://192.0.2.10:8080/panel.";
        assert_eq!(values(t, Found::Url), vec!["https://harborlane.example/about?x=1", "http://192.0.2.10:8080/panel"]);
        assert!(values(t, Found::Ipv4).contains(&"192.0.2.10".to_string()));
        assert!(values(t, Found::Domain).contains(&"harborlane.example".to_string()));
    }

    #[test]
    fn defanged_indicators_are_read() {
        let t = "C2 at hxxps://evil[.]example/gate and 198.51.100[.]7, mail ops[@]evil[.]example";
        assert_eq!(values(t, Found::Url), vec!["https://evil.example/gate"]);
        assert_eq!(values(t, Found::Ipv4), vec!["198.51.100.7"]);
        assert_eq!(values(t, Found::Email), vec!["ops@evil.example"]);
    }

    #[test]
    fn ipv4_rejects_versions_and_out_of_range() {
        let t = "Version 1.2.3.4.5 and 300.1.1.1 but 203.0.113.5 is real.";
        assert_eq!(values(t, Found::Ipv4), vec!["203.0.113.5"]);
    }

    #[test]
    fn ipv6_is_validated() {
        let t = "Seen from 2001:db8::1 and 2001:0db8:0000:0000:0000:ff00:0042:8329 at 12:30:45, MAC aa:bb:cc:dd:ee:ff.";
        assert_eq!(values(t, Found::Ipv6), vec!["2001:db8::1", "2001:db8::ff00:42:8329"]);
    }

    #[test]
    fn phone_numbers_need_international_form() {
        let t = "Call +44 20 7946 0958 or +1 (555) 010-9999; not +12 or 020 7946 0958.";
        assert_eq!(values(t, Found::Phone), vec!["+442079460958", "+15550109999"]);
    }

    #[test]
    fn ibans_are_checksummed() {
        let t = "Pay DE89 3704 0044 0532 0130 00 BIC COBADEFFXXX, not DE89 3704 0044 0532 0130 01. Also GB82WEST12345698765432.";
        assert_eq!(values(t, Found::Iban), vec!["DE89370400440532013000", "GB82WEST12345698765432"]);
        assert!(iban_valid("DE89 3704 0044 0532 0130 00"));
        assert!(!iban_valid("DE89 3704 0044 0532 0130 01"));
    }

    #[test]
    fn bitcoin_addresses_are_checksummed() {
        let t = "Genesis 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa, bad 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb, \
                 segwit bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq, typo bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdp, \
                 taproot bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0.";
        let v = values(t, Found::Bitcoin);
        assert_eq!(
            v,
            vec![
                "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
                "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
                "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            ]
        );
    }

    #[test]
    fn bech32_checks() {
        assert!(btc_bech32_valid("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"));
        assert!(btc_bech32_valid("BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ"));
        assert!(!btc_bech32_valid("bc1Qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"));
        assert!(btc_bech32_valid("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"));
        // A v1 address with a v0 (Bech32) checksum is invalid under BIP 350.
        let encoded = btc_bech32_encode_v0(&[7u8; 20]);
        assert!(btc_bech32_valid(&encoded));
        assert!(!btc_bech32_valid(&encoded.replacen("bc1q", "bc1p", 1)));
    }

    #[test]
    fn ethereum_eip55() {
        assert!(eth_valid("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"));
        assert!(!eth_valid("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD"));
        assert!(eth_valid("0x52908400098527886e0f7030069857d2e4169ee7"));
        let t = "to 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed then 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD";
        assert_eq!(values(t, Found::Ethereum), vec!["0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"]);
        // An address is not also reported as a SHA-1 hash.
        assert!(values(t, Found::Sha1).is_empty());
    }

    #[test]
    fn hashes_by_length() {
        let t = "md5 d41d8cd98f00b204e9800998ecf8427e sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709 \
                 sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 not 12345678901234567890123456789012";
        assert_eq!(values(t, Found::Md5), vec!["d41d8cd98f00b204e9800998ecf8427e"]);
        assert_eq!(values(t, Found::Sha1), vec!["da39a3ee5e6b4b0d3255bfef95601890afd80709"]);
        assert_eq!(values(t, Found::Sha256), vec!["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]);
    }

    #[test]
    fn cve_ids() {
        assert_eq!(values("Patched cve-2021-44228 and CVE-2014-0160.", Found::Cve), vec!["CVE-2021-44228", "CVE-2014-0160"]);
    }

    #[test]
    fn file_names_are_not_domains() {
        let t = "Dropped invoice.pdf and payload.exe, beaconing to update.harborlane.example";
        assert_eq!(values(t, Found::Domain), vec!["update.harborlane.example"]);
    }

    #[test]
    fn duplicates_are_counted_once() {
        let x = extract("a@b.example a@b.example A@B.EXAMPLE");
        let emails: Vec<&Extracted> = x.iter().filter(|x| x.found == Found::Email).collect();
        assert_eq!(emails.len(), 1);
        assert_eq!(emails[0].count, 3);
    }

    #[test]
    fn quotes_point_at_the_text() {
        let text = "The wallet bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0 received funds.";
        let x = extract(text);
        let w = x.iter().find(|x| x.found == Found::Bitcoin).unwrap();
        assert_eq!(&text[w.span.0..w.span.1], "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
        assert!(w.quote.contains("received funds"));
    }

    #[test]
    fn output_links_emails_to_domains() {
        let x = extract("write to ops@harborlane.example");
        let out = to_output(&x, crate::model::new_id());
        assert!(matches!(&out.results[0].item, crate::model::ProposedItem::Entity { kind: EntityKind::Domain, .. }));
        assert!(out.results.iter().all(|d| d.existing_evidence.len() == 1));
    }
}

#[cfg(test)]
mod national_tests {
    use super::*;

    fn phones(text: &str, country: Option<&str>) -> Vec<(String, Option<String>)> {
        extract_with(text, &ExtractOptions { default_country: country.map(str::to_string) })
            .into_iter()
            .filter(|x| x.found == Found::Phone)
            .map(|x| (x.value, x.assumed_country))
            .collect()
    }

    #[test]
    fn national_numbers_need_a_default_country() {
        assert!(phones("Call 020 7946 0958 today.", None).is_empty());
        assert_eq!(phones("Call 020 7946 0958 today.", Some("GB")), vec![("+442079460958".into(), Some("GB".into()))]);
    }

    #[test]
    fn international_numbers_are_not_marked_assumed() {
        assert_eq!(phones("Call +44 20 7946 0958.", Some("GB")), vec![("+442079460958".into(), None)]);
    }

    #[test]
    fn north_american_and_no_trunk_countries() {
        assert_eq!(phones("Office (555) 201-4477", Some("US")), vec![("+15552014477".into(), Some("US".into()))]);
        assert_eq!(phones("Mobil 912 34 56 78", Some("ES")), vec![("+34912345678".into(), Some("ES".into()))]);
    }

    #[test]
    fn dates_ips_and_ibans_are_not_phone_numbers() {
        let t = "On 2026-03-02 from 203.0.113.5 paid GB82 WEST 1234 5698 7654 32.";
        assert!(phones(t, Some("NO")).is_empty());
        assert!(phones(t, Some("GB")).is_empty());
    }

    #[test]
    fn unknown_countries_are_rejected() {
        assert!(calling_code("ZZ").is_none());
        assert!(calling_code("gb").is_some());
    }
}

/// Properties a find brings with it: the chain, the bank-code scheme, the
/// card network, the payment service of a profile link.
pub fn extra_props(found: Found, value: &str) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = found.extra().map(|(k, x)| vec![(k.to_string(), x.to_string())]).unwrap_or_default();
    if found == Found::Card {
        if let Some(b) = card_brand(value) {
            v.push(("card.brand".into(), b.into()));
        }
    }
    if let Some(svc) = crate::model::payment_service(value) {
        v.push(("service".into(), svc.into()));
    }
    v
}
