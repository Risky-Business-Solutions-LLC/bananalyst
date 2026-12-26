//! Tier A: strictly offline, deterministic identifier decoders.
//!
//! Zero network traffic, instant execution, 100% Quiet-mode safe. Every
//! decode produces a deterministic JSON [`RawEvidence`] record and suggests
//! Admiralty grade A1 (mathematical / standards-defined decoding).
//!
//! Supported entity kinds:
//! - [`EntityKind::Vehicle`] — 17-character VIN (ISO 3779: WMI country/maker,
//!   model year, North American check digit, plant & serial)
//! - [`EntityKind::Vessel`] — IMO checksum & MMSI ITU-R M.585 station class +
//!   3-digit MID maritime flag state
//! - [`EntityKind::Iban`] — ISO 13616 mod-97 check, country, BBAN & domestic
//!   bank/branch split
//! - [`EntityKind::SwiftBic`] — ISO 9362 bank, country, location, branch &
//!   passive/test indicators
//! - [`EntityKind::BankCode`] — US ABA (Fed district + checksum), Indian IFSC,
//!   UK sort code / AU BSB
//! - [`EntityKind::PaymentCard`] — ISO/IEC 7812 network/brand, Luhn check,
//!   Major Industry Identifier & 6-digit BIN (raw evidence keeps masked form)
//! - [`EntityKind::PhoneNumber`] — ITU-T E.164 calling code & country/region
//! - [`EntityKind::Security`] — ISO 6166 ISIN check digit, country & NSIN
//! - [`EntityKind::MoneroAddress`] — Monero mainnet address type (standard,
//!   subaddress, integrated) & embedded 64-bit payment ID

use std::time::Duration;

use chrono::Utc;
use serde_json::{json, Value};

use super::{input_ref, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::extract;
use crate::model::*;
use crate::net::Net;

pub struct OfflineDecode {
    spec: LookupSpec,
}

impl OfflineDecode {
    pub fn new() -> OfflineDecode {
        OfflineDecode {
            spec: LookupSpec {
                id: "offline-decode".into(),
                name: "Decode identifier (offline)".into(),
                version: "1".into(),
                description: "Offline standards decoder for VIN, vessel IMO/MMSI, IBAN, SWIFT/BIC, bank routing code, payment card, phone number, ISIN and Monero address. Uses no network.".into(),
                accepts: vec![
                    EntityKind::Vehicle,
                    EntityKind::Vessel,
                    EntityKind::Iban,
                    EntityKind::SwiftBic,
                    EntityKind::BankCode,
                    EntityKind::PaymentCard,
                    EntityKind::PhoneNumber,
                    EntityKind::Security,
                    EntityKind::MoneroAddress,
                ],
                contacts_target: false,
                contact_note: "Runs strictly offline on this computer; nothing is sent over the network.".into(),
                source: "local".into(),
                min_interval: Duration::ZERO,
                docs: "ISO 3779, ITU-R M.585, ISO 13616, ISO 9362, ISO/IEC 7812, ITU-T E.164, ISO 6166".into(),
                suggested_grade: Some(Grading::new(Reliability::A, Credibility::Confirmed)),
            },
        }
    }
}

impl Default for OfflineDecode {
    fn default() -> Self {
        Self::new()
    }
}

fn offline_evidence(title: &str, payload: &Value) -> RawEvidence {
    RawEvidence {
        title: title.to_string(),
        url: None,
        final_url: None,
        request_key: None,
        media_type: Some("application/json".into()),
        bytes: serde_json::to_vec_pretty(payload).expect("json"),
        http_status: None,
        headers: Vec::new(),
        retrieved_at: Utc::now(),
        from_cache: false,
    }
}

fn country_link(me: &EntityRef, country: &str, rel_kind: &str, ev: usize, quote: &str) -> Draft {
    Draft::entity(EntityKind::Location, country)
        .link(rel_kind, Direction::Incoming, me.clone())
        .prop("source", "Offline standards decoder")
        .evidence(ev)
        .quote(quote)
}

impl Lookup for OfflineDecode {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, _net: &Net) -> Result<LookupOutput, String> {
        let me = input_ref(input);
        match input.kind {
            EntityKind::Vehicle => decode_vin(input, &me),
            EntityKind::Vessel => decode_vessel(input, &me),
            EntityKind::Iban => decode_iban(input, &me),
            EntityKind::SwiftBic => decode_bic(input, &me),
            EntityKind::BankCode => decode_bank_code(input, &me),
            EntityKind::PaymentCard => decode_card(input, &me),
            EntityKind::PhoneNumber => decode_phone(input, &me),
            EntityKind::Security => decode_isin(input, &me),
            EntityKind::MoneroAddress => decode_monero(input, &me),
            other => Err(format!("offline decoder does not support {}", other.label())),
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Vehicle VIN (ISO 3779)
// ---------------------------------------------------------------------------

/// Compute the North American / ISO 3779 check digit (character 9) for a
/// 17-character VIN. Returns `None` if any character is invalid.
pub fn vin_check_digit(vin: &str) -> Option<char> {
    if vin.len() != 17 {
        return None;
    }
    const WEIGHTS: [u32; 17] = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2];
    let mut sum = 0u32;
    for (i, b) in vin.bytes().enumerate() {
        let val = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'A' | b'J' => 1,
            b'B' | b'K' | b'S' => 2,
            b'C' | b'L' | b'T' => 3,
            b'D' | b'M' | b'U' => 4,
            b'E' | b'N' | b'V' => 5,
            b'F' | b'W' => 6,
            b'G' | b'P' | b'X' => 7,
            b'H' | b'Y' => 8,
            b'R' | b'Z' => 9,
            _ => return None,
        };
        sum += val * WEIGHTS[i];
    }
    match sum % 11 {
        10 => Some('X'),
        n => char::from_digit(n, 10),
    }
}

fn vin_model_year(vin: &str) -> Option<u16> {
    const CODES: &[u8] = b"ABCDEFGHJKLMNPRSTVWXY123456789";
    let b = vin.as_bytes();
    let idx = CODES.iter().position(|&c| c == b[9])? as u16;
    // Position 7 (index 6) is numeric for 1980-2009, alphabetic for 2010-2039.
    let base = if b[6].is_ascii_alphabetic() { 2010 } else { 1980 };
    Some(base + idx)
}

fn vin_country(wmi: &str) -> Option<&'static str> {
    let b = wmi.as_bytes();
    let c0 = b[0] as char;
    let c1 = b[1] as char;
    Some(match c0 {
        '1' | '4' | '5' => "United States",
        '2' => "Canada",
        '3' => match c1 {
            'A'..='W' => "Mexico",
            'X'..='Z' | '1'..='7' => "Costa Rica",
            _ => "Cayman Islands",
        },
        '6' => "Australia",
        '7' => match c1 {
            'F'..='Z' | '0'..='9' => "United States",
            _ => "New Zealand",
        },
        '8' => match c1 {
            'A'..='E' => "Argentina",
            'F'..='K' => "Chile",
            'L'..='R' => "Ecuador",
            'S'..='W' => "Peru",
            _ => "Venezuela",
        },
        '9' => match c1 {
            'A'..='E' | '3'..='9' => "Brazil",
            'F'..='K' => "Colombia",
            _ => "South America",
        },
        'A' => match c1 {
            'A'..='H' => "South Africa",
            _ => "Africa",
        },
        'J' => "Japan",
        'K' => match c1 {
            'L'..='R' => "South Korea",
            'S'..='Z' | '0' => "Kazakhstan",
            _ => "Asia",
        },
        'L' => "China",
        'M' => match c1 {
            'A'..='E' => "India",
            'F'..='K' => "Indonesia",
            'L'..='R' => "Thailand",
            _ => "Asia",
        },
        'N' => match c1 {
            'L'..='R' => "Turkey",
            'A'..='E' => "Iran",
            _ => "Asia",
        },
        'P' => match c1 {
            'A'..='E' => "Philippines",
            'L'..='R' => "Malaysia",
            _ => "Asia",
        },
        'R' => match c1 {
            'F'..='K' => "Taiwan",
            'L'..='R' => "Vietnam",
            _ => "Asia",
        },
        'S' => match c1 {
            'A'..='M' => "United Kingdom",
            'N'..='T' => "Germany",
            'U'..='Z' => "Poland",
            _ => "Europe",
        },
        'T' => match c1 {
            'A'..='H' => "Switzerland",
            'J'..='P' => "Czechia",
            'R'..='V' => "Hungary",
            _ => "Europe",
        },
        'U' => match c1 {
            'H'..='M' => "Denmark",
            'N'..='T' => "Ireland",
            'U'..='Z' => "Romania",
            '5'..='7' => "Slovakia",
            _ => "Europe",
        },
        'V' => match c1 {
            'A'..='E' => "Austria",
            'F'..='R' => "France",
            'S'..='W' => "Spain",
            _ => "Europe",
        },
        'W' => "Germany",
        'X' => match c1 {
            'L'..='R' => "Netherlands",
            'S'..='W' | '3'..='9' | '0' => "Russia",
            'X'..='Z' | '1'..='2' => "Luxembourg",
            _ => "Europe",
        },
        'Y' => match c1 {
            'A'..='E' => "Belgium",
            'F'..='K' => "Finland",
            'S'..='W' => "Sweden",
            _ => "Europe",
        },
        'Z' => match c1 {
            'A'..='R' => "Italy",
            _ => "Europe",
        },
        _ => return None,
    })
}

fn vin_manufacturer(wmi: &str) -> Option<&'static str> {
    Some(match wmi {
        "1HG" | "2HG" | "5FN" | "5J6" | "JHM" | "SHH" => "Honda",
        "1FA" | "1FB" | "1FC" | "1FD" | "1FM" | "1FT" | "2FM" | "3FA" | "WF0" => "Ford",
        "1G1" | "1GC" | "2G1" | "3G1" | "KL1" => "Chevrolet",
        "1GT" | "1GK" | "2GT" | "3GT" => "GMC",
        "1G6" | "1GY" => "Cadillac",
        "1C4" | "1C6" | "1J4" | "2C3" | "3C4" => "Stellantis (Chrysler / Jeep / Dodge)",
        "1N4" | "1N6" | "3N1" | "JN1" | "SJN" => "Nissan",
        "2T1" | "4T1" | "4T3" | "5TD" | "5TF" | "JTD" | "JTE" | "JTK" | "JTM" | "SB1" => "Toyota",
        "JTH" | "JTJ" | "2T2" | "58A" => "Lexus",
        "5YJ" | "7SA" | "LRW" | "XP7" => "Tesla",
        "WBA" | "WBS" | "WBY" | "4US" | "5UX" => "BMW",
        "WDB" | "WDC" | "WDD" | "WDF" | "W1K" | "W1N" | "4JG" => "Mercedes-Benz",
        "WVW" | "WV1" | "WV2" | "1VW" | "3VW" => "Volkswagen",
        "WAU" | "WUA" | "WA1" => "Audi",
        "WP0" | "WP1" => "Porsche",
        "YV1" | "YV4" | "7JR" => "Volvo",
        "SAL" => "Land Rover",
        "SAJ" => "Jaguar",
        "VF1" => "Renault",
        "VF3" => "Peugeot",
        "VF7" => "Citroen",
        "ZFF" => "Ferrari",
        "ZAM" => "Maserati",
        "ZHW" => "Lamborghini",
        "ZAR" => "Alfa Romeo",
        "ZFA" => "Fiat",
        "KMH" | "KM8" | "5NM" => "Hyundai",
        "KNA" | "KND" | "5XY" => "Kia",
        "JF1" | "JF2" | "4S3" | "4S4" => "Subaru",
        "JM1" | "JM3" | "3MZ" => "Mazda",
        "JA3" | "JA4" => "Mitsubishi",
        "TMB" => "Skoda",
        "VSS" => "SEAT",
        _ => return None,
    })
}

fn decode_vin(input: &RunInput, me: &EntityRef) -> Result<LookupOutput, String> {
    let clean: String = input.value.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_ascii_uppercase();
    if !extract::vin_shaped(&clean) {
        return Err("this vehicle value is not a 17-character ISO 3779 VIN (letters except I/O/Q and digits)".into());
    }
    let wmi = &clean[0..3];
    let vds = &clean[3..9];
    let vis = &clean[9..17];
    let expected_check = vin_check_digit(&clean);
    let actual_check = clean.as_bytes()[8] as char;
    let check_ok = expected_check == Some(actual_check);
    let year = vin_model_year(&clean);
    let country = vin_country(wmi);
    let maker = vin_manufacturer(wmi);
    let plant = &clean[10..11];
    let serial = &clean[11..17];

    let payload = json!({
        "decoder": "vin_iso3779",
        "vin": clean,
        "wmi": wmi,
        "vds": vds,
        "vis": vis,
        "check_digit": actual_check.to_string(),
        "check_digit_expected": expected_check.map(|c| c.to_string()),
        "check_digit_valid_na": check_ok,
        "country": country,
        "manufacturer": maker,
        "model_year": year,
        "plant_code": plant,
        "serial_number": serial,
    });

    let mut out = LookupOutput::default();
    let ev = out.add_evidence(offline_evidence(&format!("Offline VIN decode for {clean}"), &payload));
    let mut props = vec![
        ("vin.wmi".into(), wmi.to_string()),
        ("vin.vds".into(), vds.to_string()),
        ("vin.vis".into(), vis.to_string()),
        (
            "vin.check_digit".into(),
            if check_ok {
                format!("{actual_check} (valid North American ISO 3779 checksum)")
            } else {
                format!("{actual_check} (does not match North American checksum; expected {} — normal for some EU/Asian VINs)", expected_check.unwrap_or('?'))
            },
        ),
        ("vin.plant_code".into(), plant.to_string()),
        ("vin.serial".into(), serial.to_string()),
    ];
    if let Some(y) = year {
        props.push(("vin.model_year".into(), y.to_string()));
    }
    if let Some(c) = country {
        props.push(("vin.country".into(), c.to_string()));
    }
    if let Some(m) = maker {
        props.push(("vin.manufacturer".into(), m.to_string()));
    }
    out.results.push(Draft::properties(me.clone(), props).evidence(ev).quote(&format!("VIN {clean} (WMI {wmi})")));
    if let Some(c) = country {
        out.results.push(country_link(me, c, "manufactured_in", ev, &format!("WMI {wmi} indicates {c}")));
    }
    if let Some(m) = maker {
        out.results.push(
            Draft::entity(EntityKind::Organisation, m)
                .link("manufactured_by", Direction::Incoming, me.clone())
                .prop("source", "Offline VIN WMI table")
                .evidence(ev)
                .quote(&format!("WMI {wmi} corresponds to {m}")),
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 2. Vessel IMO & MMSI (ITU-R M.585)
// ---------------------------------------------------------------------------

/// ITU Maritime Identification Digits (MID) -> Flag state / territory.
pub fn mmsi_mid_country(mid: u16) -> Option<&'static str> {
    Some(match mid {
        201 => "Albania",
        202 => "Andorra",
        203 => "Austria",
        204 => "Portugal (Azores)",
        205 => "Belgium",
        206 => "Belarus",
        207 => "Bulgaria",
        208 => "Vatican City",
        209 | 210 | 212 => "Cyprus",
        211 | 218 => "Germany",
        213 => "Georgia",
        214 => "Moldova",
        215 | 229 | 248 | 249 | 256 => "Malta",
        216 => "Armenia",
        219 | 220 => "Denmark",
        224 | 225 => "Spain",
        226..=228 => "France",
        230 => "Finland",
        231 => "Faroe Islands",
        232..=235 => "United Kingdom",
        236 => "Gibraltar",
        237 | 239..=241 => "Greece",
        238 => "Croatia",
        242 => "Morocco",
        243 => "Hungary",
        244..=246 => "Netherlands",
        247 => "Italy",
        250 => "Ireland",
        251 => "Iceland",
        252 => "Liechtenstein",
        253 => "Luxembourg",
        254 => "Monaco",
        255 => "Portugal (Madeira)",
        257..=259 => "Norway",
        261 => "Poland",
        262 => "Montenegro",
        263 => "Portugal",
        264 => "Romania",
        265 | 266 => "Sweden",
        267 => "Slovakia",
        268 => "San Marino",
        269 => "Switzerland",
        270 => "Czechia",
        271 => "Turkey",
        272 => "Ukraine",
        273 => "Russia",
        274 => "North Macedonia",
        275 => "Latvia",
        276 => "Estonia",
        277 => "Lithuania",
        278 => "Slovenia",
        279 => "Serbia",
        301 => "Anguilla",
        303 | 338 | 366..=369 => "United States",
        304 | 305 => "Antigua and Barbuda",
        306 => "Curacao / Caribbean Netherlands",
        307 => "Aruba",
        308..=311 => "Bahamas",
        312 => "Belize",
        314 => "Barbados",
        316 => "Canada",
        319 => "Cayman Islands",
        321 => "Costa Rica",
        323 => "Cuba",
        325 => "Dominica",
        327 => "Dominican Republic",
        329 => "Guadeloupe",
        330 => "Grenada",
        331 => "Greenland",
        332 => "Guatemala",
        334 => "Honduras",
        336 => "Haiti",
        339 => "Jamaica",
        341 => "Saint Kitts and Nevis",
        343 => "Saint Lucia",
        345 => "Mexico",
        347 => "Martinique",
        348 => "Montserrat",
        350 => "Nicaragua",
        351..=357 | 370..=374 => "Panama",
        358 => "Puerto Rico",
        359 => "El Salvador",
        361 => "Saint Pierre and Miquelon",
        362 => "Trinidad and Tobago",
        364 => "Turks and Caicos Islands",
        375..=377 => "Saint Vincent and the Grenadines",
        378 => "British Virgin Islands",
        379 => "US Virgin Islands",
        401 => "Afghanistan",
        403 => "Saudi Arabia",
        405 => "Bangladesh",
        408 => "Bahrain",
        410 => "Bhutan",
        412..=414 => "China",
        416 => "Taiwan",
        417 => "Sri Lanka",
        419 => "India",
        422 => "Iran",
        423 => "Azerbaijan",
        425 => "Iraq",
        428 => "Israel",
        431 | 432 => "Japan",
        434 => "Turkmenistan",
        436 => "Kazakhstan",
        437 => "Uzbekistan",
        438 => "Jordan",
        440 | 441 => "South Korea",
        443 => "Palestine",
        445 => "North Korea",
        447 => "Kuwait",
        450 => "Lebanon",
        451 => "Kyrgyzstan",
        453 => "Macao",
        455 => "Maldives",
        457 => "Mongolia",
        459 => "Nepal",
        461 => "Oman",
        463 => "Pakistan",
        466 => "Qatar",
        468 => "Syria",
        470 | 471 => "United Arab Emirates",
        472 => "Tajikistan",
        473 | 475 => "Yemen",
        477 => "Hong Kong",
        478 => "Bosnia and Herzegovina",
        501 => "Adelie Land",
        503 => "Australia",
        506 => "Myanmar",
        508 => "Brunei",
        510 => "Micronesia",
        511 => "Palau",
        512 => "New Zealand",
        514 | 515 => "Cambodia",
        516 => "Christmas Island",
        518 => "Cook Islands",
        520 => "Fiji",
        523 => "Cocos (Keeling) Islands",
        525 => "Indonesia",
        529 => "Kiribati",
        531 => "Laos",
        533 => "Malaysia",
        536 => "Northern Mariana Islands",
        538 => "Marshall Islands",
        540 => "New Caledonia",
        542 => "Niue",
        544 => "Nauru",
        546 => "French Polynesia",
        548 => "Philippines",
        550 => "Timor-Leste",
        553 => "Papua New Guinea",
        555 => "Pitcairn",
        557 => "Solomon Islands",
        559 => "American Samoa",
        561 => "Samoa",
        563..=566 => "Singapore",
        567 => "Thailand",
        570 => "Tonga",
        572 => "Tuvalu",
        574 => "Vietnam",
        576 | 577 => "Vanuatu",
        578 => "Wallis and Futuna",
        601 => "South Africa",
        603 => "Angola",
        605 => "Algeria",
        607 => "Saint Paul and Amsterdam Islands",
        608 => "Ascension Island",
        609 => "Burundi",
        610 => "Benin",
        611 => "Botswana",
        612 => "Central African Republic",
        613 => "Cameroon",
        615 => "Republic of the Congo",
        616 => "Comoros",
        617 => "Cabo Verde",
        618 => "Crozet Archipelago",
        619 => "Cote d'Ivoire",
        620 => "Comoros",
        621 => "Djibouti",
        622 => "Egypt",
        624 => "Ethiopia",
        625 => "Eritrea",
        626 => "Gabon",
        627 => "Ghana",
        629 => "Gambia",
        630 => "Guinea-Bissau",
        631 => "Equatorial Guinea",
        632 => "Guinea",
        633 => "Burkina Faso",
        634 => "Kenya",
        635 => "Kerguelen Islands",
        636 | 637 => "Liberia",
        638 => "South Sudan",
        642 => "Libya",
        644 => "Lesotho",
        645 => "Mauritius",
        647 => "Madagascar",
        649 => "Mali",
        650 => "Mozambique",
        654 => "Mauritania",
        655 => "Malawi",
        656 => "Niger",
        657 => "Nigeria",
        659 => "Namibia",
        660 => "Reunion",
        661 => "Rwanda",
        662 => "Sudan",
        663 => "Senegal",
        664 => "Seychelles",
        665 => "Saint Helena",
        666 => "Somalia",
        667 => "Sierra Leone",
        668 => "Sao Tome and Principe",
        669 => "Eswatini",
        670 => "Chad",
        671 => "Togo",
        672 => "Tunisia",
        674 | 677 => "Tanzania",
        675 => "Uganda",
        676 => "Democratic Republic of the Congo",
        678 => "Zambia",
        679 => "Zimbabwe",
        701 => "Argentina",
        710 => "Brazil",
        720 => "Bolivia",
        725 => "Chile",
        730 => "Colombia",
        735 => "Ecuador",
        740 => "Falkland Islands",
        745 => "French Guiana",
        750 => "Guyana",
        755 => "Paraguay",
        760 => "Peru",
        765 => "Suriname",
        770 => "Uruguay",
        775 => "Venezuela",
        _ => return None,
    })
}

fn decode_vessel(input: &RunInput, me: &EntityRef) -> Result<LookupOutput, String> {
    let up = input.value.trim().to_ascii_uppercase();
    let mut out = LookupOutput::default();

    // IMO number ("IMO 9074729" or 7 bare digits).
    let imo_digits: Option<String> = up
        .strip_prefix("IMO")
        .map(|r| r.chars().filter(|c| c.is_ascii_digit()).collect())
        .or_else(|| {
            let d: String = up.chars().filter(|c| c.is_ascii_digit()).collect();
            (d.len() == 7 && up.chars().all(|c| c.is_ascii_digit() || c.is_whitespace())).then_some(d)
        });
    if let Some(d) = imo_digits.filter(|d| d.len() == 7) {
        let valid = extract::imo_valid(&d);
        let payload = json!({
            "decoder": "vessel_imo",
            "imo": format!("IMO {d}"),
            "checksum_valid": valid,
            "note": "IMO ship identification numbers stay with the hull for life, even across flag or name changes.",
        });
        let ev = out.add_evidence(offline_evidence(&format!("Offline IMO decode for IMO {d}"), &payload));
        let props = vec![
            ("vessel.id_type".into(), "IMO number".into()),
            ("vessel.imo".into(), d.clone()),
            ("vessel.imo_checksum".into(), if valid { "valid (ISO/IMO weighted mod-10)".into() } else { "INVALID checksum".into() }),
        ];
        out.results.push(Draft::properties(me.clone(), props).evidence(ev).quote(&format!("IMO {d}: checksum {}", if valid { "valid" } else { "invalid" })));
        return Ok(out);
    }

    // MMSI (9 digits, optionally preceded by "MMSI").
    let mmsi: String = up
        .strip_prefix("MMSI")
        .unwrap_or(&up)
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    if mmsi.len() == 9 {
        let (station_type, mid_str) = if mmsi.starts_with("00") {
            ("Coast station", Some(&mmsi[2..5]))
        } else if mmsi.starts_with('0') {
            ("Group of ships", Some(&mmsi[1..4]))
        } else if mmsi.starts_with("111") {
            ("Search and Rescue (SAR) aircraft", Some(&mmsi[3..6]))
        } else if mmsi.starts_with("98") {
            ("Auxiliary craft associated with parent ship", Some(&mmsi[2..5]))
        } else if mmsi.starts_with("99") {
            ("Aid to Navigation (AtoN)", Some(&mmsi[2..5]))
        } else if mmsi.starts_with("970") {
            ("AIS Search and Rescue Transmitter (AIS-SART)", None)
        } else if mmsi.starts_with("972") {
            ("Man Overboard (MOB) device", None)
        } else if mmsi.starts_with("974") {
            ("EPIRB-AIS distress beacon", None)
        } else if mmsi.starts_with('8') {
            ("Handheld VHF transceiver with DSC", Some(&mmsi[1..4]))
        } else if matches!(mmsi.as_bytes()[0], b'2'..=b'7') {
            ("Ship station", Some(&mmsi[0..3]))
        } else {
            ("Reserved / non-standard MMSI", None)
        };
        let mid: Option<u16> = mid_str.and_then(|s| s.parse().ok());
        let flag = mid.and_then(mmsi_mid_country);
        let payload = json!({
            "decoder": "vessel_mmsi_itu_m585",
            "mmsi": mmsi,
            "station_type": station_type,
            "mid": mid,
            "flag_state": flag,
        });
        let ev = out.add_evidence(offline_evidence(&format!("Offline MMSI decode for {mmsi}"), &payload));
        let mut props = vec![
            ("vessel.id_type".into(), "MMSI".into()),
            ("vessel.mmsi".into(), mmsi.clone()),
            ("vessel.station_type".into(), station_type.into()),
        ];
        if let Some(m) = mid {
            props.push(("vessel.mid".into(), m.to_string()));
        }
        if let Some(f) = flag {
            props.push(("vessel.flag_state".into(), f.to_string()));
        }
        out.results.push(Draft::properties(me.clone(), props).evidence(ev).quote(&format!("MMSI {mmsi}: {station_type}")));
        if let Some(f) = flag {
            out.results.push(country_link(me, f, "flagged_in", ev, &format!("MMSI MID {} maps to {f}", mid.unwrap_or(0))));
        }
        return Ok(out);
    }

    Err("this vessel value is neither a 7-digit IMO number nor a 9-digit MMSI".into())
}

// ---------------------------------------------------------------------------
// 3. IBAN (ISO 13616)
// ---------------------------------------------------------------------------

fn decode_iban(input: &RunInput, me: &EntityRef) -> Result<LookupOutput, String> {
    let clean: String = input.value.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase();
    if !clean.is_ascii() || clean.len() < 15 || clean.len() > 34 || !clean[..2].chars().all(|c| c.is_ascii_uppercase()) || !clean[2..4].chars().all(|c| c.is_ascii_digit()) {
        return Err("this value is not formatted as an IBAN (2-letter country + 2 check digits + BBAN)".into());
    }
    let valid = extract::iban_valid(&clean);
    let cc = &clean[..2];
    let check = &clean[2..4];
    let bban = &clean[4..];
    let country = iso_country_name(cc);

    let (bank_code, branch_code, acct_no, sort_code): (Option<&str>, Option<&str>, Option<&str>, Option<String>) = match (cc, bban.len()) {
        ("GB", 18) | ("IE", 18) => (Some(&bban[0..4]), Some(&bban[4..10]), Some(&bban[10..18]), Some(bban[4..10].to_string())),
        ("DE", 18) => (Some(&bban[0..8]), None, Some(&bban[8..18]), None),
        ("FR", 23) | ("MC", 23) => (Some(&bban[0..5]), Some(&bban[5..10]), Some(&bban[10..21]), None),
        ("NL", 14) => (Some(&bban[0..4]), None, Some(&bban[4..14]), None),
        ("CH", 17) | ("LI", 17) => (Some(&bban[0..5]), None, Some(&bban[5..17]), None),
        ("ES", 20) => (Some(&bban[0..4]), Some(&bban[4..8]), Some(&bban[10..20]), None),
        ("IT", 23) | ("SM", 23) => (Some(&bban[1..6]), Some(&bban[6..11]), Some(&bban[11..23]), None),
        ("AT", 16) => (Some(&bban[0..5]), None, Some(&bban[5..16]), None),
        ("BE", 12) => (Some(&bban[0..3]), None, Some(&bban[3..10]), None),
        ("LU", 16) => (Some(&bban[0..3]), None, Some(&bban[3..16]), None),
        ("PL", 24) => (Some(&bban[0..8]), None, Some(&bban[8..24]), None),
        ("PT", 21) => (Some(&bban[0..4]), Some(&bban[4..8]), Some(&bban[8..19]), None),
        ("SE", 20) => (Some(&bban[0..3]), None, Some(&bban[3..20]), None),
        ("NO", 11) => (Some(&bban[0..4]), None, Some(&bban[4..10]), None),
        ("DK", 14) => (Some(&bban[0..4]), None, Some(&bban[4..14]), None),
        ("AE", 19) => (Some(&bban[0..3]), None, Some(&bban[3..19]), None),
        ("SA", 20) => (Some(&bban[0..2]), None, Some(&bban[2..20]), None),
        ("TR", 22) => (Some(&bban[0..5]), None, Some(&bban[6..22]), None),
        _ => (None, None, None, None),
    };

    let payload = json!({
        "decoder": "iban_iso13616",
        "iban": clean,
        "valid_mod97": valid,
        "country_code": cc,
        "country": country,
        "check_digits": check,
        "bban": bban,
        "bank_code": bank_code,
        "branch_code": branch_code,
        "account_number": acct_no,
    });

    let mut out = LookupOutput::default();
    let ev = out.add_evidence(offline_evidence(&format!("Offline IBAN decode for {clean}"), &payload));
    let mut props = vec![
        ("iban.valid".into(), if valid { "valid (ISO 13616 mod-97)".into() } else { "INVALID mod-97 checksum".into() }),
        ("iban.country_code".into(), cc.to_string()),
        ("iban.check_digits".into(), check.to_string()),
        ("iban.bban".into(), bban.to_string()),
    ];
    if let Some(c) = country {
        props.push(("iban.country".into(), c.to_string()));
    }
    if let Some(b) = bank_code {
        props.push(("iban.bank_code".into(), b.to_string()));
    }
    if let Some(br) = branch_code {
        props.push(("iban.branch_code".into(), br.to_string()));
    }
    if let Some(a) = acct_no {
        props.push(("iban.account_number".into(), a.to_string()));
    }
    out.results.push(Draft::properties(me.clone(), props).evidence(ev).quote(&format!("IBAN {clean} ({cc})")));
    if let Some(c) = country {
        out.results.push(country_link(me, c, "bank_country", ev, &format!("IBAN prefix {cc} -> {c}")));
    }
    if let Some(sc) = sort_code {
        let scheme = if cc == "GB" { "UK sort code" } else { "IE sort code" };
        out.results.push(
            Draft::entity(EntityKind::BankCode, &sc)
                .link("has_bank_code", Direction::Incoming, me.clone())
                .prop("bank_code.scheme", scheme)
                .prop("source", "Offline IBAN decoder")
                .evidence(ev)
                .quote(&format!("Extracted {scheme} {sc} from {clean}")),
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 4. SWIFT / BIC (ISO 9362)
// ---------------------------------------------------------------------------

fn decode_bic(input: &RunInput, me: &EntityRef) -> Result<LookupOutput, String> {
    let clean: String = input.value.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase();
    if !extract::bic_valid(&clean) {
        return Err("this value is not a valid 8- or 11-character ISO 9362 SWIFT/BIC code".into());
    }
    let bank = &clean[0..4];
    let cc = &clean[4..6];
    let location = &clean[6..8];
    let branch = if clean.len() == 11 { &clean[8..11] } else { "XXX" };
    let is_head_office = branch == "XXX";
    let status = match location.as_bytes()[1] {
        b'0' => "Test/training BIC (not live)",
        b'1' => "Passive participant (not directly connected to SWIFT)",
        b'2' => "Reverse-billing active participant",
        _ => "Active SWIFT participant",
    };
    let country = iso_country_name(cc);
    let payload = json!({
        "decoder": "swift_bic_iso9362",
        "bic": clean,
        "institution_code": bank,
        "country_code": cc,
        "country": country,
        "location_code": location,
        "branch_code": branch,
        "is_head_office": is_head_office,
        "participant_status": status,
    });
    let mut out = LookupOutput::default();
    let ev = out.add_evidence(offline_evidence(&format!("Offline SWIFT/BIC decode for {clean}"), &payload));
    let mut props = vec![
        ("bic.institution_code".into(), bank.to_string()),
        ("bic.country_code".into(), cc.to_string()),
        ("bic.location_code".into(), location.to_string()),
        ("bic.branch".into(), if is_head_office { format!("{branch} (Head office)") } else { branch.to_string() }),
        ("bic.status".into(), status.to_string()),
    ];
    if let Some(c) = country {
        props.push(("bic.country".into(), c.to_string()));
    }
    out.results.push(Draft::properties(me.clone(), props).evidence(ev).quote(&format!("BIC {clean}: {bank} in {cc}")));
    if let Some(c) = country {
        out.results.push(country_link(me, c, "located_in", ev, &format!("BIC country {cc} -> {c}")));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 5. Bank Routing Code (ABA, IFSC, Sort Code, BSB)
// ---------------------------------------------------------------------------

fn aba_fed_district(prefix: u8) -> Option<(&'static str, &'static str)> {
    let (district, kind) = match prefix {
        1..=12 => (prefix, "Primary Federal Reserve district"),
        21..=32 => (prefix - 20, "Thrift institution"),
        61..=72 => (prefix - 60, "Electronic transaction routing"),
        80 => return Some(("Traveler's checks", "Special")),
        _ => return None,
    };
    let city = match district {
        1 => "01 - Boston",
        2 => "02 - New York",
        3 => "03 - Philadelphia",
        4 => "04 - Cleveland",
        5 => "05 - Richmond",
        6 => "06 - Atlanta",
        7 => "07 - Chicago",
        8 => "08 - St. Louis",
        9 => "09 - Minneapolis",
        10 => "10 - Kansas City",
        11 => "11 - Dallas",
        12 => "12 - San Francisco",
        _ => return None,
    };
    Some((city, kind))
}

fn ifsc_bank_name(code: &str) -> Option<&'static str> {
    Some(match code {
        "SBIN" => "State Bank of India",
        "HDFC" => "HDFC Bank",
        "ICIC" => "ICICI Bank",
        "UTIB" => "Axis Bank",
        "PUNB" => "Punjab National Bank",
        "BARB" => "Bank of Baroda",
        "KKBK" => "Kotak Mahindra Bank",
        "CNRB" => "Canara Bank",
        "UBIN" => "Union Bank of India",
        "BKID" => "Bank of India",
        "IDIB" => "Indian Bank",
        "YESB" => "Yes Bank",
        "INDB" => "IndusInd Bank",
        "IDFB" => "IDFC First Bank",
        "FDRL" => "Federal Bank",
        _ => return None,
    })
}

fn au_bsb_bank(prefix: &str) -> Option<&'static str> {
    Some(match prefix {
        "01" => "ANZ (Australia and New Zealand Banking Group)",
        "03" | "73" => "Westpac",
        "06" | "76" => "Commonwealth Bank of Australia (CBA)",
        "08" => "National Australia Bank (NAB)",
        "11" => "St.George Bank",
        "12" => "Bank of Queensland",
        "18" => "Macquarie Bank",
        "30" => "Bankwest",
        "48" => "Suncorp Bank",
        "63" => "Bendigo Bank",
        "92" => "ING Bank (Australia)",
        _ => return None,
    })
}

fn decode_bank_code(input: &RunInput, me: &EntityRef) -> Result<LookupOutput, String> {
    let clean: String = input.value.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase();
    let mut out = LookupOutput::default();

    if extract::ifsc_valid(&clean) {
        let bank_prefix = &clean[0..4];
        let branch = &clean[5..11];
        let bank_name = ifsc_bank_name(bank_prefix);
        let payload = json!({"decoder": "bank_code_ifsc", "ifsc": clean, "bank_code": bank_prefix, "bank_name": bank_name, "branch_code": branch, "country": "India"});
        let ev = out.add_evidence(offline_evidence(&format!("Offline IFSC decode for {clean}"), &payload));
        let mut props = vec![
            ("bank_code.scheme".into(), "IN IFSC".into()),
            ("bank_code.bank_prefix".into(), bank_prefix.to_string()),
            ("bank_code.branch_code".into(), branch.to_string()),
            ("bank_code.country".into(), "India".into()),
        ];
        if let Some(name) = bank_name {
            props.push(("bank_code.bank_name".into(), name.to_string()));
        }
        out.results.push(Draft::properties(me.clone(), props).evidence(ev).quote(&format!("IFSC {clean}")));
        out.results.push(country_link(me, "India", "located_in", ev, &format!("IFSC {clean} is an Indian bank routing code")));
        if let Some(name) = bank_name {
            out.results.push(Draft::entity(EntityKind::Organisation, name).link("bank_of", Direction::Incoming, me.clone()).prop("source", "Offline IFSC table").evidence(ev));
        }
        return Ok(out);
    }

    if clean.len() == 9 && clean.chars().all(|c| c.is_ascii_digit()) {
        let valid = extract::aba_valid(&clean);
        let pfx: u8 = clean[0..2].parse().unwrap_or(0);
        let fed = aba_fed_district(pfx);
        let payload = json!({
            "decoder": "bank_code_us_aba",
            "aba": clean,
            "checksum_valid": valid,
            "federal_reserve_district": fed.map(|(c, _)| c),
            "institution_type": fed.map(|(_, k)| k),
            "aba_institution_id": &clean[4..8],
        });
        let ev = out.add_evidence(offline_evidence(&format!("Offline US ABA decode for {clean}"), &payload));
        let mut props = vec![
            ("bank_code.scheme".into(), "US routing number (ABA)".into()),
            ("bank_code.checksum".into(), if valid { "valid (3-7-1 weighted mod-10)".into() } else { "INVALID checksum".into() }),
            ("bank_code.institution_id".into(), clean[4..8].to_string()),
        ];
        if let Some((city, kind)) = fed {
            props.push(("bank_code.fed_district".into(), city.to_string()));
            props.push(("bank_code.institution_type".into(), kind.to_string()));
        }
        out.results.push(Draft::properties(me.clone(), props).evidence(ev).quote(&format!("US ABA {clean}")));
        out.results.push(country_link(me, "United States", "located_in", ev, &format!("US ABA routing number {clean}")));
        return Ok(out);
    }

    if clean.len() == 6 && clean.chars().all(|c| c.is_ascii_digit()) {
        let uk_fmt = format!("{}-{}-{}", &clean[0..2], &clean[2..4], &clean[4..6]);
        let au_fmt = format!("{}-{}", &clean[0..3], &clean[3..6]);
        let au_bank = au_bsb_bank(&clean[0..2]);
        let payload = json!({
            "decoder": "bank_code_6digit",
            "code": clean,
            "uk_sort_code_format": uk_fmt,
            "au_bsb_format": au_fmt,
            "possible_au_bsb_bank": au_bank,
        });
        let ev = out.add_evidence(offline_evidence(&format!("Offline 6-digit bank code decode for {clean}"), &payload));
        let mut props = vec![
            ("bank_code.uk_sort_code_format".into(), uk_fmt),
            ("bank_code.au_bsb_format".into(), au_fmt),
        ];
        if let Some(b) = au_bank {
            props.push(("bank_code.if_au_bsb_bank".into(), b.to_string()));
        }
        out.results.push(Draft::properties(me.clone(), props).evidence(ev).quote(&format!("6-digit bank code {clean}")));
        return Ok(out);
    }

    Err("unrecognised bank code format (supported: 9-digit US ABA, 11-char Indian IFSC, 6-digit UK sort code / AU BSB)".into())
}

// ---------------------------------------------------------------------------
// 6. Payment Card (ISO/IEC 7812) — privacy-preserving masked evidence
// ---------------------------------------------------------------------------

fn decode_card(input: &RunInput, me: &EntityRef) -> Result<LookupOutput, String> {
    let digits: String = input.value.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 12 || digits.len() > 19 {
        return Err("payment card numbers have 12 to 19 digits".into());
    }
    let luhn = extract::luhn_valid(&digits);
    let brand = extract::card_brand(&digits);
    let masked = extract::mask_card(&digits);
    let bin6 = &digits[..6];
    let mii = match digits.as_bytes()[0] {
        b'1' | b'2' => "Airlines / future industry",
        b'3' => "Travel and entertainment (Amex / Diners / JCB)",
        b'4' | b'5' => "Banking and financial",
        b'6' => "Merchandising and banking / financial",
        b'7' => "Petroleum and other future assignments",
        b'8' => "Healthcare / telecommunications",
        _ => "National / ISO assignment",
    };
    // Evidence intentionally stores only the masked form + 6-digit BIN.
    let payload = json!({
        "decoder": "payment_card_iso7812",
        "masked_pan": masked,
        "bin_iin": bin6,
        "digit_length": digits.len(),
        "luhn_valid": luhn,
        "card_network": brand,
        "major_industry_identifier": mii,
    });
    let mut out = LookupOutput::default();
    let ev = out.add_evidence(offline_evidence(&format!("Offline payment card decode for {masked}"), &payload));
    let mut props = vec![
        ("card.masked".into(), masked.clone()),
        ("card.bin".into(), bin6.to_string()),
        ("card.length".into(), digits.len().to_string()),
        ("card.luhn".into(), if luhn { "valid (Luhn mod-10)".into() } else { "INVALID Luhn checksum".into() }),
        ("card.mii".into(), mii.to_string()),
    ];
    if let Some(b) = brand {
        props.push(("card.brand".into(), b.to_string()));
    }
    out.results.push(Draft::properties(me.clone(), props).evidence(ev).quote(&format!("{masked} (BIN {bin6})")));
    Ok(out)
}

// ---------------------------------------------------------------------------
// 7. Phone Number (ITU-T E.164)
// ---------------------------------------------------------------------------

/// Longest-prefix match of ITU-T E.164 international calling codes.
pub fn e164_country(digits: &str) -> Option<(&'static str, &'static str)> {
    const TABLE: &[(&str, &str)] = &[
        // 3-digit calling codes first
        ("211", "South Sudan"), ("212", "Morocco"), ("213", "Algeria"), ("216", "Tunisia"), ("218", "Libya"),
        ("220", "Gambia"), ("221", "Senegal"), ("222", "Mauritania"), ("223", "Mali"), ("224", "Guinea"),
        ("225", "Cote d'Ivoire"), ("226", "Burkina Faso"), ("227", "Niger"), ("228", "Togo"), ("229", "Benin"),
        ("230", "Mauritius"), ("231", "Liberia"), ("232", "Sierra Leone"), ("233", "Ghana"), ("234", "Nigeria"),
        ("235", "Chad"), ("236", "Central African Republic"), ("237", "Cameroon"), ("238", "Cabo Verde"),
        ("239", "Sao Tome and Principe"), ("240", "Equatorial Guinea"), ("241", "Gabon"), ("242", "Republic of the Congo"),
        ("243", "Democratic Republic of the Congo"), ("244", "Angola"), ("245", "Guinea-Bissau"), ("248", "Seychelles"),
        ("249", "Sudan"), ("250", "Rwanda"), ("251", "Ethiopia"), ("252", "Somalia"), ("253", "Djibouti"),
        ("254", "Kenya"), ("255", "Tanzania"), ("256", "Uganda"), ("257", "Burundi"), ("258", "Mozambique"),
        ("260", "Zambia"), ("261", "Madagascar"), ("262", "Reunion"), ("263", "Zimbabwe"), ("264", "Namibia"),
        ("265", "Malawi"), ("266", "Lesotho"), ("267", "Botswana"), ("268", "Eswatini"), ("269", "Comoros"),
        ("297", "Aruba"), ("298", "Faroe Islands"), ("299", "Greenland"),
        ("350", "Gibraltar"), ("351", "Portugal"), ("352", "Luxembourg"), ("353", "Ireland"), ("354", "Iceland"),
        ("355", "Albania"), ("356", "Malta"), ("357", "Cyprus"), ("358", "Finland"), ("359", "Bulgaria"),
        ("370", "Lithuania"), ("371", "Latvia"), ("372", "Estonia"), ("373", "Moldova"), ("374", "Armenia"),
        ("375", "Belarus"), ("376", "Andorra"), ("377", "Monaco"), ("378", "San Marino"), ("380", "Ukraine"),
        ("381", "Serbia"), ("382", "Montenegro"), ("383", "Kosovo"), ("385", "Croatia"), ("386", "Slovenia"),
        ("387", "Bosnia and Herzegovina"), ("389", "North Macedonia"), ("420", "Czechia"), ("421", "Slovakia"),
        ("423", "Liechtenstein"), ("501", "Belize"), ("502", "Guatemala"), ("503", "El Salvador"), ("504", "Honduras"),
        ("505", "Nicaragua"), ("506", "Costa Rica"), ("507", "Panama"), ("509", "Haiti"),
        ("591", "Bolivia"), ("592", "Guyana"), ("593", "Ecuador"), ("595", "Paraguay"), ("597", "Suriname"), ("598", "Uruguay"),
        ("673", "Brunei"), ("675", "Papua New Guinea"), ("679", "Fiji"), ("850", "North Korea"), ("852", "Hong Kong"),
        ("853", "Macao"), ("855", "Cambodia"), ("856", "Laos"), ("880", "Bangladesh"), ("886", "Taiwan"),
        ("960", "Maldives"), ("961", "Lebanon"), ("962", "Jordan"), ("963", "Syria"), ("964", "Iraq"),
        ("965", "Kuwait"), ("966", "Saudi Arabia"), ("967", "Yemen"), ("968", "Oman"), ("970", "Palestine"),
        ("971", "United Arab Emirates"), ("972", "Israel"), ("973", "Bahrain"), ("974", "Qatar"), ("975", "Bhutan"),
        ("976", "Mongolia"), ("977", "Nepal"), ("992", "Tajikistan"), ("993", "Turkmenistan"), ("994", "Azerbaijan"),
        ("995", "Georgia"), ("996", "Kyrgyzstan"), ("998", "Uzbekistan"),
        // 2-digit calling codes
        ("20", "Egypt"), ("27", "South Africa"), ("30", "Greece"), ("31", "Netherlands"), ("32", "Belgium"),
        ("33", "France"), ("34", "Spain"), ("36", "Hungary"), ("39", "Italy"), ("40", "Romania"),
        ("41", "Switzerland"), ("43", "Austria"), ("44", "United Kingdom"), ("45", "Denmark"), ("46", "Sweden"),
        ("47", "Norway"), ("48", "Poland"), ("49", "Germany"), ("51", "Peru"), ("52", "Mexico"),
        ("53", "Cuba"), ("54", "Argentina"), ("55", "Brazil"), ("56", "Chile"), ("57", "Colombia"), ("58", "Venezuela"),
        ("60", "Malaysia"), ("61", "Australia"), ("62", "Indonesia"), ("63", "Philippines"), ("64", "New Zealand"),
        ("65", "Singapore"), ("66", "Thailand"), ("81", "Japan"), ("82", "South Korea"), ("84", "Vietnam"), ("86", "China"),
        ("90", "Turkey"), ("91", "India"), ("92", "Pakistan"), ("93", "Afghanistan"), ("94", "Sri Lanka"),
        ("95", "Myanmar"), ("98", "Iran"),
        // 1-digit calling codes
        ("1", "United States / Canada (NANP)"),
        ("7", "Russia / Kazakhstan"),
    ];
    for &(code, country) in TABLE {
        if digits.starts_with(code) {
            return Some((code, country));
        }
    }
    None
}

fn decode_phone(input: &RunInput, me: &EntityRef) -> Result<LookupOutput, String> {
    let raw = input.value.trim();
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 7 || digits.len() > 15 {
        return Err("phone numbers in E.164 format have 7 to 15 digits".into());
    }
    if !raw.starts_with('+') {
        return Err("offline calling-code decoding requires international E.164 format starting with '+' (e.g. +44...)".into());
    }
    let Some((cc, country)) = e164_country(&digits) else {
        return Err(format!("unrecognised ITU-T E.164 country calling code for +{digits}"));
    };
    let national = &digits[cc.len()..];
    let nanp_area = (cc == "1" && national.len() == 10).then(|| &national[0..3]);
    let payload = json!({
        "decoder": "phone_itu_e164",
        "e164": format!("+{digits}"),
        "calling_code": format!("+{cc}"),
        "country_region": country,
        "national_number": national,
        "digit_count": digits.len(),
        "nanp_area_code": nanp_area,
    });
    let mut out = LookupOutput::default();
    let ev = out.add_evidence(offline_evidence(&format!("Offline E.164 decode for +{digits}"), &payload));
    let mut props = vec![
        ("phone.calling_code".into(), format!("+{cc}")),
        ("phone.country_region".into(), country.to_string()),
        ("phone.national_number".into(), national.to_string()),
        ("phone.digits".into(), digits.len().to_string()),
    ];
    if let Some(area) = nanp_area {
        props.push(("phone.nanp_area_code".into(), area.to_string()));
    }
    out.results.push(Draft::properties(me.clone(), props).evidence(ev).quote(&format!("+{digits} -> +{cc} ({country})")));
    out.results.push(country_link(me, country, "phone_country", ev, &format!("E.164 calling code +{cc} -> {country}")));
    Ok(out)
}

// ---------------------------------------------------------------------------
// 8. Security ISIN (ISO 6166)
// ---------------------------------------------------------------------------

fn decode_isin(input: &RunInput, me: &EntityRef) -> Result<LookupOutput, String> {
    let clean: String = input.value.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase();
    if !clean.is_ascii() || clean.len() != 12 || !clean[..2].chars().all(|c| c.is_ascii_uppercase()) || !clean.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err("an ISIN must be 12 characters: 2-letter country + 9-character NSIN + check digit".into());
    }
    let valid = extract::isin_valid(&clean);
    let cc = &clean[0..2];
    let nsin = &clean[2..11];
    let check = &clean[11..12];
    let country = if cc == "XS" { Some("International (Euroclear / Clearstream)") } else { iso_country_name(cc) };
    let nsin_kind = match cc {
        "US" | "CA" => Some("CUSIP (9-character North American identifier)"),
        "GB" | "IE" => Some("SEDOL-derived"),
        "DE" => Some("WKN-derived"),
        "CH" => Some("Valor-derived"),
        _ => None,
    };
    let payload = json!({
        "decoder": "isin_iso6166",
        "isin": clean,
        "valid_checksum": valid,
        "country_code": cc,
        "country": country,
        "nsin": nsin,
        "nsin_type": nsin_kind,
        "check_digit": check,
    });
    let mut out = LookupOutput::default();
    let ev = out.add_evidence(offline_evidence(&format!("Offline ISIN decode for {clean}"), &payload));
    let mut props = vec![
        ("isin.valid".into(), if valid { "valid (ISO 6166 Luhn)".into() } else { "INVALID checksum".into() }),
        ("isin.country_code".into(), cc.to_string()),
        ("isin.nsin".into(), nsin.to_string()),
        ("isin.check_digit".into(), check.to_string()),
    ];
    if let Some(c) = country {
        props.push(("isin.country".into(), c.to_string()));
    }
    if let Some(k) = nsin_kind {
        props.push(("isin.nsin_type".into(), k.to_string()));
    }
    out.results.push(Draft::properties(me.clone(), props).evidence(ev).quote(&format!("ISIN {clean} ({cc})")));
    if cc != "XS" {
        if let Some(c) = country {
            out.results.push(country_link(me, c, "issued_in", ev, &format!("ISIN prefix {cc} -> {c}")));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 9. Monero Address (Mainnet standard / subaddress / integrated + Payment ID)
// ---------------------------------------------------------------------------

fn monero_base58_decode_raw(s: &str) -> Option<Vec<u8>> {
    const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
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

fn decode_monero(input: &RunInput, me: &EntityRef) -> Result<LookupOutput, String> {
    let s = input.value.trim();
    if !extract::monero_valid(s) {
        return Err("this is not a valid Monero mainnet address (Keccak-256 checksum failed)".into());
    }
    let decoded = monero_base58_decode_raw(s).ok_or("failed to decode Monero Base58 blocks")?;
    let (addr_type, payment_id) = match (decoded[0], decoded.len()) {
        (18, 69) => ("Mainnet standard address (4…)", None),
        (42, 69) => ("Mainnet subaddress (8…)", None),
        (19, 77) => ("Mainnet integrated address (4…, includes 64-bit payment ID)", Some(hex::encode(&decoded[65..73]))),
        _ => ("Monero address", None),
    };
    let spend_key_hex = hex::encode(&decoded[1..33]);
    let view_key_hex = hex::encode(&decoded[33..65]);
    let payload = json!({
        "decoder": "monero_address",
        "address": s,
        "network": "mainnet",
        "address_type": addr_type,
        "checksum_valid": true,
        "public_spend_key": spend_key_hex,
        "public_view_key": view_key_hex,
        "integrated_payment_id": payment_id,
    });
    let mut out = LookupOutput::default();
    let prefix: String = s.chars().take(10).collect();
    let ev = out.add_evidence(offline_evidence(&format!("Offline Monero decode for {prefix}..."), &payload));
    let mut props = vec![
        ("chain".into(), "monero".into()),
        ("monero.address_type".into(), addr_type.into()),
        ("monero.checksum".into(), "valid (Keccak-256)".into()),
        ("monero.public_spend_key".into(), spend_key_hex),
        ("monero.public_view_key".into(), view_key_hex),
    ];
    if let Some(pid) = payment_id {
        props.push(("monero.payment_id".into(), pid));
    }
    out.results.push(Draft::properties(me.clone(), props).evidence(ev).quote(addr_type));
    out.notes.push("Monero ledger balances and transactions are private by design and cannot be looked up on a public explorer without the private view key.".into());
    Ok(out)
}

// ---------------------------------------------------------------------------
// ISO 3166-1 alpha-2 country names
// ---------------------------------------------------------------------------

pub fn iso_country_name(code: &str) -> Option<&'static str> {
    Some(match code.to_ascii_uppercase().as_str() {
        "AD" => "Andorra", "AE" => "United Arab Emirates", "AF" => "Afghanistan", "AG" => "Antigua and Barbuda",
        "AL" => "Albania", "AM" => "Armenia", "AO" => "Angola", "AR" => "Argentina", "AT" => "Austria",
        "AU" => "Australia", "AZ" => "Azerbaijan", "BA" => "Bosnia and Herzegovina", "BB" => "Barbados",
        "BD" => "Bangladesh", "BE" => "Belgium", "BF" => "Burkina Faso", "BG" => "Bulgaria", "BH" => "Bahrain",
        "BM" => "Bermuda", "BN" => "Brunei", "BO" => "Bolivia", "BR" => "Brazil", "BS" => "Bahamas",
        "BW" => "Botswana", "BY" => "Belarus", "BZ" => "Belize", "CA" => "Canada", "CH" => "Switzerland",
        "CL" => "Chile", "CM" => "Cameroon", "CN" => "China", "CO" => "Colombia", "CR" => "Costa Rica",
        "CU" => "Cuba", "CY" => "Cyprus", "CZ" => "Czechia", "DE" => "Germany", "DK" => "Denmark",
        "DO" => "Dominican Republic", "DZ" => "Algeria", "EC" => "Ecuador", "EE" => "Estonia", "EG" => "Egypt",
        "ES" => "Spain", "ET" => "Ethiopia", "FI" => "Finland", "FJ" => "Fiji", "FO" => "Faroe Islands",
        "FR" => "France", "GB" => "United Kingdom", "GE" => "Georgia", "GG" => "Guernsey", "GH" => "Ghana",
        "GI" => "Gibraltar", "GL" => "Greenland", "GR" | "EL" => "Greece", "GT" => "Guatemala",
        "HK" => "Hong Kong", "HN" => "Honduras", "HR" => "Croatia", "HU" => "Hungary", "ID" => "Indonesia",
        "IE" => "Ireland", "IL" => "Israel", "IM" => "Isle of Man", "IN" => "India", "IQ" => "Iraq",
        "IR" => "Iran", "IS" => "Iceland", "IT" => "Italy", "JE" => "Jersey", "JM" => "Jamaica",
        "JO" => "Jordan", "JP" => "Japan", "KE" => "Kenya", "KG" => "Kyrgyzstan", "KH" => "Cambodia",
        "KP" => "North Korea", "KR" => "South Korea", "KW" => "Kuwait", "KY" => "Cayman Islands",
        "KZ" => "Kazakhstan", "LB" => "Lebanon", "LI" => "Liechtenstein", "LK" => "Sri Lanka",
        "LR" => "Liberia", "LT" => "Lithuania", "LU" => "Luxembourg", "LV" => "Latvia", "LY" => "Libya",
        "MA" => "Morocco", "MC" => "Monaco", "MD" => "Moldova", "ME" => "Montenegro", "MH" => "Marshall Islands",
        "MK" => "North Macedonia", "MM" => "Myanmar", "MN" => "Mongolia", "MO" => "Macao", "MT" => "Malta",
        "MU" => "Mauritius", "MX" => "Mexico", "MY" => "Malaysia", "MZ" => "Mozambique", "NA" => "Namibia",
        "NG" => "Nigeria", "NI" => "Nicaragua", "NL" => "Netherlands", "NO" => "Norway", "NP" => "Nepal",
        "NZ" => "New Zealand", "OM" => "Oman", "PA" => "Panama", "PE" => "Peru", "PH" => "Philippines",
        "PK" => "Pakistan", "PL" => "Poland", "PS" => "Palestine", "PT" => "Portugal", "PY" => "Paraguay",
        "QA" => "Qatar", "RO" => "Romania", "RS" => "Serbia", "RU" => "Russia", "SA" => "Saudi Arabia",
        "SC" => "Seychelles", "SD" => "Sudan", "SE" => "Sweden", "SG" => "Singapore", "SI" => "Slovenia",
        "SK" => "Slovakia", "SM" => "San Marino", "SN" => "Senegal", "SV" => "El Salvador", "SY" => "Syria",
        "TH" => "Thailand", "TN" => "Tunisia", "TR" => "Turkey", "TT" => "Trinidad and Tobago", "TW" => "Taiwan",
        "TZ" => "Tanzania", "UA" => "Ukraine", "UG" => "Uganda", "US" => "United States", "UY" => "Uruguay",
        "UZ" => "Uzbekistan", "VA" => "Vatican City", "VE" => "Venezuela", "VG" => "British Virgin Islands",
        "VN" => "Vietnam", "XI" => "United Kingdom (Northern Ireland)", "XK" => "Kosovo", "YE" => "Yemen",
        "ZA" => "South Africa", "ZM" => "Zambia", "ZW" => "Zimbabwe",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(kind: EntityKind, val: &str) -> Result<LookupOutput, String> {
        let l = OfflineDecode::new();
        l.run_one(&RunInput::new(None, kind, val), &Net::offline())
    }

    #[test]
    fn decodes_vin_and_rejects_non_vin() {
        let out = run(EntityKind::Vehicle, "1HGCM82633A004352").unwrap();
        assert_eq!(out.evidence.len(), 1);
        let text = format!("{:?}", out.results);
        assert!(text.contains("Honda"));
        assert!(text.contains("United States"));
        assert!(text.contains("2003"));
        assert!(text.contains("valid North American"));
        // Negative control: plate is rejected cleanly.
        assert!(run(EntityKind::Vehicle, "ABC-1234").is_err());
    }

    #[test]
    fn decodes_vessel_imo_and_mmsi_and_rejects_name() {
        let imo = run(EntityKind::Vessel, "IMO 9074729").unwrap();
        assert!(format!("{:?}", imo.results).contains("valid (ISO/IMO"));
        let mmsi = run(EntityKind::Vessel, "353136000").unwrap();
        let txt = format!("{:?}", mmsi.results);
        assert!(txt.contains("Panama"));
        assert!(txt.contains("Ship station"));
        assert!(run(EntityKind::Vessel, "MV Ever Given").is_err());
    }

    #[test]
    fn decodes_iban_bic_bank_code_card_phone_isin_monero() {
        let iban = run(EntityKind::Iban, "GB82WEST12345698765432").unwrap();
        let t = format!("{:?}", iban.results);
        assert!(t.contains("United Kingdom") && t.contains("123456"));

        let bic = run(EntityKind::SwiftBic, "DEUTDEFFXXX").unwrap();
        assert!(format!("{:?}", bic.results).contains("Germany"));

        let aba = run(EntityKind::BankCode, "021000021").unwrap();
        assert!(format!("{:?}", aba.results).contains("02 - New York"));

        let ifsc = run(EntityKind::BankCode, "SBIN0000001").unwrap();
        assert!(format!("{:?}", ifsc.results).contains("State Bank of India"));

        let card = run(EntityKind::PaymentCard, "4111 1111 1111 1111").unwrap();
        let ev_str = String::from_utf8_lossy(&card.evidence[0].bytes);
        assert!(ev_str.contains("411111XXXXXX1111"));
        assert!(!ev_str.contains("4111111111111111"), "raw evidence must not leak unmasked PAN");

        let phone = run(EntityKind::PhoneNumber, "+44 20 7946 0958").unwrap();
        assert!(format!("{:?}", phone.results).contains("United Kingdom"));
        assert!(run(EntityKind::PhoneNumber, "02079460958").is_err(), "national form without + rejected");

        let isin = run(EntityKind::Security, "US0378331005").unwrap();
        assert!(format!("{:?}", isin.results).contains("United States"));

        let xmr = run(EntityKind::MoneroAddress, "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A").unwrap();
        assert!(format!("{:?}", xmr.results).contains("Mainnet standard"));
        assert!(run(EntityKind::MoneroAddress, "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3B").is_err());
    }
}
