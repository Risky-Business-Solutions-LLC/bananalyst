//! Asset and geolocation zero-key passive lookups:
//!
//! * **NHTSA vPIC** (`vpic.nhtsa.dot.gov`): US DOT vehicle VIN decoder.
//! * **ADSBdb** (`api.adsbdb.com`): Aircraft registry by tail number or ICAO
//!   Mode-S hex.
//! * **OpenStreetMap Nominatim** (`nominatim.openstreetmap.org`): Forward
//!   address geocoding and reverse coordinate geocoding (strict 1 req/s).

use std::time::Duration;

use serde_json::Value;

use super::{input_ref, parse_json, Draft, Lookup, LookupOutput, LookupSpec, RawEvidence};
use crate::extract;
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
    if s.is_empty() || s.eq_ignore_ascii_case("not applicable") || s == "---" {
        None
    } else {
        Some(s)
    }
}

// ---------------------------------------------------------------------------
// 1. NHTSA vPIC (Vehicle VIN)
// ---------------------------------------------------------------------------

pub struct NhtsaVin {
    spec: LookupSpec,
}

impl NhtsaVin {
    pub fn new() -> NhtsaVin {
        NhtsaVin {
            spec: spec(
                "nhtsa-vin",
                "Vehicle VIN (NHTSA vPIC)",
                "Decodes a 17-character VIN via the US DOT NHTSA vPIC registry (make, model, year, trim, engine, manufacturer and assembly plant).",
                vec![EntityKind::Vehicle],
                "Contacts the US DOT NHTSA vPIC public API, not the target.",
                "nhtsa",
                500,
                "https://vpic.nhtsa.dot.gov/api/",
                Some(Grading::new(Reliability::A, Credibility::ProbablyTrue)),
            ),
        }
    }
}

impl Default for NhtsaVin {
    fn default() -> Self {
        Self::new()
    }
}

pub fn nhtsa_vin_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let Some(r) = v["Results"].as_array().and_then(|a| a.first()) else { return Vec::new() };
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = Vec::new();
    for (json_k, prop_k) in [
        ("Make", "vehicle.make"),
        ("Model", "vehicle.model"),
        ("ModelYear", "vehicle.model_year"),
        ("Trim", "vehicle.trim"),
        ("VehicleType", "vehicle.type"),
        ("BodyClass", "vehicle.body_class"),
        ("Doors", "vehicle.doors"),
        ("DriveType", "vehicle.drive_type"),
        ("FuelTypePrimary", "vehicle.fuel"),
        ("EngineModel", "vehicle.engine_model"),
        ("EngineCylinders", "vehicle.engine_cylinders"),
        ("EngineHP", "vehicle.engine_hp"),
        ("TransmissionStyle", "vehicle.transmission"),
        ("GVWR", "vehicle.gvwr"),
        ("Manufacturer", "vehicle.manufacturer"),
        ("ErrorText", "nhtsa.error_text"),
    ] {
        if let Some(val) = non_empty_str(r, json_k) {
            props.push((prop_k.to_string(), val.to_string()));
        }
    }
    let plant_parts: Vec<&str> = ["PlantCity", "PlantState", "PlantCountry"]
        .into_iter()
        .filter_map(|k| non_empty_str(r, k))
        .collect();
    let plant = plant_parts.join(", ");
    if !plant.is_empty() {
        props.push(("vehicle.plant".into(), plant.clone()));
    }
    if !props.is_empty() {
        let summary = [non_empty_str(r, "ModelYear"), non_empty_str(r, "Make"), non_empty_str(r, "Model")]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        let quote = if summary.is_empty() { format!("NHTSA vPIC decode for {}", input.value) } else { format!("{} -> {summary}", input.value) };
        out.push(Draft::properties(me.clone(), props).quote(&quote));
    }
    if let Some(mfg) = non_empty_str(r, "Manufacturer") {
        out.push(
            Draft::entity(EntityKind::Organisation, mfg)
                .link("manufactured_by", Direction::Incoming, me.clone())
                .prop("source", "NHTSA vPIC")
                .quote(&format!("Manufacturer: {mfg}")),
        );
    }
    if !plant.is_empty() {
        out.push(
            Draft::entity(EntityKind::Location, &plant)
                .link("manufactured_at", Direction::Incoming, me)
                .prop("source", "NHTSA vPIC")
                .quote(&format!("Assembly plant: {plant}")),
        );
    }
    out
}

impl Lookup for NhtsaVin {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let vin: String = input.value.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_ascii_uppercase();
        if !extract::vin_shaped(&vin) {
            return Err("NHTSA vPIC requires a 17-character VIN (letters except I/O/Q and digits)".into());
        }
        let url = format!("https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/{}?format=json", encode_component(&vin));
        let r = net.get(&self.spec.source, &url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status != 200 {
            return Err(format!("NHTSA vPIC returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "NHTSA vPIC")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("NHTSA vPIC decode for {vin}"), &r));
        for d in nhtsa_vin_parse(&v, input) {
            out.results.push(d.evidence(ev));
        }
        if out.results.is_empty() {
            out.notes.push("NHTSA vPIC returned no vehicle data for this VIN.".into());
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 2. ADSBdb (Aircraft registry)
// ---------------------------------------------------------------------------

pub struct AdsbDb {
    spec: LookupSpec,
}

impl AdsbDb {
    pub fn new() -> AdsbDb {
        AdsbDb {
            spec: spec(
                "adsbdb",
                "Aircraft registry (ADSBdb)",
                "Looks up an aircraft by registration (tail number) or ICAO Mode-S hex: model, manufacturer, Mode-S code, registered owner and country.",
                vec![EntityKind::Aircraft],
                "Contacts the public ADSBdb API, not the target.",
                "adsbdb",
                500,
                "https://www.adsbdb.com/",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
        }
    }
}

impl Default for AdsbDb {
    fn default() -> Self {
        Self::new()
    }
}

pub fn adsbdb_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let a = &v["response"]["aircraft"];
    if !a.is_object() {
        return Vec::new();
    }
    let me = input_ref(input);
    let mut out = Vec::new();
    let mut props = Vec::new();
    for (json_k, prop_k) in [
        ("registration", "aircraft.registration"),
        ("mode_s", "aircraft.mode_s_hex"),
        ("type", "aircraft.model"),
        ("icao_type", "aircraft.icao_type"),
        ("manufacturer", "aircraft.manufacturer"),
        ("registered_owner", "aircraft.registered_owner"),
        ("registered_owner_country_name", "aircraft.owner_country"),
        ("registered_owner_country_iso_name", "aircraft.owner_country_iso"),
        ("registered_owner_operator_flag_code", "aircraft.operator_flag_code"),
        ("url_photo", "aircraft.photo_url"),
    ] {
        if let Some(val) = non_empty_str(a, json_k) {
            props.push((prop_k.to_string(), val.to_string()));
        }
    }
    let reg = non_empty_str(a, "registration").unwrap_or(&input.value);
    let model = non_empty_str(a, "type").unwrap_or("");
    let owner = non_empty_str(a, "registered_owner");
    if !props.is_empty() {
        let q = format!("{reg} ({model}){}", owner.map(|o| format!(" — owner: {o}")).unwrap_or_default());
        out.push(Draft::properties(me.clone(), props).quote(&q));
    }
    if let Some(o) = owner {
        out.push(
            Draft::entity(EntityKind::Organisation, o)
                .link(rel::OWNS, Direction::Outgoing, me.clone())
                .prop("source", "ADSBdb")
                .quote(&format!("{o} listed as registered owner of {reg}")),
        );
    }
    if let Some(mfg) = non_empty_str(a, "manufacturer") {
        out.push(
            Draft::entity(EntityKind::Organisation, mfg)
                .link("manufactured_by", Direction::Incoming, me.clone())
                .prop("source", "ADSBdb")
                .quote(&format!("Manufacturer: {mfg}")),
        );
    }
    if let Some(country) = non_empty_str(a, "registered_owner_country_name") {
        out.push(
            Draft::entity(EntityKind::Location, country)
                .link("registered_in", Direction::Incoming, me)
                .prop("source", "ADSBdb")
                .quote(&format!("Registered owner country: {country}")),
        );
    }
    out
}

impl Lookup for AdsbDb {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let q = input.value.trim().to_ascii_uppercase();
        if q.is_empty() || q.len() > 20 || !q.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err("enter an aircraft registration (tail number, e.g. N628TS) or 6-character ICAO Mode-S hex".into());
        }
        let url = format!("https://api.adsbdb.com/v0/aircraft/{}", encode_component(&q));
        let r = net.get(&self.spec.source, &url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&format!("ADSBdb aircraft record for {q}"), &r));
        if r.status == 404 {
            out.notes.push(format!("ADSBdb has no record for {q}."));
            return Ok(out);
        }
        if r.status != 200 {
            return Err(format!("ADSBdb returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "ADSBdb")?;
        for d in adsbdb_parse(&v, input) {
            out.results.push(d.evidence(ev));
        }
        if out.results.is_empty() {
            out.notes.push(format!("ADSBdb returned no aircraft details for {q}."));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// 3. OpenStreetMap Nominatim (Forward & Reverse Geocoding)
// ---------------------------------------------------------------------------

pub struct Nominatim {
    spec: LookupSpec,
}

impl Nominatim {
    pub fn new() -> Nominatim {
        Nominatim {
            spec: spec(
                "nominatim",
                "Geocoding (OpenStreetMap Nominatim)",
                "Geocodes an address or place name to coordinates and structured address fields, or reverse-geocodes 'lat, lon' coordinates.",
                vec![EntityKind::Location, EntityKind::RealEstate],
                "Contacts OpenStreetMap's public Nominatim service (max 1 req/s), not the target.",
                "nominatim",
                1100,
                "https://nominatim.org/release-docs/latest/api/Overview/",
                Some(Grading::new(Reliability::B, Credibility::ProbablyTrue)),
            ),
        }
    }
}

impl Default for Nominatim {
    fn default() -> Self {
        Self::new()
    }
}

/// Detect `"lat, lon"` coordinates (decimal degrees, within valid bounds).
pub fn parse_lat_lon(s: &str) -> Option<(f64, f64)> {
    let parts: Vec<&str> = s.split(',').map(str::trim).collect();
    if parts.len() != 2 {
        return None;
    }
    let lat: f64 = parts[0].parse().ok()?;
    let lon: f64 = parts[1].parse().ok()?;
    if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) {
        Some((lat, lon))
    } else {
        None
    }
}

fn nominatim_place_props(p: &Value) -> Vec<(String, String)> {
    let mut props = Vec::new();
    if let (Some(lat), Some(lon)) = (p["lat"].as_str(), p["lon"].as_str()) {
        props.push(("geo.coordinates".into(), format!("{lat}, {lon}")));
        props.push(("geo.lat".into(), lat.to_string()));
        props.push(("geo.lon".into(), lon.to_string()));
    }
    for (k, prop_k) in [
        ("display_name", "geo.display_name"),
        ("category", "geo.category"),
        ("type", "geo.type"),
        ("osm_type", "osm.type"),
    ] {
        if let Some(s) = non_empty_str(p, k) {
            props.push((prop_k.to_string(), s.to_string()));
        }
    }
    if let Some(id) = p["osm_id"].as_u64() {
        props.push(("osm.id".into(), id.to_string()));
    }
    let addr = &p["address"];
    for (k, prop_k) in [
        ("road", "geo.road"),
        ("house_number", "geo.house_number"),
        ("city", "geo.city"),
        ("town", "geo.city"),
        ("state", "geo.state"),
        ("postcode", "geo.postcode"),
        ("country", "geo.country"),
        ("country_code", "geo.country_code"),
    ] {
        if let Some(s) = non_empty_str(addr, k) {
            props.push((prop_k.to_string(), s.to_string()));
        }
    }
    props
}

pub fn nominatim_parse(v: &Value, input: &RunInput) -> Vec<Draft> {
    let me = input_ref(input);
    let places: Vec<&Value> = match v {
        Value::Array(a) => a.iter().take(3).collect(),
        Value::Object(_) if v["lat"].is_string() => vec![v],
        _ => Vec::new(),
    };
    let mut out = Vec::new();
    if let Some(first) = places.first() {
        let props = nominatim_place_props(first);
        if !props.is_empty() {
            let disp = first["display_name"].as_str().unwrap_or(&input.value);
            out.push(Draft::properties(me.clone(), props).quote(disp));
        }
        if let (Some(osm_type), Some(osm_id)) = (first["osm_type"].as_str(), first["osm_id"].as_u64()) {
            let osm_url = format!("https://www.openstreetmap.org/{osm_type}/{osm_id}");
            out.push(
                Draft::entity(EntityKind::Url, &osm_url)
                    .label(&format!("OSM {osm_type}/{osm_id}"))
                    .link("mapped_at", Direction::Incoming, me.clone())
                    .prop("source", "OpenStreetMap Nominatim"),
            );
        }
        if let Some(country) = non_empty_str(&first["address"], "country") {
            if !country.eq_ignore_ascii_case(input.value.trim()) {
                out.push(
                    Draft::entity(EntityKind::Location, country)
                        .link("located_in", Direction::Incoming, me.clone())
                        .prop("source", "OpenStreetMap Nominatim"),
                );
            }
        }
    }
    for extra in places.iter().skip(1) {
        if let Some(disp) = extra["display_name"].as_str() {
            let mut d = Draft::entity(EntityKind::Location, disp)
                .link("possible_match", Direction::Incoming, me.clone())
                .prop("source", "OpenStreetMap Nominatim")
                .quote(disp);
            for (k, val) in nominatim_place_props(extra) {
                d = d.prop(&k, &val);
            }
            out.push(d);
        }
    }
    out
}

impl Lookup for Nominatim {
    fn spec(&self) -> &LookupSpec {
        &self.spec
    }

    fn run_one(&self, input: &RunInput, net: &Net) -> Result<LookupOutput, String> {
        let q = input.value.trim();
        if q.is_empty() {
            return Err("location value is empty".into());
        }
        let (url, title) = if let Some((lat, lon)) = parse_lat_lon(q) {
            (
                format!("https://nominatim.openstreetmap.org/reverse?lat={lat}&lon={lon}&format=jsonv2&addressdetails=1"),
                format!("Nominatim reverse geocode for {lat}, {lon}"),
            )
        } else {
            (
                format!("https://nominatim.openstreetmap.org/search?q={}&format=jsonv2&addressdetails=1&limit=3", encode_component(q)),
                format!("Nominatim search for {q}"),
            )
        };
        let r = net.get(&self.spec.source, &url, "application/json", self.spec.min_interval).map_err(|e| e.to_string())?;
        if r.status != 200 {
            return Err(format!("Nominatim returned HTTP {}", r.status));
        }
        let v = parse_json(&r, "Nominatim")?;
        let mut out = LookupOutput::default();
        let ev = out.add_evidence(RawEvidence::from_http(&title, &r));
        for d in nominatim_parse(&v, input) {
            out.results.push(d.evidence(ev));
        }
        if out.results.is_empty() {
            out.notes.push(format!("Nominatim found no matching place for '{q}'."));
        }
        Ok(out)
    }
}
