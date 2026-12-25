//! Shared by the tests that run a whole lookup on saved answers.

use std::collections::HashMap;

use bananalyst_core::case::Case;
use bananalyst_core::lookup::{Lookup, LookupOutput, Registry};
use bananalyst_core::model::*;
use bananalyst_core::net::{CachedResponse, Net};
use chrono::Utc;
use serde_json::Value;

/// Run a lookup on one item of a case with these saved answers (address,
/// answer), accept everything it proposes and give back its notes. Asking for
/// any other address is an error. The item is added when the case lacks it.
pub fn look_up(case: &mut Case, lookup: &str, kind: EntityKind, value: &str, answers: &[(String, Value)]) -> Result<String, String> {
    let id = case.add_entity_manual(kind, value, None).unwrap();
    let registry = Registry::builtin();
    let lookup = registry.get(lookup).unwrap();
    lookup.set_api_keys(&["opensanctions", "uk_companies_house", "occrp_aleph", "solscan", "gfw_token"].into_iter().map(|k| (k.to_string(), "test".to_string())).collect());
    let net = Net::offline();
    net.seed_cache(
        answers
            .iter()
            .map(|(url, v)| {
                let answer = CachedResponse {
                    status: 200,
                    headers: vec![("content-type".into(), "application/json".into())],
                    body: serde_json::to_vec(v).unwrap(),
                    final_url: url.clone(),
                    retrieved_at: Utc::now(),
                };
                (format!("GET {url}"), answer)
            })
            .collect::<HashMap<_, _>>(),
    );
    let input = RunInput::new(Some(id), kind, value);
    let out = lookup.run_one(&input, &net)?;
    let notes = out.notes.join(" ");
    take_in(case, &*lookup, input, out);
    Ok(notes)
}

/// Add what a lookup found to the case, as the analyst does with "Accept all".
pub fn take_in(case: &mut Case, lookup: &dyn Lookup, input: RunInput, found: LookupOutput) {
    let ticket = case.begin_run(lookup.spec(), vec![input]).unwrap();
    case.complete_run(ticket.run_id, found).unwrap();
    case.decide_all(ticket.run_id, Decision::Accepted).unwrap();
}
