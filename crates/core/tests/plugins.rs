//! Plugin manifests and the sandboxed runner.

use bananalyst_core::model::*;
use bananalyst_core::plugin::{parse_output, Manifest, PluginError, PluginLookup};

const BASE: &str = r#"{"protocol":"bananalyst-plugin/1","id":"t","name":"T","version":"1","inputs":["domain"],"contacts_target":false,"run":{"command":"sh","args":[]}}"#;

fn manifest_with(f: impl FnOnce(&mut serde_json::Value)) -> Result<Manifest, PluginError> {
    let mut v: serde_json::Value = serde_json::from_str(BASE).unwrap();
    f(&mut v);
    Manifest::parse(&v.to_string())
}

#[test]
fn manifests_are_validated() {
    assert!(manifest_with(|_| {}).is_ok());
    assert!(manifest_with(|v| v["protocol"] = "other/9".into()).is_err());
    assert!(manifest_with(|v| v["id"] = "Bad Id!".into()).is_err());
    assert!(manifest_with(|v| v["inputs"] = serde_json::json!(["spaceship"])).is_err());
    assert!(manifest_with(|v| v["timeout_seconds"] = 100000.into()).is_err());
    assert!(manifest_with(|v| v["max_output_bytes"] = 0.into()).is_err());
    assert!(manifest_with(|v| v["run"]["command"] = "".into()).is_err());
}

#[test]
fn output_is_parsed_and_hashes_checked() {
    let inputs = vec![RunInput::new(None, EntityKind::Domain, "harborlane.example")];
    let data = base64_encode(b"raw");
    let good = format!(
        "{{\"type\":\"evidence\",\"ref\":\"e1\",\"title\":\"raw\",\"data_base64\":\"{data}\",\"sha256\":\"{}\"}}\n\
         {{\"type\":\"entity\",\"kind\":\"domain\",\"value\":\"WWW.harborlane.example\",\"links\":[{{\"kind\":\"subdomain_of\",\"to\":{{\"input\":0}}}}],\"evidence\":[\"e1\"]}}\n\
         {{\"type\":\"done\",\"status\":\"ok\"}}\n",
        bananalyst_core::util::sha256_hex(b"raw")
    );
    let out = parse_output(good.as_bytes(), &inputs).unwrap();
    assert_eq!(out.evidence.len(), 1);
    assert_eq!(out.results.len(), 1);
    assert_eq!(out.results[0].evidence, vec![0]);
    match &out.results[0].item {
        ProposedItem::Entity { value, links, .. } => {
            assert_eq!(value, "www.harborlane.example");
            assert_eq!(links[0].other, EntityRef::Key { kind: EntityKind::Domain, value: "harborlane.example".into() });
        }
        _ => panic!(),
    }
    let bad_hash = format!("{{\"type\":\"evidence\",\"data_base64\":\"{data}\",\"sha256\":\"{}\"}}\n", "0".repeat(64));
    assert!(matches!(parse_output(bad_hash.as_bytes(), &inputs), Err(PluginError::Protocol(_))));
    assert!(matches!(parse_output(b"{\"type\":\"done\",\"status\":\"error\",\"message\":\"no key\"}\n", &inputs), Err(PluginError::Reported(_))));
    assert!(parse_output(b"not json\n", &inputs).is_err());
}

fn base64_encode(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}

#[cfg(unix)]
mod process {
    use super::*;

    fn plugin(script: &str, timeout: u64, max_output: u64) -> PluginLookup {
        let dir = tempfile::tempdir().unwrap().keep();
        let m = manifest_with(|v| {
            // The script is one argument in the array; nothing is concatenated
            // into a shell command line by the host.
            v["run"] = serde_json::json!({"command": "sh", "args": ["-c", script]});
            v["timeout_seconds"] = timeout.into();
            v["max_output_bytes"] = max_output.into();
        })
        .unwrap();
        PluginLookup::new(m, "test".into(), dir)
    }

    fn inputs(value: &str) -> Vec<RunInput> {
        vec![RunInput::new(None, EntityKind::Domain, value)]
    }

    #[test]
    fn runs_a_plugin_and_reads_its_results() {
        let p = plugin(
            r#"read req; echo '{"type":"entity","kind":"domain","value":"mail.harborlane.example","links":[{"kind":"subdomain_of","to":{"input":0}}]}'; echo '{"type":"done","status":"ok"}'"#,
            10,
            1 << 20,
        );
        let out = p.execute("run-1", &inputs("harborlane.example"), None).unwrap();
        assert_eq!(out.results.len(), 1);
    }

    #[test]
    fn hostile_input_values_are_not_executed() {
        // The input arrives as JSON on stdin; it is never part of a command.
        let marker = std::env::temp_dir().join(format!("bananalyst-pwned-{}", std::process::id()));
        let value = format!("x.example; touch {}", marker.display());
        let p = plugin(r#"cat >/dev/null; echo '{"type":"done","status":"ok"}'"#, 10, 1 << 20);
        let _ = p.execute("run-2", &inputs(&value), None);
        assert!(!marker.exists());
    }

    #[test]
    fn slow_plugins_are_stopped() {
        let p = plugin("sleep 30", 1, 1 << 20);
        let start = std::time::Instant::now();
        assert!(matches!(p.execute("run-3", &inputs("a.example"), None), Err(PluginError::Timeout(1))));
        assert!(start.elapsed().as_secs() < 10);
    }

    #[test]
    fn chatty_plugins_are_stopped() {
        let p = plugin("cat >/dev/null; while :; do echo '{\"type\":\"log\",\"message\":\"spam spam spam spam\"}'; done", 20, 4096);
        assert!(matches!(p.execute("run-4", &inputs("a.example"), None), Err(PluginError::TooMuchOutput(4096))));
    }

    #[test]
    fn plugins_get_a_clean_environment() {
        std::env::set_var("BANANALYST_TEST_SECRET", "leak");
        let p = plugin(
            r#"cat >/dev/null; if [ -n "$BANANALYST_TEST_SECRET" ]; then echo '{"type":"done","status":"error","message":"leaked"}'; else echo '{"type":"done","status":"ok"}'; fi"#,
            10,
            1 << 20,
        );
        assert!(p.execute("run-5", &inputs("a.example"), None).is_ok());
    }
}

#[test]
fn example_plugin_follows_the_protocol() {
    if std::process::Command::new("python3").arg("--version").output().map(|o| !o.status.success()).unwrap_or(true) {
        eprintln!("python3 not available; skipping");
        return;
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins/parent-domains");
    let p = PluginLookup::load(&dir).unwrap();
    let out = p.execute("run-ex", &[RunInput::new(None, EntityKind::Domain, "mail.pay.harborlane.example")], None).unwrap();
    assert_eq!(out.results.len(), 2);
    assert_eq!(out.evidence.len(), 1);
    assert!(out.notes.iter().any(|n| n.starts_with("manifest_sha256=")));
}
