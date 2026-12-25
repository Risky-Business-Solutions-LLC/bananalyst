//! A case that sends its traffic through a proxy or Tor: nothing may leave by
//! another way. Lookups that cannot use the proxy are refused, not run.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bananalyst_core::lookup::{dns::DnsLookup, Lookup, LookupOutput, Registry};
use bananalyst_core::model::{EntityKind, RunInput};
use bananalyst_core::net::Net;
use bananalyst_core::tools::{self, RunLog, ToolLookup, ToolManifest};

const TOR: &str = "socks5h://127.0.0.1:9050";

/// The network client of a case with this proxy.
fn case_net(proxy: &str) -> Arc<Net> {
    let net = Net::offline();
    net.configure(Some(proxy), "test").unwrap();
    net
}

fn shipped(id: &str) -> ToolManifest {
    tools::shipped().into_iter().find(|m| m.id == id).unwrap()
}

/// A stand-in for a tool: it prints its arguments and the proxy variables it
/// was given, and leaves a mark to show that it ran.
fn stand_in(dir: &Path) -> (PathBuf, PathBuf) {
    let mark = dir.join("it-ran");
    let (name, script) = if cfg!(windows) {
        ("stand-in.cmd", format!("@echo off\r\ntype nul > \"{}\"\r\necho args=%*\r\necho vars=%HTTPS_PROXY%,%ALL_PROXY%,%https_proxy%\r\n", mark.display()))
    } else {
        ("stand-in", format!("#!/bin/sh\ntouch '{}'\necho \"args=$*\"\necho \"vars=$HTTPS_PROXY,$ALL_PROXY,$https_proxy\"\n", mark.display()))
    };
    let program = dir.join(name);
    std::fs::write(&program, script).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    (program, mark)
}

/// Run a tool's own manifest on the stand-in program. The second value says
/// whether the program was started at all.
fn run_tool(manifest: ToolManifest, net: &Net) -> (Result<LookupOutput, String>, bool) {
    let dir = tempfile::tempdir().unwrap();
    let (program, mark) = stand_in(dir.path());
    let kind = manifest.input_kinds()[0];
    let mut input = RunInput::new(None, kind, "harborlane.example");
    input.file_blob = Some(("photo.jpg".into(), Arc::new(b"x".to_vec())));
    let r = ToolLookup::new(manifest, program, Arc::new(RunLog::default())).run_one(&input, net);
    (r, mark.exists())
}

/// What the stand-in printed, on Windows without the quotes around arguments.
fn text(output: &[u8]) -> String {
    String::from_utf8_lossy(output).replace("\r\n", "\n").replace('"', "")
}

fn printed(out: &LookupOutput) -> String {
    text(&out.evidence[0].bytes)
}

/// A case file can come from someone else, with a proxy this app cannot use.
#[test]
fn nothing_is_sent_when_the_proxy_cannot_be_used() {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", server.local_addr().unwrap());
    let arrived = Arc::new(AtomicUsize::new(0));
    let count = arrived.clone();
    std::thread::spawn(move || {
        for mut s in server.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            let _ = s.read(&mut [0; 1024]);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    let net = Net::new();
    assert!(net.configure(Some("ftp://proxy.example:21"), "test").is_err());
    let input = RunInput::new(None, EntityKind::Domain, "harborlane.example");
    let answers = [
        net.get("t", &url, "*/*", Duration::ZERO).map(drop).map_err(|e| e.to_string()),
        net.get_with("t", &url, "*/*", &[("Accept-Language", "en")], Duration::ZERO).map(drop).map_err(|e| e.to_string()),
        net.post("t", &url, "text/plain", b"x", Duration::ZERO).map(drop).map_err(|e| e.to_string()),
        net.post_with("t", &url, "text/plain", &[], b"x", Duration::ZERO).map(drop).map_err(|e| e.to_string()),
        DnsLookup::new().run_one(&input, &net).map(drop),
        run_tool(shipped("sherlock"), &net).0.map(drop),
    ];
    for (i, answer) in answers.into_iter().enumerate() {
        assert!(answer.as_ref().is_err_and(|why| why.contains("proxy of this case cannot be used")), "request {i}: {answer:?}");
    }
    assert_eq!(arrived.load(Ordering::SeqCst), 0, "requests that left without the proxy");
    net.configure(None, "test").unwrap();
    assert!(net.proxy_fault().is_none(), "correcting the proxy is enough");
}

#[test]
fn dns_does_not_ask_this_computers_dns_server_past_the_proxy() {
    let input = RunInput::new(None, EntityKind::Domain, "harborlane.example");
    for (proxy, called) in [(TOR, "Tor"), ("http://user:secret@proxy.example:8080", "the proxy http://***@proxy.example:8080")] {
        let why = DnsLookup::new().run_one(&input, &case_net(proxy)).map(|_| "it ran").unwrap_err();
        assert!(why.contains(called) && !why.contains("secret"), "{why}");
        assert!(why.contains("DNS via DNS-over-HTTPS resolver"), "it says what to use instead: {why}");
    }
}

/// Only these four can follow the proxy (checked by watching the connections
/// of the real programs) or never use the network.
#[test]
fn a_tool_that_cannot_use_the_proxy_is_not_run() {
    for m in tools::shipped() {
        let (id, name) = (m.id.clone(), m.name.clone());
        let (r, ran) = run_tool(m, &case_net(TOR));
        if ["sherlock", "maigret", "yt-dlp", "exiftool"].contains(&id.as_str()) {
            assert!(ran, "{id} should run: {:?}", r.err());
        } else {
            let why = r.unwrap_err();
            assert!(!ran, "{id} was started although it cannot use the proxy");
            assert!(why.contains(&name) && why.contains("Tor"), "{why}");
        }
    }
}

#[test]
fn tools_that_can_use_the_proxy_are_told_to() {
    for (id, vars) in [("sherlock", true), ("yt-dlp", true), ("maigret", false)] {
        let (r, _) = run_tool(shipped(id), &case_net(TOR));
        let text = printed(&r.unwrap());
        assert!(text.contains(&format!("args=--proxy {TOR} ")), "{id}: {text}");
        let expected = if vars { format!("vars={TOR},{TOR},{TOR}\n") } else { "vars=,,\n".into() };
        assert!(text.contains(&expected), "{id}: {text}");
    }
    // Without a proxy nothing changes.
    for id in ["sherlock", "yt-dlp", "maigret"] {
        let (r, _) = run_tool(shipped(id), &Net::offline());
        let text = printed(&r.unwrap());
        assert!(!text.contains("--proxy") && text.contains("vars=,,\n"), "{id}: {text}");
    }
    let (r, _) = run_tool(shipped("exiftool"), &case_net(TOR));
    assert!(!printed(&r.unwrap()).contains("proxy"), "an offline tool is not told about the proxy");
}

/// Arguments can be read by every program on the computer.
#[test]
fn a_proxy_password_is_never_put_in_arguments() {
    let net = case_net("socks5h://analyst:hunter22@127.0.0.1:1080");
    for id in ["sherlock", "yt-dlp", "maigret"] {
        let (r, ran) = run_tool(shipped(id), &net);
        let why = r.unwrap_err();
        assert!(!ran && why.contains("password") && !why.contains("hunter22"), "{id}: {why}");
    }
    let (r, ran) = run_tool(shipped("exiftool"), &net);
    assert!(ran && r.is_ok(), "an offline tool is not affected");
}

/// The Test button and giving a tool its key are runs like any other.
#[test]
fn testing_a_tool_and_giving_it_a_key_follow_the_same_rule() {
    let key = tools::KeySpec { label: "key".into(), setup_args: vec!["init".into(), "{key}".into()], ..Default::default() };
    for (id, runs) in [("sherlock", true), ("holehe", false)] {
        let dir = tempfile::tempdir().unwrap();
        let (program, mark) = stand_in(dir.path());
        let manifest = ToolManifest { key: Some(key.clone()), ..shipped(id) };
        let tool = ToolLookup::new(manifest, program, Arc::new(RunLog::default())).with_key(Some("s3cret-key".into()));
        for r in [tool.test(Some(TOR)), tool.setup_key(Some(TOR))] {
            assert_eq!(mark.exists(), runs, "{id}");
            match r {
                Ok(out) => assert!(text(&out.stdout).starts_with(&format!("args=--proxy {TOR} ")) && runs, "{id}"),
                Err(why) => assert!(why.to_string().contains("Tor") && !runs, "{id}: {why}"),
            }
        }
    }
}

#[cfg(unix)]
mod plugins {
    use bananalyst_core::plugin::{Manifest, PluginLookup};

    use super::*;

    /// A plugin that answers with the request it was given.
    fn plugin(promise: serde_json::Value) -> PluginLookup {
        let mut v = serde_json::json!({
            "protocol": "bananalyst-plugin/1", "id": "t", "name": "Echo", "version": "1", "inputs": ["domain"], "contacts_target": false,
            "run": {"command": "sh", "args": ["-c", r#"read -r r; printf '{"type":"log","message":"%s"}\n{"type":"done","status":"ok"}\n' "$(printf %s "$r" | sed 's/"/ /g')""#]}
        });
        v.as_object_mut().unwrap().extend(promise.as_object().unwrap().clone());
        PluginLookup::new(Manifest::parse(&v.to_string()).unwrap(), "test".into(), tempfile::tempdir().unwrap().keep())
    }

    #[test]
    fn a_plugin_must_say_that_it_follows_the_proxy() {
        let input = RunInput::new(None, EntityKind::Domain, "harborlane.example");
        let net = case_net(TOR);
        for silent in [serde_json::json!({}), serde_json::json!({"network": true})] {
            let why = plugin(silent).run_one(&input, &net).unwrap_err();
            assert!(why.contains("Echo") && why.contains("Tor"), "{why}");
        }
        let told = plugin(serde_json::json!({"network": true, "proxy": true})).run_one(&input, &net).unwrap();
        assert!(told.notes[0].contains(&format!("proxy : {TOR}")), "the address is in the request: {:?}", told.notes);
        assert!(plugin(serde_json::json!({"network": false})).run_one(&input, &net).is_ok(), "an offline plugin runs");
        let direct = plugin(serde_json::json!({})).run_one(&input, &Net::offline()).unwrap();
        assert!(!direct.notes[0].contains("proxy"), "without a proxy the request says nothing about one: {:?}", direct.notes);
    }
}

/// Everything else goes through the case's own network client. A lookup that
/// starts to contact anything by itself has to be added here on purpose.
#[test]
fn only_dns_is_refused_among_the_built_in_lookups() {
    let refused: Vec<String> = Registry::builtin().all().iter().filter(|l| l.refuses_proxy(TOR).is_some()).map(|l| l.spec().id.clone()).collect();
    assert_eq!(refused, ["dns"]);
}
