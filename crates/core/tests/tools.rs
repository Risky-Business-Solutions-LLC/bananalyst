//! Command-line tools: the shipped manifests, their output parsers (on a
//! fixture output for every shipped tool), the generic parsers, and the
//! sandboxed runner.

use std::collections::HashMap;
use std::sync::Arc;

#[cfg(unix)]
use bananalyst_core::case::Case;
use bananalyst_core::lookup::{Draft, Lookup, LookupOutput};
use bananalyst_core::model::*;
use bananalyst_core::net::Net;
use bananalyst_core::tools::{self, OutputSpec, RunLog, ToolLookup, ToolManifest};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tools").join(name)).unwrap()
}

fn input(kind: EntityKind, value: &str) -> RunInput {
    RunInput::new(None, kind, value)
}

fn entities(out: &LookupOutput) -> Vec<(EntityKind, String)> {
    out.results
        .iter()
        .filter_map(|d: &Draft| match &d.item {
            ProposedItem::Entity { kind, value, .. } => Some((*kind, value.clone())),
            _ => None,
        })
        .collect()
}

fn props(out: &LookupOutput) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for d in &out.results {
        let list = match &d.item {
            ProposedItem::Properties { properties, .. } => properties,
            ProposedItem::Entity { properties, .. } => properties,
        };
        for (k, v) in list {
            m.insert(k.clone(), v.clone());
        }
    }
    m
}

fn shipped(id: &str) -> ToolManifest {
    tools::shipped().into_iter().find(|m| m.id == id).unwrap()
}

fn parse(id: &str, file: &str, kind: EntityKind, value: &str) -> LookupOutput {
    tools::parse_output(&shipped(id).output, &fixture(file), &input(kind, value))
}

#[test]
fn every_shipped_manifest_is_valid_and_safe() {
    let all = tools::shipped();
    assert_eq!(all.len(), 16);
    for m in &all {
        assert!(m.validate().is_ok(), "{}", m.id);
        assert!(!m.install_hint.is_empty() && !m.docs.is_empty(), "{} needs an install hint and docs", m.id);
        assert!(m.test.is_some(), "{} needs a harmless test input", m.id);
    }
    let nmap = shipped("nmap");
    assert!(nmap.contacts_target && !nmap.enabled_by_default, "nmap contacts the target and is off by default");
    assert!(shipped("amass").args.contains(&"-passive".to_string()), "amass runs passive by default");
    assert!(shipped("httpx").contacts_target && shipped("dig").contacts_target);
    // Inputs can never be read as options.
    assert!(tools::fill_args(&nmap.args, &input(EntityKind::Domain, "-oN/etc/x")).is_err());
}

#[test]
fn username_searches_give_possible_accounts_with_profile_urls() {
    for (id, file, n) in [("sherlock", "sherlock.txt", 3), ("maigret", "maigret.txt", 2)] {
        let out = parse(id, file, EntityKind::Username, "harbor_ops");
        let e = entities(&out);
        assert_eq!(e.len(), n, "{id}");
        assert!(e.iter().all(|(k, v)| *k == EntityKind::OnlineAccount && v.starts_with("https://")));
        let p = props(&out);
        assert!(p["account.status"].contains("unconfirmed"));
        assert!(p.contains_key("url"));
        match &out.results[0].item {
            ProposedItem::Entity { links, label, .. } => {
                assert_eq!(links[0].kind, "possible_account");
                assert!(label.as_deref().unwrap().starts_with("GitHub"));
            }
            _ => unreachable!(),
        }
    }
    let out = parse("holehe", "holehe.txt", EntityKind::Email, "ops@harborlane.example");
    let e = entities(&out);
    assert_eq!(e.len(), 2, "the legend line is not a site: {e:?}");
    assert!(e.iter().any(|(_, v)| v == "instagram.com:ops@harborlane.example"));
}

/// With a proxy that does not answer, Maigret 0.6.7 ends normally and says
/// "0 accounts": the analyst must not read that as "this name is not used".
#[test]
fn a_search_that_reached_almost_no_site_says_so() {
    let text = "[*] Checking username octocat on:\n[!] Too many errors of type \"Proxy\" (87.23%)\n[*] Short text report:\nSearch by username octocat returned 0 accounts.\n";
    let spec = &shipped("maigret").output;
    let out = tools::parse_output(spec, text.as_bytes(), &input(EntityKind::Username, "octocat"));
    assert!(out.results.is_empty());
    assert_eq!(out.notes, ["Many sites could not be checked, so accounts may be missing. maigret says: Too many errors of type \"Proxy\" (87.23%)"]);
    let calm = tools::parse_output(spec, b"[!] You can run search by full list of sites with flag `-a`\n", &input(EntityKind::Username, "octocat"));
    assert!(calm.notes.is_empty());
}

#[test]
fn domain_tools() {
    let out = parse("theharvester", "theharvester.txt", EntityKind::Domain, "harborlane.example");
    let e = entities(&out);
    for want in ["mail.harborlane.example", "pay.harborlane.example", "vpn.harborlane.example"] {
        assert!(e.contains(&(EntityKind::Domain, want.into())), "{want}");
    }
    assert!(e.contains(&(EntityKind::Email, "billing@harborlane.example".into())));
    assert!(e.contains(&(EntityKind::IpAddress, "192.0.2.11".into())));

    let out = parse("subfinder", "subfinder.jsonl", EntityKind::Domain, "harborlane.example");
    assert_eq!(entities(&out).len(), 2, "duplicates from two sources are merged");
    assert_eq!(props(&out)["subfinder.source"], "hackertarget");

    let out = parse("amass", "amass.txt", EntityKind::Domain, "harborlane.example");
    let e = entities(&out);
    assert!(e.contains(&(EntityKind::Domain, "ns1.registrar-dns.example".into())));
    assert!(e.contains(&(EntityKind::IpAddress, "192.0.2.20".into())));
    assert!(e.contains(&(EntityKind::Network, "192.0.2.0/24".into())));
    assert!(e.contains(&(EntityKind::Domain, "cdn.harborlane.example".into())));

    let out = parse("httpx", "httpx.jsonl", EntityKind::Domain, "harborlane.example");
    assert!(entities(&out).contains(&(EntityKind::Url, "https://harborlane.example".into())));
    let p = props(&out);
    assert_eq!(p["http.title"], "Harbor Lane Holdings");
    assert_eq!(p["http.status"], "200");
    assert_eq!(p["http.technologies"], "Nginx, HSTS");

    let out = parse("dnstwist", "dnstwist.json", EntityKind::Domain, "harborlane.example");
    let e = entities(&out);
    assert!(!e.contains(&(EntityKind::Domain, "harborlane.example".into())), "the original is skipped");
    assert!(e.contains(&(EntityKind::Domain, "harb0rlane.example".into())));
    assert!(e.contains(&(EntityKind::IpAddress, "198.51.100.7".into())));
    assert_eq!(props(&out)["lookalike.fuzzer"], "addition");
}

#[test]
fn dns_whois_nmap_and_exiftool() {
    // Real output of `dig +noall +answer example.com A ... TXT`.
    let out = parse("dig", "dig.txt", EntityKind::Domain, "example.com");
    let e = entities(&out);
    assert!(e.iter().any(|(k, _)| *k == EntityKind::IpAddress));
    assert!(e.iter().any(|(k, v)| *k == EntityKind::Domain && v.contains("cloudflare")), "{e:?}");
    // Real output of the .com registry WHOIS for example.com.
    let out = parse("whois", "whois.txt", EntityKind::Domain, "example.com");
    let p = props(&out);
    assert!(p["whois.registrar"].contains("Internet Assigned Numbers Authority"));
    assert_eq!(p["whois.creation_date"], "1995-08-14T04:00:00Z");
    assert!(entities(&out).contains(&(EntityKind::Domain, "elliott.ns.cloudflare.com".into())));
    let snippet = "Registrant Organization: Harbor Lane Holdings Ltd\nRegistrant Email: ops@harborlane.example\n";
    let out = tools::parse_output(&shipped("whois").output, snippet.as_bytes(), &input(EntityKind::Domain, "harborlane.example"));
    let e = entities(&out);
    assert!(e.contains(&(EntityKind::Organisation, "Harbor Lane Holdings Ltd".into())));
    assert!(e.contains(&(EntityKind::Email, "ops@harborlane.example".into())));

    let out = parse("nmap", "nmap.txt", EntityKind::IpAddress, "192.0.2.10");
    let p = props(&out);
    assert_eq!(p["nmap.open_ports"], "22/tcp, 25/tcp");
    let e = entities(&out);
    // Open ports are items on the canvas, linked to the host.
    assert!(e.contains(&(EntityKind::Service, "192.0.2.10:22/tcp".into())));
    assert!(e.contains(&(EntityKind::Service, "192.0.2.10:25/tcp".into())));
    assert!(!e.contains(&(EntityKind::Service, "192.0.2.10:80/tcp".into())), "filtered ports are not open");
    assert_eq!(p["service"], "smtp");
    assert!(e.contains(&(EntityKind::Domain, "mail.harborlane.example".into())));
    let svc = out.results.iter().find(|d| matches!(&d.item, ProposedItem::Entity { kind: EntityKind::Service, .. })).unwrap();
    let ProposedItem::Entity { links, label, .. } = &svc.item else { panic!() };
    assert_eq!(links[0].kind, "open_port");
    assert_eq!(label.as_deref(), Some("22/tcp ssh"));

    // Every WHOIS field is kept, and the named things become items (IP format).
    let out = parse("whois", "whois-ip.txt", EntityKind::IpAddress, "192.0.2.10");
    let p = props(&out);
    for k in ["whois.netrange", "whois.cidr", "whois.netname", "whois.nethandle", "whois.orgname", "whois.address", "whois.city", "whois.orgabusephone", "whois.parent", "whois.regdate"] {
        assert!(p.contains_key(k), "missing {k}");
    }
    assert_eq!(p["whois.address"], "1 Sample Quay | Suite 4");
    let e = entities(&out);
    assert!(e.contains(&(EntityKind::Network, "192.0.2.0 - 192.0.2.255".into())));
    assert!(e.contains(&(EntityKind::Network, "192.0.2.0/24".into())));
    assert!(e.contains(&(EntityKind::Organisation, "Harbor Lane Hosting".into())));
    assert!(e.contains(&(EntityKind::PhoneNumber, "+15550100".into())));
    assert!(e.contains(&(EntityKind::Email, "noc@harborlane.example".into())));
    assert!(e.iter().any(|(k, v)| *k == EntityKind::Location && v.contains("1 Sample Quay") && v.contains("Exampleton")), "{e:?}");
    assert_eq!(props(&out)["net.name"], "HARBOR-NET-1");
    // Registry format: registrant address and phone, redacted values skipped.
    let out = parse("whois", "whois-registrant.txt", EntityKind::Domain, "harborlane.example");
    let e = entities(&out);
    assert!(e.iter().any(|(k, v)| *k == EntityKind::Location && v == "12 Quay Road, Portsmouth, PO1 1AA, GB"), "{e:?}");
    assert!(e.contains(&(EntityKind::PhoneNumber, "+442079460958".into())));
    assert!(e.contains(&(EntityKind::Organisation, "Sample Registrar LLC".into())));
    assert!(e.contains(&(EntityKind::Domain, "whois.sample-registrar.example".into())));
    assert!(!props(&out).contains_key("whois.registrant_name"), "redacted values are skipped");

    // Real exiftool -json output for an XMP file.
    let out = parse("exiftool", "exiftool.json", EntityKind::Document, "invoice.pdf");
    let p = props(&out);
    assert_eq!(p["exif.Title"], "Harbor Lane invoice");
    assert!(entities(&out).contains(&(EntityKind::Person, "Jane Okafor".into())));
}

#[test]
fn generic_parsers() {
    let i = input(EntityKind::Domain, "harborlane.example");
    let json = br#"{"results":[{"email":"a@harborlane.example","note":"x"},{"email":"b@harborlane.example"}]}"#;
    let out = tools::parse_output(&OutputSpec::Json { field: Some("email".into()), kind: Some("email".into()) }, json, &i);
    assert_eq!(entities(&out).len(), 2);
    // Without a field or type, only values whose type is certain are kept.
    let out = tools::parse_output(&OutputSpec::Json { field: None, kind: None }, json, &i);
    assert_eq!(entities(&out).len(), 2);
    let out = tools::parse_output(&OutputSpec::JsonLines { field: Some("host".into()), kind: None }, b"{\"host\":\"a.harborlane.example\"}\n{\"host\":\"192.0.2.1\"}\n", &i);
    assert_eq!(entities(&out), vec![(EntityKind::Domain, "a.harborlane.example".into()), (EntityKind::IpAddress, "192.0.2.1".into())]);
    let out = tools::parse_output(&OutputSpec::Csv { column: Some("Address".into()), kind: Some("crypto_address".into()) }, b"Name,Address\nA,bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\n", &i);
    assert_eq!(entities(&out).len(), 1);
    let out = tools::parse_output(&OutputSpec::Lines { kind: "username".into() }, b"\x1b[32mharbor_ops\x1b[0m\n@second\n\n", &i);
    assert_eq!(entities(&out), vec![(EntityKind::Username, "harbor_ops".into()), (EntityKind::Username, "second".into())]);
}

#[cfg(unix)]
#[test]
fn tools_run_sandboxed_with_streaming_log_and_limits() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("fake-sherlock");
    std::fs::write(&script, "#!/bin/sh\necho \"[+] GitHub: https://github.com/$1\"\necho \"env:$SECRET_TOKEN:\" >&2\npwd\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut m = shipped("sherlock");
    m.binary = "fake-sherlock".into();
    assert_eq!(tools::find_program("fake-sherlock", Some(&script)), Some(script.clone()));
    std::env::set_var("SECRET_TOKEN", "leak");
    let log = Arc::new(RunLog::default());
    let t = ToolLookup::new(m.clone(), script.clone(), log.clone());
    let out = t.run_one(&input(EntityKind::Username, "harbor_ops"), &Net::offline()).unwrap();
    assert_eq!(entities(&out), vec![(EntityKind::OnlineAccount, "https://github.com/harbor_ops".into())]);
    assert_eq!(out.evidence.len(), 1, "the raw output is kept as evidence");
    let lines = log.lines();
    assert!(lines.iter().any(|l| l.contains("[+] GitHub")), "output is streamed to the run log");
    assert!(lines.iter().any(|l| l.contains("env::")), "the environment is cleared");
    let pwd = String::from_utf8_lossy(&out.evidence[0].bytes).lines().last().unwrap().to_string();
    assert!(pwd.contains("bananalyst-tool-") && !std::path::Path::new(&pwd).exists(), "each run gets its own folder, removed afterwards");

    // Timeout and output limit.
    let slow = dir.path().join("slow");
    std::fs::write(&slow, "#!/bin/sh\nsleep 5\n").unwrap();
    std::fs::set_permissions(&slow, std::fs::Permissions::from_mode(0o755)).unwrap();
    let r = tools::run_process(&slow, &[], std::time::Duration::from_millis(300), 1024, None, "t");
    assert!(matches!(r, Err(tools::ToolError::Timeout(_))));
    let loud = dir.path().join("loud");
    std::fs::write(&loud, "#!/bin/sh\nwhile true; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done\n").unwrap();
    std::fs::set_permissions(&loud, std::fs::Permissions::from_mode(0o755)).unwrap();
    let r = tools::run_process(&loud, &[], std::time::Duration::from_secs(10), 4096, None, "t");
    assert!(matches!(r, Err(tools::ToolError::TooMuchOutput(_))));

    // Results through a case: tools are plugins in provenance.
    let mut c = Case::new("T", "S.A.");
    let u = c.add_entity_manual(EntityKind::Username, "harbor_ops", None).unwrap();
    let ticket = c.begin_run(t.spec(), vec![RunInput::new(Some(u), EntityKind::Username, "harbor_ops")]).unwrap();
    c.complete_run(ticket.run_id, out).unwrap();
    let new = c.apply_run_to_canvas(ticket.run_id).unwrap();
    let acc = c.entity(new[0]).unwrap();
    assert_eq!(acc.review.status, ReviewStatus::Unreviewed);
    assert!(matches!(acc.provenance[0].method, Method::Plugin { .. }));
    assert_eq!(c.relationships_of(u).count(), 1);
}

/// Windows has Python in folders of its own, which are often not on PATH.
#[test]
fn the_folders_of_python_on_windows_are_known() {
    let dir = tempfile::tempdir().unwrap();
    let (apps, store) = (dir.path().join("Python"), dir.path().join("Packages"));
    for name in ["Python39", "Python312-32", "Python 3.13", "pythoncore-3.14-64", "Launcher", "bin"] {
        std::fs::create_dir_all(apps.join(name)).unwrap();
    }
    for name in ["PythonSoftwareFoundation.Python.3.11_qbz5n2kfra8p0", "PythonSoftwareFoundation.PythonManager_3847v3x7pw1km", "Microsoft.Paint_8wekyb3d8bbwe"] {
        std::fs::create_dir_all(store.join(name)).unwrap();
    }
    let found = tools::python_folders_in(&[apps.clone(), dir.path().join("missing"), store.clone()]);
    let in_store = store.join("PythonSoftwareFoundation.Python.3.11_qbz5n2kfra8p0/LocalCache/local-packages/Python311");
    assert_eq!(found, [apps.join("pythoncore-3.14-64"), apps.join("Python 3.13"), apps.join("Python312-32"), in_store, apps.join("Python39")]);
}

/// The file of a program has an ending on Windows, which nobody types.
#[cfg(windows)]
#[test]
fn tools_are_found_and_run_on_windows() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("fake-sherlock.cmd");
    std::fs::write(&script, "@echo off\r\necho [+] GitHub: https://github.com/%~1\r\necho env:%SECRET_TOKEN%:%SystemRoot%:%USERPROFILE%:%TEMP%\r\ncd\r\n").unwrap();
    std::fs::write(dir.path().join("readme"), "not a program").unwrap();
    assert_eq!(tools::program_in(dir.path(), "fake-sherlock"), Some(script.clone()));
    assert_eq!(tools::program_in(dir.path(), "readme"), None);
    assert!(tools::find_program("cmd", None).is_some_and(|p| p.ends_with("cmd.exe")), "programs on PATH are found");
    assert!(tools::is_path(r"C:\tools\sherlock.exe") && !tools::is_path("sherlock.exe"));

    std::env::set_var("SECRET_TOKEN", "leak");
    let tool = ToolLookup::new(shipped("sherlock"), script, Arc::new(RunLog::default()));
    let out = tool.run_one(&input(EntityKind::Username, "harbor_ops"), &Net::offline()).unwrap();
    assert_eq!(entities(&out), vec![(EntityKind::OnlineAccount, "https://github.com/harbor_ops".into())]);
    let text = String::from_utf8_lossy(&out.evidence[0].bytes).into_owned();
    let expected = format!("env::{}:{}:", std::env::var("SystemRoot").unwrap(), std::env::var("USERPROFILE").unwrap());
    let temp = text.lines().find_map(|l| l.strip_prefix(&expected)).expect("only what a program needs is passed on");
    let work = std::path::Path::new(text.lines().last().unwrap());
    assert_eq!(std::path::Path::new(temp).file_name(), work.file_name(), "temporary files go to the folder of the run");
    assert!(temp.contains("bananalyst-tool-") && !work.exists(), "each run gets its own folder, removed afterwards");
}

/// A .cmd file only starts the real program and waits for it.
#[cfg(windows)]
#[test]
fn a_stopped_tool_leaves_nothing_running() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("real.cmd"), "@ping -n 4 127.0.0.1 > nul\r\n@echo late> \"%~dp0late.txt\"\r\n").unwrap();
    let tool = dir.path().join("tool.cmd");
    std::fs::write(&tool, "@cmd /c \"%~dp0real.cmd\"\r\n").unwrap();
    let r = tools::run_process(&tool, &[], std::time::Duration::from_secs(1), 1024, None, "t");
    assert!(matches!(r, Err(tools::ToolError::Timeout(_))));
    std::thread::sleep(std::time::Duration::from_secs(5));
    assert!(!dir.path().join("late.txt").exists());
}

#[cfg(unix)]
#[test]
fn identity_check_skips_a_different_program_with_the_same_name() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let make = |name: &str, body: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    // The Python package's "httpx" rejects -version, as in the analyst's log.
    let python_httpx = make("py-httpx", "#!/bin/sh\necho 'Error: No such option: -version' >&2\nexit 2\n");
    let pd_httpx = make("pd-httpx", "#!/bin/sh\necho 'projectdiscovery.io' >&2\necho 'Current Version: v1.6.0' >&2\n");
    let v = shipped("httpx").verify.expect("httpx has an identity check");
    assert!(!tools::verify_program(&python_httpx, &v));
    assert!(tools::verify_program(&pd_httpx, &v));
    // Every shipped tool says how to install it.
    for m in tools::shipped() {
        assert!(m.install.is_some(), "{} has no install recipe", m.id);
    }
}

#[test]
fn free_text_output_gives_indicators_and_possible_accounts() {
    let out = "Profile / result link: https://yamaya.ru/profile/?harbor_ops\nWebsite https://osint.ngo/\nContact: ops@harborlane.example\n";
    let spec = OutputSpec::Text { ignore: vec!["https://osint.ngo/".into()], fields: Default::default() };
    let r = tools::parse_output(&spec, out.as_bytes(), &input(EntityKind::Username, "harbor_ops"));
    let e = entities(&r);
    assert!(e.contains(&(EntityKind::OnlineAccount, "https://yamaya.ru/profile/?harbor_ops".into())), "{e:?}");
    assert!(e.contains(&(EntityKind::Email, "ops@harborlane.example".into())));
    assert!(!e.iter().any(|(_, v)| v.contains("osint.ngo")), "the tool's own address is left out");
    // A tool with one set of arguments per input type.
    let mut m = shipped("whois");
    m.args_by_kind.insert("ip_address".into(), vec!["-h".into(), "whois.arin.net".into(), "{input}".into()]);
    assert!(m.validate().is_ok());
    assert_eq!(m.args_for(EntityKind::IpAddress)[0], "-h");
    assert_eq!(m.args_for(EntityKind::Domain), m.args.as_slice());
    m.args_by_kind.insert("email".into(), vec!["no-placeholder".into()]);
    assert!(m.validate().is_err());
}

#[test]
fn spiderfoot_events_become_items() {
    let out = parse("spiderfoot", "spiderfoot.json", EntityKind::Domain, "harborlane.example");
    let e = entities(&out);
    for want in [
        (EntityKind::Domain, "mail.harborlane.example"),
        (EntityKind::IpAddress, "192.0.2.44"),
        (EntityKind::Email, "ops@harborlane.example"),
        (EntityKind::OnlineAccount, "https://github.example/harbor_ops"),
        (EntityKind::Organisation, "Harbor Lane Logistics Ltd"),
        (EntityKind::Service, "192.0.2.44:443/tcp"),
        (EntityKind::Cve, "CVE-2021-44228"),
        (EntityKind::Url, "https://harborlane.example/contact"),
    ] {
        assert!(e.iter().any(|(k, v)| *k == want.0 && v.eq_ignore_ascii_case(want.1)), "{want:?} in {e:?}");
    }
    assert!(!e.iter().any(|(_, v)| v.contains("300 IN A")), "raw records are skipped");
    // A scan stopped early (no closing bracket) is still read.
    let cut = String::from_utf8(fixture("spiderfoot.json")).unwrap().trim_end().trim_end_matches(']').to_string();
    let r = tools::parse_output(&shipped("spiderfoot").output, cut.as_bytes(), &input(EntityKind::Domain, "harborlane.example"));
    assert!(entities(&r).len() >= 8);
    // Names and usernames go to SpiderFoot in quotes, as it expects.
    let m = shipped("spiderfoot");
    assert_eq!(tools::fill_args(m.args_for(EntityKind::Person), &input(EntityKind::Person, "Ann Lee")).unwrap()[1], "\"Ann Lee\"");
    assert!(!m.contacts_target && m.args.contains(&"passive".to_string()));
}

#[test]
fn printed_output_fields_become_items_and_properties() {
    // How the Shodan command line prints a host (fictional values).
    let text = "192.0.2.10\nHostnames:               mail.harborlane.example;www.harborlane.example\nCity:                    Portsmouth\nCountry:                 United Kingdom\nOrganization:            Harbor Lane Hosting, Ltd\nUpdated:                 2026-11-01T10:00:00\nNumber of open ports:    2\nVulnerabilities:         CVE-2021-44228\t\n\nPorts:\n     22/tcp OpenSSH (7.4)\n    443/tcp nginx \n\t|-- HTTP title: Harbor Lane\n\t|-- Cert Issuer: C=US, O=Example CA\n";
    let fields: std::collections::BTreeMap<String, String> = [("hostnames", "domain"), ("city", "property"), ("country", "property"), ("organization", "organisation"), ("updated", "property"), ("number of open ports", "property"), ("vulnerabilities", "cve"), ("ports", "service")]
        .into_iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let spec = OutputSpec::Text { ignore: vec![], fields };
    let r = tools::parse_output(&spec, text.as_bytes(), &input(EntityKind::IpAddress, "192.0.2.10"));
    let e = entities(&r);
    for want in [(EntityKind::Domain, "mail.harborlane.example"), (EntityKind::Domain, "www.harborlane.example"), (EntityKind::Organisation, "Harbor Lane Hosting, Ltd"), (EntityKind::Cve, "CVE-2021-44228"), (EntityKind::Service, "192.0.2.10:22/tcp"), (EntityKind::Service, "192.0.2.10:443/tcp")] {
        assert!(e.iter().any(|(k, v)| *k == want.0 && v.eq_ignore_ascii_case(want.1)), "{want:?} in {e:?}");
    }
    let p = props(&r);
    assert_eq!(p["city"], "Portsmouth");
    assert_eq!(p["country"], "United Kingdom");
    assert_eq!(p["number_of_open_ports"], "2");
    assert_eq!(p["version"], "7.4");
    assert_eq!(p["http_title"], "Harbor Lane");
    assert!(p["cert_issuer"].contains("Example CA"));
}

#[cfg(unix)]
#[test]
fn staged_file_blob_is_private_and_cleaned_up_after_run() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("inspect-file");
    // Prints the staged file path, its octal permissions, parent dir permissions, and contents.
    std::fs::write(
        &script,
        "#!/bin/sh\n\
         echo \"PATH=$1\"\n\
         python3 -c 'import os,sys; p=sys.argv[1]; print(\"MODE=\"+oct(os.stat(p).st_mode & 0o777)); print(\"DIRMODE=\"+oct(os.stat(os.path.dirname(p)).st_mode & 0o777))' \"$1\"\n\
         cat \"$1\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let manifest = ToolManifest {
        protocol: tools::TOOL_PROTOCOL.into(),
        id: "file-check".into(),
        name: "FileCheck".into(),
        version: "1".into(),
        description: String::new(),
        docs: String::new(),
        install_hint: String::new(),
        binary: "file-check".into(),
        inputs: vec!["document".into()],
        outputs: vec!["domain".into()],
        contacts_target: false,
        contact_note: String::new(),
        enabled_by_default: true,
        args: vec!["{input_file}".into()],
        args_by_kind: Default::default(),
        output: OutputSpec::Lines { kind: "domain".into() },
        timeout_seconds: 10,
        max_output_bytes: 1024 * 1024,
        test: None,
        suggested_grade: None,
        min_interval_ms: 0,
        install: None,
        verify: None,
        key: None,
        offline: false,
        proxy: None,
    };
    let lookup = ToolLookup::new(manifest, script, Arc::new(RunLog::default()));
    let mut ri = RunInput::new(None, EntityKind::Document, "secret.txt");
    ri.file_blob = Some(("secret.txt".into(), Arc::new(b"confidential.harborlane.example\n".to_vec())));
    let net = bananalyst_core::net::Net::offline();
    let out = lookup.run_one(&ri, &net).unwrap();
    let stdout = String::from_utf8(out.evidence[0].bytes.clone()).unwrap();
    let staged_path = stdout.lines().find_map(|l| l.strip_prefix("PATH=")).expect("path printed");
    assert!(stdout.contains("MODE=0o600"), "staged file must be 0600: {stdout}");
    assert!(stdout.contains("DIRMODE=0o700"), "work dir must be 0700: {stdout}");
    assert!(!std::path::Path::new(staged_path).exists(), "staged file must be deleted after exit");
    assert!(!std::path::Path::new(staged_path).parent().unwrap().exists(), "private work dir must be deleted after exit");
}

#[cfg(unix)]
#[test]
fn secrets_echoed_by_tools_are_redacted_from_raw_evidence() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("leaky-tool");
    std::fs::write(
        &script,
        "#!/bin/sh\necho \"using key=$MY_SECRET_KEY\"\necho \"mail.harborlane.example\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let manifest = ToolManifest {
        protocol: tools::TOOL_PROTOCOL.into(),
        id: "leaky".into(),
        name: "Leaky".into(),
        version: "1".into(),
        description: String::new(),
        docs: String::new(),
        install_hint: String::new(),
        binary: "leaky".into(),
        inputs: vec!["domain".into()],
        outputs: vec!["domain".into()],
        contacts_target: false,
        contact_note: String::new(),
        enabled_by_default: true,
        args: vec!["{input}".into()],
        args_by_kind: Default::default(),
        output: OutputSpec::Text { ignore: vec![], fields: Default::default() },
        timeout_seconds: 10,
        max_output_bytes: 1024 * 1024,
        test: None,
        suggested_grade: None,
        min_interval_ms: 0,
        install: None,
        verify: None,
        key: Some(tools::KeySpec { label: "API Key".into(), env: Some("MY_SECRET_KEY".into()), ..Default::default() }),
        offline: false,
        proxy: None,
    };
    let secret = "super-secret-token-987654";
    let lookup = ToolLookup::new(manifest, script, Arc::new(RunLog::default())).with_key(Some(secret.into()));
    let net = bananalyst_core::net::Net::offline();
    let out = lookup.run_one(&input(EntityKind::Domain, "harborlane.example"), &net).unwrap();
    let ev = &out.evidence[0];
    let text = String::from_utf8_lossy(&ev.bytes);
    assert!(!text.contains(secret), "secret leaked into raw evidence: {text}");
    assert!(text.contains("[REDACTED]"), "expected redaction marker: {text}");
    assert!(ev.headers.iter().any(|(k, v)| k == "secrets-redacted" && v == "true"));
    assert!(out.notes.iter().any(|n| n.contains("redacted")));
}
