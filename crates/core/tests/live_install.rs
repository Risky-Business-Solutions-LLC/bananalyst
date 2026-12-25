//! Opt-in: installs Sherlock into a temporary folder (downloads from PyPI)
//! and runs its harmless test. `cargo test -p bananalyst-core --test live_install -- --ignored --nocapture`

use std::sync::Arc;

use bananalyst_core::install::{InstallSpec, Installer};
use bananalyst_core::tools::{self, RunLog, ToolLookup};

#[test]
#[ignore]
fn install_sherlock_into_its_own_environment() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(RunLog::default());
    let mut inst = Installer::new(dir.path().join("tools"), log.clone());
    inst.link_dir = None;
    let r = inst.install("sherlock", "sherlock", &InstallSpec::Python { package: "sherlock-project".into() });
    let lines = log.lines();
    for l in lines.iter().rev().take(15).rev() {
        println!("{l}");
    }
    let installed = r.expect("installed");
    let m = tools::shipped().into_iter().find(|m| m.id == "sherlock").unwrap();
    let t = ToolLookup::new(m, installed.program.clone(), log.clone());
    let out = t.test(None).expect("sherlock runs");
    println!("exit {:?}\n{}\n{}", out.status, String::from_utf8_lossy(&out.stdout), out.stderr);
    assert_eq!(out.status, Some(0), "sherlock starts with all its dependencies");
}

#[test]
#[ignore]
fn install_maigret_into_its_own_environment() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(RunLog::default());
    let mut inst = Installer::new(dir.path().join("tools"), log.clone());
    inst.link_dir = None;
    let r = inst.install("maigret", "maigret", &InstallSpec::Python { package: "maigret".into() });
    for l in log.lines().iter().filter(|l| l.contains("[install]") || l.contains("Trying") || l.contains("Did not")) {
        println!("{l}");
    }
    let installed = r.expect("installed");
    let m = tools::shipped().into_iter().find(|m| m.id == "maigret").unwrap();
    assert!(tools::verify_program(&installed.program, m.verify.as_ref().unwrap()), "maigret starts and names itself");
}

/// dnstwist[full] needs py-tlsh, which has to be compiled; where that fails
/// the core tool is installed and the optional parts that build are added.
#[test]
#[ignore]
fn install_dnstwist_even_when_an_optional_part_cannot_be_built() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(RunLog::default());
    let mut inst = Installer::new(dir.path().join("tools"), log.clone());
    inst.link_dir = None;
    let m = tools::shipped().into_iter().find(|m| m.id == "dnstwist").unwrap();
    let r = inst.install("dnstwist", "dnstwist", m.install.as_ref().unwrap());
    for l in log.lines().iter().filter(|l| l.contains("[install]") || l.contains("Trying") || l.contains("Did not") || l.contains("Skipped")) {
        println!("{l}");
    }
    let installed = r.expect("installed");
    println!("notes: {:?}", installed.notes);
    assert!(tools::verify_program(&installed.program, m.verify.as_ref().unwrap()), "dnstwist starts and names itself");
    let t = ToolLookup::new(m, installed.program.clone(), log.clone());
    let out = t.test(None).expect("dnstwist runs");
    assert_eq!(out.status, Some(0), "{}", out.stderr);
}

/// Reads the help of a tool installed on this Mac:
/// `BANANALYST_INSPECT=/path/to/consensus cargo test -p bananalyst-core --test live_install inspect_ -- --ignored --nocapture`
#[test]
#[ignore]
fn inspect_an_installed_tool() {
    let Some(p) = std::env::var_os("BANANALYST_INSPECT").map(std::path::PathBuf::from) else { return };
    let binary = p.file_name().unwrap().to_string_lossy().into_owned();
    let (profile, _) = bananalyst_core::inspect::inspect_program(&p, &binary, None);
    println!("{profile:#?}");
    assert!(!profile.kinds.is_empty(), "its help says what it accepts");
}

/// shodan-python from GitHub: its own program ("shodan", not the "idna" a
/// library brings), repaired when it needs pkg_resources, and inspected:
/// IP addresses and domains, a key given with `shodan init`, output fields.
#[test]
#[ignore]
fn install_shodan_from_github_and_inspect_it() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(RunLog::default());
    let mut inst = Installer::new(dir.path().join("tools"), log.clone());
    inst.link_dir = None;
    let r = inst.from_github("https://github.com/achillean/shodan-python", "shodan-python");
    for l in log.lines().iter().filter(|l| l.contains("[install]")) {
        println!("{l}");
    }
    let (installed, name) = r.expect("installed");
    assert_eq!(name, "shodan");
    let (p, _) = bananalyst_core::inspect::inspect_program(&installed.program, &name, Some(&dir.path().join("tools/shodan-python/src")));
    println!("{p:#?}");
    assert_eq!(p.kinds.iter().find(|k| k.0 == bananalyst_core::model::EntityKind::IpAddress).map(|k| k.1.clone()), Some(vec!["host".to_string(), "{input}".to_string()]));
    assert!(p.kinds.iter().any(|k| k.0 == bananalyst_core::model::EntityKind::Domain));
    assert_eq!(p.key.as_ref().map(|k| k.setup_args.clone()), Some(vec!["init".to_string(), "{key}".to_string()]));
    for f in ["hostnames", "organization", "ports", "city", "country"] {
        assert!(p.fields.iter().any(|x| x.0 == f), "{f} in {:?}", p.fields);
    }
}

/// SpiderFoot from GitHub: a script repository whose README says to run sf.py.
#[test]
#[ignore]
fn install_spiderfoot_from_github() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(RunLog::default());
    let mut inst = Installer::new(dir.path().join("tools"), log.clone());
    inst.link_dir = None;
    let r = inst.from_github("https://github.com/smicallef/spiderfoot", "spiderfoot");
    for l in log.lines().iter().filter(|l| l.contains("[install]")) {
        println!("{l}");
    }
    let (installed, name) = r.expect("installed");
    assert_eq!(name, "spiderfoot");
    let m = tools::shipped().into_iter().find(|m| m.id == "spiderfoot").unwrap();
    assert!(tools::verify_program(&installed.program, m.verify.as_ref().unwrap()));
    let out = ToolLookup::new(m, installed.program.clone(), log.clone()).test(None).expect("lists its modules");
    assert_eq!(out.status, Some(0), "{}", out.stderr);
    assert!(String::from_utf8_lossy(&out.stdout).contains("sfp_"));
    // A tiny real scan (one module: DNS resolution of example.com) read by the parser.
    let m = tools::shipped().into_iter().find(|m| m.id == "spiderfoot").unwrap();
    let args: Vec<String> = ["-s", "example.com", "-m", "sfp_dnsresolve", "-o", "json", "-q"].iter().map(|s| s.to_string()).collect();
    let run = tools::run_process(&installed.program, &args, std::time::Duration::from_secs(300), 8 * 1024 * 1024, None, "scan").expect("scan runs");
    let input = bananalyst_core::model::RunInput::new(None, bananalyst_core::model::EntityKind::Domain, "example.com");
    let parsed = tools::parse_output(&m.output, &run.stdout, &input);
    println!("{} results from {} bytes", parsed.results.len(), run.stdout.len());
    assert!(!parsed.results.is_empty(), "{}", String::from_utf8_lossy(&run.stdout));
}
