//! Owner requests (work #267): the `owner-*` config lines. Absent or `off` is today's Desk; `on`
//! with a missing or invalid piece is a start-up error that names no value.

use endora_desk::config::parse_config;

const BASE: &str =
    "snapshot /srv/desk/snapshot.json\ndb /srv/desk/desk.db\nallow-login owner@example.com\n";

fn on(extra: &str) -> String {
    format!(
        "{BASE}owner-submit on\nowner-login owner@example.com\nowner-origin https://desk.example.com:10002\n\
         owner-profile sandbox-roster/py-unittest\nowner-inbox /srv/desk/inbox\nowner-spool /srv/tasks/spool\n\
         owner-receipts /srv/tasks/receipts\n{extra}"
    )
}

#[test]
fn absent_owner_lines_parse_to_the_same_config_as_before() {
    let c = parse_config(BASE).unwrap();
    assert_eq!(c.owner, None);
    let c = parse_config(&format!("{BASE}owner-submit off\n")).unwrap();
    assert!(!c.owner.unwrap().enabled);
}

#[test]
fn a_complete_on_config_yields_a_valid_policy() {
    let c = parse_config(&on("owner-deny internal-host\n")).unwrap();
    let o = c.owner.unwrap();
    assert!(o.enabled);
    let p = o.policy();
    assert_eq!(p.host, "desk.example.com:10002");
    assert_eq!(p.profiles, vec!["sandbox-roster/py-unittest".to_owned()]);
    assert_eq!(p.denylist, vec!["internal-host".to_owned()]);
    assert!(p.validate().is_ok());
}

#[test]
fn on_without_a_piece_or_with_a_bad_piece_refuses_to_start() {
    for drop in [
        "owner-login",
        "owner-origin",
        "owner-inbox",
        "owner-spool",
        "owner-receipts",
    ] {
        let text: String = on("")
            .lines()
            .filter(|l| !l.starts_with(&format!("{drop} ")))
            .map(|l| format!("{l}\n"))
            .collect();
        let e = parse_config(&text).unwrap_err();
        assert!(e.contains(drop), "{drop}: {e}");
    }
    // The write gate is never wider than the read gate.
    let e = parse_config(&on("owner-login second@example.com\n")).unwrap_err();
    assert!(e.contains("allow-login"), "{e}");
    // The digest of the empty secret is refused outright.
    let empty = concat!(
        "e3b0c44298fc1c14",
        "9afbf4c8996fb924",
        "27ae41e4649b934c",
        "a495991b7852b855"
    );
    let e = parse_config(&on(&format!("owner-step-up-sha256 {empty}\n"))).unwrap_err();
    assert!(e.contains("step_up_sha256"), "{e}");
    for (line, want) in [
        ("owner-origin http://desk.example.com\n", "twice"),
        ("owner-inbox /other\n", "twice"),
        ("owner-deny ab\n", "denylist"),
        ("owner-deny UPPER\n", "denylist"),
        ("owner-profile ../x\n", "profiles"),
        ("owner-submit maybe\n", "line"),
    ] {
        let e = parse_config(&on(line)).unwrap_err();
        assert!(e.contains(want), "{line}: {e}");
    }
    let e = parse_config(&format!("{BASE}owner-inbox relative/dir\n")).unwrap_err();
    assert!(e.starts_with("config line 4"), "{e}");
    assert!(!e.contains("relative"), "a path is never echoed: {e}");
    let e = parse_config(
        &on("owner-origin https://Desk.Example.com\n")
            .replace("owner-origin https://desk.example.com:10002\n", ""),
    )
    .unwrap_err();
    assert!(e.contains("origin"), "{e}");
}
