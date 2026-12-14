//! The Desk's config file and its listen rule.

use endora_desk::config::{AdvisorMode, parse_config, resolve_listen};

const GOOD: &str = "\
# a comment
snapshot /srv/desk/snapshot.json
db /srv/desk/desk.db
listen 127.0.0.1:8794
model mac-35b 127.0.0.1:11437 Qwen4-oQ3e
model nas-9b 127.0.0.1:11434 qwen3.5:9b reasoning-none
advisor shadow
validated mac-35b
allow-login jane.doe@example.com
stale-seconds 300
poll-seconds 20
";

#[test]
fn a_full_config_is_read() {
    let c = parse_config(GOOD).unwrap();
    assert_eq!(c.snapshot.to_str(), Some("/srv/desk/snapshot.json"));
    assert_eq!(c.db.to_str(), Some("/srv/desk/desk.db"));
    assert_eq!(c.listen, "127.0.0.1:8794");
    assert_eq!(c.models.len(), 2);
    assert_eq!(c.models[0].label, "mac-35b");
    assert!(!c.models[0].reasoning_none && c.models[1].reasoning_none);
    assert_eq!(c.mode, AdvisorMode::Shadow);
    assert_eq!(c.validated, vec!["mac-35b".to_owned()]);
    assert_eq!(c.allow_logins, vec!["jane.doe@example.com".to_owned()]);
    assert_eq!((c.stale_seconds, c.poll_seconds), (300, 20));
}

#[test]
fn model_options_are_no_thinking_and_reasoning_none_alone_or_together_in_either_order() {
    let c = parse_config(
        "snapshot /a\ndb /d\n\
         model plain 127.0.0.1:1 m\n\
         model nt 127.0.0.1:2 m no-thinking\n\
         model both 127.0.0.1:3 m no-thinking reasoning-none\n\
         model both2 127.0.0.1:4 m reasoning-none no-thinking\n",
    )
    .unwrap();
    let flags: Vec<(bool, bool)> = c
        .models
        .iter()
        .map(|m| (m.reasoning_none, m.no_thinking))
        .collect();
    assert_eq!(
        flags,
        vec![(false, false), (false, true), (true, true), (true, true)]
    );
    assert!(c.arms().is_ok());
}

#[test]
fn a_repeated_or_unknown_model_option_is_refused_with_its_line() {
    for text in [
        "snapshot /a\ndb /d\nmodel a 127.0.0.1:1 m no-thinking no-thinking\n",
        "snapshot /a\ndb /d\nmodel a 127.0.0.1:1 m reasoning-none reasoning-none\n",
        "snapshot /a\ndb /d\nmodel a 127.0.0.1:1 m no-thinking bogus\n",
        "snapshot /a\ndb /d\nmodel a 127.0.0.1:1 m reasoning-none no-thinking extra\n",
    ] {
        let e = parse_config(text).unwrap_err();
        assert!(e.contains("line 3"), "{text:?}: {e}");
    }
}

#[test]
fn the_defaults_are_shadow_loopback_and_no_model() {
    let c = parse_config("snapshot /x/s.json\ndb /x/d.db\n").unwrap();
    assert_eq!(c.listen, "127.0.0.1:8794");
    assert_eq!(c.mode, AdvisorMode::Shadow);
    assert!(c.models.is_empty() && c.validated.is_empty() && c.allow_logins.is_empty());
    assert_eq!((c.stale_seconds, c.poll_seconds), (600, 30));
}

#[test]
fn a_mistake_names_its_line_and_nothing_unknown_is_skipped() {
    for (text, needle) in [
        ("snapshot /x\n", "db"),
        ("db /x\n", "snapshot"),
        ("snapshot /a\nsnapshot /b\ndb /d\n", "line 2"),
        ("snapshot /a\ndb /d\nfrobnicate 1\n", "line 3"),
        ("snapshot /a\ndb /d\nadvisor loud\n", "line 3"),
        ("snapshot /a\ndb /d\nmodel onlylabel\n", "line 3"),
        (
            "snapshot /a\ndb /d\nmodel a 127.0.0.1:1 m bogus-flag\n",
            "line 3",
        ),
        ("snapshot /a\ndb /d\nstale-seconds soon\n", "line 3"),
        ("snapshot /a\ndb /d\nvalidated ghost\n", "ghost"),
        (
            "snapshot /a\ndb /d\nmodel a 127.0.0.1:1 m\nmodel a 127.0.0.1:2 m\n",
            "line 4",
        ),
    ] {
        let e = parse_config(text).unwrap_err();
        assert!(e.contains(needle), "{text:?}: {e}");
    }
}

#[test]
fn a_model_that_is_not_loopback_is_refused_when_the_config_is_read() {
    let e = parse_config("snapshot /a\ndb /d\nmodel x 198.51.100.10:11434 m\n").unwrap_err();
    assert!(e.contains("loopback"), "{e}");
}

#[test]
fn only_a_loopback_listen_address_is_accepted_and_the_resolved_addresses_are_what_is_bound() {
    for ok in [
        "127.0.0.1:8794",
        "127.0.0.1:0",
        "[::1]:8794",
        "localhost:8794",
    ] {
        let addrs = resolve_listen(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        assert!(!addrs.is_empty(), "{ok}");
        // What is returned is exactly what is validated, so it can be bound without a second
        // resolution of the string.
        assert!(
            addrs.iter().all(|a| a.ip().is_loopback()),
            "{ok}: {addrs:?}"
        );
    }
    for bad in [
        "0.0.0.0:8794",
        "198.51.100.10:8794",
        "[::]:8794",
        "example.com:80",
        "8794",
        "",
    ] {
        assert!(resolve_listen(bad).is_err(), "{bad}");
    }
}
