//! The home-automation REST adapter's pure parts (Slice 7e, work #305): the identifier grammar,
//! the stamp parser, the local base URL, the token file, the owner policy, the action planner
//! and the alert event. No socket is opened here except the one loopback listener of the
//! header test; the whole-adapter loopback proof is `app/foundation/tests/ha_loopback.rs`.
//! Every entity, host and value is synthetic; credential-shaped strings are built at run time.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use endora_foundation::domain::responsibility::{Raw, valid_event};
use endora_foundation::infrastructure::sha256_hex;
use endora_foundation_observe::ha::{
    DENIED_SERVICE_DOMAINS, EntityServiceTarget, HaActionPlanner, HaClient, HaError, HaPolicy,
    LocalHostUrl, MIN_RENOTIFY_S, Secret, TokenFile, WINDOW_SLACK_S, alert_event, dns_host_ok,
    entity_id_ok, finite_in_range, read_token_file, read_token_file_with, stamp_ms, word_ok,
};
use serde_json::{Value, json};

const THERMO: &str = "climate.living_room_sim";
const VALVE: &str = "valve.main_water_sim";
const LEAK: &str = "binary_sensor.basement_leak_sim";

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("ha-adapter-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn policy_json(base_url: &str) -> Value {
    json!({
        "base_url": base_url,
        "lan_https_hosts": [],
        "read_entities": [LEAK, "binary_sensor.front_door_sim", THERMO, VALVE],
        "services": [["climate", "set_temperature"], ["valve", "close_valve"]],
        "sources": {
            "leak_basement": {"entity_id": LEAK, "alert_state": "on", "clear_state": "off",
                "max_age_s": 120, "schema": "ha-entity-v1",
                "event": {"event_id": "ent-basement-leak", "title": "Water detected (simulated)",
                          "venue": "basement", "city": "New York"}}
        },
        "facts": {
            "leak_basement_now": {"entity_id": LEAK, "attribute": null, "max_age_ms": 120000},
            "thermostat_mode": {"entity_id": THERMO, "attribute": null, "max_age_ms": 120000}
        },
        "actions": {
            "set_setpoint": {"entity_id": THERMO, "domain": "climate", "service": "set_temperature",
                "param": "temperature", "min": 16.0, "max": 26.0, "expect_value": null,
                "observe_attribute": "temperature",
                "requires": [{"name": "thermostat_mode", "expect": "heat", "max_age_ms": 120000}]},
            "close_valve": {"entity_id": VALVE, "domain": "valve", "service": "close_valve",
                "param": null, "min": null, "max": null, "expect_value": "closed",
                "observe_attribute": null,
                "requires": [{"name": "leak_basement_now", "expect": "on", "max_age_ms": 120000}]}
        }
    })
}

fn policy() -> HaPolicy {
    HaPolicy::from_json(&policy_json("http://127.0.0.1:8123")).unwrap()
}

fn code<T: std::fmt::Debug>(r: Result<T, HaError>) -> &'static str {
    r.map(|_| "OK").unwrap_or_else(HaError::code)
}

// ---------------------------------------------------------------------------------- grammar

#[test]
fn entity_ids_are_one_dot_between_two_words_of_lower_case_letters_digits_and_underscores() {
    for ok in [THERMO, VALVE, LEAK, "a.b", "x_1.y_2"] {
        assert!(entity_id_ok(ok), "{ok}");
    }
    let long = format!("climate.{}", "a".repeat(70));
    let newline = format!("{THERMO}\n");
    let slash = format!("{THERMO}/x");
    for bad in [
        "../config",
        "light.a%2f..",
        "switch.x?y=1",
        "Climate.Living_Room",
        "climate.living room",
        "climate.caf\u{e9}",
        long.as_str(),
        "a.b.c",
        "",
        newline.as_str(),
        slash.as_str(),
        "climate.x#y",
        ".x",
        "x.",
        "climate.x:y",
        "climate.x@y",
        "climate.x\\y",
        "climate.x\0",
    ] {
        assert!(!entity_id_ok(bad), "{bad:?}");
    }
    assert!(word_ok("set_temperature") && !word_ok("climate/../x") && !word_ok(&"a".repeat(33)));
}

#[test]
fn host_names_are_lower_case_labels_with_no_underscore_and_no_empty_label() {
    let label63 = "a".repeat(63);
    let name253 = [label63.as_str(); 4]
        .join(".")
        .get(..253)
        .unwrap()
        .to_owned();
    assert!(dns_host_ok("ha.example.com") && dns_host_ok(&name253) && dns_host_ok("127.0.0.1"));
    let label64 = "a".repeat(64);
    let name254 = format!("{name253}a");
    for bad in [
        "",
        "ha_x.example.com",
        "a..b",
        "-a.example.com",
        "a-.example.com",
        ".a",
        "a.",
        "HA.example.com",
        label64.as_str(),
        name254.as_str(),
        "[::1]",
    ] {
        assert!(!dns_host_ok(bad), "{bad:?}");
    }
}

#[test]
fn a_stamp_is_utc_only_with_up_to_six_fraction_digits() {
    let base = stamp_ms("2026-12-18T00:00:00Z").unwrap();
    assert_eq!(base, 1_797_552_000_000);
    assert_eq!(stamp_ms("2026-12-18T00:00:00+00:00").unwrap(), base);
    assert_eq!(stamp_ms("2026-12-18T00:00:01.5Z").unwrap(), base + 1500);
    assert_eq!(
        stamp_ms("2026-12-18T00:00:01.123456+00:00").unwrap(),
        base + 1123
    );
    assert_eq!(stamp_ms("2024-02-29T12:00:00Z").unwrap(), 1_709_208_000_000);
    for bad in [
        "garbage",
        "2026-12-18T00:00:00",
        "2026-12-18T00:00:00+01:00",
        "2026-12-18T00:00:00.Z",
        "2026-12-18T00:00:00.1234567Z",
        "2025-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-12-18T24:00:00Z",
        "2026-12-18 00:00:00Z",
        "2026-12-18T00:00:00ZZ",
    ] {
        assert_eq!(code(stamp_ms(bad)), "HA_TIME_UNPARSEABLE", "{bad}");
    }
}

#[test]
fn a_parameter_must_be_a_finite_real_inside_its_closed_range() {
    assert_eq!(
        finite_in_range(&Raw::Float(16.0), 16.0, 26.0).unwrap(),
        16.0
    );
    assert_eq!(finite_in_range(&Raw::Int(26), 16.0, 26.0).unwrap(), 26.0);
    for (value, want) in [
        (Raw::Int(99), "PARAM_OUT_OF_RANGE"),
        (Raw::Int(-5), "PARAM_OUT_OF_RANGE"),
        (Raw::Float(f64::NAN), "PARAM_NOT_FINITE"),
        (Raw::Float(f64::INFINITY), "PARAM_NOT_FINITE"),
        (Raw::Float(f64::NEG_INFINITY), "PARAM_NOT_FINITE"),
        (Raw::text("21"), "PARAM_NOT_NUMBER"),
        (Raw::Bool(true), "PARAM_NOT_NUMBER"),
        (Raw::Float(15.99), "PARAM_OUT_OF_RANGE"),
        (Raw::Float(26.01), "PARAM_OUT_OF_RANGE"),
        (Raw::Null, "PARAM_NOT_NUMBER"),
        (
            Raw::BigInt("99999999999999999999".to_owned()),
            "PARAM_OUT_OF_RANGE",
        ),
    ] {
        assert_eq!(code(finite_in_range(&value, 16.0, 26.0)), want, "{value:?}");
    }
}

// ---------------------------------------------------------------------------------- base url

#[test]
fn the_base_url_is_refused_in_one_fixed_order_and_never_echoed() {
    let none: [&str; 0] = [];
    let listed = ["ha.example.com"];
    let cases: [(&str, &[&str], &str); 17] = [
        ("http://user:pw@127.0.0.1:8123", &none, "URL_USERINFO"),
        ("http://127.0.0.1:8123#frag", &none, "URL_FRAGMENT"),
        ("http://127.0.0.1:8123/?token=x", &none, "URL_QUERY"),
        ("http://127.0.0.1:8123/api", &none, "URL_PATH"),
        ("http://127.0.0.1:8123/\u{e9}", &none, "URL_NOT_ASCII"),
        ("http://127.0.0.1:8123/\u{1}", &none, "URL_NOT_ASCII"),
        ("ftp://127.0.0.1:8123", &none, "URL_SCHEME"),
        ("http://localhost:8123", &none, "URL_CLEARTEXT_NOT_LOOPBACK"),
        (
            "http://example.com:8123",
            &none,
            "URL_CLEARTEXT_NOT_LOOPBACK",
        ),
        (
            "https://other.example.com",
            &listed,
            "URL_HTTPS_HOST_NOT_CONFIGURED",
        ),
        ("http://127.0.0.1:0", &none, "URL_PORT"),
        ("http://127.0.0.1:8123\\x", &none, "URL_SYNTAX"),
        ("https://ha_x.example.com", &listed, "URL_HOST"),
        ("https://a..b", &listed, "URL_HOST"),
        ("http://127.0.0.1", &none, "URL_PORT"),
        ("http://127.0.0.1:08123", &none, "URL_PORT"),
        ("http://[::1]:8123", &none, "URL_HOST"),
    ];
    for (url, hosts, want) in cases {
        let err = LocalHostUrl::parse(url, hosts).unwrap_err();
        assert_eq!(err.code(), want, "{url}");
        assert_eq!(err.to_string(), want, "the refusal is the code alone");
        assert!(!format!("{err:?}").contains("127.0.0.1"));
    }
    let ok = LocalHostUrl::parse("http://127.0.0.1:8123", &none).unwrap();
    assert_eq!(
        (ok.scheme(), ok.host(), ok.port()),
        ("http", "127.0.0.1", 8123)
    );
    let lan = LocalHostUrl::parse("https://ha.example.com/", &listed).unwrap();
    assert_eq!((lan.scheme(), lan.port()), ("https", 443));
    assert_eq!(
        code(LocalHostUrl::parse("https://ha.example.com", &["ha_x"])),
        "POLICY_MALFORMED"
    );
}

// ---------------------------------------------------------------------------------- token file

fn my_uid(dir: &Path) -> u32 {
    std::fs::metadata(dir).unwrap().uid()
}

fn write_mode(path: &Path, data: &[u8], mode: u32) {
    std::fs::write(path, data).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn fake_token() -> String {
    format!("T{}", &sha256_hex(b"synthetic token for tests")[..40])
}

#[test]
fn the_token_file_must_be_a_regular_file_of_this_user_with_mode_0600() {
    let dir = scratch("token");
    let uid = my_uid(&dir);
    let good = dir.join("good");
    let token = fake_token();
    write_mode(&good, format!("{token}\n").as_bytes(), 0o600);
    assert_eq!(read_token_file(&good, uid).unwrap().reveal(), token);
    for (i, mode) in [0o644, 0o640, 0o666, 0o604, 0o700, 0o400]
        .into_iter()
        .enumerate()
    {
        let p = dir.join(format!("mode{i}"));
        write_mode(&p, b"AAAAAAAAAAAAAAAAAAAAAAAA\n", mode);
        assert_eq!(
            code(read_token_file(&p, uid)),
            "TOKEN_MODE_REFUSED",
            "{mode:o}"
        );
    }
    let link = dir.join("link");
    symlink(&good, &link).unwrap();
    assert_eq!(code(read_token_file(&link, uid)), "TOKEN_SYMLINK_REFUSED");
    for (name, data, want) in [
        ("empty", &b""[..], "TOKEN_EMPTY"),
        ("lines", &b"abc\ndef\n"[..], "TOKEN_MULTILINE"),
        ("space", &b"ab cd"[..], "TOKEN_BAD_CHARACTERS"),
        ("utf8", &b"ab\xc3\xa9cd"[..], "TOKEN_BAD_CHARACTERS"),
        ("newline-only", &b"\n"[..], "TOKEN_EMPTY"),
    ] {
        let p = dir.join(name);
        write_mode(&p, data, 0o600);
        assert_eq!(code(read_token_file(&p, uid)), want, "{name}");
    }
    let big = dir.join("big");
    write_mode(&big, &vec![b'a'; 5 * 1024 * 1024], 0o600);
    assert_eq!(code(read_token_file(&big, uid)), "TOKEN_TOO_LARGE");
    let edge = dir.join("edge");
    write_mode(&edge, &[b'a'; 513], 0o600);
    assert_eq!(code(read_token_file(&edge, uid)), "TOKEN_TOO_LARGE");
    write_mode(&edge, &[b'a'; 512], 0o600);
    assert_eq!(read_token_file(&edge, uid).unwrap().reveal().len(), 512);
    assert_eq!(code(read_token_file(&good, uid + 1)), "TOKEN_WRONG_OWNER");
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).unwrap();
    assert_eq!(code(read_token_file(&sub, uid)), "TOKEN_NOT_REGULAR");
    assert_eq!(
        code(read_token_file(&dir.join("absent"), uid)),
        "TOKEN_UNREADABLE"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_named_pipe_is_refused_without_being_opened() {
    let dir = scratch("fifo");
    let fifo = dir.join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    if !made.is_ok_and(|s| s.success()) {
        eprintln!("mkfifo unavailable: case not run");
        return;
    }
    std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        code(read_token_file(&fifo, my_uid(&dir))),
        "TOKEN_NOT_REGULAR"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Runs `read` on its own thread and waits a bounded time: a read that blocks on a pipe is a
/// failed test, not a hung one.
fn within_five_seconds<T: Send + 'static>(read: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read());
    });
    rx.recv_timeout(Duration::from_secs(5)).ok()
}

fn make_fifo(path: &Path) -> bool {
    let made = std::process::Command::new("mkfifo").arg(path).status();
    if !made.is_ok_and(|s| s.success()) {
        eprintln!("mkfifo unavailable: case not run");
        return false;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    true
}

/// Review R320 N1: a pipe put in the token's place after the name was judged must be refused at
/// once; the leaf is opened without following links and without blocking, then judged on the
/// descriptor itself.
#[test]
fn n1_a_pipe_swapped_in_after_the_name_was_judged_is_refused_at_once() {
    let dir = scratch("token-race-fifo");
    let uid = my_uid(&dir);
    let path = dir.join("token");
    write_mode(&path, fake_token().as_bytes(), 0o600);
    if !make_fifo(&dir.join("pipe")) {
        return;
    }
    let (swap_from, swap_to) = (dir.join("pipe"), path.clone());
    let got = within_five_seconds({
        let path = path.clone();
        move || {
            read_token_file_with(&path, uid, &|| {
                std::fs::rename(&swap_from, &swap_to).unwrap();
            })
        }
    });
    let got = got.expect("the read blocked on a swapped-in pipe");
    assert_eq!(code(got), "TOKEN_NOT_REGULAR");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review R320 N1: a link put in the token's place after the name was judged is refused by name,
/// never followed to another (valid) token file.
#[test]
fn n1_a_link_swapped_in_after_the_name_was_judged_is_refused_and_not_followed() {
    let dir = scratch("token-race-link");
    let uid = my_uid(&dir);
    let path = dir.join("token");
    let other = dir.join("other");
    write_mode(&path, fake_token().as_bytes(), 0o600);
    write_mode(&other, b"AAAAAAAAAAAAAAAAAAAAAAAA\n", 0o600);
    let got = read_token_file_with(&path, uid, &|| {
        std::fs::remove_file(&path).unwrap();
        symlink(&other, &path).unwrap();
    });
    assert_eq!(code(got), "TOKEN_SYMLINK_REFUSED");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review R320 N1: a dangling or directory-bound link, a pipe that is there from the start and a
/// directory are each refused without blocking and with their own fixed code.
#[test]
fn n1_a_pipe_a_directory_and_a_link_at_the_leaf_are_refused_without_blocking() {
    let dir = scratch("token-leaf-kinds");
    let uid = my_uid(&dir);
    if make_fifo(&dir.join("pipe")) {
        let p = dir.join("pipe");
        let got = within_five_seconds(move || read_token_file(&p, uid));
        assert_eq!(
            code(got.expect("the read blocked on a pipe")),
            "TOKEN_NOT_REGULAR"
        );
    }
    std::fs::create_dir(dir.join("sub")).unwrap();
    let p = dir.join("sub");
    let got = within_five_seconds(move || read_token_file(&p, uid));
    assert_eq!(code(got.expect("blocked")), "TOKEN_NOT_REGULAR");
    symlink(dir.join("nowhere"), dir.join("dangling")).unwrap();
    let p = dir.join("dangling");
    let got = within_five_seconds(move || read_token_file(&p, uid));
    assert_eq!(code(got.expect("blocked")), "TOKEN_SYMLINK_REFUSED");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review R320 N1: the token leaf is opened through the workspace's descriptor-confined
/// `Beneath`, not by naming the path twice (a name check, then a path open).
#[test]
fn n1_the_token_file_is_opened_through_beneath_and_never_by_a_second_naming_of_the_path() {
    let text =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/ha/token.rs"))
            .unwrap();
    assert!(
        text.contains("Beneath"),
        "the leaf is opened through Beneath"
    );
    for word in ["File::open", "symlink_metadata", "unsafe"] {
        assert!(!text.contains(word), "token.rs names {word}");
    }
}

#[test]
fn n7_a_symlinked_parent_directory_is_trusted_as_the_pinned_limits_say() {
    let dir = scratch("parent");
    let real = dir.join("real");
    std::fs::create_dir(&real).unwrap();
    write_mode(&real.join("token"), fake_token().as_bytes(), 0o600);
    symlink(&real, dir.join("alias")).unwrap();
    assert!(read_token_file(&dir.join("alias/token"), my_uid(&dir)).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_secret_and_a_token_file_never_show_their_value_or_path() {
    let dir = scratch("redact");
    let p = dir.join("token");
    let token = fake_token();
    write_mode(&p, token.as_bytes(), 0o600);
    let secret: Secret = read_token_file(&p, my_uid(&dir)).unwrap();
    for text in [format!("{secret:?}"), format!("{secret}")] {
        assert_eq!(text, "Secret(redacted)");
    }
    let file = TokenFile::new(&p, my_uid(&dir));
    assert!(!format!("{file:?}").contains("token"));
    let client = HaClient::new(
        LocalHostUrl::parse("http://127.0.0.1:8123", &[]).unwrap(),
        file,
    );
    let shown = format!("{client:?}");
    assert!(
        !shown.contains(&token) && !shown.contains(dir.to_str().unwrap()),
        "{shown}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------- policy

#[test]
fn the_policy_refuses_a_denied_domain_whatever_the_owner_lists() {
    for denied in DENIED_SERVICE_DOMAINS {
        let mut d = policy_json("http://127.0.0.1:8123");
        d["services"]
            .as_array_mut()
            .unwrap()
            .push(json!([denied, "run"]));
        assert_eq!(
            code(HaPolicy::from_json(&d)),
            "POLICY_DENIED_SERVICE",
            "{denied}"
        );
    }
    assert_eq!(DENIED_SERVICE_DOMAINS.len(), 9);
    assert!(
        DENIED_SERVICE_DOMAINS.contains(&"shell_command")
            && DENIED_SERVICE_DOMAINS.contains(&"homeassistant")
    );
}

#[test]
fn n1_a_requirement_age_must_be_an_integer_from_one_second_to_one_day() {
    for bad in [
        json!(true),
        json!(false),
        json!(-1),
        json!(0),
        json!(999),
        json!(86_400_001),
        json!(1.5),
        json!("120000"),
        json!(null),
    ] {
        let mut d = policy_json("http://127.0.0.1:8123");
        d["actions"]["set_setpoint"]["requires"][0]["max_age_ms"] = bad.clone();
        assert_eq!(code(HaPolicy::from_json(&d)), "POLICY_MALFORMED", "{bad}");
        let mut f = policy_json("http://127.0.0.1:8123");
        f["facts"]["thermostat_mode"]["max_age_ms"] = bad.clone();
        assert_eq!(
            code(HaPolicy::from_json(&f)),
            "POLICY_MALFORMED",
            "fact {bad}"
        );
    }
    let mut d = policy_json("http://127.0.0.1:8123");
    d["actions"]["set_setpoint"]["requires"] = json!(["thermostat_mode"]);
    assert_eq!(code(HaPolicy::from_json(&d)), "POLICY_MALFORMED");
}

#[test]
fn n2_the_https_host_list_is_a_list_of_valid_names_never_a_bare_string() {
    let mut d = policy_json("https://ha.example.com");
    d["lan_https_hosts"] = json!("ha.example.com");
    assert_eq!(code(HaPolicy::from_json(&d)), "POLICY_MALFORMED");
    for bad in [
        json!(["ha_x.example.com"]),
        json!(["a..b"]),
        json!([7]),
        json!({"h": "ha.example.com"}),
    ] {
        d["lan_https_hosts"] = bad.clone();
        assert_eq!(code(HaPolicy::from_json(&d)), "POLICY_MALFORMED", "{bad}");
    }
    d["lan_https_hosts"] = json!(["ha.example.com"]);
    assert!(HaPolicy::from_json(&d).is_ok());
}

#[test]
fn every_named_entity_must_be_readable_and_a_source_window_must_hold_its_reminder() {
    let mut d = policy_json("http://127.0.0.1:8123");
    d["facts"]["thermostat_mode"]["entity_id"] = json!("climate.bedroom_sim");
    assert_eq!(code(HaPolicy::from_json(&d)), "POLICY_ENTITY_NOT_READABLE");
    let mut s = policy_json("http://127.0.0.1:8123");
    s["sources"]["leak_basement"]["renotify_s"] = json!(MIN_RENOTIFY_S - 1);
    assert_eq!(code(HaPolicy::from_json(&s)), "POLICY_MALFORMED");
    s["sources"]["leak_basement"]["renotify_s"] = json!(60);
    s["sources"]["leak_basement"]["lookahead_s"] = json!(179);
    assert_eq!(code(HaPolicy::from_json(&s)), "POLICY_MALFORMED");
    s["sources"]["leak_basement"]["lookahead_s"] = json!(180);
    assert!(HaPolicy::from_json(&s).is_ok());
    let mut e = policy_json("http://127.0.0.1:8123");
    e["sources"]["leak_basement"]["event"]["event_id"] = json!("x".repeat(28));
    assert_eq!(code(HaPolicy::from_json(&e)), "POLICY_MALFORMED");
    assert!(format!("{:?}", policy()).starts_with("HaPolicy(4 entities, 2 services"));
}

#[test]
fn a_responsibility_bound_to_a_source_needs_at_least_the_source_lookahead() {
    let p = policy();
    assert!(
        p.check_binding("leak_basement", None).is_ok(),
        "the default window is the source default"
    );
    assert!(p.check_binding("leak_basement", Some(259_200)).is_ok());
    assert_eq!(
        code(p.check_binding("leak_basement", Some(3600))),
        "BINDING_LOOKAHEAD_TOO_SMALL"
    );
    assert_eq!(
        code(p.check_binding("nope", None)),
        "HA_SOURCE_NOT_CONFIGURED"
    );
}

// ---------------------------------------------------------------------------------- planner

fn temp(v: Raw) -> Raw {
    Raw::map(vec![("temperature", v)])
}

#[test]
fn the_planner_refuses_in_a_fixed_order_before_any_socket() {
    let planner = HaActionPlanner::new(Arc::new(policy()));
    let ok = temp(Raw::Float(21.0));
    let empty = Raw::Map(Vec::new());
    let long = format!("climate.{}", "a".repeat(70));
    let cases: [(&str, &str, &str, &Raw, &str); 21] = [
        (
            "../config",
            "climate",
            "set_temperature",
            &ok,
            "ENTITY_ID_REFUSED",
        ),
        (
            "light.a%2f..",
            "climate",
            "set_temperature",
            &ok,
            "ENTITY_ID_REFUSED",
        ),
        (
            "switch.x?y=1",
            "climate",
            "set_temperature",
            &ok,
            "ENTITY_ID_REFUSED",
        ),
        (
            "Climate.Living_Room",
            "climate",
            "set_temperature",
            &ok,
            "ENTITY_ID_REFUSED",
        ),
        (
            "climate.living room",
            "climate",
            "set_temperature",
            &ok,
            "ENTITY_ID_REFUSED",
        ),
        (
            "climate.caf\u{e9}",
            "climate",
            "set_temperature",
            &ok,
            "ENTITY_ID_REFUSED",
        ),
        (
            long.as_str(),
            "climate",
            "set_temperature",
            &ok,
            "ENTITY_ID_REFUSED",
        ),
        (
            "a.b.c",
            "climate",
            "set_temperature",
            &ok,
            "ENTITY_ID_REFUSED",
        ),
        ("", "climate", "set_temperature", &ok, "ENTITY_ID_REFUSED"),
        (
            "climate.living_room_sim\n",
            "climate",
            "set_temperature",
            &ok,
            "ENTITY_ID_REFUSED",
        ),
        (
            "climate.living_room_sim/x",
            "climate",
            "set_temperature",
            &ok,
            "ENTITY_ID_REFUSED",
        ),
        (
            "climate.x#y",
            "climate",
            "set_temperature",
            &ok,
            "ENTITY_ID_REFUSED",
        ),
        (
            THERMO,
            "shell_command",
            "run",
            &empty,
            "SERVICE_NOT_ALLOWLISTED",
        ),
        (
            THERMO,
            "homeassistant",
            "restart",
            &empty,
            "SERVICE_NOT_ALLOWLISTED",
        ),
        (
            "script.cleanup_sim",
            "script",
            "turn_on",
            &empty,
            "SERVICE_NOT_ALLOWLISTED",
        ),
        (
            THERMO,
            "homeassistant",
            "stop",
            &empty,
            "SERVICE_NOT_ALLOWLISTED",
        ),
        (
            THERMO,
            "climate",
            "set_hvac_mode",
            &empty,
            "SERVICE_NOT_ALLOWLISTED",
        ),
        (
            "climate.bedroom_sim",
            "climate",
            "set_temperature",
            &ok,
            "ENTITY_NOT_ALLOWLISTED",
        ),
        (
            THERMO,
            "climate/../x",
            "set_temperature",
            &ok,
            "SERVICE_REFUSED",
        ),
        (
            THERMO,
            "climate",
            "set_temperature?x=1",
            &ok,
            "SERVICE_REFUSED",
        ),
        (
            VALVE,
            "climate",
            "set_temperature",
            &ok,
            "ACTION_NOT_CONFIGURED",
        ),
    ];
    for (entity, domain, service, data, want) in cases {
        assert_eq!(
            code(planner.plan_call(entity, domain, service, data)),
            want,
            "{entity} {domain}.{service}"
        );
    }
}

#[test]
fn a_denied_or_unlisted_service_cannot_even_build_a_target() {
    let p = policy();
    let dir = scratch("target");
    let client = Arc::new(HaClient::new(
        LocalHostUrl::parse("http://127.0.0.1:8123", &[]).unwrap(),
        TokenFile::new(&dir.join("t"), 0),
    ));
    for (domain, service) in [
        ("shell_command", "run"),
        ("homeassistant", "restart"),
        ("climate", "set_hvac_mode"),
    ] {
        let made = EntityServiceTarget::new(client.clone(), &p, THERMO, domain, service, None);
        assert_eq!(
            made.err().map(HaError::code),
            Some("SERVICE_NOT_ALLOWLISTED")
        );
    }
    let made = EntityServiceTarget::new(
        client.clone(),
        &p,
        "climate.bedroom_sim",
        "climate",
        "set_temperature",
        None,
    );
    assert_eq!(
        made.err().map(HaError::code),
        Some("ENTITY_NOT_ALLOWLISTED")
    );
    assert!(EntityServiceTarget::for_action(client, &p, "set_setpoint").is_ok());
    assert_eq!(code(planner_bounds(&p, temp(Raw::Float(21.5)))), "OK");
}

fn planner_bounds(p: &HaPolicy, params: Raw) -> Result<(), HaError> {
    HaActionPlanner::new(Arc::new(p.clone()))
        .plan("set_setpoint", &params)
        .map(|_| ())
}

#[test]
fn out_of_range_non_finite_and_mistyped_setpoints_never_reach_a_payload() {
    let p = policy();
    for (value, want) in [
        (Raw::Int(99), "PARAM_OUT_OF_RANGE"),
        (Raw::Int(-5), "PARAM_OUT_OF_RANGE"),
        (Raw::Float(f64::NAN), "PARAM_NOT_FINITE"),
        (Raw::Float(f64::INFINITY), "PARAM_NOT_FINITE"),
        (Raw::Float(f64::NEG_INFINITY), "PARAM_NOT_FINITE"),
        (Raw::text("21"), "PARAM_NOT_NUMBER"),
        (Raw::Bool(true), "PARAM_NOT_NUMBER"),
        (Raw::Float(15.99), "PARAM_OUT_OF_RANGE"),
        (Raw::Float(26.01), "PARAM_OUT_OF_RANGE"),
        (Raw::Null, "PARAM_NOT_NUMBER"),
    ] {
        assert_eq!(
            code(planner_bounds(&p, temp(value.clone()))),
            want,
            "{value:?}"
        );
    }
    let planner = HaActionPlanner::new(Arc::new(p));
    let extra = Raw::map(vec![
        ("temperature", Raw::Float(21.0)),
        ("hvac_mode", Raw::text("off")),
    ]);
    assert_eq!(
        code(planner.plan("set_setpoint", &extra)),
        "PARAM_UNEXPECTED"
    );
    assert_eq!(
        code(planner.plan("set_setpoint", &Raw::Map(Vec::new()))),
        "PARAM_MISSING"
    );
    assert_eq!(
        code(planner.plan("close_valve", &temp(Raw::Float(21.0)))),
        "PARAM_UNEXPECTED"
    );
    assert_eq!(
        code(planner.plan("no_such_action", &Raw::Map(Vec::new()))),
        "ACTION_UNKNOWN"
    );
}

#[test]
fn the_canonical_payload_is_byte_equal_to_the_certified_model() {
    let planner = HaActionPlanner::new(Arc::new(policy()));
    let job = planner
        .plan("set_setpoint", &temp(Raw::Float(21.5)))
        .unwrap();
    assert_eq!(
        String::from_utf8(job.payload.clone()).unwrap(),
        r#"{"action":"set_setpoint","data":{"entity_id":"climate.living_room_sim","temperature":21.5},"domain":"climate","service":"set_temperature"}"#
    );
    assert_eq!(
        job.payload_sha256,
        concat!(
            "fdf499a6760d13fc",
            "0a8c2bdf2561edef",
            "7e3f1909c06a9576",
            "40d211edce130015"
        )
    );
    assert_eq!(job.expect, Raw::Float(21.5));
    assert_eq!(job.target_id, THERMO);
    let valve = planner.plan("close_valve", &Raw::Map(Vec::new())).unwrap();
    assert_eq!(
        valve.payload_sha256,
        concat!(
            "3bee8d0f8d0a3441",
            "81026f79fa79eeff",
            "5e75267a85c187c7",
            "03aca395d3e04014"
        )
    );
    assert_eq!(valve.expect, Raw::text("closed"));
    assert_eq!(valve.requires[0].name, "leak_basement_now");
    assert_eq!(valve.requires[0].expect, Raw::text("on"));
}

// ---------------------------------------------------------------------------------- alert event

fn source_cfg(renotify: i64, lookahead: i64) -> endora_foundation_observe::ha::SourceCfg {
    let mut d = policy_json("http://127.0.0.1:8123");
    d["sources"]["leak_basement"]["renotify_s"] = json!(renotify);
    d["sources"]["leak_basement"]["lookahead_s"] = json!(lookahead);
    HaPolicy::from_json(&d)
        .unwrap()
        .source("leak_basement")
        .unwrap()
        .clone()
}

#[test]
fn b1_an_alert_event_always_sits_inside_the_forward_window_with_slack() {
    let now_s = 1_797_120_005;
    for (renotify, lookahead) in [(60, 180), (86_400, 259_200)] {
        let cfg = source_cfg(renotify, lookahead);
        for age_s in [
            0, 1, 5, 59, 60, 61, 90, 119, 120, 3600, 86_399, 86_400, 172_800, 300_000,
        ] {
            let changed_ms = (now_s - age_s) * 1000;
            let ev = alert_event(&cfg, changed_ms, now_s);
            assert!(valid_event(&ev), "age {age_s}");
            let start = ev.get("start_epoch").and_then(Raw::as_int).unwrap();
            assert!(
                now_s + WINDOW_SLACK_S <= start && start < now_s + WINDOW_SLACK_S + renotify,
                "age {age_s}"
            );
            assert!(now_s <= start && start <= now_s + lookahead, "age {age_s}");
            let id = ev.get("event_id").and_then(Raw::as_text).unwrap();
            assert_eq!(
                id,
                format!(
                    "ent-basement-leak-{}",
                    &sha256_hex(changed_ms.to_string().as_bytes())[..12]
                )
            );
            assert!(id.len() <= 40);
        }
    }
}

#[test]
fn m3_the_bucket_count_is_a_positive_ceiling_division() {
    let cfg = source_cfg(60, 180);
    let now_s = 1_797_120_000;
    // age 0: the first poll lands on the exact rollover second.
    assert_eq!(
        alert_event(&cfg, now_s * 1000, now_s)
            .get("start_epoch")
            .and_then(Raw::as_int),
        Some(now_s + 60)
    );
    assert_eq!(
        alert_event(&cfg, now_s * 1000, now_s + 1)
            .get("start_epoch")
            .and_then(Raw::as_int),
        Some(now_s + 120)
    );
    let day = source_cfg(86_400, 259_200);
    let first = alert_event(&day, now_s * 1000, now_s);
    for later in [1, 600, 86_339] {
        assert_eq!(
            alert_event(&day, now_s * 1000, now_s + later).get("start_epoch"),
            first.get("start_epoch")
        );
    }
    assert_ne!(
        alert_event(&day, now_s * 1000, now_s + 86_341).get("start_epoch"),
        first.get("start_epoch")
    );
    // A transition later than the anchor keeps k = 0 (cannot happen after HA_TIME_ORDER, still bounded).
    assert_eq!(
        alert_event(&cfg, (now_s + 100) * 1000, now_s)
            .get("start_epoch")
            .and_then(Raw::as_int),
        Some(now_s + 100)
    );
}

// ---------------------------------------------------------------------------------- the client's wire

#[test]
fn the_client_sends_exactly_the_fixed_headers_to_the_configured_port_only() {
    let dir = scratch("wire");
    let p = dir.join("token");
    let token = fake_token();
    write_mode(&p, token.as_bytes(), 0o600);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let body = br#"{"entity_id":"binary_sensor.basement_leak_sim","state":"off"}"#;
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(body).unwrap();
        String::from_utf8(buf).unwrap()
    });
    let url = LocalHostUrl::parse(&format!("http://127.0.0.1:{port}"), &[]).unwrap();
    let client =
        HaClient::new(url, TokenFile::new(&p, my_uid(&dir))).with_timeout(Duration::from_secs(2));
    let resp = client.get(&format!("/api/states/{LEAK}")).unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.json);
    let seen = server.join().unwrap().to_lowercase();
    assert!(
        seen.starts_with(&format!("get /api/states/{LEAK} http/1.1\r\n")),
        "{seen}"
    );
    assert!(seen.contains(&format!(
        "authorization: bearer {}\r\n",
        token.to_lowercase()
    )));
    assert!(seen.contains("accept: application/json\r\n"));
    assert!(seen.contains("connection: close\r\n"));
    assert!(seen.contains("accept-encoding: identity\r\n"));
    assert!(!seen.contains("cookie") && !seen.contains("proxy"));
    assert_eq!(client.connects(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_refused_path_or_a_refused_token_opens_no_connection() {
    let dir = scratch("nocall");
    let p = dir.join("token");
    write_mode(&p, fake_token().as_bytes(), 0o644);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = LocalHostUrl::parse(&format!("http://127.0.0.1:{port}"), &[]).unwrap();
    let client = HaClient::new(url.clone(), TokenFile::new(&p, my_uid(&dir)));
    assert_eq!(
        code(client.get(&format!("/api/states/{LEAK}"))),
        "TOKEN_MODE_REFUSED"
    );
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    let client = HaClient::new(url, TokenFile::new(&p, my_uid(&dir)));
    for path in [
        "/api/states/../config",
        "/api/config",
        "/api/states/climate.x?y=1",
        "/api/services/shell command/run",
    ] {
        assert_eq!(code(client.get(path)), "REQUEST_PATH_REFUSED", "{path}");
        assert_eq!(
            code(client.post(path, b"{}")),
            "REQUEST_PATH_REFUSED",
            "{path}"
        );
    }
    assert_eq!(
        code(client.post("/api/services/climate/set_temperature", &[b' '; 8193])),
        "REQUEST_BODY_REFUSED"
    );
    assert_eq!(client.connects(), 0);
    assert!(listener.accept().is_err(), "nothing connected");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_https_client_requires_tls_and_is_built_without_any_connection() {
    let url = LocalHostUrl::parse("https://ha.example.com", &["ha.example.com"]).unwrap();
    let client = HaClient::new(url, TokenFile::new(Path::new("/nonexistent/token"), 0));
    assert!(client.requires_tls());
    assert_eq!(client.connects(), 0);
}

// ---------------------------------------------------------------------------------- boundaries

fn sources_under(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                out.push((path, text));
            }
        }
    }
    out
}

#[test]
fn the_adapter_reads_no_environment_runs_no_process_and_uses_no_pattern_engine_or_wall_clock() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/ha");
    let files = sources_under(&dir);
    assert!(files.len() >= 9, "the ha module files exist");
    for (path, text) in files {
        for word in [
            "std::env",
            "env::args",
            "env::var",
            "std::process",
            "regex",
            "url::",
            "SystemTime",
            "Instant",
            "libc",
            "rustix",
            "dangerous",
        ] {
            assert!(!text.contains(word), "{} names {word}", path.display());
        }
    }
}

#[test]
fn the_foundation_and_the_desk_never_name_the_http_client() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    for dir in ["domains/foundation/src", "app/desk/src"] {
        for (path, text) in sources_under(&root.join(dir)) {
            assert!(!text.contains("ureq"), "{} names ureq", path.display());
        }
    }
    let manifest = std::fs::read_to_string(root.join("domains/foundation/Cargo.toml")).unwrap();
    assert!(!manifest.contains("ureq"));
}

// ---------------------------------------------------------------------------------- Slice 7h

/// Work #328 (R5, G11): the token preflight reads and judges the token file, opens no socket,
/// and shows only a fixed code; the target's `ready()` reports it as the port's fault.
#[test]
fn r5_the_token_preflight_judges_the_file_and_never_connects() {
    use endora_foundation::application::ports::StateTransitionTarget as _;
    let dir = scratch("preflight");
    let uid = my_uid(&dir);
    let path = dir.join("token");
    let p = policy();
    let client = |token: &Path, owner: u32, url: &str| {
        Arc::new(HaClient::new(
            LocalHostUrl::parse(url, &["ha.example.com"]).unwrap(),
            TokenFile::new(token, owner),
        ))
    };
    let http = "http://127.0.0.1:8123";
    let ready = |c: &Arc<HaClient>| {
        EntityServiceTarget::new(c.clone(), &p, THERMO, "climate", "set_temperature", None)
            .unwrap()
            .ready()
            .err()
            .map(|f| f.0)
    };
    write_mode(&path, format!("{}\n", fake_token()).as_bytes(), 0o600);
    let good = client(&path, uid, http);
    assert_eq!(
        good.check_token()
            .map(|()| "OK")
            .unwrap_or_else(HaError::code),
        "OK"
    );
    assert_eq!(ready(&good), None);
    // Another user's file.
    let other = client(&path, uid.wrapping_add(1), http);
    assert_eq!(code(other.check_token()), "TOKEN_WRONG_OWNER");
    assert_eq!(ready(&other), Some("TOKEN_WRONG_OWNER"));
    // A loose mode.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(code(good.check_token()), "TOKEN_MODE_REFUSED");
    assert_eq!(ready(&good), Some("TOKEN_MODE_REFUSED"));
    // A link in the token's place.
    std::fs::remove_file(&path).unwrap();
    let real = dir.join("real");
    write_mode(&real, format!("{}\n", fake_token()).as_bytes(), 0o600);
    symlink(&real, &path).unwrap();
    assert_eq!(code(good.check_token()), "TOKEN_SYMLINK_REFUSED");
    // A named pipe, refused without blocking.
    std::fs::remove_file(&path).unwrap();
    if make_fifo(&path) {
        let c = good.clone();
        let judged = within_five_seconds(move || code(c.check_token()));
        assert_eq!(judged, Some("TOKEN_NOT_REGULAR"));
    }
    // An https base URL is refused before the file is even read.
    std::fs::remove_file(&path).unwrap();
    write_mode(&path, format!("{}\n", fake_token()).as_bytes(), 0o600);
    let tls = client(&path, uid, "https://ha.example.com:8123");
    assert_eq!(code(tls.check_token()), "HTTP_TLS_NOT_MODELLED");
    assert_eq!(ready(&tls), Some("HTTP_TLS_NOT_MODELLED"));
    for c in [&good, &other, &tls] {
        assert_eq!(c.connects(), 0, "a preflight never opens a socket");
    }
}
