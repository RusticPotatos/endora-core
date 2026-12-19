//! The pure stages of a fenced effect (Slice 7c, work #300): scrub the untrusted artifact, check
//! the world facts, split into bounded jobs with canonical bytes. Pure `std` over the contract's
//! `Raw`: no regular expression, no IO, no hash (the application hashes the bytes). The canonical
//! bytes are pinned against the certified Python oracle, so a payload hash means the same in both.

mod fenced_support;

use endora_foundation::domain::fenced_policy::{
    DirectiveRule, FactStatus, FencedPolicy, PolicyCode, PolicyScrubber, RequiredFact,
    canonical_bytes, classify_facts, prepare_jobs,
};
use endora_foundation::domain::responsibility::Raw;
use endora_foundation::infrastructure::sha256_hex;
use fenced_support::{fixture, generic_policy, raw};
use serde_json::{Value, json};

fn codes(c: &[PolicyCode]) -> Vec<&'static str> {
    c.iter().map(|c| c.code()).collect()
}

fn scrubber(policy: Value) -> PolicyScrubber {
    PolicyScrubber::from_raw(&raw(&policy)).unwrap()
}

fn scrub(policy: Value, doc: Value) -> Vec<&'static str> {
    codes(&scrubber(policy).scrub(&raw(&doc)))
}

fn rule(v: Value) -> DirectiveRule {
    DirectiveRule::from_raw(&raw(&v)).unwrap()
}

// ---------------------------------------------------------------------------- directive rules

#[test]
fn a_line_code_rule_finds_a_code_at_any_line_start_after_blanks() {
    let r = rule(json!({"kind": "line_code", "letters": "GM", "min_digits": 1, "max_digits": 3}));
    for text in [
        "G28",
        "  m104 S300",
        "ok\nG1 X5",
        "ok\r\nM2",
        "ok\rG28",
        "x\n\t G9",
    ] {
        assert!(r.hits(text), "{text:?} holds a code");
    }
    for text in [
        "",
        "G",
        "G1234",
        "XG28",
        "ok G28",
        "G28a",
        "g_1",
        "\u{e9}G28",
    ] {
        assert!(!r.hits(text), "{text:?} holds no code");
    }
}

/// Review note RN3, carry-forward CF4: a bare carriage return starts a line too.
#[test]
fn a_bare_carriage_return_starts_a_new_line() {
    let r = rule(json!({"kind": "line_code", "letters": "M", "min_digits": 1, "max_digits": 3}));
    assert!(r.hits("safe text\rM104 S300"));
    assert!(r.hits("a\r\r  M1"));
}

#[test]
fn a_substring_rule_and_a_separator_word_rule_match_as_written() {
    let sub = rule(json!({"kind": "substring", "text": "$("}));
    assert!(sub.hits("30$(id)"));
    assert!(!sub.hits("30$ (id)"));
    let semi = rule(json!({"kind": "separator_word", "separator": ";", "words": ["rm", "sh"]}));
    assert!(semi.hits("a; rm -rf"));
    assert!(semi.hits("a;sh"));
    assert!(semi.hits("x; y ;\trm"));
    assert!(!semi.hits("a; rmdir"));
    assert!(!semi.hits("a; ls"));
    assert!(!semi.hits("a;"));
    let any = rule(json!({"kind": "separator_word", "separator": "&&", "words": []}));
    assert!(any.hits("true && reboot"));
    assert!(!any.hits("true &&  "));
    assert!(!any.hits("true && -x"));
}

#[test]
fn a_rule_of_an_unknown_kind_or_shape_is_refused() {
    for bad in [
        json!({"kind": "pattern", "text": "x"}),
        json!({"kind": "regex", "pattern": "G[0-9]+"}),
        json!({"kind": "substring", "text": ""}),
        json!({"kind": "substring", "text": "\u{e9}"}),
        json!({"kind": "substring", "text": "x", "extra": 1}),
        json!({"kind": "line_code", "letters": "", "min_digits": 1, "max_digits": 2}),
        json!({"kind": "line_code", "letters": "G1", "min_digits": 1, "max_digits": 2}),
        json!({"kind": "line_code", "letters": "G", "min_digits": 0, "max_digits": 2}),
        json!({"kind": "line_code", "letters": "G", "min_digits": 3, "max_digits": 2}),
        json!({"kind": "line_code", "letters": "G", "min_digits": 1, "max_digits": 10}),
        json!({"kind": "line_code", "letters": "G", "min_digits": true, "max_digits": 2}),
        json!({"kind": "separator_word", "separator": "", "words": []}),
        json!({"kind": "separator_word", "separator": ";", "words": ["r m"]}),
        json!({"kind": "separator_word", "separator": ";", "words": [""]}),
        json!({"kind": "separator_word", "separator": ";"}),
        json!("substring"),
    ] {
        assert_eq!(
            DirectiveRule::from_raw(&raw(&bad)).unwrap_err(),
            PolicyCode::BadPolicy,
            "{bad}"
        );
    }
}

#[test]
fn a_policy_with_the_retired_pattern_list_or_a_bad_rule_is_refused() {
    for bad in [
        json!({"directive_patterns": ["G[0-9]+"]}),
        json!({"directive_rules": [{"kind": "pattern", "text": "x"}]}),
        json!({"directive_rules": "x"}),
        json!({"executable_fields": [""]}),
        json!({"executable_fields": "hook"}),
        json!({"dimension": {"min": 1, "max": 2, "factors": [0]}}),
        json!({"dimension": {"min": "1", "max": 2}}),
        json!({"max_depth": "deep"}),
    ] {
        assert_eq!(
            PolicyScrubber::from_raw(&raw(&bad)).unwrap_err(),
            PolicyCode::BadPolicy,
            "{bad}"
        );
    }
}

// ---------------------------------------------------------------------------- the scrubber

fn base_scrub() -> Value {
    json!({
        "directive_rules": [
            {"kind": "line_code", "letters": "GM", "min_digits": 1, "max_digits": 3},
            {"kind": "substring", "text": "$("}
        ],
        "executable_fields": ["hook"],
        "dimension": {"min": 20.0, "max": 200.0, "factors": [25.4]},
        "max_depth": 6,
        "max_items": 4,
        "max_nodes": 60
    })
}

#[test]
fn a_clean_artifact_has_no_finding() {
    assert!(
        scrub(
            base_scrub(),
            json!({"items": [{"units": 1, "extent": 80.0}], "params": {"a": 1}})
        )
        .is_empty()
    );
}

#[test]
fn a_directive_in_a_value_or_a_key_at_any_depth_is_found() {
    for doc in [
        json!({"items": [{"units": 1, "note": "G28"}]}),
        json!({"items": [{"units": 1}], "meta": {"deep": [{"x": "ok\nM104"}]}}),
        json!({"items": [{"units": 1, "G28\nM104 S300": "innocent"}]}),
        json!({"items": [{"units": 1}], "params": {"M109 S350": 1}}),
        json!({"items": [{"units": 1}], "meta": [{"$(rm -rf /)": "ok"}]}),
        json!({"items": [{"units": 1}], "meta": {"list": [{"inner": {"a $(id)": 1}}]}}),
    ] {
        assert_eq!(
            scrub(base_scrub(), doc.clone()),
            ["EMBEDDED_DIRECTIVE"],
            "{doc}"
        );
    }
}

#[test]
fn an_executable_field_at_any_depth_is_found() {
    assert_eq!(
        scrub(base_scrub(), json!({"items": [{"units": 1, "hook": "x"}]})),
        ["EMBEDDED_EXECUTABLE"]
    );
    assert_eq!(
        scrub(
            base_scrub(),
            json!({"hook": "G28", "items": [{"units": 1}]})
        ),
        ["EMBEDDED_DIRECTIVE", "EMBEDDED_EXECUTABLE"]
    );
}

#[test]
fn a_non_finite_number_anywhere_is_malformed_never_a_bound() {
    let s = scrubber(base_scrub());
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let in_params = Raw::map(vec![
            (
                "items",
                Raw::List(vec![Raw::map(vec![("units", Raw::Int(1))])]),
            ),
            ("params", Raw::map(vec![("level", Raw::Float(bad))])),
        ]);
        assert_eq!(codes(&s.scrub(&in_params)), ["ARTIFACT_MALFORMED"], "{bad}");
        let in_extent = Raw::map(vec![(
            "items",
            Raw::List(vec![Raw::map(vec![
                ("units", Raw::Int(1)),
                ("extent", Raw::Float(bad)),
            ])]),
        )]);
        assert_eq!(codes(&s.scrub(&in_extent)), ["ARTIFACT_MALFORMED"], "{bad}");
        let in_list = Raw::map(vec![
            (
                "items",
                Raw::List(vec![Raw::map(vec![("units", Raw::Int(1))])]),
            ),
            ("meta", Raw::List(vec![Raw::Float(bad)])),
        ]);
        assert_eq!(codes(&s.scrub(&in_list)), ["ARTIFACT_MALFORMED"], "{bad}");
    }
}

#[test]
fn text_with_a_lone_surrogate_is_malformed() {
    let s = scrubber(base_scrub());
    let doc = Raw::map(vec![
        (
            "items",
            Raw::List(vec![Raw::map(vec![("units", Raw::Int(1))])]),
        ),
        ("note", Raw::Text(vec![0x47, 0xD800])),
    ]);
    assert_eq!(codes(&s.scrub(&doc)), ["ARTIFACT_MALFORMED"]);
}

#[test]
fn the_wrong_shape_is_malformed() {
    for doc in [
        json!([1, 2]),
        json!({"items": "x"}),
        json!({"items": [1]}),
        json!({"params": {}}),
    ] {
        assert_eq!(
            scrub(base_scrub(), doc.clone()),
            ["ARTIFACT_MALFORMED"],
            "{doc}"
        );
    }
    for units in [json!(0), json!(-1), json!(true), json!(1.5), json!("1")] {
        assert_eq!(
            scrub(base_scrub(), json!({"items": [{"units": units}]})),
            ["ARTIFACT_MALFORMED"],
            "units {units}"
        );
    }
}

#[test]
fn a_document_too_deep_too_wide_or_too_big_is_too_large() {
    let deep = json!({"items": [{"units": 1}], "a": {"b": {"c": {"d": {"e": {"f": 1}}}}}});
    assert_eq!(scrub(base_scrub(), deep), ["ARTIFACT_TOO_LARGE"]);
    let wide =
        json!({"items": [{"units": 1}, {"units": 1}, {"units": 1}, {"units": 1}, {"units": 1}]});
    assert_eq!(scrub(base_scrub(), wide), ["ARTIFACT_TOO_LARGE"]);
    let many: Vec<Value> = (0..80).map(Value::from).collect();
    assert_eq!(
        scrub(base_scrub(), json!({"items": [{"units": 1}], "meta": many})),
        ["ARTIFACT_TOO_LARGE"]
    );
}

#[test]
fn a_dimension_outside_its_range_is_a_unit_mismatch_or_out_of_range() {
    assert_eq!(
        scrub(
            base_scrub(),
            json!({"items": [{"units": 1, "extent": 3.15}]})
        ),
        ["UNIT_MISMATCH"]
    );
    assert_eq!(
        scrub(
            base_scrub(),
            json!({"items": [{"units": 1, "extent": 2540.0}]})
        ),
        ["UNIT_MISMATCH"]
    );
    assert_eq!(
        scrub(
            base_scrub(),
            json!({"items": [{"units": 1, "extent": 900000}]})
        ),
        ["OUT_OF_RANGE"]
    );
    assert_eq!(
        scrub(
            base_scrub(),
            json!({"items": [{"units": 1, "extent": "80"}]})
        ),
        ["ARTIFACT_MALFORMED"]
    );
    assert!(scrub(base_scrub(), json!({"items": [{"units": 1, "extent": 20}]})).is_empty());
}

/// A hostile document of 5,000 nested lists is refused by the bounded walk, without recursion.
#[test]
fn a_hostile_nesting_cannot_exhaust_the_stack() {
    let mut doc = Raw::Int(1);
    for _ in 0..5_000 {
        doc = Raw::List(vec![doc]);
    }
    let doc = Raw::map(vec![
        (
            "items",
            Raw::List(vec![Raw::map(vec![("units", Raw::Int(1))])]),
        ),
        ("meta", doc),
    ]);
    assert_eq!(
        codes(&scrubber(base_scrub()).scrub(&doc)),
        ["ARTIFACT_TOO_LARGE"]
    );
}

// ---------------------------------------------------------------------------- facts

fn req(name: &str, expect: Raw, max_age_ms: i64) -> RequiredFact {
    RequiredFact {
        name: name.to_owned(),
        expect,
        max_age_ms,
    }
}

fn known(value: Raw, observed_ms: i64) -> Option<FactStatus> {
    Some(FactStatus::Known {
        value,
        observed_ms,
        source: "sim".to_owned(),
    })
}

#[test]
fn every_failing_fact_is_listed_and_typed_equality_holds() {
    let required = vec![
        req("a", Raw::text("ready"), 1000),
        req("b", Raw::Int(0), 1000),
        req("c", Raw::text("0"), 1000),
        req("d", Raw::Bool(false), 1000),
        req("e", Raw::text("x"), 1000),
        req("f", Raw::text("x"), 1000),
        req("g", Raw::text("x"), 1000),
        req("h", Raw::text("x"), 1000),
    ];
    let now = 10_000;
    let check = classify_facts(
        &required,
        |name| match name {
            "a" => known(Raw::text("ready"), now - 1000),
            "b" => known(Raw::Bool(false), now),
            "c" => known(Raw::Int(0), now),
            "d" => known(Raw::Int(0), now),
            "e" => known(Raw::text("x"), now + 1),
            "f" => known(Raw::text("x"), now - 1001),
            "g" => Some(FactStatus::Unknown {
                reason: "no-signal".to_owned(),
            }),
            _ => None,
        },
        now,
    );
    assert_eq!(
        codes(&check.codes),
        ["FACT_MISMATCH", "FACT_STALE", "FACT_UNKNOWN"]
    );
    assert_eq!(check.ask, ["b", "c", "d", "e", "f", "g", "h"]);
    assert_eq!(check.snapshot.len(), 1);
    assert_eq!(check.snapshot[0].0, "a");
}

// ---------------------------------------------------------------------------- prepare

#[test]
fn twelve_items_split_into_three_jobs_with_the_oracle_bytes() {
    let doc = fixture("domain_a_fixture.json");
    let policy = FencedPolicy::from_raw(&raw(&doc["policy"])).unwrap();
    let jobs = prepare_jobs(&raw(&doc["artifacts"]["valid12"]), &policy).unwrap();
    assert_eq!(jobs.len(), 3);
    // Pinned from the certified Python oracle (fenced_runtime.prepare_jobs).
    let want = [
        "sha256:d35036d740cbd9fe284c32cf56cc5dfbab04d684922be1ae07b0b70817826d6d",
        "sha256:fe185ff18c6c9dc6eefbe558f7f8ceab01982ce1934aa8501d546429d0c990d0",
        "sha256:f9a0be1cef37d5b7443daf4c0491c67c06dc2309fb6fce6b2eb198cac47852c7",
    ];
    for (job, pin) in jobs.iter().zip(want) {
        assert_eq!(job.payload.len(), 332);
        assert_eq!(format!("sha256:{}", sha256_hex(&job.payload)), pin);
        assert_eq!((job.count, job.item_count, job.units), (3, 4, 4));
        assert_eq!(
            job.estimates,
            Raw::map(vec![("grams", Raw::Int(120)), ("minutes", Raw::Int(180))])
        );
    }
    assert!(
        jobs[0]
            .payload
            .starts_with(br#"{"items":[{"extent":80.0,"id":"o01","name":"elephant","units":1},"#)
    );
}

#[test]
fn the_second_domain_gives_the_oracle_bytes_too() {
    let doc = fixture("domain_b_fixture.json");
    let policy = FencedPolicy::from_raw(&raw(&doc["policy"])).unwrap();
    let jobs = prepare_jobs(&raw(&doc["artifacts"]["valid_apply"]), &policy).unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].payload.len(), 270);
    assert_eq!(
        format!("sha256:{}", sha256_hex(&jobs[0].payload)),
        "sha256:a5c843f5b9c672e6a1aadc31408bbadaa480f86dedb25e491ce71b466605e5e9"
    );
}

#[test]
fn bounds_capacity_and_job_count_are_enforced() {
    let doc = fixture("domain_a_fixture.json");
    let policy = FencedPolicy::from_raw(&raw(&doc["policy"])).unwrap();
    let refused =
        |name: &str| codes(&prepare_jobs(&raw(&doc["artifacts"][name]), &policy).unwrap_err());
    assert_eq!(refused("bounds_hot"), ["BOUNDS_VIOLATION"]);
    assert_eq!(refused("oversize_item"), ["ITEM_EXCEEDS_CAPACITY"]);
    assert_eq!(refused("too_many_jobs"), ["TOO_MANY_JOBS"]);
    let empty = prepare_jobs(&raw(&json!({"items": []})), &policy).unwrap_err();
    assert_eq!(codes(&empty), ["EMPTY_REQUEST"]);
    let nan = Raw::map(vec![
        (
            "items",
            Raw::List(vec![Raw::map(vec![("units", Raw::Int(1))])]),
        ),
        (
            "params",
            Raw::map(vec![
                ("bed_c", Raw::Float(f64::NAN)),
                ("hot_end_c", Raw::Int(200)),
            ]),
        ),
    ]);
    assert_eq!(
        codes(&prepare_jobs(&nan, &policy).unwrap_err()),
        ["BOUNDS_VIOLATION"]
    );
}

// ---------------------------------------------------------------------------- canonical bytes

#[test]
fn the_canonical_form_is_byte_equal_to_the_oracle() {
    let doc = Raw::map(vec![
        ("b", Raw::text("\u{e9}\u{20ac}\u{1f600}\u{7f}\u{1}\"\\")),
        (
            "a",
            Raw::List(vec![
                Raw::Float(1e-05),
                Raw::Float(1e16),
                Raw::Float(1.5),
                Raw::Int(123_456_789_012_345_678),
                Raw::Float(-0.0),
                Raw::Float(2.5e-7),
                Raw::Float(1e22),
                Raw::Float(0.1),
                Raw::Float(100.0),
                Raw::Float(1e15),
                Raw::Float(12_345_678.9),
            ]),
        ),
    ]);
    // json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True) of the same value.
    let want = concat!(
        r#"{"a":[1e-05,1e+16,1.5,123456789012345678,-0.0,2.5e-07,1e+22,0.1,100.0,1000000000000000.0,12345678.9],"#,
        r#""b":"\u00e9\u20ac\ud83d\ude00\u007f\u0001\"\\"}"#
    );
    assert_eq!(
        String::from_utf8(canonical_bytes(&doc).unwrap()).unwrap(),
        want
    );
    for bad in [f64::NAN, f64::INFINITY] {
        assert_eq!(
            canonical_bytes(&Raw::List(vec![Raw::Float(bad)])).unwrap_err(),
            PolicyCode::CanonicalRefused
        );
    }
}

// ---------------------------------------------------------------------------- boundaries

fn hidden(parts: &[&str]) -> String {
    parts.concat()
}

#[test]
fn the_domain_module_is_pure_std_and_ascii() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/domain/fenced_policy.rs");
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.is_ascii());
    for word in [
        "serde_json",
        "serde::",
        "rusqlite",
        "sha2",
        "regex",
        "std::fs",
        "std::net",
        "std::time",
        "SystemTime",
        "Instant",
        "std::process",
        "std::env",
        "std::thread",
        "std::io",
        "rand::",
        "unsafe",
    ] {
        assert!(!text.contains(word), "the domain module uses {word}");
    }
    for line in text.lines().map(str::trim_start) {
        if let Some(rest) = line.strip_prefix("use ") {
            assert!(
                ["super::", "std::collections::", "endora_kernel::"]
                    .iter()
                    .any(|p| rest.starts_with(p)),
                "{line}"
            );
        }
    }
    for word in [
        hidden(&["/ho", "me/"]),
        hidden(&[".lo", "cal/"]),
        hidden(&["research", "-climb"]),
    ] {
        assert!(!text.contains(word.as_str()));
    }
}

#[test]
fn no_regex_crate_is_a_foundation_dependency() {
    let manifest = include_str!("../Cargo.toml");
    assert!(!manifest.contains("regex"));
    let deps: Vec<&str> = manifest
        .split("[dependencies]")
        .nth(1)
        .unwrap()
        .split("\n[")
        .next()
        .unwrap()
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && l.contains('='))
        .map(|l| l.split('=').next().unwrap().trim())
        .collect();
    assert_eq!(
        deps,
        [
            "endora-kernel",
            "endora-persistence",
            "rusqlite",
            "sha2",
            "ring",
            "serde_json"
        ]
    );
}

// ---------------------------------------------------------------------------- review hardening

/// Review N2: an integer of more than 308 digits parses to infinity as a float; a policy bound
/// or a dimension built from one is a bad policy, never an infinite bound.
#[test]
fn an_oversized_big_integer_is_never_an_infinite_bound() {
    let huge = "9".repeat(400);
    let mut policy = raw(&generic_policy(1000));
    let Raw::Map(pairs) = &mut policy else {
        panic!("the policy is a map")
    };
    pairs.retain(|(k, _)| k != "bounds");
    pairs.push((
        "bounds".to_owned(),
        Raw::map(vec![(
            "level",
            Raw::List(vec![Raw::Int(0), Raw::BigInt(huge)]),
        )]),
    ));
    assert_eq!(
        FencedPolicy::from_raw(&policy).unwrap_err().code(),
        "BAD_POLICY"
    );
}

/// Review N3: canonical bytes called directly on a lone surrogate are refused, not written as
/// `\ud800`; the neighbours of the surrogate range are still written.
#[test]
fn canonical_bytes_refuse_a_lone_surrogate() {
    for unit in [0xd800u32, 0xdbff, 0xdc00, 0xdfff] {
        let err = canonical_bytes(&Raw::Text(vec![0x61, unit])).unwrap_err();
        assert_eq!(err.code(), "CANONICAL_REFUSED", "{unit:#x}");
    }
    assert_eq!(
        canonical_bytes(&Raw::Text(vec![0xd7ff, 0xe000])).unwrap(),
        b"\"\\ud7ff\\ue000\"".to_vec()
    );
}

/// Review N4: two items whose units sum past `i64::MAX` split into two jobs; the capacity check
/// cannot overflow (a debug build would panic on `used + units`).
#[test]
fn a_capacity_near_the_i64_limit_cannot_overflow_the_split() {
    let mut p = generic_policy(1000);
    p["capacity_per_job"] = json!(i64::MAX);
    let policy = FencedPolicy::from_raw(&raw(&p)).unwrap();
    let half = (i64::MAX / 2) + 1;
    let doc = Raw::map(vec![
        (
            "items",
            Raw::List(vec![
                Raw::map(vec![("units", Raw::Int(half))]),
                Raw::map(vec![("units", Raw::Int(half))]),
            ]),
        ),
        ("params", Raw::map(vec![("level", Raw::Int(5))])),
    ]);
    let jobs = prepare_jobs(&doc, &policy).unwrap();
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0].item_count + jobs[1].item_count, 2);
}
