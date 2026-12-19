//! The pure parts of Slice 7d (work #304, certified rev 2; ADR 0158 "Tiered escalation"): the
//! shared egress walk (`domain::egress_scrub`, work #306 S2 and CF6) and the closed guard rules,
//! gates, predicates and policy of `domain::tiered_policy`. Pure `std` over the contract's `Raw`:
//! no pattern engine, no clock, no hash. Credential-shaped and address-shaped test strings are
//! built at run time, so none sits in the file as a literal.

use endora_foundation::domain::egress_scrub::{
    EgressFinding, EgressScrubber, MAX_DEPTH, redact_text,
};
use endora_foundation::domain::responsibility::Raw;
use endora_foundation::domain::tiered_policy::{
    ChainState, GuardRule, Incident, IncidentRefusal, OnFail, Predicate, Record, Scalar,
    TieredPolicy, chain, escalation_predicate, family_key, gate_proposal, gate_vectors,
};
use endora_kernel::secrets::BUDGET_MAX_TOKENS;
use serde_json::{Value, json};

fn raw(v: &Value) -> Raw {
    match v {
        Value::Null => Raw::Null,
        Value::Bool(b) => Raw::Bool(*b),
        Value::Number(n) => n
            .as_i64()
            .map(Raw::Int)
            .unwrap_or_else(|| Raw::Float(n.as_f64().unwrap())),
        Value::String(s) => Raw::text(s),
        Value::Array(a) => Raw::List(a.iter().map(raw).collect()),
        Value::Object(o) => Raw::Map(o.iter().map(|(k, v)| (k.clone(), raw(v))).collect()),
    }
}

fn scrubber() -> EgressScrubber {
    EgressScrubber::new(&["jane-doe-canary".to_owned()], &[BUDGET_MAX_TOKENS])
}

fn found(v: &Raw) -> Vec<EgressFinding> {
    scrubber().findings(v)
}

fn pem_lower() -> String {
    ["-----", "begin ", "private key", "-----"].concat()
}

fn aws_key(prefix: &str) -> String {
    [prefix, "QWERTYUIOPASDFGH"].concat()
}

fn ipv4() -> String {
    ["10", "20", "30", "40"].join(".")
}

fn nested(levels: usize, leaf: Raw) -> Raw {
    let mut v = leaf;
    for _ in 0..levels {
        v = Raw::List(vec![v]);
    }
    v
}

// ---------------------------------------------------------------------------- egress keys

#[test]
fn every_certified_secret_key_name_is_a_finding() {
    for name in [
        "api_token",
        "github_token",
        "refresh_token",
        "bearer_token",
        "session_token",
        "x_auth_token",
        "ssh_key",
        "client_secret_id",
        "db_pass",
        "secret_1",
        "password_hash",
        "x_api_key_v2",
        "auth_header",
        "passwd",
        "credential",
        "credentials",
        "db-pass",
        "db.pwd",
        "x_cookie",
        "user_auth",
        "authorization",
        "apiKey",
        "accessToken",
        "PRIVATE_KEY",
        "my.key",
        "token",
        "pass",
        "key",
        "auth",
        "cookie",
        "pwd",
        "x-authorization",
        "password.x",
        "access_tokens",
    ] {
        let doc = Raw::map(vec![(name, Raw::text("v"))]);
        assert!(
            found(&doc).contains(&EgressFinding::SecretKeyName),
            "{name} must be a finding"
        );
    }
}

#[test]
fn ordinary_names_are_clean_and_only_the_exact_budget_path_is_exempt() {
    for name in [
        "title",
        "published",
        "pub_date",
        "entity_id",
        "state",
        "temp_c",
        "hdr",
        "header",
        "monkey",
        "keyboard",
        "passenger",
        "compass",
        "author",
        "authority",
        "bypass",
        "case",
        "check",
        "area",
        "age_ms",
        "n",
        "max_cloud_units",
        "max_wall_ms",
        "class_sig",
        "evidence_ids",
        "contract_diff",
    ] {
        let doc = Raw::map(vec![(name, Raw::text("v"))]);
        assert_eq!(found(&doc), Vec::new(), "{name} is clean");
    }
    let budget = raw(&json!({"budget": {"max_tokens": 4000, "max_cloud_units": 5}}));
    assert_eq!(found(&budget), Vec::new());
    // CF6: plural `tokens` is secret everywhere else, even the same key one level down.
    for doc in [
        json!({"max_tokens": 1}),
        json!({"repro": {"budget": {"max_tokens": 1}}}),
        json!({"budget": {"max_tokens_x": 1}}),
        json!({"vectors": [{"budget": {"max_tokens": 1}}]}),
    ] {
        assert!(
            found(&raw(&doc)).contains(&EgressFinding::SecretKeyName),
            "{doc}"
        );
    }
    // Without the allowlist the budget key is a finding too.
    let bare = EgressScrubber::new(&[], &[]);
    assert!(
        bare.findings(&budget)
            .contains(&EgressFinding::SecretKeyName)
    );
}

/// Review N1 (REVIEW-NEON-R317): the exempt path is matched against the raw path, in which a key
/// keeps its dots and a list level is a `[]` step, so no dotted key, list level or lone list can
/// collapse onto `budget.max_tokens`; only the exact map path stays let through.
#[test]
fn the_exempt_path_is_matched_on_the_raw_path_never_on_a_collapsed_one() {
    for doc in [
        json!({"budget": {"max.tokens": "opaque"}}),
        json!({"budget": [{"max_tokens": "opaque"}]}),
        json!([{"budget": {"max_tokens": "opaque"}}]),
        json!({"budget.max_tokens": "opaque"}),
        json!({"budget": {"max.tokens": 500}}),
        json!({"budget": [{"max_tokens": 500}]}),
        json!([{"budget": {"max_tokens": 500}}]),
    ] {
        assert!(
            found(&raw(&doc)).contains(&EgressFinding::SecretKeyName),
            "{doc}"
        );
    }
    // The exact path is exempt, for any value (the name is judged, not the number).
    for doc in [
        json!({"budget": {"max_tokens": 500}}),
        json!({"budget": {"max_tokens": 500, "max_cloud_units": 5}, "other": [1, 2]}),
    ] {
        assert_eq!(found(&raw(&doc)), Vec::new(), "{doc}");
    }
}

#[test]
fn pem_armor_is_a_finding_in_any_letter_case_and_position() {
    let head = pem_lower();
    for doc in [
        Raw::map(vec![("k", Raw::text(&head))]),
        Raw::map(vec![(
            "k",
            Raw::text(&format!("x {} y", head.to_uppercase())),
        )]),
        Raw::map(vec![("k", Raw::text(&head.replace("begin", "BeGiN")))]),
        Raw::map(vec![(head.as_str(), Raw::text("v"))]),
        Raw::map(vec![(
            "a",
            Raw::List(vec![Raw::map(vec![(
                "b",
                Raw::List(vec![Raw::text("z"), Raw::text(&head)]),
            )])]),
        )]),
        Raw::map(vec![("k", Raw::text("-----begin certificate-----"))]),
        Raw::map(vec![("k", Raw::text("-----END whatever"))]),
    ] {
        assert!(found(&doc).contains(&EgressFinding::PemHeader), "{doc:?}");
    }
}

#[test]
fn a_deep_scalar_never_hides_a_sibling_secret_key() {
    // The scalar sits below MAX_DEPTH containers: nothing is too deep.
    let deep = nested(MAX_DEPTH - 1, Raw::text("ok"));
    let doc = Raw::map(vec![
        ("a", Raw::map(vec![("password", Raw::text("benign"))])),
        ("z", deep),
    ]);
    let f = found(&doc);
    assert!(f.contains(&EgressFinding::SecretKeyName), "{f:?}");
    assert!(!f.contains(&EgressFinding::TooDeep), "{f:?}");
}

#[test]
fn a_too_deep_branch_is_a_finding_and_its_siblings_are_still_visited() {
    for (first, second) in [("a", "z"), ("z", "a")] {
        let deep = nested(MAX_DEPTH, Raw::text("ok"));
        let doc = Raw::Map(vec![
            (
                first.to_owned(),
                Raw::map(vec![("password", Raw::text("benign"))]),
            ),
            (second.to_owned(), deep),
        ]);
        let f = found(&doc);
        assert!(f.contains(&EgressFinding::TooDeep), "{f:?}");
        assert!(f.contains(&EgressFinding::SecretKeyName), "{f:?}");
    }
}

#[test]
fn five_thousand_levels_are_refused_without_recursion() {
    let f = found(&nested(5000, Raw::Null));
    assert_eq!(f, vec![EgressFinding::TooDeep]);
}

#[test]
fn value_shapes_are_findings_and_never_echoed() {
    let uuid = ["123e4567", "e89b", "12d3", "a456", "426614174000"].join("-");
    let home = ["/ho", "me/", "someone", "/x"].concat();
    let users = ["/Us", "ers/", "someone"].concat();
    let link = ["https://", "user:pw", "@", "example.com/x"].concat();
    let bearer = ["Bearer ", "abcdefghijklmnop"].concat();
    let ghr = ["ghr_", "abcdefghijklmnopqrstuvwxyz"].concat();
    let assignment = ["DB_PASSWORD", "=", "hunter2hunter2"].concat();
    let cases: Vec<(String, EgressFinding)> = vec![
        (aws_key("AKIA"), EgressFinding::SecretShape),
        (aws_key("ASIA"), EgressFinding::SecretShape),
        (ghr, EgressFinding::SecretShape),
        (assignment, EgressFinding::SecretShape),
        (format!("at {} now", ipv4()), EgressFinding::Ipv4),
        (uuid, EgressFinding::Uuid),
        (home, EgressFinding::HomePath),
        (users, EgressFinding::HomePath),
        (link, EgressFinding::CredentialUrl),
        (bearer, EgressFinding::CredentialUrl),
        ("a JANE-DOE-Canary b".to_owned(), EgressFinding::Denylist),
        ("caf\u{e9}".to_owned(), EgressFinding::NonAscii),
        ("two\nlines".to_owned(), EgressFinding::ControlChar),
    ];
    for (text, want) in cases {
        let doc = Raw::map(vec![("k", Raw::text(&text))]);
        let f = found(&doc);
        assert!(f.contains(&want), "{want:?} for a value: {f:?}");
        // The same text as a key is scanned too.
        let as_key = Raw::map(vec![(text.as_str(), Raw::Int(1))]);
        assert!(found(&as_key).contains(&want), "{want:?} for a key");
        let names: String = f.iter().map(|x| x.name()).collect();
        assert!(!names.contains(&text), "a finding never echoes its text");
    }
    // Dotted near-misses are built at run time, so no address-shaped literal sits in the file.
    let over_255 = ["300", "1", "1", "1"].join(".");
    let five_parts = format!("v{}", ["1", "2", "3", "4", "5"].join("."));
    for text in [
        over_255.as_str(),
        "1.2.3",
        five_parts.as_str(),
        "2026-01-02",
        "e1",
        "tokens=500",
    ] {
        let doc = Raw::map(vec![("k", Raw::text(text))]);
        assert_eq!(found(&doc), Vec::new(), "{text} is clean");
    }
    let nan = Raw::map(vec![("k", Raw::Float(f64::NAN))]);
    assert_eq!(found(&nan), vec![EgressFinding::NonFiniteFloat]);
    let inf = Raw::List(vec![Raw::Float(f64::INFINITY), Raw::Float(1.5)]);
    assert_eq!(found(&inf), vec![EgressFinding::NonFiniteFloat]);
}

#[test]
fn a_clean_packet_shape_has_no_finding() {
    let packet = raw(&json!({
        "schema": "escalation-packet-v1",
        "responsibility_id": "resp-a",
        "class_sig": "ab".repeat(32),
        "repro": {"case": "min-x"},
        "vectors": [{"input": {"pub_date": "2026-01-02"}, "expected": {"published": "2026-01-02"}}],
        "contract_diff": ["expected output differs from observed"],
        "evidence_ids": ["e1", "e2"],
        "budget": {"max_cloud_units": 30, "max_tokens": 4000, "max_wall_ms": 60000}
    }));
    assert_eq!(found(&packet), Vec::new());
}

#[test]
fn redact_text_hides_credentials_and_hex_runs_and_bounds_to_ascii() {
    let text = format!(
        "fault {} and {} and caf\u{e9}",
        aws_key("AKIA"),
        "0123456789abcdef".repeat(3)
    );
    let out = redact_text(&text, 512, 64);
    assert!(!out.contains("QWERTY"), "{out}");
    assert!(!out.contains("0123456789abcdef0123"), "{out}");
    assert!(out.contains("[redacted"), "{out}");
    assert!(out.is_ascii());
    assert!(out.chars().count() <= 64);
}

// ---------------------------------------------------------------------------- rules

fn rule(v: Value) -> Result<GuardRule, ()> {
    GuardRule::from_raw(&raw(&v)).map_err(|_| ())
}

fn rec(v: Value) -> Record {
    let Value::Object(o) = v else { panic!() };
    o.into_iter()
        .map(|(k, v)| {
            let s = match v {
                Value::Null => Scalar::Null,
                Value::Bool(b) => Scalar::Bool(b),
                Value::Number(n) => Scalar::Int(n.as_i64().unwrap()),
                Value::String(s) => Scalar::Text(s),
                _ => panic!(),
            };
            (k, s)
        })
        .collect()
}

#[test]
fn only_the_four_closed_rule_kinds_parse() {
    for ok in [
        json!({"kind": "required_fields", "fields": ["a", "b"]}),
        json!({"kind": "bounded_range", "field": "n", "low": 0, "high": 5}),
        json!({"kind": "field_rename_map", "map": {"a": "b"}}),
        json!({"kind": "value_map", "field": "x", "map": {"old": "new"}, "on_fail": "report"}),
        json!({"kind": "required_fields", "fields": ["a"], "on_fail": "escalate"}),
    ] {
        assert!(rule(ok.clone()).is_ok(), "{ok}");
    }
    for bad in [
        json!({"kind": "regex", "pattern": ".*"}),
        json!({"kind": "required_fields", "fields": ["a"], "command": "x"}),
        json!({"kind": "required_fields", "fields": []}),
        json!({"kind": "required_fields", "fields": ["a", "a"]}),
        json!({"kind": "required_fields", "fields": ["a b"]}),
        json!({"kind": "required_fields", "fields": ["a"], "on_fail": "ignore"}),
        json!({"kind": "bounded_range", "field": "n", "low": 5, "high": 0}),
        json!({"kind": "bounded_range", "field": "n", "low": 0, "high": 1_000_000_000_001_i64}),
        json!({"kind": "bounded_range", "field": "n", "low": true, "high": 5}),
        json!({"kind": "bounded_range", "field": "n", "low": 0.5, "high": 5}),
        json!({"kind": "field_rename_map", "map": {"a": "c", "b": "c"}}),
        json!({"kind": "field_rename_map", "map": {"a": "b", "b": "c"}}),
        json!({"kind": "field_rename_map", "map": {}}),
        json!({"kind": "value_map", "map": {"a": "b"}}),
        json!({"kind": "value_map", "field": "x", "map": {"a": 1}}),
        json!("required_fields"),
    ] {
        assert!(rule(bad.clone()).is_err(), "{bad}");
    }
    let many: Vec<String> = (0..65).map(|i| format!("f{i}")).collect();
    assert!(rule(json!({"kind": "required_fields", "fields": many})).is_err());
}

#[test]
fn applying_a_rule_is_pure_and_matches_the_oracle() {
    let r = rule(json!({"kind": "field_rename_map", "map": {"pub_date": "published"}})).unwrap();
    let input = rec(json!({"pub_date": "d", "title": "t"}));
    let before = input.clone();
    let (ok, out) = r.apply(&input);
    assert!(ok);
    assert_eq!(out, rec(json!({"published": "d", "title": "t"})));
    assert_eq!(input, before, "never mutates");
    // A target already present refuses the rename.
    let (ok, _) = r.apply(&rec(json!({"pub_date": "d", "published": "e"})));
    assert!(!ok);

    let v = rule(json!({"kind": "value_map", "field": "s", "map": {"on": "true_state"}})).unwrap();
    assert_eq!(
        v.apply(&rec(json!({"s": "on"}))),
        (true, rec(json!({"s": "true_state"})))
    );
    assert!(
        v.apply(&rec(json!({"s": "true_state"}))).0,
        "an already mapped value passes"
    );
    assert!(!v.apply(&rec(json!({"s": "off"}))).0);
    assert!(!v.apply(&rec(json!({"t": "on"}))).0);
    assert!(!v.apply(&rec(json!({"s": 1}))).0);

    let b = rule(json!({"kind": "bounded_range", "field": "n", "low": 0, "high": 5})).unwrap();
    assert!(b.apply(&rec(json!({"n": 5}))).0);
    assert!(!b.apply(&rec(json!({"n": 6}))).0);
    assert!(
        !b.apply(&rec(json!({"n": true}))).0,
        "a boolean is never an integer"
    );
    assert!(!b.apply(&rec(json!({"n": "3"}))).0);

    let f = rule(json!({"kind": "required_fields", "fields": ["a", "b"]})).unwrap();
    assert!(f.apply(&rec(json!({"a": null, "b": 1}))).0);
    assert!(!f.apply(&rec(json!({"a": 1}))).0);
    assert_eq!((f.entries(), b.entries(), v.entries()), (2, 1, 1));
}

#[test]
fn subsumption_and_the_chain_follow_the_spec() {
    let wide = rule(json!({"kind": "required_fields", "fields": ["a", "b", "c"]})).unwrap();
    let narrow = rule(json!({"kind": "required_fields", "fields": ["a"]})).unwrap();
    let report =
        rule(json!({"kind": "required_fields", "fields": ["a"], "on_fail": "report"})).unwrap();
    assert!(wide.subsumes(&narrow));
    assert!(!narrow.subsumes(&wide));
    assert!(!wide.subsumes(&report), "on_fail must match");
    assert_eq!(report.on_fail(), OnFail::Report);
    assert_eq!(narrow.on_fail(), OnFail::Escalate);
    let tight = rule(json!({"kind": "bounded_range", "field": "n", "low": 1, "high": 4})).unwrap();
    let loose = rule(json!({"kind": "bounded_range", "field": "n", "low": 0, "high": 5})).unwrap();
    assert!(tight.subsumes(&loose));
    assert!(!loose.subsumes(&tight));
    let m2 = rule(json!({"kind": "value_map", "field": "x", "map": {"a": "b", "c": "d"}})).unwrap();
    let m1 = rule(json!({"kind": "value_map", "field": "x", "map": {"a": "b"}})).unwrap();
    let other = rule(json!({"kind": "value_map", "field": "y", "map": {"a": "b"}})).unwrap();
    assert!(m2.subsumes(&m1));
    assert!(!m2.subsumes(&other));

    let rename =
        rule(json!({"kind": "field_rename_map", "map": {"pub_date": "published"}})).unwrap();
    let need = rule(json!({"kind": "required_fields", "fields": ["published"]})).unwrap();
    let r = rec(json!({"pub_date": "d"}));
    assert_eq!(
        chain(&[rename.clone(), need.clone()], &r),
        (ChainState::Ok, rec(json!({"published": "d"})))
    );
    assert_eq!(chain(&[need.clone(), rename], &r).0, ChainState::Fail);
    assert_eq!(chain(&[report], &rec(json!({}))).0, ChainState::Report);
    assert_eq!(chain(&[], &r), (ChainState::Ok, r.clone()));
}

#[test]
fn the_canonical_rule_text_round_trips_and_keeps_an_explicit_on_fail() {
    let a = rule(json!({"kind": "required_fields", "fields": ["b", "a"]})).unwrap();
    let b = rule(json!({"kind": "required_fields", "fields": ["b", "a"], "on_fail": "escalate"}))
        .unwrap();
    assert_ne!(
        a.to_raw(),
        b.to_raw(),
        "the stored rule is the rule as given"
    );
    assert_eq!(GuardRule::from_raw(&a.to_raw()).unwrap(), a);
    assert_eq!(a.kind(), "required_fields");
}

// ---------------------------------------------------------------------------- gates

#[test]
fn the_sealed_schema_gate_names_the_failing_field_in_order() {
    let good = json!({"rule": {"kind": "required_fields", "fields": ["a"]}, "evidence_ids": ["e1"], "files": 1});
    assert!(gate_proposal(Some(&raw(&good))).is_ok());
    let cases = [
        (None, "proposal"),
        (Some(json!("text")), "proposal"),
        (Some(json!({"evidence_ids": ["e1"], "files": 1})), "rule"),
        (
            Some(json!({"rule": {"kind": "required_fields", "fields": ["a"]}, "files": 1})),
            "evidence_ids",
        ),
        (
            Some(
                json!({"rule": {"kind": "required_fields", "fields": ["a"]}, "evidence_ids": ["e1"]}),
            ),
            "files",
        ),
        (
            Some(
                json!({"rule": {"kind": "required_fields", "fields": ["a"]}, "evidence_ids": ["e1"], "files": 1, "command": "x"}),
            ),
            "proposal",
        ),
        (
            Some(json!({"rule": {"kind": "shell"}, "evidence_ids": ["e1"], "files": 1})),
            "rule",
        ),
        (
            Some(
                json!({"rule": {"kind": "required_fields", "fields": ["a"], "on_fail": "report"}, "evidence_ids": ["e1"], "files": 1}),
            ),
            "rule",
        ),
        (
            Some(
                json!({"rule": {"kind": "required_fields", "fields": ["a"]}, "evidence_ids": [], "files": 1}),
            ),
            "evidence_ids",
        ),
        (
            Some(
                json!({"rule": {"kind": "required_fields", "fields": ["a"]}, "evidence_ids": ["e1"], "files": 17}),
            ),
            "files",
        ),
        (
            Some(
                json!({"rule": {"kind": "required_fields", "fields": ["a"]}, "evidence_ids": ["e1"], "files": 1.0}),
            ),
            "files",
        ),
    ];
    for (doc, field) in cases {
        let r = doc.as_ref().map(raw);
        assert_eq!(gate_proposal(r.as_ref()).err(), Some(field), "{doc:?}");
    }
}

fn policy_doc() -> Value {
    json!({
        "responsibility_id": "resp-a", "owner_node": "node-primary", "tier1_default_profile": "local35b",
        "tier1_max_files": 1, "tier1_max_entries": 8, "tier1_max_calls": 2, "escalate_after_failclosed": 2,
        "per_call_cap_units": 50, "period_cap_units": 200, "period_ms": 86_400_000, "max_tier2_per_class": 3,
        "auth_ttl_max_ms": 3_600_000, "max_guard_complexity": 32, "facts_max_age_ms": 300_000, "max_tokens": 4000,
        "max_wall_ms": 60000, "denylist": ["jane-doe-canary"],
        "models": {"local35b": {"family": "fam-local-a", "tier": "local35b"},
                   "nas9b": {"family": "fam-local-b", "tier": "nas9b"},
                   "frontier": {"family": "fam-frontier", "tier": "frontier"},
                   "verifier": {"family": "fam-verify", "tier": "verifier"}}
    })
}

fn incident_doc() -> Value {
    json!({
        "incident_id": "inc-1", "class_key": {"area": "parse"}, "input_trust": "trusted",
        "open_reasoning": false, "files_touched": 1, "upstream_drift": false,
        "observed": {"pub_date": "d"}, "expected": {"published": "d"},
        "vectors": [{"input": {"pub_date": "d"}, "expected": {"published": "d"}}],
        "holdout": [{"input": {"pub_date": "e"}, "expected": {"published": "e"}}],
        "repro": {"case": "min"}, "contract_diff": ["x"], "evidence_ids": ["e1"]
    })
}

#[test]
fn the_policy_needs_every_integer_and_four_labelled_models() {
    let p = TieredPolicy::from_raw(&raw(&policy_doc())).unwrap();
    assert_eq!(p.per_call_cap_units, 50);
    for (path, bad) in [
        ("tier1_max_calls", json!(5)),
        ("per_call_cap_units", json!(500)),
        ("period_ms", json!(0)),
        ("period_ms", json!(1.5)),
        ("owner_node", json!("")),
        ("tier1_default_profile", json!("frontier")),
        ("denylist", json!("x")),
    ] {
        let mut doc = policy_doc();
        doc[path] = bad;
        assert!(TieredPolicy::from_raw(&raw(&doc)).is_err(), "{path}");
    }
    for label in ["", "   "] {
        let mut doc = policy_doc();
        doc["models"]["verifier"]["family"] = json!(label);
        assert!(TieredPolicy::from_raw(&raw(&doc)).is_err());
    }
    let mut doc = policy_doc();
    doc["models"].as_object_mut().unwrap().remove("nas9b");
    assert!(TieredPolicy::from_raw(&raw(&doc)).is_err());
    assert_eq!(family_key("  FAM-Frontier "), family_key("fam-frontier"));
}

#[test]
fn incidents_are_validated_with_typed_refusals() {
    let p = TieredPolicy::from_raw(&raw(&policy_doc())).unwrap();
    let inc = Incident::from_raw(&raw(&incident_doc()), &p).unwrap();
    assert_eq!(
        inc.budget_units, 50,
        "the default budget is the per-call cap"
    );
    assert!(gate_vectors(
        &rule(json!({"kind": "field_rename_map", "map": {"pub_date": "published"}})).unwrap(),
        &inc
    ));
    assert!(!gate_vectors(
        &rule(json!({"kind": "required_fields", "fields": ["pub_date"]})).unwrap(),
        &inc
    ));
    for (key, bad, want) in [
        ("incident_id", json!("Bad Id"), IncidentRefusal::Invalid),
        ("class_key", json!({}), IncidentRefusal::Invalid),
        ("input_trust", json!("maybe"), IncidentRefusal::Invalid),
        ("files_touched", json!(-1), IncidentRefusal::Invalid),
        ("observed", json!({"x": 1.5}), IncidentRefusal::Invalid),
        ("vectors", json!([{"input": {}}]), IncidentRefusal::Invalid),
        ("extra", json!(1), IncidentRefusal::Invalid),
        ("budget_units", json!(0), IncidentRefusal::BudgetInvalid),
        ("budget_units", json!(51), IncidentRefusal::BudgetInvalid),
        ("budget_units", json!(true), IncidentRefusal::BudgetInvalid),
    ] {
        let mut doc = incident_doc();
        doc[key] = bad;
        assert_eq!(
            Incident::from_raw(&raw(&doc), &p).err(),
            Some(want),
            "{key}"
        );
    }
    let mut doc = raw(&incident_doc());
    if let Raw::Map(pairs) = &mut doc {
        pairs.push(("budget_units".to_owned(), Raw::Float(f64::NAN)));
    }
    assert_eq!(
        Incident::from_raw(&doc, &p).err(),
        Some(IncidentRefusal::BudgetInvalid)
    );
}

#[test]
fn the_predicates_read_incident_facts_only_in_the_certified_order() {
    let p = TieredPolicy::from_raw(&raw(&policy_doc())).unwrap();
    let mut doc = incident_doc();
    let inc = Incident::from_raw(&raw(&doc), &p).unwrap();
    assert_eq!(escalation_predicate(&inc, &p, 0), None);
    assert_eq!(
        escalation_predicate(&inc, &p, 2),
        Some(Predicate::RepeatTier1Failclosed)
    );
    doc["upstream_drift"] = json!(true);
    doc["files_touched"] = json!(3);
    let inc = Incident::from_raw(&raw(&doc), &p).unwrap();
    assert_eq!(
        escalation_predicate(&inc, &p, 5),
        Some(Predicate::ExceedsTier1Bounds)
    );
    assert_eq!(Predicate::ExceedsTier1Bounds.name(), "exceeds_tier1_bounds");
    doc["files_touched"] = json!(1);
    let inc = Incident::from_raw(&raw(&doc), &p).unwrap();
    assert_eq!(
        escalation_predicate(&inc, &p, 5),
        Some(Predicate::UpstreamDrift)
    );
}

// ---------------------------------------------------------------------------- ROCA

#[test]
fn the_domain_modules_import_only_std_the_kernel_and_the_domain() {
    for (name, text) in [
        (
            "egress_scrub",
            include_str!("../src/domain/egress_scrub.rs"),
        ),
        (
            "tiered_policy",
            include_str!("../src/domain/tiered_policy.rs"),
        ),
    ] {
        for line in text.lines().map(str::trim) {
            if let Some(rest) = line.strip_prefix("use ") {
                assert!(
                    rest.starts_with("std::")
                        || rest.starts_with("super::")
                        || rest.starts_with("crate::domain::")
                        || rest.starts_with("endora_kernel::"),
                    "{name} imports {rest}"
                );
            }
        }
        for word in [
            "rusqlite",
            "serde_json",
            "sha2",
            "reqwest",
            "ureq",
            "std::net",
            "std::process",
            "std::time",
            "std::fs",
            "Regex",
        ] {
            assert!(!text.contains(word), "{name} names {word}");
        }
        for word in [
            "feed",
            "reader",
            "sensor",
            "thermostat",
            "valve",
            "home-auto",
            "parser",
            "article",
        ] {
            assert!(
                !text.to_lowercase().contains(word),
                "{name} holds the domain word {word}"
            );
        }
    }
}
