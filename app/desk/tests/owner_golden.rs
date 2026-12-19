//! Owner requests (work #267): every golden vector of the reference mirror, replayed against the
//! Rust port. The fixture is the mirror's `golden_vectors.json`, byte for byte once decoded
//! (`owner_fixture`: stored with two reversible escapes so the secret-shape scan stays clean); every value
//! in it is synthetic (`owner@example.com`, `desk.example.com`), and the guard vectors carry
//! placeholders that expand here so the file holds no token-shaped value.

use endora_desk::owner_json::{self, Json};
use endora_desk::owner_policy::{OwnerReq, Policy, gate};
use endora_desk::owner_receipt::{Location, ReceiptFound, guard_line, project_state};
use endora_desk::owner_request::{
    MAX_BODY, MAX_DEPTH, MAX_PENDING, MAX_PHRASE, MAX_REQUEST_BYTES, MIN_STEP_UP, Origin, TTL_S,
    VIA, bind, build_task_request, is_core_task_id, parse_json_body, parse_phrase,
    parse_structured, sha_hex,
};
use endora_desk::owner_submit::task_json;
use endora_desk::owner_token::{csrf_for, mint_token, verify_token};
use endora_desk::owner_wire::{MAX_TARGET_BYTES, wire_gate};
use serde_json::Value;

mod owner_fixture;

fn golden() -> Value {
    serde_json::from_str(owner_fixture::text()).unwrap()
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_owned())
        .collect()
}

/// A JSON fixture value into the owner path's own value type (through its strict reader).
fn to_json(v: &Value) -> Json {
    owner_json::parse(v.to_string().as_bytes(), true)
        .unwrap()
        .value
}

fn policy_of(p: &Value) -> Policy {
    let policy = Policy {
        enabled: p["enabled"].as_bool().unwrap(),
        owner_logins: strs(&p["owner_logins"]),
        origin: p["origin"].as_str().unwrap().to_owned(),
        host: p["host"].as_str().unwrap().to_owned(),
        profiles: strs(&p["profiles"]),
        max_body: usize::try_from(p["max_body"].as_u64().unwrap()).unwrap(),
        ..Policy::default()
    };
    policy.validate().unwrap();
    policy
}

#[test]
fn the_fixture_is_the_mirror_file_byte_for_byte() {
    assert_eq!(
        sha_hex(owner_fixture::text().as_bytes()),
        owner_fixture::SHA256
    );
    // The escapes are exact: a stray `~` is refused, and the two escapes decode as documented.
    assert_eq!(owner_fixture::unescape("a~Ab~.c"), "a@bc");
    assert!(std::panic::catch_unwind(|| owner_fixture::unescape("~x")).is_err());
    let g = golden();
    assert_eq!(g["schema"], "slice6-golden-v1");
    let counts: Vec<(&str, usize)> = [
        "phrases",
        "structured",
        "bodies",
        "gate",
        "wire",
        "tokens",
        "task_requests",
        "receipts",
        "guard",
        "names",
    ]
    .iter()
    .map(|k| (*k, g[*k].as_array().unwrap().len()))
    .collect();
    assert_eq!(
        counts,
        vec![
            ("phrases", 20),
            ("structured", 10),
            ("bodies", 12),
            ("gate", 37),
            ("wire", 35),
            ("tokens", 3),
            ("task_requests", 2),
            ("receipts", 17),
            ("guard", 24),
            ("names", 7)
        ]
    );
}

#[test]
fn constants_match() {
    let c = &golden()["constants"];
    let n = |k: &str| usize::try_from(c[k].as_u64().unwrap()).unwrap();
    assert_eq!(n("max_body"), MAX_BODY);
    assert_eq!(n("max_depth"), MAX_DEPTH);
    assert_eq!(n("max_pending"), MAX_PENDING);
    assert_eq!(n("max_phrase"), MAX_PHRASE);
    assert_eq!(n("max_request_bytes"), MAX_REQUEST_BYTES);
    assert_eq!(n("max_target_bytes"), MAX_TARGET_BYTES);
    assert_eq!(n("min_step_up"), MIN_STEP_UP);
    assert_eq!(c["ttl_s"].as_i64().unwrap(), TTL_S);
    assert_eq!(
        c["rate_window_s"].as_i64().unwrap(),
        endora_desk::owner_token::RATE_WINDOW_S
    );
    assert_eq!(c["via"], VIA);
}

#[test]
fn phrases() {
    for v in golden()["phrases"].as_array().unwrap() {
        let input = v["input"].as_str().unwrap();
        let profiles = strs(&v["profiles"]);
        let got = parse_phrase(input).and_then(|r| bind(&r, &profiles, Origin::Owner));
        match (&got, v.get("error")) {
            (Err(e), Some(code)) => assert_eq!(e.code, code.as_str().unwrap(), "{input:?}"),
            (Ok(b), None) => {
                assert_eq!(b.canonical, v["canonical"].as_str().unwrap(), "{input:?}");
                assert_eq!(b.request_hash, v["request_hash"].as_str().unwrap());
                assert_eq!(b.template, v["template"].as_str().unwrap());
                let prompt = b.prompt.clone().unwrap_or_default();
                assert_eq!(
                    sha_hex(prompt.as_bytes()),
                    v["prompt_sha256"].as_str().unwrap()
                );
            }
            other => panic!("{input:?}: {other:?}"),
        }
    }
}

#[test]
fn structured() {
    for v in golden()["structured"].as_array().unwrap() {
        let got = parse_structured(&to_json(&v["input"]));
        match (&got, v.get("error")) {
            (Err(e), Some(code)) => assert_eq!(e.code, code.as_str().unwrap(), "{v}"),
            (Ok(r), None) => assert_eq!(r.canonical(), v["canonical"].as_str().unwrap()),
            other => panic!("{v}: {other:?}"),
        }
    }
}

/// Reverses Python's `latin-1` then `unicode_escape` encoding of the raw body bytes.
fn unescape(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        match b[i + 1] {
            b'\\' => {
                out.push(b'\\');
                i += 2;
            }
            b'n' => {
                out.push(b'\n');
                i += 2;
            }
            b't' => {
                out.push(b'\t');
                i += 2;
            }
            b'r' => {
                out.push(b'\r');
                i += 2;
            }
            b'x' => {
                let h = std::str::from_utf8(&b[i + 2..i + 4]).unwrap();
                out.push(u8::from_str_radix(h, 16).unwrap());
                i += 4;
            }
            other => panic!("unexpected escape {other}"),
        }
    }
    out
}

#[test]
fn bodies() {
    for v in golden()["bodies"].as_array().unwrap() {
        let reason = v.get("reason").and_then(Value::as_str);
        // The over-cap vector keeps only its first 60 bytes; the body itself is 2,049 bytes.
        let raw = if reason == Some("body_too_large") {
            vec![b'x'; 2049]
        } else {
            unescape(v["body_ascii_escaped"].as_str().unwrap())
        };
        let got = parse_json_body(&raw, MAX_BODY);
        match (&got, v.get("error")) {
            (Err(e), Some(code)) => {
                assert_eq!(e.code, code.as_str().unwrap(), "{v}");
                assert_eq!(Some(e.reason), reason, "{v}");
            }
            (Ok(_), None) => assert_eq!(v["ok"], true),
            other => panic!("{v}: {other:?}"),
        }
    }
}

fn req_of(r: &Value) -> OwnerReq {
    OwnerReq {
        method: r["method"].as_str().unwrap().to_owned(),
        path: r["path"].as_str().unwrap().to_owned(),
        headers: r["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| {
                (
                    h[0].as_str().unwrap().to_owned(),
                    h[1].as_str().unwrap().to_owned(),
                )
            })
            .collect(),
        peer_loopback: r["peer"] == "loopback",
        body: r["body"].as_str().unwrap().as_bytes().to_vec(),
    }
}

fn verdict(status: u16, code: &str, reason: &str, route: Option<&str>) -> Value {
    let mut v = serde_json::json!({"status": status, "code": code, "reason": reason});
    if let Some(r) = route {
        v["route"] = Value::from(r);
    }
    v
}

#[test]
fn gate_cases() {
    for v in golden()["gate"].as_array().unwrap() {
        let policy = policy_of(&v["policy"]);
        let got = match gate(&policy, &req_of(&v["request"])) {
            Ok((route, _)) => verdict(200, "ok", "ok", Some(route.word())),
            Err(e) => verdict(e.status, e.code, e.reason, None),
        };
        assert_eq!(got, v["expect"], "{}", v["name"]);
    }
}

#[test]
fn wire_cases_through_the_head_parser() {
    for v in golden()["wire"].as_array().unwrap() {
        let policy = policy_of(&v["policy"]);
        let allow = strs(&v["allow_logins"]);
        let got = wire_gate(
            &policy,
            &allow,
            v["head"].as_str().unwrap().as_bytes(),
            v["body"].as_str().unwrap().as_bytes(),
            v["peer"] == "loopback",
        );
        let got = verdict(got.status, got.code, got.reason, got.route);
        assert_eq!(got, v["expect"], "{}", v["name"]);
    }
}

#[test]
fn tokens() {
    for v in golden()["tokens"].as_array().unwrap() {
        let key: Vec<u8> = (0..32u8).collect();
        assert_eq!(
            v["key_hex"].as_str().unwrap(),
            endora_desk::owner_request::hex(&key)
        );
        let owner = v["owner"].as_str().unwrap();
        let rh = v["request_hash"].as_str().unwrap();
        let nonce = v["nonce_hex"].as_str().unwrap();
        let expiry = v["expiry"].as_i64().unwrap();
        let req = parse_structured(&to_json(&v["request"])).unwrap();
        assert_eq!(req.hash(), rh);
        assert_eq!(
            mint_token(&key, owner, rh, nonce, expiry),
            v["token"].as_str().unwrap()
        );
        assert_eq!(csrf_for(&key, nonce, owner), v["csrf"].as_str().unwrap());
        for t in v["verify"].as_array().unwrap() {
            let ok = verify_token(
                &key,
                t["token"].as_str().unwrap(),
                t["owner"].as_str().unwrap(),
                t["now"].as_i64().unwrap(),
                rh,
            );
            assert_eq!(Value::from(ok), t["ok"], "{}", t["label"]);
        }
    }
}

#[test]
fn task_requests_byte_for_byte() {
    for v in golden()["task_requests"].as_array().unwrap() {
        let r = &v["request"];
        let phrase = if r["prompt"].as_str().unwrap().contains("one-line") {
            "repair sandbox-roster/py-unittest smallest change"
        } else {
            "repair sandbox-roster/py-unittest"
        };
        let profiles = vec!["sandbox-roster/py-unittest".to_owned()];
        let bound = bind(&parse_phrase(phrase).unwrap(), &profiles, Origin::Owner).unwrap();
        let built = build_task_request(
            &bound,
            r["task_id"].as_str().unwrap(),
            r["submitted_at"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(
            owner_json::canonical(&to_json(r)),
            owner_json::canonical(&built.to_json())
        );
        let bytes = built.bytes().unwrap();
        assert_eq!(bytes.len() as u64, v["bytes_len"].as_u64().unwrap());
        assert_eq!(sha_hex(&bytes), v["bytes_sha256"].as_str().unwrap());
    }
}

#[test]
fn receipts_project_the_same_state() {
    for v in golden()["receipts"].as_array().unwrap() {
        let loc = match v["location"].as_str() {
            Some("inbox") => Some(Location::Inbox),
            Some("pending") => Some(Location::Pending),
            Some("running") => Some(Location::Running),
            Some("done") => Some(Location::Done),
            Some("rejected") => Some(Location::Rejected),
            Some("quarantine") => Some(Location::Quarantine),
            None => None,
            Some(other) => panic!("location {other}"),
        };
        let found = match v["receipt_state"].as_str().unwrap() {
            "ok" => ReceiptFound::Ok(to_json(&v["receipt"])),
            "missing" => ReceiptFound::Missing,
            _ => ReceiptFound::Unreadable,
        };
        let view = project_state(
            v["task_id"].as_str().unwrap(),
            loc,
            &found,
            v["expect_profile"].as_str(),
            &[],
        )
        .unwrap();
        assert_eq!(task_json(&view), v["expect"], "{}", v["name"]);
    }
}

/// The placeholders of the mirror's `GUARD_SUBS`, built so no shape sits whole in this file.
fn expand(t: &str) -> String {
    let subs: Vec<(&str, String)> = vec![
        ("{HOME}", ["/", "home", "/"].concat()),
        ("{IP_OTHER}", ["10", "20", "30", "40"].join(".")),
        ("{IP_SYNTH}", ["192", "168", "1", "10"].join(".")),
        ("{IP_LOOP}", ["127", "0", "0", "1"].join(".")),
        ("{GH_TOKEN}", format!("ghp_{}", "A".repeat(30))),
        ("{LONG161}", "x".repeat(161)),
        ("{LONG160}", "x".repeat(160)),
        ("{ESC}", "\u{1b}".to_owned()),
        ("{TAB}", "\t".to_owned()),
        ("{E_ACUTE}", "\u{e9}".to_owned()),
        ("{PW}", ["password=", "synthetic-value"].concat()),
        ("{APIKEY}", ["api_key=", "synthetic-value"].concat()),
        (
            "{BASIC}",
            ["Authorization: Basic ", "dXNlcjpwYXNzd29yZA=="].concat(),
        ),
        (
            "{SLACK}",
            ["xox", "b-", "123456789012-abcdefghijkl"].concat(),
        ),
        ("{SLACK_R}", ["xox", "r-", "1234567890abc"].concat()),
        (
            "{LINKCRED}",
            ["https://", "user:pw", "@host.example.com/x"].concat(),
        ),
    ];
    let mut out = t.to_owned();
    for (k, v) in subs {
        out = out.replace(k, &v);
    }
    out
}

#[test]
fn guard_lines() {
    for v in golden()["guard"].as_array().unwrap() {
        let input = expand(v["input_template"].as_str().unwrap());
        let out = guard_line(&input, &[]);
        let withheld = out == "[withheld]";
        assert_eq!(
            Value::from(withheld),
            v["withheld"],
            "{}",
            v["input_template"]
        );
        if !withheld {
            assert_eq!(out, input);
            assert_eq!(v["output_template"], v["input_template"]);
        }
    }
}

#[test]
fn names() {
    for v in golden()["names"].as_array().unwrap() {
        let got = v["value"].as_str().is_some_and(is_core_task_id);
        assert_eq!(Value::from(got), v["is_core_task_id"], "{}", v["value"]);
    }
}
