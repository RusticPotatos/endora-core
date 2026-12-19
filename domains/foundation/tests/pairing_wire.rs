//! The wire adapter (ADR 0159, Slice 8b, section 3): bytes to a checked `WireValue` and back.
//! Every certified 8a vector message that parses round-trips `decode`, `parse`, `encode` to the
//! same message and to its own canonical bytes; duplicate keys, a big integer, non-ASCII text, a
//! value nested 65 deep and a 65,537-byte message each give their one code.

use endora_foundation::domain::pairing::{Message, Refusal, WireValue, parse};
use endora_foundation::infrastructure::pairing_wire::{MAX_BYTES, decode, encode, signing_bytes};
use serde_json::Value;

fn ungroup(v: Value) -> Value {
    match v {
        Value::String(s) => {
            let blocks: Vec<&str> = s.split('-').collect();
            let grouped = blocks.len() >= 2
                && blocks.iter().all(|b| {
                    b.len() == 16
                        && b.bytes()
                            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                });
            Value::String(if grouped { s.replace('-', "") } else { s })
        }
        Value::Array(items) => Value::Array(items.into_iter().map(ungroup).collect()),
        Value::Object(m) => Value::Object(m.into_iter().map(|(k, v)| (k, ungroup(v))).collect()),
        other => other,
    }
}

fn messages() -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for fixture in [
        include_str!("fixtures/pairing/wire_v1_grouped.json"),
        include_str!("fixtures/pairing/extension_v1_grouped.json"),
    ] {
        let doc = ungroup(serde_json::from_str(fixture).unwrap());
        for v in doc["vectors"].as_array().unwrap() {
            if v["message"].is_object() {
                out.push((v["id"].as_str().unwrap().to_owned(), v["message"].clone()));
            }
        }
    }
    out
}

#[test]
fn every_certified_message_that_parses_round_trips_byte_for_byte() {
    let mut parsed = 0;
    for (id, raw) in messages() {
        // serde_json keeps object keys sorted and prints no whitespace: the canonical form.
        let canonical = serde_json::to_string(&raw).unwrap();
        let Ok(message) = decode(canonical.as_bytes()).and_then(|w| parse(&w)) else {
            continue;
        };
        parsed += 1;
        let bytes = encode(&message);
        // The domain keeps only the count of a claimed grants list (any claim is refused), so a
        // claiming advertisement re-encodes as that many nulls: stable, not byte-identical.
        if matches!(&message, Message::CapabilityAdvertisement(c) if c.grants > 0) {
            assert_eq!(parse(&decode(&bytes).unwrap()).unwrap(), message, "{id}");
            continue;
        }
        assert_eq!(String::from_utf8(bytes.clone()).unwrap(), canonical, "{id}");
        let again = parse(&decode(&bytes).unwrap()).unwrap();
        assert_eq!(again, message, "{id}");
        assert_eq!(encode(&again), bytes, "{id}: byte-stable");
        // The signing bytes are the same object without its `sig` key.
        let mut unsigned = raw.clone();
        let had_sig = unsigned.as_object_mut().unwrap().remove("sig").is_some();
        let signing = signing_bytes(&message);
        assert_eq!(
            String::from_utf8(signing.clone()).unwrap(),
            serde_json::to_string(&unsigned).unwrap(),
            "{id}"
        );
        assert_eq!(had_sig, signing != bytes, "{id}");
    }
    assert!(parsed >= 40, "parsed {parsed}");
}

fn code(bytes: &[u8]) -> Result<Message, Refusal> {
    decode(bytes).and_then(|w| parse(&w))
}

#[test]
fn each_malformed_input_gets_its_one_code() {
    let good = br#"{"code":"CODE_EXPIRED","ref":"abc","type":"refusal","v":1}"#;
    assert!(code(good).is_ok());
    let cases: [(&[u8], Refusal); 11] = [
        (
            br#"{"code":"CODE_EXPIRED","code":"X","ref":"abc","type":"refusal","v":1}"#,
            Refusal::SchemaRefused,
        ),
        (
            br#"{"code":"CODE_EXPIRED","ref":"abc","type":"refusal","v":9223372036854775808}"#,
            Refusal::SchemaRefused,
        ),
        (
            br#"{"code":"CODE_EXPIRED","ref":"abc","type":"refusal","v":1.0}"#,
            Refusal::SchemaRefused,
        ),
        (
            br#"{"code":"CODE_EXPIRED","ref":"abc","type":"refusal","v":1e0}"#,
            Refusal::SchemaRefused,
        ),
        (
            "{\"code\":\"CODE_EXPIRED\",\"ref\":\"ab\u{e9}\",\"type\":\"refusal\",\"v\":1}"
                .as_bytes(),
            Refusal::SchemaRefused,
        ),
        (
            br#"{"code":"CODE_EXPIRED","ref":"ab\u00e9","type":"refusal","v":1}"#,
            Refusal::SchemaRefused,
        ),
        (
            br#"{"code":"CODE_EXPIRED","ref":"abc","type":"refusal","v":1} x"#,
            Refusal::SchemaRefused,
        ),
        (
            br#"{"code":"CODE_EXPIRED","ref":"abc","type":"refusal","v":01}"#,
            Refusal::SchemaRefused,
        ),
        (br#"[1,2"#, Refusal::SchemaRefused),
        (br#""#, Refusal::SchemaRefused),
        (
            br#"{"type":"refusal","v":1,"lan_scan":null}"#,
            Refusal::SelfReplicationRefused,
        ),
    ];
    for (bytes, want) in cases {
        assert_eq!(code(bytes), Err(want), "{}", String::from_utf8_lossy(bytes));
    }
    // A float is visible to the domain, not dropped.
    assert_eq!(decode(b"2.5"), Ok(WireValue::NonInteger));
    assert_eq!(decode(b"-7"), Ok(WireValue::Int(-7)));
    assert_eq!(
        decode(b"-9223372036854775808"),
        Ok(WireValue::Int(i64::MIN))
    );
}

#[test]
fn nesting_is_cut_at_depth_65_before_it_is_built() {
    let nest = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
    let msg = |inner: &str| format!(r#"{{"joiner_label":{inner},"type":"join_request","v":1}}"#);
    // 64 lists inside the object put the scalar at depth 65: refused as the domain's G2 rule.
    assert_eq!(
        code(msg(&nest(64)).as_bytes()),
        Err(Refusal::SelfReplicationRefused)
    );
    assert_eq!(code(msg(&nest(63)).as_bytes()), Err(Refusal::SchemaRefused));
    // A very deep value that still fits the size limit is cut without exhausting the stack.
    let deep = msg(&nest(32_000));
    assert!(deep.len() <= MAX_BYTES);
    assert_eq!(code(deep.as_bytes()), Err(Refusal::SelfReplicationRefused));
}

#[test]
fn size_and_ascii_are_checked_first() {
    assert_eq!(MAX_BYTES, 65_536);
    let pad = |n: usize| {
        let base = r#"{"code":"CODE_EXPIRED","ref":"abc","type":"refusal","v":1}"#;
        let mut s = String::from(base);
        s.push_str(&" ".repeat(n - base.len()));
        s
    };
    assert!(code(pad(MAX_BYTES).as_bytes()).is_ok());
    assert_eq!(
        code(pad(MAX_BYTES + 1).as_bytes()),
        Err(Refusal::SchemaRefused)
    );
    assert_eq!(code(&[b'{', 0xff, b'}']), Err(Refusal::SchemaRefused));
}
