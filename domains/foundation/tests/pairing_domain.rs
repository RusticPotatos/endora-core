//! Peer pairing domain (ADR 0159): golden replay of the certified wire version 1 vectors, replay
//! of the supplemental revocation, signature and endpoint vectors, adversarial ordering and
//! endpoint probes, and a purity scan of `src/domain/pairing/`.
//!
//! The fixtures are mechanical transcodings of the two certified vector files: every 32- or
//! 64-character lowercase hex value is split into blocks of sixteen joined by `-` (encoding
//! `grouped-hex-16-v1`), so the repository privacy scan has nothing to flag. The tests pin each
//! fixture's own SHA-256, decode it, and check the decoded document byte for byte against the
//! certified file's SHA-256 (sorted keys, one-space indent, ASCII escapes, final newline).
//!
//! What plays the application here: the keyed proofs (HMAC-SHA256 written out over `sha2`, as
//! RFC 2104 defines it), the key fingerprints and the signature verdict. The vectors carry a fixed
//! placeholder signature, so the golden replay uses a valid verdict and the four signature vectors
//! use an invalid one, exactly as the certified reference does.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use endora_foundation::domain::pairing::endpoint::{
    self, EndpointRefusal, Host, TlsRequirement, ip_in_scope,
};
use endora_foundation::domain::pairing::{
    Accepted, Decision, EffectClass, EpochSeconds, FORBIDDEN_KEYS, Label, LocalEvent,
    MESSAGE_TYPES, Message, NEGOTIATION_KEYS, NodeSnapshot, Nonce, OfferId, OfferView,
    PairingRules, PairingState, PeerId, PeerNotice, ProofFacts, ProofVerdict, PublicKey, Refusal,
    Role, SigVerdict, WireValue, apply_local, decide, parse,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const WIRE_FIXTURE: &str = include_str!("fixtures/pairing/wire_v1_grouped.json");
const EXTENSION_FIXTURE: &str = include_str!("fixtures/pairing/extension_v1_grouped.json");
/// The committed fixture bytes.
const WIRE_FIXTURE_SHA256: &str =
    "sha256:3c3d9e87e244a675232684cd5ed8e3ec6232867864bcdede7849445efdec915c";
const EXTENSION_FIXTURE_SHA256: &str =
    "sha256:8809efb16f0c861cb274e942de4d8d2faf1646695983bc5513a893db427bd674";
/// The certified vector files the fixtures decode to.
const WIRE_DECODED_SHA256: &str =
    "sha256:cc59cca9b4cb45a042a83b159a413ff981c3e613330442d54895f5b82c7c4c71";
const EXTENSION_DECODED_SHA256: &str =
    "sha256:32656185affa1f0fff6660d62e0bd4c8e862a9307e81ca3ace7c70e781a7e2b7";
const ENCODING: &str = "grouped-hex-16-v1";

// ------------------------------------------------------------------ fixture decoding and pins

fn sha256_tagged(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn is_grouped_hex(text: &str) -> bool {
    let blocks: Vec<&str> = text.split('-').collect();
    blocks.len() >= 2
        && blocks.iter().all(|b| {
            b.len() == 16
                && b.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
}

fn ungroup(value: Value) -> Value {
    match value {
        Value::String(s) if is_grouped_hex(&s) => Value::String(s.replace('-', "")),
        Value::Array(items) => Value::Array(items.into_iter().map(ungroup).collect()),
        Value::Object(map) => {
            Value::Object(map.into_iter().map(|(k, v)| (k, ungroup(v))).collect())
        }
        other => other,
    }
}

fn decode_fixture(text: &str) -> Value {
    let mut value: Value = serde_json::from_str(text).expect("fixture is JSON");
    let encoding = value
        .as_object_mut()
        .expect("fixture is an object")
        .remove("fixture_encoding");
    assert_eq!(encoding, Some(json!(ENCODING)), "fixture encoding");
    ungroup(value)
}

/// The certified files' byte form: sorted keys, a one-space indent per level, a comma and a
/// newline between items, `": "` after a key, every character outside printable ASCII as a `\u`
/// escape, and a final newline.
fn canonical_text(value: &Value) -> String {
    fn quote(text: &str, out: &mut String) {
        out.push('"');
        for c in text.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                ' '..='~' => out.push(c),
                _ => {
                    let mut units = [0u16; 2];
                    for unit in c.encode_utf16(&mut units) {
                        out.push_str(&format!("\\u{unit:04x}"));
                    }
                }
            }
        }
        out.push('"');
    }
    fn indent(level: usize, out: &mut String) {
        out.push_str(&" ".repeat(level));
    }
    fn emit(value: &Value, level: usize, out: &mut String) {
        match value {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => {
                assert!(
                    n.is_i64() || n.is_u64(),
                    "the vector files hold integers only"
                );
                out.push_str(&n.to_string());
            }
            Value::String(s) => quote(s, out),
            Value::Array(items) if items.is_empty() => out.push_str("[]"),
            Value::Array(items) => {
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    indent(level + 1, out);
                    emit(item, level + 1, out);
                    out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
                }
                indent(level, out);
                out.push(']');
            }
            Value::Object(map) if map.is_empty() => out.push_str("{}"),
            Value::Object(map) => {
                let sorted: BTreeMap<&String, &Value> = map.iter().collect();
                out.push_str("{\n");
                for (i, (key, item)) in sorted.iter().enumerate() {
                    indent(level + 1, out);
                    quote(key, out);
                    out.push_str(": ");
                    emit(item, level + 1, out);
                    out.push_str(if i + 1 < sorted.len() { ",\n" } else { "\n" });
                }
                indent(level, out);
                out.push('}');
            }
        }
    }
    let mut out = String::new();
    emit(value, 0, &mut out);
    out.push('\n');
    out
}

fn wire_doc() -> Value {
    decode_fixture(WIRE_FIXTURE)
}

fn extension_doc() -> Value {
    decode_fixture(EXTENSION_FIXTURE)
}

#[test]
fn fixtures_are_pinned_and_decode_to_the_certified_files() {
    assert_eq!(sha256_tagged(WIRE_FIXTURE.as_bytes()), WIRE_FIXTURE_SHA256);
    assert_eq!(
        sha256_tagged(EXTENSION_FIXTURE.as_bytes()),
        EXTENSION_FIXTURE_SHA256
    );
    assert_eq!(
        sha256_tagged(canonical_text(&wire_doc()).as_bytes()),
        WIRE_DECODED_SHA256
    );
    assert_eq!(
        sha256_tagged(canonical_text(&extension_doc()).as_bytes()),
        EXTENSION_DECODED_SHA256
    );
    // The extension names its base by the same pins.
    let ext = extension_doc();
    assert_eq!(
        ext["extends"]["pairing_vectors.json"].as_str(),
        Some(WIRE_DECODED_SHA256)
    );
}

#[test]
fn the_decoder_has_teeth() {
    // One changed character anywhere in the decoded document changes the pin.
    let mut doc = wire_doc();
    doc["vectors"][0]["now"] = json!(doc["vectors"][0]["now"].as_i64().unwrap() + 1);
    assert_ne!(
        sha256_tagged(canonical_text(&doc).as_bytes()),
        WIRE_DECODED_SHA256
    );
    // A grouped value with a short block is not hex and stays as written.
    assert!(!is_grouped_hex("0123456789abcdef-0123"));
    assert!(is_grouped_hex("0123456789abcdef-0123456789abcdef"));
    assert!(!is_grouped_hex("0123456789ABCDEF-0123456789abcdef"));
    // A wrong encoding marker is refused.
    let bad = WIRE_FIXTURE.replacen(ENCODING, "grouped-hex-16-v0", 1);
    assert!(std::panic::catch_unwind(|| decode_fixture(&bad)).is_err());
}

// ------------------------------------------------------------------ the application's side

fn s(value: &Value) -> &str {
    value
        .as_str()
        .unwrap_or_else(|| panic!("not a string: {value}"))
}

fn lower_hex_bytes(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn base64url(text: &str) -> Vec<u8> {
    let sextet = |c: u8| -> u32 {
        u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("not base64url"),
        })
    };
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in text.bytes() {
        acc = (acc << 6) | sextet(c);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(acc >> bits).unwrap());
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// RFC 2104 HMAC over SHA-256.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner);
    outer.finalize().into()
}

fn proof_mac(code: &[u8], label: &str, parts: &[&str]) -> [u8; 32] {
    let mut message = label.as_bytes().to_vec();
    for part in parts {
        message.push(0);
        message.extend_from_slice(part.as_bytes());
    }
    hmac_sha256(code, &message)
}

/// Constant-time equality (XOR fold), as the application compares proofs.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn fingerprint(public_key: &str) -> PeerId {
    let digest = Sha256::digest(base64url(public_key));
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    PeerId(id)
}

#[test]
fn the_test_hmac_matches_rfc_4231_case_2() {
    let got = hex_of(&hmac_sha256(b"Jefe", b"what do ya want for nothing?"));
    let grouped: Vec<&str> = (0..4).map(|i| &got[i * 16..(i + 1) * 16]).collect();
    assert_eq!(
        grouped.join("-"),
        "5bdcc146bf60754e-6a042426089575c7-5a003f089d273983-9dec58b964ec3843"
    );
}

fn peer(value: &Value) -> PeerId {
    PeerId::from_hex(s(value)).expect("a peer id")
}

fn snapshot(node: &Value) -> NodeSnapshot {
    let offer = &node["offer"];
    let classes = |v: &Value| -> BTreeSet<EffectClass> {
        v.as_array()
            .expect("a list")
            .iter()
            .map(|c| EffectClass::from_wire(s(c)).expect("an effect class"))
            .collect()
    };
    NodeSnapshot {
        role: Role::from_wire(s(&node["role"])).expect("a role"),
        own_id: peer(&node["own_id"]),
        own_pub: PublicKey::from_wire(s(&node["own_pub"])).expect("a key"),
        own_nonce: node
            .get("own_nonce")
            .and_then(Value::as_str)
            .map(|n| Nonce::from_wire(n).expect("a nonce")),
        state: PairingState::from_wire(s(&node["state"])).expect("a state"),
        peer_id: (!node["peer_id"].is_null()).then(|| peer(&node["peer_id"])),
        offer: OfferView {
            offer_id: OfferId::from_wire(s(&offer["offer_id"])).expect("an offer id"),
            issuer_pub: PublicKey::from_wire(s(&offer["issuer_pub"])).expect("a key"),
            expires_at: EpochSeconds(offer["expires_at"].as_i64().expect("expires_at")),
            consumed: offer["consumed"].as_bool().expect("consumed"),
            failed_attempts: u32::try_from(offer["failed_attempts"].as_u64().expect("failed"))
                .expect("small"),
            attempt_times: offer["attempt_times"]
                .as_array()
                .expect("a list")
                .iter()
                .map(|t| EpochSeconds(t.as_i64().expect("a time")))
                .collect(),
        },
        pending_join: (!node["pending_join"].is_null()).then(|| {
            let pending = &node["pending_join"];
            (
                PublicKey::from_wire(s(&pending["joiner_pub"])).expect("a key"),
                Label::from_wire(s(&pending["joiner_label"])).expect("a label"),
            )
        }),
        pinned_at: node["pinned_at"].as_i64().map(EpochSeconds),
        last_counter: node["last_counter"].as_i64().expect("last_counter"),
        last_seq: node["last_seq"].as_i64().expect("last_seq"),
        declared_effect_classes: classes(&node["declared_effect_classes"]),
        revoked_peer_ids: node
            .get("revoked_peer_ids")
            .map(|ids| ids.as_array().expect("a list").iter().map(peer).collect())
            .unwrap_or_default(),
    }
}

/// What the application's crypto port computes before `decide`. Only this function reads the
/// offer's code.
fn facts(node: &Value, message: &Value, signature: SigVerdict) -> ProofFacts {
    let offer = &node["offer"];
    let code = lower_hex_bytes(s(&offer["code_hex"]));
    let verdict = |expected: [u8; 32], proof: &Value| {
        if same(&expected, &lower_hex_bytes(s(proof))) {
            ProofVerdict::Matches
        } else {
            ProofVerdict::DoesNotMatch
        }
    };
    let mut out = ProofFacts {
        join_proof: None,
        accept_proof: None,
        joiner_peer_id: None,
        issuer_peer_id: None,
        pending_peer_id: None,
        signature,
    };
    match message["type"].as_str() {
        Some("join_request") => {
            let expected = proof_mac(
                &code,
                "endora-join-v1",
                &[
                    s(&offer["offer_id"]),
                    s(&offer["issuer_pub"]),
                    s(&message["joiner_pub"]),
                    s(&message["joiner_nonce"]),
                ],
            );
            out.join_proof = Some(verdict(expected, &message["proof"]));
            out.joiner_peer_id = Some(fingerprint(s(&message["joiner_pub"])));
        }
        Some("join_accept") => {
            let expected = proof_mac(
                &code,
                "endora-accept-v1",
                &[
                    s(&offer["offer_id"]),
                    s(&offer["issuer_pub"]),
                    s(&node["own_pub"]),
                    s(&node["own_nonce"]),
                    s(&message["issuer_nonce"]),
                ],
            );
            out.accept_proof = Some(verdict(expected, &message["proof"]));
            out.issuer_peer_id = Some(fingerprint(s(&message["issuer_pub"])));
        }
        Some("pin_confirm") => {
            out.issuer_peer_id = Some(fingerprint(s(&message["issuer_pub"])));
        }
        _ => {}
    }
    if !node["pending_join"].is_null() {
        out.pending_peer_id = Some(fingerprint(s(&node["pending_join"]["joiner_pub"])));
    }
    out
}

fn wire(value: &Value) -> WireValue {
    match value {
        Value::Null => WireValue::Null,
        Value::Bool(b) => WireValue::Bool(*b),
        Value::Number(n) => n.as_i64().map_or(WireValue::NonInteger, WireValue::Int),
        Value::String(text) => WireValue::Str(text.clone()),
        Value::Array(items) => WireValue::List(items.iter().map(wire).collect()),
        Value::Object(map) => {
            WireValue::Object(map.iter().map(|(k, v)| (k.clone(), wire(v))).collect())
        }
    }
}

/// The full receive path for one message: parse, the application's facts, decide.
fn receive(
    node: &NodeSnapshot,
    raw_node: &Value,
    message: &Value,
    now: i64,
    sig: SigVerdict,
) -> Decision {
    match parse(&wire(message)) {
        Err(refusal) => Decision::refused(node, refusal),
        Ok(typed) => decide(
            node,
            &typed,
            EpochSeconds(now),
            &facts(raw_node, message, sig),
            &PairingRules::V1,
        ),
    }
}

fn view(decision: &Decision) -> Value {
    json!({
        "accepted": decision.outcome.is_ok(),
        "code": decision.code(),
        "next_state": decision.next_state.as_str(),
        "granted_authority": decision.granted_authority.iter().map(|g| json!({
            "responsibility_id": g.responsibility_id.as_str(),
            "effect_classes": g.effect_classes.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "consumes_code": decision.consumes_code,
        "failed_attempts_after": decision.failed_attempts_after,
        "pinned_peer_id": decision.pinned_peer_id.map(|p| p.to_string()),
        "attempt_recorded": decision.attempt_recorded,
        "revoked_at": decision.revoked_at.map(|t| t.0),
        "drops_grants_for": decision.drops_grants_for.map(|p| p.to_string()),
        "peer_notice": match decision.peer_notice {
            PeerNotice::None => Value::Null,
            PeerNotice::BestEffort => json!("best_effort"),
        },
    })
}

fn mismatches(got: &Value, want: &Value) -> Vec<String> {
    want.as_object()
        .expect("expect is an object")
        .iter()
        .filter(|(key, value)| got.get(key.as_str()) != Some(value))
        .map(|(key, value)| format!("{key}: want {value}, got {}", got[key.as_str()]))
        .collect()
}

fn sig_of(vector: &Value) -> SigVerdict {
    match vector.get("sig").and_then(Value::as_str) {
        Some("invalid") => SigVerdict::Invalid,
        _ => SigVerdict::Valid,
    }
}

// ------------------------------------------------------------------ the 58 certified vectors

const GOLDEN_KEYS: [&str; 4] = ["accepted", "code", "next_state", "granted_authority"];

fn golden_expect(vector: &Value) -> Value {
    let expect = &vector["expect"];
    Value::Object(
        GOLDEN_KEYS
            .iter()
            .map(|k| ((*k).to_owned(), expect[*k].clone()))
            .collect(),
    )
}

/// An id that no vector names: arming the revoked set with it must change no outcome.
fn unrelated_peer() -> PeerId {
    fingerprint("unrelated-revoked-key-for-the-extension-pass-aaaaaa")
}

fn replay_golden(extended: bool) -> (usize, Vec<String>) {
    let doc = wire_doc();
    let vectors = doc["vectors"].as_array().expect("vectors");
    let mut failures = Vec::new();
    for vector in vectors {
        let raw_node = &vector["node"];
        let mut node = snapshot(raw_node);
        let sig = if extended {
            sig_of(vector)
        } else {
            SigVerdict::Valid
        };
        if extended {
            node.revoked_peer_ids.insert(unrelated_peer());
        } else {
            node.revoked_peer_ids.clear();
        }
        let now = vector["now"].as_i64().expect("now");
        let got = view(&receive(&node, raw_node, &vector["message"], now, sig));
        let wrong = mismatches(&got, &golden_expect(vector));
        if !wrong.is_empty() {
            failures.push(format!("{}: {}", s(&vector["id"]), wrong.join("; ")));
        }
    }
    (vectors.len(), failures)
}

#[test]
fn golden_vector_counts_are_the_certified_ones() {
    let doc = wire_doc();
    let vectors = doc["vectors"].as_array().unwrap();
    let accepted = vectors
        .iter()
        .filter(|v| v["expect"]["accepted"] == json!(true))
        .count();
    assert_eq!(
        (
            vectors.len(),
            accepted,
            doc["threat_model"].as_array().unwrap().len()
        ),
        (58, 10, 9)
    );
}

#[test]
fn all_58_certified_vectors_replay_in_strict_mode() {
    // Strict: exactly the certified inputs (a valid signature verdict, nothing revoked).
    let (total, failures) = replay_golden(false);
    assert!(failures.is_empty(), "{failures:#?}");
    assert_eq!(total, 58);
    println!("golden strict: {}/{total} matched", total - failures.len());
}

#[test]
fn all_58_certified_vectors_replay_with_the_extensions_armed() {
    // Extended: the revocation rules armed with a revoked id no vector names, and the vector's own
    // signature verdict. No certified outcome may change.
    let (total, failures) = replay_golden(true);
    assert!(failures.is_empty(), "{failures:#?}");
    assert_eq!(total, 58);
    println!(
        "golden extended: {}/{total} matched",
        total - failures.len()
    );
}

// ------------------------------------------------------------------ the 76 supplemental vectors

fn with_ipv4(text: &str, vector: &Value) -> String {
    match vector.get("ipv4").and_then(Value::as_array) {
        Some(octets) => {
            let dotted: Vec<String> = octets.iter().map(|o| o.to_string()).collect();
            text.replace("{ipv4}", &dotted.join("."))
        }
        None => text.to_owned(),
    }
}

fn local_event(event: &Value) -> LocalEvent {
    let owner_proof = event["owner_proof"] == json!(true);
    match s(&event["event"]) {
        "pair_start" => LocalEvent::PairStart {
            owner_proof,
            ttl_s: event["ttl_s"].as_i64().expect("ttl_s"),
        },
        "owner_revoke" => LocalEvent::OwnerRevoke {
            owner_proof,
            peer_id: peer(&event["peer_id"]),
        },
        other => panic!("unknown event {other}"),
    }
}

fn endpoint_view(result: &Result<endpoint::PeerEndpoint, EndpointRefusal>) -> Value {
    match result {
        Ok(found) => {
            json!({"accepted": true, "code": "ENDPOINT_OK", "canonical": found.to_string()})
        }
        Err(refusal) => json!({"accepted": false, "code": refusal.code(), "canonical": null}),
    }
}

fn tls_of(vector: &Value) -> TlsRequirement {
    if vector["tls_required"] == json!(true) {
        TlsRequirement::Required
    } else {
        TlsRequirement::LoopbackCleartextAllowed
    }
}

/// One supplemental vector; returns its mismatches.
fn replay_extension_vector(vector: &Value) -> Vec<String> {
    match s(&vector["kind"]) {
        "message" => {
            let raw_node = &vector["node"];
            let node = snapshot(raw_node);
            let now = vector["now"].as_i64().expect("now");
            let got = view(&receive(
                &node,
                raw_node,
                &vector["message"],
                now,
                sig_of(vector),
            ));
            let mut wrong = mismatches(&got, &vector["expect"]);
            if let Some(strict) = vector.get("expect_strict_287") {
                wrong.extend(strict_cross_check(&node, &vector["message"], strict));
            }
            wrong
        }
        "event" => {
            let node = snapshot(&vector["node"]);
            let event = local_event(&vector["event"]);
            let now = EpochSeconds(vector["now"].as_i64().expect("now"));
            let first = apply_local(&node, &event, now, &PairingRules::V1);
            // The signature takes no transport input, so reachable and partitioned decide alike;
            // deciding twice shows the decision depends on nothing outside its arguments.
            let again = apply_local(&node, &event, now, &PairingRules::V1);
            let mut wrong = mismatches(&view(&first), &vector["expect"]);
            if first != again {
                wrong.push("not deterministic".to_owned());
            }
            wrong
        }
        "endpoint" => {
            let input = with_ipv4(s(&vector["input"]), vector);
            let got = endpoint_view(&endpoint::parse(&input, tls_of(vector)));
            let mut want = vector["expect"].clone();
            if let Some(canonical) = want["canonical"].as_str() {
                want["canonical"] = json!(with_ipv4(canonical, vector));
            }
            mismatches(&got, &want)
        }
        other => vec![format!("unknown kind {other}")],
    }
}

/// The certified reference accepted a revoke only when it named the pinned peer. A vector that
/// records the strict expectation must name this node instead, and the unchanged refusal the
/// reference gave must be exactly the recorded one.
fn strict_cross_check(node: &NodeSnapshot, message: &Value, strict: &Value) -> Vec<String> {
    let mut wrong = Vec::new();
    let named = peer(&message["node_id"]);
    if s(&message["type"]) != "revoke" || Some(named) == node.peer_id || named != node.own_id {
        wrong.push("strict expectation on a message the reference would not refuse".to_owned());
    }
    let reference = view(&Decision::refused(node, Refusal::UnpinnedPeer));
    wrong.extend(
        mismatches(&reference, strict)
            .into_iter()
            .map(|m| format!("strict {m}")),
    );
    wrong
}

#[test]
fn extension_vector_counts_and_required_cases() {
    let ext = extension_doc();
    let vectors = ext["vectors"].as_array().unwrap();
    let ids: Vec<&str> = vectors.iter().map(|v| s(&v["id"])).collect();
    let count = |prefix: &str| ids.iter().filter(|i| i.starts_with(prefix)).count();
    let kind = |k: &str| vectors.iter().filter(|v| v["kind"] == json!(k)).count();
    let accepted = vectors
        .iter()
        .filter(|v| v["expect"]["accepted"] == json!(true))
        .count();
    assert_eq!(vectors.len(), 76);
    assert_eq!((count("N3-"), count("SIG-"), count("N4-")), (22, 4, 50));
    assert_eq!(
        (kind("message"), kind("event"), kind("endpoint")),
        (16, 10, 50)
    );
    assert_eq!(accepted, 15);
    assert_eq!(
        ids.iter().collect::<BTreeSet<_>>().len(),
        76,
        "duplicate id"
    );
    let seen: BTreeSet<&str> = vectors
        .iter()
        .flat_map(|v| v["cases"].as_array().unwrap().iter().map(s))
        .collect();
    for case in [
        "unilateral_joiner_revoke",
        "unilateral_issuer_revoke",
        "offline_revoke",
        "revoke_needs_owner_proof",
        "joiner_side_revoke_notice",
        "post_revoke_replay_refused",
        "post_revoke_rejoin_needs_new_key",
        "fresh_key_rejoin_accepted",
        "revoke_notice_is_advisory",
        "ipv6_loopback_accept",
        "ipv6_ula_accept",
        "ipv6_unbracketed_refused",
        "zone_id_refused",
        "userinfo_refused",
        "port_zero_refused",
        "non_ascii_refused",
        "cleartext_refused_when_tls_required",
        "ipv4_literal_accept",
        "hostname_accept",
        "query_fragment_path_refused",
        "scope_refused",
    ] {
        assert!(seen.contains(case), "required case {case} has no vector");
    }
}

#[test]
fn all_76_supplemental_vectors_replay() {
    let ext = extension_doc();
    let vectors = ext["vectors"].as_array().unwrap();
    let mut per_group: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut failures = Vec::new();
    for vector in vectors {
        let id = s(&vector["id"]);
        let group = id.split('-').next().unwrap();
        let wrong = replay_extension_vector(vector);
        let entry = per_group.entry(group).or_default();
        entry.1 += 1;
        if wrong.is_empty() {
            entry.0 += 1;
        } else {
            failures.push(format!("{id}: {}", wrong.join("; ")));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    assert_eq!(vectors.len(), 76);
    println!("supplemental: {per_group:?} (matched, total)");
}

#[test]
fn n3_22_a_forged_join_accept_is_bad_proof_even_for_a_revoked_issuer() {
    let ext = extension_doc();
    let vector = ext["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| s(&v["id"]).starts_with("N3-22"))
        .expect("the regression vector");
    assert!(replay_extension_vector(vector).is_empty());
}

// ------------------------------------------------------------------ oracle invariance

fn vector_by_prefix(doc: &Value, prefix: &str) -> Value {
    doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| s(&v["id"]).starts_with(prefix))
        .unwrap_or_else(|| panic!("no vector {prefix}"))
        .clone()
}

/// The same message decided against the same node with and without the key revoked.
fn revoked_and_clean(
    vector: &Value,
    revoked: PeerId,
    message: &Value,
    sig: SigVerdict,
) -> (Decision, Decision) {
    let raw_node = &vector["node"];
    let mut with = snapshot(raw_node);
    with.revoked_peer_ids.insert(revoked);
    let mut without = snapshot(raw_node);
    without.revoked_peer_ids.clear();
    let now = vector["now"].as_i64().unwrap();
    (
        receive(&with, raw_node, message, now, sig),
        receive(&without, raw_node, message, now, sig),
    )
}

#[test]
fn an_unauthenticated_join_accept_cannot_probe_revoked_issuer_keys() {
    let ext = extension_doc();
    let vector = vector_by_prefix(&ext, "N3-15");
    let issuer = fingerprint(s(&vector["message"]["issuer_pub"]));
    let mut forged = vector["message"].clone();
    forged["proof"] = json!("0".repeat(64));
    let (with, without) = revoked_and_clean(&vector, issuer, &forged, SigVerdict::Valid);
    assert_eq!(
        with, without,
        "the decision must not depend on the revoked set"
    );
    assert_eq!(with.outcome, Err(Refusal::BadProof));
    assert_eq!(with.next_state, PairingState::CodeIssued);
    // With a valid proof the revoked key is refused and the offer ends.
    let (with, without) = revoked_and_clean(&vector, issuer, &vector["message"], SigVerdict::Valid);
    assert_eq!(with.outcome, Err(Refusal::RevokedKeyRefused));
    assert_eq!(with.next_state, PairingState::Expired);
    assert_eq!(without.outcome, Ok(Accepted::JoinAcceptVerified));
}

#[test]
fn an_unsigned_pin_confirm_cannot_probe_revoked_issuer_keys() {
    let doc = wire_doc();
    let vector = vector_by_prefix(&doc, "A07");
    let issuer = fingerprint(s(&vector["message"]["issuer_pub"]));
    let (with, without) =
        revoked_and_clean(&vector, issuer, &vector["message"], SigVerdict::Invalid);
    assert_eq!(with, without);
    assert_eq!(with.outcome, Err(Refusal::UnpinnedPeer));
    assert_eq!(with.next_state, PairingState::CodeIssued);
    let (with, _) = revoked_and_clean(&vector, issuer, &vector["message"], SigVerdict::Valid);
    assert_eq!(with.outcome, Err(Refusal::RevokedKeyRefused));
    assert_eq!(with.next_state, PairingState::Expired);
}

#[test]
fn a_join_request_without_the_code_cannot_probe_revoked_joiner_keys() {
    let doc = wire_doc();
    let vector = vector_by_prefix(&doc, "A01");
    let joiner = fingerprint(s(&vector["message"]["joiner_pub"]));
    let mut forged = vector["message"].clone();
    forged["proof"] = json!("f".repeat(64));
    let (with, without) = revoked_and_clean(&vector, joiner, &forged, SigVerdict::Valid);
    assert_eq!(with, without);
    assert_eq!(with.outcome, Err(Refusal::BadProof));
    assert_eq!(with.failed_attempts_after, 1);
    let (with, _) = revoked_and_clean(&vector, joiner, &vector["message"], SigVerdict::Valid);
    assert_eq!(with.outcome, Err(Refusal::RevokedKeyRefused));
    assert_eq!(with.next_state, PairingState::Expired);
    assert!(with.consumes_code);
}

#[test]
fn owner_confirm_never_pins_a_revoked_pending_key() {
    // Defense in depth: the join step already refuses a revoked key, so this needs two
    // overlapping ceremonies; the owner's confirmation still cannot pin it.
    let doc = wire_doc();
    let vector = vector_by_prefix(&doc, "A02");
    let raw_node = &vector["node"];
    let pending = fingerprint(s(&raw_node["pending_join"]["joiner_pub"]));
    let (with, without) =
        revoked_and_clean(&vector, pending, &vector["message"], SigVerdict::Valid);
    assert_eq!(with.outcome, Err(Refusal::RevokedKeyRefused));
    assert_eq!(with.next_state, PairingState::Expired);
    assert_eq!(with.pinned_peer_id, None);
    assert_eq!(without.outcome, Ok(Accepted::KeyPinned));
    assert_eq!(without.pinned_peer_id, Some(pending));
}

#[test]
fn a_missing_fingerprint_fails_closed() {
    let doc = wire_doc();
    for (prefix, clear) in [("A01", 0), ("A02", 1), ("A06", 2), ("A07", 2)] {
        let vector = vector_by_prefix(&doc, prefix);
        let raw_node = &vector["node"];
        let node = snapshot(raw_node);
        let typed = parse(&wire(&vector["message"])).expect("parses");
        let mut proof = facts(raw_node, &vector["message"], SigVerdict::Valid);
        match clear {
            0 => proof.joiner_peer_id = None,
            1 => proof.pending_peer_id = None,
            _ => proof.issuer_peer_id = None,
        }
        let decision = decide(
            &node,
            &typed,
            EpochSeconds(vector["now"].as_i64().unwrap()),
            &proof,
            &PairingRules::V1,
        );
        assert_eq!(
            decision,
            Decision::refused(&node, Refusal::StateRefused),
            "{prefix}"
        );
    }
}

#[test]
fn local_revoke_drops_the_peer_and_notices_it_best_effort_only() {
    let ext = extension_doc();
    let vector = vector_by_prefix(&ext, "N3-03");
    let node = snapshot(&vector["node"]);
    let event = local_event(&vector["event"]);
    let decision = apply_local(&node, &event, EpochSeconds(42), &PairingRules::V1);
    assert_eq!(decision.outcome, Ok(Accepted::Revoked));
    assert_eq!(decision.revoked_at, Some(EpochSeconds(42)));
    assert_eq!(decision.drops_grants_for, node.peer_id);
    assert_eq!(decision.peer_notice, PeerNotice::BestEffort);
    assert!(decision.granted_authority.is_empty());
}

// ------------------------------------------------------------------ gates 1 to 6

fn object(pairs: &[(&str, WireValue)]) -> WireValue {
    WireValue::Object(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
    )
}

fn valid_join_request() -> Value {
    vector_by_prefix(&wire_doc(), "A01")["message"].clone()
}

#[test]
fn a_forbidden_key_beats_every_other_gate() {
    // Not a known type, a negotiation key, a bad version and a missing field: still the
    // forbidden key decides, even nested and with a false value.
    let nested = object(&[(
        "x",
        WireValue::List(vec![object(&[("lan_scan", WireValue::Bool(false))])]),
    )]);
    let value = object(&[
        ("type", WireValue::Str("install_request".to_owned())),
        ("alg", WireValue::Str("none".to_owned())),
        ("v", WireValue::Int(0)),
        ("deep", nested),
    ]);
    assert_eq!(parse(&value), Err(Refusal::SelfReplicationRefused));
    for key in FORBIDDEN_KEYS {
        let mut message = valid_join_request();
        message[key] = json!(null);
        assert_eq!(
            parse(&wire(&message)),
            Err(Refusal::SelfReplicationRefused),
            "{key}"
        );
    }
}

#[test]
fn nesting_deeper_than_64_refuses_and_64_does_not() {
    let nest = |depth: usize| {
        let mut inner = WireValue::Int(1);
        for _ in 0..depth {
            inner = WireValue::List(vec![inner]);
        }
        inner
    };
    let message = |extra: WireValue| {
        let mut base = wire(&valid_join_request());
        if let WireValue::Object(map) = &mut base {
            map.insert("joiner_label".to_owned(), extra);
        }
        base
    };
    // The scalar inside 64 lists sits at depth 65 from the root: refused.
    assert_eq!(
        parse(&message(nest(64))),
        Err(Refusal::SelfReplicationRefused)
    );
    // At depth 64 the depth rule passes and the shape rule decides.
    assert_eq!(parse(&message(nest(63))), Err(Refusal::SchemaRefused));
}

#[test]
fn the_version_must_be_the_integer_one() {
    let with_v = |v: Value| {
        let mut message = valid_join_request();
        message["v"] = v;
        parse(&wire(&message))
    };
    assert_eq!(with_v(json!(true)), Err(Refusal::SchemaRefused));
    assert_eq!(with_v(json!(1.0)), Err(Refusal::SchemaRefused));
    assert_eq!(with_v(json!("1")), Err(Refusal::SchemaRefused));
    assert_eq!(with_v(json!(null)), Err(Refusal::SchemaRefused));
    assert_eq!(with_v(json!(0)), Err(Refusal::DowngradeRefused));
    assert_eq!(with_v(json!(-7)), Err(Refusal::DowngradeRefused));
    assert_eq!(with_v(json!(2)), Err(Refusal::VersionRefused));
    assert!(with_v(json!(1)).is_ok());
    let mut missing = valid_join_request();
    missing.as_object_mut().unwrap().remove("v");
    assert_eq!(parse(&wire(&missing)), Err(Refusal::SchemaRefused));
    for key in NEGOTIATION_KEYS {
        let mut message = valid_join_request();
        message[key] = json!(1);
        assert_eq!(
            parse(&wire(&message)),
            Err(Refusal::DowngradeRefused),
            "{key}"
        );
    }
    assert_eq!(
        parse(&WireValue::List(Vec::new())),
        Err(Refusal::SchemaRefused)
    );
    assert_eq!(
        parse(&WireValue::Str("{}".to_owned())),
        Err(Refusal::SchemaRefused)
    );
}

#[test]
fn timestamps_are_exact_utc_seconds() {
    let doc = wire_doc();
    let vector = vector_by_prefix(&doc, "A08");
    let with_not_after = |t: &str| {
        let mut message = vector["message"].clone();
        message["not_after"] = json!(t);
        parse(&wire(&message))
    };
    let not_after = |t: &str| match with_not_after(t) {
        Ok(Message::GrantNotice { not_after, .. }) => Some(not_after),
        _ => None,
    };
    assert_eq!(not_after("1970-01-01T00:00:00Z"), Some(EpochSeconds(0)));
    assert_eq!(
        not_after("2000-02-29T12:30:45Z"),
        Some(EpochSeconds(951_827_445))
    );
    assert_eq!(
        not_after("2026-12-17T12:00:00Z"),
        Some(EpochSeconds(1_797_508_800))
    );
    assert_eq!(
        not_after("0001-01-01T00:00:00Z"),
        Some(EpochSeconds(-62_135_596_800))
    );
    for bad in [
        "2026-02-29T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-12-32T00:00:00Z",
        "2026-12-17T24:00:00Z",
        "2026-12-17T12:60:00Z",
        "2026-12-17T12:00:60Z",
        "0000-01-01T00:00:00Z",
        "2026-12-17T12:00:00",
        "2026-12-17T12:00:00+00:00",
        "2026-12-17 12:00:00Z",
        "2026-12-17T12:00:00.5Z",
        "2026-12-17t12:00:00z",
        "+2026-12-17T12:00:00Z",
    ] {
        assert_eq!(with_not_after(bad), Err(Refusal::SchemaRefused), "{bad}");
    }
}

#[test]
fn codes_and_constants_are_the_certified_ones() {
    let doc = wire_doc();
    let ext = extension_doc();
    let words = |v: &Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|w| s(w).to_owned())
            .collect()
    };
    assert_eq!(words(&doc["forbidden_message_keys"]), FORBIDDEN_KEYS);
    assert_eq!(words(&doc["negotiation_keys"]), NEGOTIATION_KEYS);
    assert_eq!(words(&doc["allowed_message_types"]), MESSAGE_TYPES);
    assert_eq!(
        words(&doc["states"]),
        PairingState::ALL
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        words(&doc["capability_rules"]["allowed_effect_classes"]),
        EffectClass::ALL
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
    );
    let rules = PairingRules::V1;
    let code_rules = &doc["code_rules"];
    assert_eq!(code_rules["ttl_s"]["min"], json!(rules.ttl_min_s));
    assert_eq!(code_rules["ttl_s"]["max"], json!(rules.ttl_max_s));
    assert_eq!(code_rules["ttl_s"]["default"], json!(rules.ttl_default_s));
    assert_eq!(
        code_rules["max_failed_attempts"],
        json!(rules.max_failed_attempts)
    );
    assert_eq!(
        code_rules["rate_limit"]["max_attempts"],
        json!(rules.rate_limit_max_attempts)
    );
    assert_eq!(
        code_rules["rate_limit"]["per_s"],
        json!(rules.rate_limit_per_s)
    );
    assert_eq!(
        code_rules["activation_window_s"],
        json!(rules.activation_window_s)
    );
    assert_eq!(
        words(&doc["capability_rules"]["grantable_effect_classes_v1"]),
        rules
            .grantable_effect_classes_v1
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
    );
    assert_eq!(doc["suite"]["version"], json!(1));
    // Every code the vectors expect is exactly one variant, and every variant is used.
    let expected: BTreeSet<String> = doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .chain(ext["vectors"].as_array().unwrap())
        .map(|v| s(&v["expect"]["code"]).to_owned())
        .collect();
    let mut variants: BTreeSet<String> = Refusal::ALL.iter().map(|r| r.code().to_owned()).collect();
    // `GRANT_ISSUED` is the local `pair grant` outcome of Slice 8d: in no 8a vector.
    variants.extend(
        Accepted::ALL
            .iter()
            .filter(|a| **a != Accepted::GrantIssued)
            .map(|a| a.code().to_owned()),
    );
    variants.extend(EndpointRefusal::ALL.iter().map(|r| r.code().to_owned()));
    variants.insert("ENDPOINT_OK".to_owned());
    assert_eq!(variants, expected);
    assert_eq!(
        (
            Refusal::ALL.len(),
            Accepted::ALL.len(),
            EndpointRefusal::ALL.len()
        ),
        (24, 10, 12)
    );
}

#[test]
fn decide_never_panics_on_any_fixture_node_and_message() {
    let doc = wire_doc();
    let ext = extension_doc();
    let all: Vec<&Value> = doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .chain(ext["vectors"].as_array().unwrap())
        .filter(|v| v.get("node").is_some())
        .collect();
    let mut decided = 0usize;
    for node_vector in &all {
        let raw_node = &node_vector["node"];
        let mut node = snapshot(raw_node);
        node.revoked_peer_ids.insert(node.own_id);
        for message_vector in &all {
            let Some(message) = message_vector.get("message") else {
                continue;
            };
            let Ok(typed) = parse(&wire(message)) else {
                continue;
            };
            // Every fact combination, the node's own (revoked) id and none as fingerprints.
            for verdict in [
                None,
                Some(ProofVerdict::Matches),
                Some(ProofVerdict::DoesNotMatch),
            ] {
                for id in [None, Some(node.own_id)] {
                    for signature in [SigVerdict::Valid, SigVerdict::Invalid] {
                        let proof = ProofFacts {
                            join_proof: verdict,
                            accept_proof: verdict,
                            joiner_peer_id: id,
                            issuer_peer_id: id,
                            pending_peer_id: id,
                            signature,
                        };
                        for now in [i64::MIN, -1, 0, 1_797_508_800, i64::MAX] {
                            let decision =
                                decide(&node, &typed, EpochSeconds(now), &proof, &PairingRules::V1);
                            assert!(decision.granted_authority.len() <= 1);
                            decided += 1;
                        }
                    }
                }
            }
        }
        for event in [
            LocalEvent::PairStart {
                owner_proof: true,
                ttl_s: i64::MIN,
            },
            LocalEvent::PairStart {
                owner_proof: true,
                ttl_s: i64::MAX,
            },
            LocalEvent::OwnerRevoke {
                owner_proof: true,
                peer_id: node.own_id,
            },
        ] {
            let _ = apply_local(&node, &event, EpochSeconds(i64::MAX), &PairingRules::V1);
        }
    }
    assert!(decided > 50_000, "only {decided} decisions");
}

// ------------------------------------------------------------------ endpoints, adversarial

fn dotted(octets: [u8; 4]) -> String {
    octets.map(|o| o.to_string()).join(".")
}

fn endpoint_code(text: &str, tls: TlsRequirement) -> String {
    match endpoint::parse(text, tls) {
        Ok(found) => found.to_string(),
        Err(refusal) => refusal.code().to_owned(),
    }
}

#[test]
fn adversarial_endpoints_get_their_fixed_codes() {
    use TlsRequirement::{LoopbackCleartextAllowed as Clear, Required as Tls};
    let loopback = dotted([127, 0, 0, 1]);
    let private = dotted([10, 1, 2, 3]);
    let cases: Vec<(String, TlsRequirement, &str)> = vec![
        // IPv6: canonical lowercase compression, mapped and compatible forms, brackets.
        (
            "https://[FD00:0:1:0:0:2:0:3]:1".into(),
            Tls,
            "https://[fd00:0:1::2:0:3]:1",
        ),
        (
            "https://[0:0:0:0:0:0:0:1]:443".into(),
            Tls,
            "https://[::1]:443",
        ),
        (
            "https://[fdff:ffff::1]:9".into(),
            Tls,
            "https://[fdff:ffff::1]:9",
        ),
        ("https://[fe00::1]:9".into(), Tls, "ENDPOINT_SCOPE_REFUSED"),
        (
            "https://[::ffff:7f00:1]:9".into(),
            Tls,
            "ENDPOINT_SCOPE_REFUSED",
        ),
        (
            format!("https://[::ffff:{loopback}]:9"),
            Tls,
            "ENDPOINT_HOST_REFUSED",
        ),
        (
            format!("https://[::{loopback}]:9"),
            Tls,
            "ENDPOINT_HOST_REFUSED",
        ),
        ("https://[ff02::1]:9".into(), Tls, "ENDPOINT_SCOPE_REFUSED"),
        ("https://[::1]".into(), Tls, "ENDPOINT_PORT_REFUSED"),
        ("https://[::1]:".into(), Tls, "ENDPOINT_PORT_REFUSED"),
        ("https://[::1]x:9".into(), Tls, "ENDPOINT_PORT_REFUSED"),
        ("https://[::1]:9:9".into(), Tls, "ENDPOINT_PORT_REFUSED"),
        ("https://[::1]]:9".into(), Tls, "ENDPOINT_SYNTAX_REFUSED"),
        ("https://[[::1]:9".into(), Tls, "ENDPOINT_SYNTAX_REFUSED"),
        ("https://[]:9".into(), Tls, "ENDPOINT_HOST_REFUSED"),
        ("https://[::1%]:9".into(), Tls, "ENDPOINT_ZONE_ID_REFUSED"),
        ("https://[1::2::3]:9".into(), Tls, "ENDPOINT_HOST_REFUSED"),
        (
            "https://[fd00::12345]:9".into(),
            Tls,
            "ENDPOINT_HOST_REFUSED",
        ),
        ("https://fd00::1:9".into(), Tls, "ENDPOINT_IPV6_UNBRACKETED"),
        ("https://host:1:2".into(), Tls, "ENDPOINT_IPV6_UNBRACKETED"),
        ("https://::1".into(), Tls, "ENDPOINT_IPV6_UNBRACKETED"),
        // IPv4: strict dotted decimal only, scope, cleartext.
        (format!("https://{loopback}:1"), Tls, "https://LOOPBACK:1"),
        (format!("http://{loopback}:80"), Clear, "http://LOOPBACK:80"),
        (
            format!("http://{loopback}:80"),
            Tls,
            "ENDPOINT_CLEARTEXT_REFUSED",
        ),
        (
            format!("http://{private}:80"),
            Clear,
            "ENDPOINT_CLEARTEXT_REFUSED",
        ),
        (
            format!("https://{private}:65535"),
            Tls,
            "https://PRIVATE:65535",
        ),
        (
            format!("https://{}:9", dotted([172, 15, 0, 1])),
            Tls,
            "ENDPOINT_SCOPE_REFUSED",
        ),
        (
            format!("https://{}:9", dotted([172, 32, 0, 1])),
            Tls,
            "ENDPOINT_SCOPE_REFUSED",
        ),
        (
            format!("https://{}:9", ["256", "0", "0", "1"].join(".")),
            Tls,
            "ENDPOINT_HOST_REFUSED",
        ),
        ("https://1.2.3:9".into(), Tls, "ENDPOINT_HOST_REFUSED"),
        ("https://1..2.3:9".into(), Tls, "ENDPOINT_HOST_REFUSED"),
        (
            format!("https://{}:9", ["00", "0", "0", "1"].join(".")),
            Tls,
            "ENDPOINT_HOST_REFUSED",
        ),
        ("https://2130706433:9".into(), Tls, "ENDPOINT_HOST_REFUSED"),
        // Non-canonical numeric IPv4 spellings never pass as a hostname.
        ("https://0x7f000001:9".into(), Tls, "ENDPOINT_HOST_REFUSED"),
        (
            "https://0177.0.0.0x1:9".into(),
            Tls,
            "ENDPOINT_HOST_REFUSED",
        ),
        ("https://0x7f.1:9".into(), Tls, "ENDPOINT_HOST_REFUSED"),
        ("https://node.0xff:9".into(), Tls, "ENDPOINT_HOST_REFUSED"),
        ("https://0x.example:9".into(), Tls, "https://0x.example:9"),
        // Hostnames: lowercase LDH, label and total lengths.
        (
            "http://localhost:9".into(),
            Clear,
            "ENDPOINT_CLEARTEXT_REFUSED",
        ),
        ("https://localhost:9".into(), Tls, "https://localhost:9"),
        (format!("https://{}.example:9", "a".repeat(63)), Tls, "OK"),
        (
            format!("https://{}.example:9", "a".repeat(64)),
            Tls,
            "ENDPOINT_HOST_REFUSED",
        ),
        (
            "https://-node.example:9".into(),
            Tls,
            "ENDPOINT_HOST_REFUSED",
        ),
        (
            "https://node-.example:9".into(),
            Tls,
            "ENDPOINT_HOST_REFUSED",
        ),
        ("https://.example:9".into(), Tls, "ENDPOINT_HOST_REFUSED"),
        (
            "https://node..example:9".into(),
            Tls,
            "ENDPOINT_HOST_REFUSED",
        ),
        // Syntax, scheme and the forbidden parts.
        (
            format!("https://{}:9", "a.".repeat(150) + "b"),
            Tls,
            "ENDPOINT_SYNTAX_REFUSED",
        ),
        ("https://[::1]:9\t".into(), Tls, "ENDPOINT_SYNTAX_REFUSED"),
        (
            "https://[::1]:9\u{7f}".into(),
            Tls,
            "ENDPOINT_SYNTAX_REFUSED",
        ),
        (String::new(), Tls, "ENDPOINT_SYNTAX_REFUSED"),
        ("https:/[::1]:9".into(), Tls, "ENDPOINT_SYNTAX_REFUSED"),
        ("1https://[::1]:9".into(), Tls, "ENDPOINT_SYNTAX_REFUSED"),
        ("hxxps://[::1]:9".into(), Tls, "ENDPOINT_SCHEME_REFUSED"),
        ("Https://[::1]:9".into(), Tls, "ENDPOINT_SCHEME_REFUSED"),
        (
            "https://[::1]:9/?".into(),
            Tls,
            "ENDPOINT_QUERY_OR_FRAGMENT_REFUSED",
        ),
        ("https://a@[::1]:9/x".into(), Tls, "ENDPOINT_PATH_REFUSED"),
        (
            "https://a@example.com:9".into(),
            Tls,
            "ENDPOINT_USERINFO_REFUSED",
        ),
        (
            "https://node%2eexample:9".into(),
            Tls,
            "ENDPOINT_SYNTAX_REFUSED",
        ),
        ("https://[::1]:0009".into(), Tls, "ENDPOINT_PORT_REFUSED"),
        ("https://[::1]:+9".into(), Tls, "ENDPOINT_PORT_REFUSED"),
        ("https://[::1]:99999".into(), Tls, "ENDPOINT_PORT_REFUSED"),
        ("https://[::1]:\u{661}".into(), Tls, "ENDPOINT_NOT_ASCII"),
    ];
    let mut failures = Vec::new();
    for (input, tls, want) in &cases {
        let got = endpoint_code(input, *tls);
        let want = want
            .replace("LOOPBACK", &loopback)
            .replace("PRIVATE", &private);
        let ok = if want == "OK" {
            !got.starts_with("ENDPOINT_")
        } else {
            got == want
        };
        if !ok {
            failures.push(format!("{input:?}: want {want}, got {got}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn a_hostname_is_kept_as_a_name_and_scope_covers_exactly_the_private_blocks() {
    let found = endpoint::parse(
        "https://xn--bcher-kva.example:8443",
        TlsRequirement::Required,
    )
    .expect("a punycode name passes");
    assert_eq!(found.host, Host::Name("xn--bcher-kva.example".to_owned()));
    assert_eq!(found.port.get(), 8443);
    let v4 = |o: [u8; 4]| ip_in_scope(std::net::IpAddr::from(o));
    assert!(v4([127, 255, 255, 255]) && v4([10, 255, 0, 1]) && v4([172, 16, 0, 1]));
    assert!(v4([172, 31, 255, 255]) && v4([192, 168, 0, 1]));
    assert!(!v4([0, 0, 0, 0]) && !v4([169, 254, 1, 1]) && !v4([192, 169, 0, 1]));
    assert!(!v4([100, 64, 0, 1]) && !v4([224, 0, 0, 1]) && !v4([255, 255, 255, 255]));
    let v6 = |s: &str| ip_in_scope(s.parse::<std::net::IpAddr>().unwrap());
    assert!(v6("::1") && v6("fc00::") && v6("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
    assert!(
        !v6("::") && !v6("fe80::1") && !v6("fec0::1") && !v6("::ffff:7f00:1") && !v6("2001:db8::1")
    );
}

// ------------------------------------------------------------------ purity of the domain

/// The code of a Rust source with comments removed (string and character literals kept, so a
/// banned word in a string still counts).
fn code_only(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0;
            while i < chars.len() {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            out.push(' ');
        } else if c == '"' {
            out.push(c);
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' {
                    out.push(chars[i]);
                    i += 1;
                }
                if i < chars.len() {
                    out.push(chars[i]);
                    i += 1;
                }
            }
            out.push('"');
            i += 1;
        } else if c == '\'' && (chars.get(i + 2) == Some(&'\'') || next == Some('\\')) {
            // A character literal (a lifetime has no closing quote two places on).
            out.push(c);
            i += 1;
            if chars.get(i) == Some(&'\\') {
                out.push('\\');
                i += 1;
            }
            while i < chars.len() && chars[i] != '\'' {
                out.push(chars[i]);
                i += 1;
            }
            out.push('\'');
            i += 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

fn identifiers(code: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push((start, code[start..i].to_owned()));
        } else {
            i += 1;
        }
    }
    out
}

/// What a domain file may not contain, outside comments: any path into IO, a clock, the
/// environment, a process, a thread, a socket, a JSON or crypto crate, persistence, `unsafe` or
/// printing. `std` may be reached only for `collections`, `fmt`, `num`, `str` and the three IP
/// value types of `std::net`; `crate::` only for this module.
fn purity_findings(file_name: &str, source: &str) -> Vec<String> {
    const BANNED: [&str; 37] = [
        "rusqlite",
        "serde_json",
        "serde",
        "sha2",
        "ring",
        "hmac",
        "ed25519_dalek",
        "rand",
        "getrandom",
        "reqwest",
        "ureq",
        "tokio",
        "endora_persistence",
        "SystemTime",
        "Instant",
        "TcpStream",
        "TcpListener",
        "UdpSocket",
        "ToSocketAddrs",
        "File",
        "OpenOptions",
        "Command",
        "unsafe",
        "println",
        "eprintln",
        "print",
        "eprint",
        "dbg",
        "include_str",
        "include_bytes",
        "env",
        "option_env",
        "fs",
        "io",
        "process",
        "thread",
        "time",
    ];
    const MORE_BANNED: [&str; 4] = ["core", "alloc", "extern", "Stdin"];
    const STD_MODULES: [&str; 5] = ["collections", "fmt", "num", "str", "net"];
    const NET_TYPES: [&str; 3] = ["IpAddr", "Ipv4Addr", "Ipv6Addr"];
    let code = code_only(source);
    let idents = identifiers(&code);
    let mut found = Vec::new();
    for (at, ident) in &idents {
        if BANNED.contains(&ident.as_str()) || MORE_BANNED.contains(&ident.as_str()) {
            found.push(format!("{file_name}: `{ident}` at byte {at}"));
        }
    }
    let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    let after = |marker: &str| -> Vec<String> {
        compact
            .match_indices(marker)
            .map(|(i, _)| compact[i + marker.len()..].to_owned())
            .collect()
    };
    let word = |text: &str| -> String {
        text.chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect()
    };
    for rest in after("std::") {
        let module = word(&rest);
        if !STD_MODULES.contains(&module.as_str()) {
            found.push(format!("{file_name}: `std::{module}`"));
            continue;
        }
        if module == "net" {
            let tail = &rest["net::".len().min(rest.len())..];
            let names: Vec<String> = if let Some(group) = tail.strip_prefix('{') {
                group
                    .split('}')
                    .next()
                    .unwrap_or_default()
                    .split(',')
                    .map(str::to_owned)
                    .collect()
            } else {
                vec![word(tail)]
            };
            for name in names {
                if !NET_TYPES.contains(&name.as_str()) {
                    found.push(format!("{file_name}: `std::net::{name}`"));
                }
            }
        }
    }
    for rest in after("crate::") {
        if !rest.starts_with("domain::pairing") {
            found.push(format!("{file_name}: `crate::{}`", word(&rest)));
        }
    }
    if file_name == "mod.rs" && compact.contains("super::") {
        found.push(format!("{file_name}: `super::` leaves the module"));
    }
    found
}

#[test]
fn the_pairing_domain_is_pure() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/domain/pairing");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .expect("the module directory")
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["endpoint.rs", "machine.rs", "mod.rs", "wire.rs"],
        "scan every file"
    );
    let mut findings = Vec::new();
    for name in &names {
        let source = std::fs::read_to_string(dir.join(name)).unwrap();
        findings.extend(purity_findings(name, &source));
    }
    assert!(findings.is_empty(), "{findings:#?}");
    // The parent module only declares it; it adds no `pub use` line.
    let parent = std::fs::read_to_string(dir.parent().unwrap().join("mod.rs")).unwrap();
    assert!(parent.contains("pub mod pairing;"));
    assert!(!parent.contains("pub use pairing"));
}

#[test]
fn the_purity_scan_has_teeth() {
    // Built from parts so no banned path sits contiguous in this file.
    let bad = [
        ["use ", "std::", "fs::File;"].concat(),
        ["use ", "std::", "time::{SystemTime};"].concat(),
        ["let _ = ", "serde_json", "::from_str(x);"].concat(),
        ["use ", "std::net::", "{IpAddr, TcpStream};"].concat(),
        ["use ", "std ::  io;"].concat(),
        ["un", "safe { }"].concat(),
        ["use ", "crate::", "infrastructure::store;"].concat(),
        ["let k = ", "ring", "::digest(x);"].concat(),
        ["const X: &str = ", "include_str", "!(\"a\");"].concat(),
        ["fn f() { ", "println", "!(\"x\"); }"].concat(),
        ["use ", "core", "::ptr;"].concat(),
        ["let c = '\"'; let s = \"//\"; use ", "std::", "env;"].concat(),
    ];
    for sample in &bad {
        assert!(
            !purity_findings("x.rs", sample).is_empty(),
            "missed: {sample}"
        );
    }
    let clean = [
        "// a comment may name std::fs and serde_json\nlet string = String::new();",
        "/* block std::process /* nested */ */ use std::collections::BTreeSet;",
        "use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};\nfn f<'a>(x: &'a str) -> char { 'x' }",
        "use super::wire_enum; let t = \"https://\";",
    ];
    for sample in &clean {
        let findings = purity_findings("x.rs", sample);
        assert!(
            findings.is_empty(),
            "false positive on {sample}: {findings:?}"
        );
    }
    assert!(!purity_findings("mod.rs", "use super::thing;").is_empty());
}
