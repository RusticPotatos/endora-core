//! The peer_log frame codec (ADR 0159, Slice 8d, work #299 section 5.2): canonical bytes that
//! round-trip, the strict decode (size first, then shape, then the row count), domain separation
//! from the 8a messages, the unsigned refusal body, the closed code list with its statuses, and
//! the exact byte budget of B2: a frame that fills the 65,536-byte cap to the byte is taken
//! whole, and one byte more moves the last row to the next frame.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use endora_foundation::application::{
    FRAME_DOMAIN, FrameBudget, FrameRow, MAX_ACCEPT, MAX_BODY_BYTES, MAX_FRAME_ROWS, PairingCrypto,
    PeerLogCode, PeerLogFrame, decode_frame, encode_frame, frame_signing_bytes, log_refusal_body,
    parse_log_refusal,
};
use endora_foundation::domain::pairing::{
    EpochSeconds, HeartbeatRole, HeartbeatStatus, Message, PeerId, Refusal, SigVerdict, Signature,
    Version, WireValue, parse,
};
use endora_foundation::domain::responsibility::Node;
use endora_foundation::infrastructure::{RingPairingCrypto, pairing_wire, sha256_hex};

fn keys(name: &str) -> (PathBuf, RingPairingCrypto) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("peer-log-codec-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let k = dir.join("keys");
    (dir, RingPairingCrypto::open(k).unwrap())
}

fn placeholder() -> Signature {
    Signature::from_wire(&"A".repeat(86)).unwrap()
}

fn digest(tag: &str) -> String {
    format!("sha256:{}", sha256_hex(format!("r321/{tag}").as_bytes()))
}

fn hb_row(seq: i64) -> FrameRow {
    FrameRow {
        seq,
        kind: "heartbeat".to_owned(),
        rid: None,
        occ: None,
        sched: None,
        state: None,
        reason: None,
        key: None,
        token: None,
        detail: BTreeMap::new(),
        at: 1_000 * seq,
    }
}

/// A `source_check` row with a dedupe key of `key_len` characters (none for 0).
fn keyed_row(seq: i64, rid: &str, pad: usize, key_len: usize) -> FrameRow {
    let mut r = source_row(seq, rid, pad);
    r.key = (key_len > 0).then(|| "k".repeat(key_len));
    r
}

fn source_row(seq: i64, rid: &str, pad: usize) -> FrameRow {
    let mut detail = BTreeMap::new();
    if pad > 0 {
        let mut parts = Vec::new();
        let mut left = pad;
        while left > 0 {
            let n = left.min(200);
            parts.push(WireValue::Str("x".repeat(n)));
            left -= n;
        }
        detail.insert("note".to_owned(), WireValue::List(parts));
    }
    FrameRow {
        seq,
        kind: "source_check".to_owned(),
        rid: Some(rid.to_owned()),
        occ: Some(format!("{rid}@1799539200")),
        sched: Some(1_799_539_200_000),
        state: None,
        reason: None,
        key: None,
        token: None,
        detail,
        at: 1_799_539_200_000 + seq,
    }
}

fn frame(rows: Vec<FrameRow>) -> PeerLogFrame {
    let through = rows.last().map_or(0, |r| r.seq);
    PeerLogFrame {
        from_id: PeerId([0xab; 16]),
        to_id: PeerId([0xcd; 16]),
        origin_node: Node::Watchdog,
        counter: 1_799_539_200_123,
        ack: 0,
        after: 0,
        through,
        accept: vec![("sample-duty".to_owned(), digest("def"))],
        defs: BTreeMap::new(),
        grant_ack: 0,
        grants_pending: 0,
        more: false,
        rows,
        sig: placeholder(),
    }
}

fn set(body: &[u8], key: &str, value: &str) -> Vec<u8> {
    let text = String::from_utf8(body.to_vec()).unwrap();
    let start = text.find(&format!("\"{key}\":")).unwrap() + key.len() + 3;
    let rest = &text[start..];
    let end = start + rest.find([',', '}']).unwrap_or(rest.len());
    format!("{}{value}{}", &text[..start], &text[end..]).into_bytes()
}

#[test]
fn a_frame_round_trips_canonically_with_sorted_keys() {
    let f = frame(vec![hb_row(1), hb_row(2)]);
    let bytes = encode_frame(&f);
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert!(text.starts_with("{\"accept\":[[\"sample-duty\",\"sha256:"));
    assert!(text.ends_with("\"v\":1}"));
    assert!(!text.contains(' '), "compact");
    let back = decode_frame(&bytes).unwrap();
    assert_eq!(back, f);
    assert_eq!(encode_frame(&back), bytes);
    // The signing bytes: the domain, a newline, then the frame without `sig`.
    let s = frame_signing_bytes(&f);
    assert!(s.starts_with(FRAME_DOMAIN));
    assert_eq!(FRAME_DOMAIN, b"endora-peer-log-v1\n");
    assert!(!String::from_utf8_lossy(&s).contains("\"sig\""));
}

#[test]
fn the_decode_refuses_by_size_then_shape_then_row_count() {
    let good = encode_frame(&frame(vec![hb_row(1)]));
    assert!(decode_frame(&good).is_ok());
    let mut big = good.clone();
    big.resize(MAX_BODY_BYTES + 1, b' ');
    assert_eq!(decode_frame(&big), Err(PeerLogCode::TooLarge));
    let schema = |b: &[u8]| assert_eq!(decode_frame(b), Err(PeerLogCode::SchemaRefused));
    schema(b"not json");
    schema(b"[]");
    schema(&set(&good, "v", "2"));
    schema(&set(&good, "type", "\"heartbeat\""));
    schema(&set(
        &good,
        "from_id",
        "\"ABABABABABABABABABABABABABABABAB\"",
    ));
    schema(&set(&good, "origin_node", "\"node-third\""));
    schema(&set(&good, "counter", "-1"));
    schema(&set(&good, "counter", "9007199254740993"));
    schema(&set(&good, "more", "0"));
    schema(&set(&good, "sig", "\"short\""));
    // A missing key and an extra key.
    let text = String::from_utf8(good.clone()).unwrap();
    schema(text.replacen("\"grant_ack\":0,", "", 1).as_bytes());
    schema(text.replacen("{", "{\"extra\":1,", 1).as_bytes());
    // accept: sorted unique ids, at most 64, each digest `sha256:` and 64 hex.
    let mut f = frame(vec![hb_row(1)]);
    f.accept = vec![
        ("b-duty".to_owned(), digest("b")),
        ("a-duty".to_owned(), digest("a")),
    ];
    schema(&encode_frame(&f));
    f.accept = (0..=MAX_ACCEPT)
        .map(|n| (format!("duty-{n:03}"), digest(&n.to_string())))
        .collect();
    schema(&encode_frame(&f));
    let mut f = frame(vec![hb_row(1)]);
    f.defs
        .insert("sample-duty".to_owned(), "sha256:zz".to_owned());
    schema(&encode_frame(&f));
    // Rows: rising seqs after `after` and at most `through`; known kinds; plain detail only.
    let mut f = frame(vec![hb_row(2), hb_row(1)]);
    f.through = 2;
    schema(&encode_frame(&f));
    let mut f = frame(vec![hb_row(1)]);
    f.after = 1;
    f.through = 1;
    schema(&encode_frame(&f));
    let mut f = frame(vec![hb_row(1)]);
    f.through = 0;
    schema(&encode_frame(&f));
    let mut f = frame(vec![hb_row(1)]);
    f.rows[0].kind = "takeover".to_owned();
    schema(&encode_frame(&f));
    let mut f = frame(vec![hb_row(1)]);
    f.rows[0].rid = Some("Bad-Id".to_owned());
    schema(&encode_frame(&f));
    let mut f = frame(vec![hb_row(1)]);
    f.rows[0]
        .detail
        .insert("secret".to_owned(), WireValue::Int(1));
    schema(&encode_frame(&f));
    let mut f = frame(vec![hb_row(1)]);
    f.rows[0].detail.insert(
        "note".to_owned(),
        WireValue::Object(BTreeMap::from([("to".to_owned(), WireValue::Int(1))])),
    );
    schema(&encode_frame(&f));
    let mut f = frame(vec![hb_row(1)]);
    f.rows[0]
        .detail
        .insert("note".to_owned(), WireValue::Str("x".repeat(257)));
    schema(&encode_frame(&f));
    schema(&set(&good, "detail", "{\"note\":1.5}"));
    let mut f = frame(vec![source_row(1, "sample-duty", 2_100)]);
    f.through = 1;
    schema(&encode_frame(&f));
    // The row count is checked before any row: 129 rows of any shape is BATCH_TOO_LARGE.
    let mut many: Vec<FrameRow> = (1..=129).map(hb_row).collect();
    many[5].kind = "nonsense".to_owned();
    assert!(many.len() > MAX_FRAME_ROWS);
    assert_eq!(
        decode_frame(&encode_frame(&frame(many))),
        Err(PeerLogCode::BatchTooLarge)
    );
    let ok: Vec<FrameRow> = (1..=128).map(hb_row).collect();
    assert!(decode_frame(&encode_frame(&frame(ok))).is_ok());
}

#[test]
fn frames_and_8a_messages_are_domain_separated() {
    let (dir, crypto) = keys("sep");
    let me = crypto.generate_identity().unwrap();
    let mut f = frame(vec![hb_row(1)]);
    f.from_id = me.peer_id;
    f.sig = crypto.sign(&me.peer_id, &frame_signing_bytes(&f)).unwrap();
    let bytes = encode_frame(&f);
    // A frame is not an 8a message.
    let as_8a = pairing_wire::decode(&bytes).and_then(|w| parse(&w));
    assert_eq!(as_8a.unwrap_err(), Refusal::UnknownMessageType);
    assert_eq!(
        crypto.verify(&me.public, &frame_signing_bytes(&f), &f.sig),
        SigVerdict::Valid
    );
    // The frame's signature never verifies over the bytes an 8a signer would cover.
    let without_domain = &frame_signing_bytes(&f)[FRAME_DOMAIN.len()..];
    assert_eq!(
        crypto.verify(&me.public, without_domain, &f.sig),
        SigVerdict::Invalid
    );
    // An 8a heartbeat signature never verifies as a frame.
    let hb = Message::Heartbeat {
        node_id: me.peer_id,
        peer_id: f.to_id,
        counter: f.counter,
        sent_at: EpochSeconds(1_799_539_200),
        software_version: Version::from_wire("0.12.0").unwrap(),
        schema_version: 15,
        role: HeartbeatRole::Watch,
        status: HeartbeatStatus::Ok,
        sig: placeholder(),
    };
    let hb_sig = crypto
        .sign(&me.peer_id, &pairing_wire::signing_bytes(&hb))
        .unwrap();
    let mut forged = f.clone();
    forged.sig = hb_sig;
    assert_eq!(
        crypto.verify(&me.public, &frame_signing_bytes(&forged), &forged.sig),
        SigVerdict::Invalid
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_refusal_body_is_canonical_unsigned_and_never_carries_input() {
    let body = log_refusal_body(PeerLogCode::Gap, 42);
    assert_eq!(
        body,
        b"{\"ack\":42,\"code\":\"PEER_LOG_GAP\",\"type\":\"peer_log_refusal\",\"v\":1}"
    );
    assert_eq!(parse_log_refusal(&body), Some((PeerLogCode::Gap, 42)));
    assert_eq!(parse_log_refusal(b"{}"), None);
    assert_eq!(
        parse_log_refusal(b"{\"ack\":1,\"code\":\"OTHER\",\"type\":\"peer_log_refusal\",\"v\":1}"),
        None
    );
}

#[test]
fn the_code_list_is_closed_with_fixed_statuses() {
    let all: Vec<(&str, u16)> = PeerLogCode::ALL
        .iter()
        .map(|c| (c.code(), c.status()))
        .collect();
    assert_eq!(
        all,
        [
            ("PEER_LOG_TOO_LARGE", 413),
            ("PEER_LOG_SCHEMA_REFUSED", 400),
            ("PEER_LOG_BATCH_TOO_LARGE", 400),
            ("PEER_LOG_PAIRING_NOT_LIVE", 403),
            ("PEER_LOG_UNPINNED_PEER", 403),
            ("PEER_LOG_MISDIRECTED", 403),
            ("PEER_LOG_BAD_SIGNATURE", 403),
            ("PEER_LOG_REPLAY_REFUSED", 403),
            ("PEER_LOG_WRONG_SLOT", 403),
            ("PEER_LOG_GAP", 409),
            ("PEER_LOG_UNGRANTED", 403),
            ("PEER_LOG_GRANT_EXPIRED", 403),
            ("PEER_LOG_CLASS_NOT_GRANTED", 403),
            ("PEER_LOG_NOT_ACCEPTED", 403),
            ("PEER_LOG_DEFINITION_MISMATCH", 403),
            ("PEER_LOG_TIME_BACKWARDS", 403),
            ("PEER_LOG_STORE_REFUSED", 409),
            ("PEER_LOG_APPLIED", 200),
        ]
    );
    for c in PeerLogCode::ALL {
        assert_eq!(PeerLogCode::from_code(c.code()), Some(*c));
    }
}

/// B2: the budget counts the exact encoded bytes. Rows are taken while the signed body stays at
/// most 65,536 bytes; a last row that fills the cap to the byte is taken, one byte more is not.
#[test]
fn the_byte_budget_is_exact_to_the_cap() {
    let (dir, crypto) = keys("budget");
    let me = crypto.generate_identity().unwrap();
    let rid = "sample-duty";
    let def = (rid.to_owned(), digest("def"));
    // Rows of about 1.2 KB while the room after the next one stays at least 300 bytes: the
    // room left (300 to about 1,550 bytes) is then filled by one tuned last row.
    let mut probe = frame(Vec::new());
    probe.from_id = me.peer_id;
    probe.through = 40;
    let mut budget = FrameBudget::new(&probe);
    let mut full = 0_i64;
    loop {
        let next = source_row(full + 1, rid, 1_000);
        if MAX_BODY_BYTES - budget.size() < budget.cost(&probe, &next, Some(&def)) + 300 {
            break;
        }
        assert!(budget.try_add(&mut probe, next, Some(&def)));
        full += 1;
    }
    assert!(
        (10..99).contains(&full),
        "{full} rows: two-digit seqs like `through`"
    );
    let n = usize::try_from(full).unwrap();
    let build = |last: (usize, usize)| -> (PeerLogFrame, usize, bool) {
        let mut f = frame(Vec::new());
        f.from_id = me.peer_id;
        f.through = 40;
        let mut budget = FrameBudget::new(&f);
        let mut taken = 0;
        let mut more = false;
        for seq in 1..=full + 1 {
            // The full rows, then the tuned last row.
            let row = if seq <= full {
                source_row(seq, rid, 1_000)
            } else {
                keyed_row(seq, rid, last.0, last.1)
            };
            if budget.try_add(&mut f, row, Some(&def)) {
                taken += 1;
            } else {
                more = true;
                break;
            }
        }
        f.through = f.rows.last().map_or(0, |r| r.seq);
        f.more = more;
        f.sig = crypto.sign(&me.peer_id, &frame_signing_bytes(&f)).unwrap();
        (f, taken, more)
    };
    // The room left after the full rows, then a last row that fills it exactly.
    let room = MAX_BODY_BYTES - budget.size();
    let base = budget.cost(&probe, &source_row(full + 1, rid, 1), Some(&def));
    assert!(room > base, "the full rows leave room for one more");
    // Search a pad and a key length whose exact cost is the room (a 200-byte part boundary
    // jumps by four bytes; the key length fills any gap).
    let cost =
        |p: usize, k: usize| budget.cost(&probe, &keyed_row(full + 1, rid, p, k), Some(&def));
    let fit = (1..2_000)
        .flat_map(|p| (0..8).map(move |k| (p, k)))
        .find(|(p, k)| cost(*p, *k) == room)
        .expect("a last row that fills the cap to the byte");
    let (f, taken, more) = build(fit);
    assert_eq!((taken, more), (n + 1, false));
    let body = encode_frame(&f);
    // `through` is counted at the digits of the top scanned seq (40 and the top: two digits).
    assert_eq!(
        body.len(),
        MAX_BODY_BYTES,
        "exactly 65,536 bytes, taken whole"
    );
    assert!(decode_frame(&body).is_ok());
    let over = (1..2_000)
        .flat_map(|p| (0..8).map(move |k| (p, k)))
        .find(|(p, k)| cost(*p, *k) == room + 1)
        .expect("a last row one byte over the cap");
    let (f, taken, more) = build(over);
    assert_eq!(
        (taken, more),
        (n, true),
        "one byte more: the last row waits"
    );
    assert!(encode_frame(&f).len() <= MAX_BODY_BYTES);
    let _ = std::fs::remove_dir_all(&dir);
}
