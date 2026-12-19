//! The peer log frame (ADR 0159, Slice 8d, work #299 section 5.2): the closed refusal codes, the
//! canonical frame bytes, the strict decode and the exact byte budget a sender keeps. Pure: no
//! database, no socket, no TLS and no key; the signature is made and checked through the
//! pairing crypto port by the caller, over [`frame_signing_bytes`].
//!
//! A frame is canonical JSON (keys sorted by bytes, compact, ASCII) with every key required:
//! `accept`, `ack`, `after`, `counter`, `defs`, `from_id`, `grant_ack`, `grants_pending`, `more`,
//! `origin_node`, `rows`, `sig`, `through`, `to_id`, `type` (`"peer_log"`) and `v` (`1`). The
//! decode checks the size first (`PEER_LOG_TOO_LARGE`), then the shape of the envelope
//! (`PEER_LOG_SCHEMA_REFUSED`), then the row count before any row (`PEER_LOG_BATCH_TOO_LARGE`),
//! then every row. A row's detail keeps the closed key list of the responsibility log and plain
//! values only: no object, no fraction, strings of at most 256 ASCII characters, lists of at most
//! 64 entries, at most 2,048 bytes in all.

use std::collections::BTreeMap;

use super::pairing_transport::MAX_BODY_BYTES;
use super::responsibility::DETAIL_KEYS;
use crate::domain::pairing::{MAX_COUNTER, PeerId, Signature, WireValue};
use crate::domain::responsibility::{Node, RecordKind};
use crate::infrastructure::pairing_wire;

/// The bytes every frame signature starts with, so a frame signature never verifies as an 8a
/// message signature and an 8a signature never verifies as a frame.
pub const FRAME_DOMAIN: &[u8] = b"endora-peer-log-v1\n";
/// Most rows one frame carries.
pub const MAX_FRAME_ROWS: usize = 128;
/// Most of its own rows a sender scans for one frame.
pub const MAX_SCAN_ROWS: usize = 4096;
/// Most entries in `accept` and in `defs`.
pub const MAX_ACCEPT: usize = 64;
/// Most log exchanges per pairing per tick.
pub const MAX_LOG_EXCHANGES: usize = 4;
/// Largest encoded detail object of one row, in bytes.
const MAX_DETAIL_BYTES: usize = 2048;
/// Longest detail string.
const MAX_DETAIL_TEXT: usize = 256;
/// Most entries in one detail list.
const MAX_DETAIL_LIST: usize = 64;
/// Deepest detail value (the detail object is depth 1).
const MAX_DETAIL_DEPTH: usize = 4;
/// Latest row time or slot accepted, in milliseconds.
const MAX_AT_MS: i64 = 100_000_000_000_000;
/// Latest scheduled slot accepted, in milliseconds.
const MAX_SCHED_MS: i64 = 1_000_000_000_000_000;

const FRAME_KEYS: [&str; 16] = [
    "accept",
    "ack",
    "after",
    "counter",
    "defs",
    "from_id",
    "grant_ack",
    "grants_pending",
    "more",
    "origin_node",
    "rows",
    "sig",
    "through",
    "to_id",
    "type",
    "v",
];
const ROW_KEYS: [&str; 11] = [
    "at", "detail", "key", "kind", "occ", "reason", "rid", "sched", "seq", "state", "token",
];

/// The closed answer of the log route: one code and one HTTP status each. A refusal never
/// carries any part of its input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeerLogCode {
    /// The body is over 65,536 bytes (413).
    TooLarge,
    /// Not a frame of the exact shape (400).
    SchemaRefused,
    /// More than 128 rows (400).
    BatchTooLarge,
    /// The pairing of this route is not active and unrevoked (403).
    PairingNotLive,
    /// `from_id` is not the pinned peer (403).
    UnpinnedPeer,
    /// `to_id` is not this node (403).
    Misdirected,
    /// The signature does not verify under the pinned key (403).
    BadSignature,
    /// The counter does not rise (403).
    ReplayRefused,
    /// The origin is not the slot bound to this pairing, or this node's own slot is not bound
    /// (403).
    WrongSlot,
    /// Rows after a cursor this node never reached; the refusal carries this node's cursor (409).
    Gap,
    /// A row of a responsibility with no grant on this pairing (403).
    Ungranted,
    /// Every grant of that responsibility has ended (403).
    GrantExpired,
    /// The responsibility's effect class is not among the live granted classes (403).
    ClassNotGranted,
    /// The responsibility is revoked on this node (403).
    NotAccepted,
    /// The frame's definition digest differs from this node's (403).
    DefinitionMismatch,
    /// A row older than one before it or than the newest row of that label here (403).
    TimeBackwards,
    /// The store refused a row (409).
    StoreRefused,
    /// Applied (200).
    Applied,
}

impl PeerLogCode {
    /// Every code, in the order of the receiver's checks.
    pub const ALL: &'static [PeerLogCode] = &[
        Self::TooLarge,
        Self::SchemaRefused,
        Self::BatchTooLarge,
        Self::PairingNotLive,
        Self::UnpinnedPeer,
        Self::Misdirected,
        Self::BadSignature,
        Self::ReplayRefused,
        Self::WrongSlot,
        Self::Gap,
        Self::Ungranted,
        Self::GrantExpired,
        Self::ClassNotGranted,
        Self::NotAccepted,
        Self::DefinitionMismatch,
        Self::TimeBackwards,
        Self::StoreRefused,
        Self::Applied,
    ];

    /// The wire code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "PEER_LOG_TOO_LARGE",
            Self::SchemaRefused => "PEER_LOG_SCHEMA_REFUSED",
            Self::BatchTooLarge => "PEER_LOG_BATCH_TOO_LARGE",
            Self::PairingNotLive => "PEER_LOG_PAIRING_NOT_LIVE",
            Self::UnpinnedPeer => "PEER_LOG_UNPINNED_PEER",
            Self::Misdirected => "PEER_LOG_MISDIRECTED",
            Self::BadSignature => "PEER_LOG_BAD_SIGNATURE",
            Self::ReplayRefused => "PEER_LOG_REPLAY_REFUSED",
            Self::WrongSlot => "PEER_LOG_WRONG_SLOT",
            Self::Gap => "PEER_LOG_GAP",
            Self::Ungranted => "PEER_LOG_UNGRANTED",
            Self::GrantExpired => "PEER_LOG_GRANT_EXPIRED",
            Self::ClassNotGranted => "PEER_LOG_CLASS_NOT_GRANTED",
            Self::NotAccepted => "PEER_LOG_NOT_ACCEPTED",
            Self::DefinitionMismatch => "PEER_LOG_DEFINITION_MISMATCH",
            Self::TimeBackwards => "PEER_LOG_TIME_BACKWARDS",
            Self::StoreRefused => "PEER_LOG_STORE_REFUSED",
            Self::Applied => "PEER_LOG_APPLIED",
        }
    }

    /// The HTTP status.
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::TooLarge => 413,
            Self::SchemaRefused | Self::BatchTooLarge => 400,
            Self::Gap | Self::StoreRefused => 409,
            Self::Applied => 200,
            _ => 403,
        }
    }

    /// The code with this wire text.
    #[must_use]
    pub fn from_code(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.code() == text)
    }

    /// Whether the code refuses rows for scope (the sender then forgets the receiver's accept
    /// set and probes again).
    #[must_use]
    pub const fn is_scope(self) -> bool {
        matches!(
            self,
            Self::Ungranted
                | Self::GrantExpired
                | Self::ClassNotGranted
                | Self::NotAccepted
                | Self::DefinitionMismatch
        )
    }
}

/// One row of the sender's own log as the frame carries it (`seq` is the origin's position).
#[derive(Clone, Debug, PartialEq)]
pub struct FrameRow {
    /// The row's position in the origin's log.
    pub seq: i64,
    /// Its kind word.
    pub kind: String,
    /// The responsibility (`None` for a node-level row).
    pub rid: Option<String>,
    /// The occurrence id.
    pub occ: Option<String>,
    /// The occurrence's slot in milliseconds.
    pub sched: Option<i64>,
    /// The closure state word.
    pub state: Option<String>,
    /// The reason word.
    pub reason: Option<String>,
    /// The dedupe key.
    pub key: Option<String>,
    /// The fence token.
    pub token: Option<i64>,
    /// The detail object.
    pub detail: BTreeMap<String, WireValue>,
    /// When the origin wrote it, in milliseconds.
    pub at: i64,
}

/// One signed frame of the log route.
#[derive(Clone, Debug, PartialEq)]
pub struct PeerLogFrame {
    /// The sender's own id.
    pub from_id: PeerId,
    /// The receiver's own id.
    pub to_id: PeerId,
    /// The sender's own slot.
    pub origin_node: Node,
    /// The sender's counter (shared with its heartbeats).
    pub counter: i64,
    /// The sender's cursor for rows it receives.
    pub ack: i64,
    /// The receiver's cursor as the sender knows it.
    pub after: i64,
    /// The last of its own rows the sender scanned.
    pub through: i64,
    /// Sorted `(responsibility id, definition digest)` pairs the sender accepts rows for.
    pub accept: Vec<(String, String)>,
    /// The definition digest of each responsibility the rows name.
    pub defs: BTreeMap<String, String>,
    /// The sender's highest accepted grant sequence number.
    pub grant_ack: i64,
    /// Grant notices the issuer owes the joiner (0 from a joiner).
    pub grants_pending: i64,
    /// Whether the sender stopped at a cap.
    pub more: bool,
    /// The rows, in rising `seq` order.
    pub rows: Vec<FrameRow>,
    /// The sender's pairing key's signature over [`frame_signing_bytes`].
    pub sig: Signature,
}

fn int(n: i64) -> WireValue {
    WireValue::Int(n)
}

fn text(t: &str) -> WireValue {
    WireValue::Str(t.to_owned())
}

fn opt_text(t: Option<&String>) -> WireValue {
    t.map_or(WireValue::Null, |t| text(t))
}

fn object(pairs: Vec<(&str, WireValue)>) -> WireValue {
    WireValue::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn row_value(r: &FrameRow) -> WireValue {
    object(vec![
        ("at", int(r.at)),
        ("detail", WireValue::Object(r.detail.clone())),
        ("key", opt_text(r.key.as_ref())),
        ("kind", text(&r.kind)),
        ("occ", opt_text(r.occ.as_ref())),
        ("reason", opt_text(r.reason.as_ref())),
        ("rid", opt_text(r.rid.as_ref())),
        ("sched", r.sched.map_or(WireValue::Null, int)),
        ("seq", int(r.seq)),
        ("state", opt_text(r.state.as_ref())),
        ("token", r.token.map_or(WireValue::Null, int)),
    ])
}

fn frame_value(f: &PeerLogFrame, with_sig: bool) -> WireValue {
    let mut pairs = vec![
        (
            "accept",
            WireValue::List(
                f.accept
                    .iter()
                    .map(|(id, d)| WireValue::List(vec![text(id), text(d)]))
                    .collect(),
            ),
        ),
        ("ack", int(f.ack)),
        ("after", int(f.after)),
        ("counter", int(f.counter)),
        (
            "defs",
            WireValue::Object(f.defs.iter().map(|(k, v)| (k.clone(), text(v))).collect()),
        ),
        ("from_id", text(&f.from_id.to_string())),
        ("grant_ack", int(f.grant_ack)),
        ("grants_pending", int(f.grants_pending)),
        ("more", WireValue::Bool(f.more)),
        ("origin_node", text(f.origin_node.name())),
        (
            "rows",
            WireValue::List(f.rows.iter().map(row_value).collect()),
        ),
        ("through", int(f.through)),
        ("to_id", text(&f.to_id.to_string())),
        ("type", text("peer_log")),
        ("v", int(1)),
    ];
    if with_sig {
        pairs.push(("sig", text(f.sig.as_str())));
    }
    object(pairs)
}

/// The canonical bytes of a frame, `sig` included.
#[must_use]
pub fn encode_frame(frame: &PeerLogFrame) -> Vec<u8> {
    pairing_wire::encode_value(&frame_value(frame, true))
}

/// The bytes a frame signature covers: [`FRAME_DOMAIN`], then the canonical frame without `sig`.
#[must_use]
pub fn frame_signing_bytes(frame: &PeerLogFrame) -> Vec<u8> {
    let mut out = FRAME_DOMAIN.to_vec();
    out.extend(pairing_wire::encode_value(&frame_value(frame, false)));
    out
}

/// The unsigned refusal body: `{"ack":N,"code":CODE,"type":"peer_log_refusal","v":1}`, where
/// `ack` is the refusing node's cursor (a hint for `PEER_LOG_GAP`).
#[must_use]
pub fn log_refusal_body(code: PeerLogCode, ack: i64) -> Vec<u8> {
    pairing_wire::encode_value(&object(vec![
        ("ack", int(ack)),
        ("code", text(code.code())),
        ("type", text("peer_log_refusal")),
        ("v", int(1)),
    ]))
}

/// The code and `ack` of a refusal body, or `None` for anything else.
#[must_use]
pub fn parse_log_refusal(body: &[u8]) -> Option<(PeerLogCode, i64)> {
    let WireValue::Object(m) = pairing_wire::decode(body).ok()? else {
        return None;
    };
    let keys: Vec<&str> = m.keys().map(String::as_str).collect();
    if keys != ["ack", "code", "type", "v"]
        || m.get("type") != Some(&text("peer_log_refusal"))
        || m.get("v") != Some(&int(1))
    {
        return None;
    }
    let Some(WireValue::Str(code)) = m.get("code") else {
        return None;
    };
    let code = PeerLogCode::from_code(code).filter(|c| *c != PeerLogCode::Applied)?;
    let ack = counter_of(m.get("ack")?)?;
    Some((code, ack))
}

fn counter_of(v: &WireValue) -> Option<i64> {
    match v {
        WireValue::Int(n) if (0..=MAX_COUNTER).contains(n) => Some(*n),
        _ => None,
    }
}

fn is_rid(t: &str) -> bool {
    let b = t.as_bytes();
    (1..=40).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn is_digest(t: &str) -> bool {
    t.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

fn is_word(t: &str) -> bool {
    (1..=64).contains(&t.len()) && t.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
}

fn is_printable(t: &str, max: usize) -> bool {
    (1..=max).contains(&t.len()) && t.bytes().all(|c| (0x20..0x7f).contains(&c))
}

fn plain(v: &WireValue, depth: usize) -> bool {
    if depth > MAX_DETAIL_DEPTH {
        return false;
    }
    match v {
        WireValue::Null | WireValue::Bool(_) => true,
        WireValue::Int(n) => (-MAX_COUNTER..=MAX_COUNTER).contains(n),
        WireValue::Str(t) => t.len() <= MAX_DETAIL_TEXT && t.is_ascii(),
        WireValue::List(items) => {
            items.len() <= MAX_DETAIL_LIST && items.iter().all(|i| plain(i, depth + 1))
        }
        WireValue::Object(_) | WireValue::NonInteger => false,
    }
}

/// Whether a detail object keeps the closed key list, plain values and the byte cap.
#[must_use]
pub(super) fn detail_ok(detail: &BTreeMap<String, WireValue>) -> bool {
    detail
        .iter()
        .all(|(k, v)| DETAIL_KEYS.contains(&k.as_str()) && plain(v, 2))
        && pairing_wire::encode_value(&WireValue::Object(detail.clone())).len() <= MAX_DETAIL_BYTES
}

type Fields = BTreeMap<String, WireValue>;

fn opt<T>(m: &Fields, key: &str, f: impl Fn(&WireValue) -> Option<T>) -> Option<Option<T>> {
    match m.get(key)? {
        WireValue::Null => Some(None),
        v => f(v).map(Some),
    }
}

fn str_of(v: &WireValue) -> Option<&str> {
    match v {
        WireValue::Str(t) => Some(t),
        _ => None,
    }
}

fn int_in(v: &WireValue, lo: i64, hi: i64) -> Option<i64> {
    match v {
        WireValue::Int(n) if (lo..=hi).contains(n) => Some(*n),
        _ => None,
    }
}

fn row_of(v: &WireValue) -> Option<FrameRow> {
    let WireValue::Object(m) = v else {
        return None;
    };
    if !m.keys().map(String::as_str).eq(ROW_KEYS) {
        return None;
    }
    let owned = |pred: fn(&str) -> bool| {
        move |v: &WireValue| str_of(v).filter(|t| pred(t)).map(str::to_owned)
    };
    let WireValue::Object(detail) = m.get("detail")? else {
        return None;
    };
    if !detail_ok(detail) {
        return None;
    }
    let kind = str_of(m.get("kind")?)?;
    RecordKind::from_name(kind)?;
    Some(FrameRow {
        seq: int_in(m.get("seq")?, 1, MAX_COUNTER)?,
        kind: kind.to_owned(),
        rid: opt(m, "rid", owned(is_rid))?,
        occ: opt(m, "occ", owned(|t| is_printable(t, 64)))?,
        sched: opt(m, "sched", |v| int_in(v, 0, MAX_SCHED_MS))?,
        state: opt(m, "state", owned(is_word))?,
        reason: opt(m, "reason", owned(is_word))?,
        key: opt(m, "key", owned(|t| is_printable(t, 128)))?,
        token: opt(m, "token", |v| int_in(v, 1, MAX_COUNTER))?,
        detail: detail.clone(),
        at: int_in(m.get("at")?, 0, MAX_AT_MS)?,
    })
}

/// The envelope without its rows (the rows are checked after their count).
fn envelope(m: &Fields) -> Option<(PeerLogFrame, &Vec<WireValue>)> {
    if !m.keys().map(String::as_str).eq(FRAME_KEYS)
        || m.get("v")? != &int(1)
        || m.get("type")? != &text("peer_log")
    {
        return None;
    }
    let peer = |key: &str| str_of(m.get(key)?).and_then(PeerId::from_hex);
    let count = |key: &str| counter_of(m.get(key)?);
    let WireValue::List(accept_raw) = m.get("accept")? else {
        return None;
    };
    if accept_raw.len() > MAX_ACCEPT {
        return None;
    }
    let mut accept = Vec::with_capacity(accept_raw.len());
    for pair in accept_raw {
        let WireValue::List(p) = pair else {
            return None;
        };
        let [WireValue::Str(id), WireValue::Str(d)] = p.as_slice() else {
            return None;
        };
        if !is_rid(id) || !is_digest(d) {
            return None;
        }
        accept.push((id.clone(), d.clone()));
    }
    if !accept.windows(2).all(|w| w[0].0 < w[1].0) {
        return None;
    }
    let WireValue::Object(defs_raw) = m.get("defs")? else {
        return None;
    };
    if defs_raw.len() > MAX_ACCEPT {
        return None;
    }
    let mut defs = BTreeMap::new();
    for (k, v) in defs_raw {
        let d = str_of(v).filter(|d| is_rid(k) && is_digest(d))?;
        defs.insert(k.clone(), d.to_owned());
    }
    let WireValue::Bool(more) = m.get("more")? else {
        return None;
    };
    let WireValue::List(rows) = m.get("rows")? else {
        return None;
    };
    let frame = PeerLogFrame {
        from_id: peer("from_id")?,
        to_id: peer("to_id")?,
        origin_node: Node::from_name(str_of(m.get("origin_node")?)?)?,
        counter: count("counter")?,
        ack: count("ack")?,
        after: count("after")?,
        through: count("through")?,
        accept,
        defs,
        grant_ack: count("grant_ack")?,
        grants_pending: count("grants_pending")?,
        more: *more,
        rows: Vec::new(),
        sig: Signature::from_wire(str_of(m.get("sig")?)?)?,
    };
    Some((frame, rows))
}

/// Bytes to a checked frame: the size, the envelope's exact shape, the row count, then every row
/// (rising seqs after `after` and at most `through`, known kinds, plain details).
///
/// # Errors
/// `PEER_LOG_TOO_LARGE`, `PEER_LOG_SCHEMA_REFUSED` or `PEER_LOG_BATCH_TOO_LARGE`, by the first
/// failing check.
pub fn decode_frame(bytes: &[u8]) -> Result<PeerLogFrame, PeerLogCode> {
    if bytes.len() > MAX_BODY_BYTES {
        return Err(PeerLogCode::TooLarge);
    }
    let Ok(WireValue::Object(m)) = pairing_wire::decode(bytes) else {
        return Err(PeerLogCode::SchemaRefused);
    };
    let (mut frame, rows) = envelope(&m).ok_or(PeerLogCode::SchemaRefused)?;
    if rows.len() > MAX_FRAME_ROWS {
        return Err(PeerLogCode::BatchTooLarge);
    }
    for r in rows {
        frame
            .rows
            .push(row_of(r).ok_or(PeerLogCode::SchemaRefused)?);
    }
    let rising = frame.rows.windows(2).all(|w| w[0].seq < w[1].seq);
    let bounded = frame.through >= frame.after
        && frame.rows.first().is_none_or(|r| r.seq > frame.after)
        && frame.rows.last().is_none_or(|r| r.seq <= frame.through);
    if !rising || !bounded {
        return Err(PeerLogCode::SchemaRefused);
    }
    Ok(frame)
}

/// The exact byte count of a frame being filled (B2): it starts at the encoded length of the
/// frame as given (its `sig` is always 86 characters, its `through` should already be the last
/// scanned seq) and adds each row's exact encoded bytes, its comma and the bytes of its `defs`
/// entry when the responsibility is new to the frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameBudget {
    size: usize,
}

impl FrameBudget {
    /// The budget of `frame` as it stands.
    #[must_use]
    pub fn new(frame: &PeerLogFrame) -> Self {
        Self {
            size: encode_frame(frame).len(),
        }
    }

    /// The encoded size so far.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// The bytes `row` (with its definition `def`) would add to `frame`.
    #[must_use]
    pub fn cost(
        &self,
        frame: &PeerLogFrame,
        row: &FrameRow,
        def: Option<&(String, String)>,
    ) -> usize {
        let mut cost =
            pairing_wire::encode_value(&row_value(row)).len() + usize::from(!frame.rows.is_empty());
        if let Some((rid, digest)) = def {
            if !frame.defs.contains_key(rid) {
                let entry = pairing_wire::encode_value(&object(vec![(rid.as_str(), text(digest))]));
                cost += entry.len() - 2 + usize::from(!frame.defs.is_empty());
            }
        }
        cost
    }

    /// Adds `row` (and its definition) to `frame` when the frame stays at most 65,536 bytes and
    /// 128 rows; `false` (and nothing added) otherwise.
    pub fn try_add(
        &mut self,
        frame: &mut PeerLogFrame,
        row: FrameRow,
        def: Option<&(String, String)>,
    ) -> bool {
        if frame.rows.len() >= MAX_FRAME_ROWS {
            return false;
        }
        let cost = self.cost(frame, &row, def);
        if self.size + cost > MAX_BODY_BYTES {
            return false;
        }
        self.size += cost;
        if let Some((rid, digest)) = def {
            frame
                .defs
                .entry(rid.clone())
                .or_insert_with(|| digest.clone());
        }
        frame.rows.push(row);
        true
    }
}
