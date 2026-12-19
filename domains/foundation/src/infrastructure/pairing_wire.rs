//! The pairing wire adapter (ADR 0159, Slice 8b): bytes to a checked [`WireValue`] and a
//! [`Message`] back to its canonical bytes.
//!
//! [`decode`] is a small strict JSON reader (the crate has no `serde` derive, so a visitor is not
//! available). It refuses, each as `SCHEMA_REFUSED`, more than [`MAX_BYTES`] bytes, any byte
//! outside ASCII, a duplicate object key, an integer outside `i64`, a `\u` escape outside ASCII,
//! a leading zero and trailing bytes; it maps every other number to [`WireValue::NonInteger`];
//! and it stops at depth 65 with `SELF_REPLICATION_REFUSED`, the domain's G2 rule, before
//! building anything deeper, so recursion is bounded at 66 frames. [`encode`] writes keys sorted
//! by bytes, no whitespace, integers in decimal and times as `YYYY-MM-DDTHH:MM:SSZ`.

use std::collections::BTreeMap;

use crate::domain::pairing::{
    EffectClass, EpochSeconds, MAX_DEPTH, Message, NodeRole, OfferId, PublicKey, Refusal,
    WireValue, epoch_seconds,
};
use crate::infrastructure::{base64url_decode, base64url_encode};

/// The largest message accepted, in bytes.
pub const MAX_BYTES: usize = 65_536;

/// Bytes to a checked wire value. The domain's `parse` runs next.
///
/// # Errors
/// `SCHEMA_REFUSED` for every malformed input, `SELF_REPLICATION_REFUSED` for nesting deeper than
/// the domain allows.
pub fn decode(bytes: &[u8]) -> Result<WireValue, Refusal> {
    if bytes.len() > MAX_BYTES || !bytes.is_ascii() {
        return Err(Refusal::SchemaRefused);
    }
    let mut reader = Reader { bytes, at: 0 };
    let value = reader.value(0)?;
    reader.skip_space();
    if reader.at != bytes.len() {
        return Err(Refusal::SchemaRefused);
    }
    Ok(value)
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, word: &[u8]) -> Result<(), Refusal> {
        if self.bytes[self.at..].starts_with(word) {
            self.at += word.len();
            return Ok(());
        }
        Err(Refusal::SchemaRefused)
    }

    fn value(&mut self, depth: usize) -> Result<WireValue, Refusal> {
        if depth > MAX_DEPTH {
            return Err(Refusal::SelfReplicationRefused);
        }
        self.skip_space();
        match self.peek().ok_or(Refusal::SchemaRefused)? {
            b'{' => self.object(depth),
            b'[' => self.list(depth),
            b'"' => self.string().map(WireValue::Str),
            b't' => self.eat(b"true").map(|()| WireValue::Bool(true)),
            b'f' => self.eat(b"false").map(|()| WireValue::Bool(false)),
            b'n' => self.eat(b"null").map(|()| WireValue::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(Refusal::SchemaRefused),
        }
    }

    fn object(&mut self, depth: usize) -> Result<WireValue, Refusal> {
        self.at += 1;
        let mut map = BTreeMap::new();
        self.skip_space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(WireValue::Object(map));
        }
        loop {
            self.skip_space();
            if self.peek() != Some(b'"') {
                return Err(Refusal::SchemaRefused);
            }
            let key = self.string()?;
            self.skip_space();
            self.eat(b":")?;
            let child = self.value(depth + 1)?;
            if map.insert(key, child).is_some() {
                return Err(Refusal::SchemaRefused);
            }
            self.skip_space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(WireValue::Object(map));
                }
                _ => return Err(Refusal::SchemaRefused),
            }
        }
    }

    fn list(&mut self, depth: usize) -> Result<WireValue, Refusal> {
        self.at += 1;
        let mut items = Vec::new();
        self.skip_space();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(WireValue::List(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(WireValue::List(items));
                }
                _ => return Err(Refusal::SchemaRefused),
            }
        }
    }

    fn string(&mut self) -> Result<String, Refusal> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let b = self.peek().ok_or(Refusal::SchemaRefused)?;
            self.at += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let escaped = self.peek().ok_or(Refusal::SchemaRefused)?;
                    self.at += 1;
                    out.push(match escaped {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.ascii_escape()?,
                        _ => return Err(Refusal::SchemaRefused),
                    });
                }
                0x00..=0x1f => return Err(Refusal::SchemaRefused),
                _ => out.push(char::from(b)),
            }
        }
    }

    /// The four hex digits of a `\u` escape; only an ASCII code point is accepted.
    fn ascii_escape(&mut self) -> Result<char, Refusal> {
        let digits = self
            .bytes
            .get(self.at..self.at + 4)
            .ok_or(Refusal::SchemaRefused)?;
        self.at += 4;
        let code = digits.iter().try_fold(0u32, |acc, d| {
            char::from(*d)
                .to_digit(16)
                .map(|n| acc * 16 + n)
                .ok_or(Refusal::SchemaRefused)
        })?;
        u8::try_from(code)
            .ok()
            .filter(u8::is_ascii)
            .map(char::from)
            .ok_or(Refusal::SchemaRefused)
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }

    fn number(&mut self) -> Result<WireValue, Refusal> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let int_start = self.at;
        let n = self.digits();
        if n == 0 || (n > 1 && self.bytes[int_start] == b'0') {
            return Err(Refusal::SchemaRefused);
        }
        let mut integer = true;
        if self.peek() == Some(b'.') {
            self.at += 1;
            if self.digits() == 0 {
                return Err(Refusal::SchemaRefused);
            }
            integer = false;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return Err(Refusal::SchemaRefused);
            }
            integer = false;
        }
        if !integer {
            return Ok(WireValue::NonInteger);
        }
        std::str::from_utf8(&self.bytes[start..self.at])
            .ok()
            .and_then(|t| t.parse::<i64>().ok())
            .map(WireValue::Int)
            .ok_or(Refusal::SchemaRefused)
    }
}

/// A JSON tree with sorted keys, the shape both [`encode`] and [`signing_bytes`] write.
enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    List(Vec<Json>),
    Object(BTreeMap<&'static str, Json>),
}

fn s(text: impl Into<String>) -> Json {
    Json::Str(text.into())
}

fn time(at: EpochSeconds) -> Json {
    Json::Str(rfc3339(at))
}

fn words<T: Copy>(items: &[T], word: fn(T) -> &'static str) -> Json {
    Json::List(items.iter().map(|w| s(word(*w))).collect())
}

/// The message as a sorted tree; `with_sig` false leaves the `sig` key out.
fn tree(message: &Message, with_sig: bool) -> Json {
    let mut m: BTreeMap<&'static str, Json> = BTreeMap::new();
    m.insert("v", Json::Int(crate::domain::pairing::WIRE_VERSION));
    let mut sig = None;
    let kind = match message {
        Message::JoinRequest {
            offer_id,
            joiner_pub,
            joiner_nonce,
            joiner_label,
            proof,
        } => {
            m.insert("offer_id", s(offer_id.as_str()));
            m.insert("joiner_pub", s(joiner_pub.as_str()));
            m.insert("joiner_nonce", s(joiner_nonce.as_str()));
            m.insert("joiner_label", s(joiner_label.as_str()));
            m.insert("proof", s(proof.to_string()));
            "join_request"
        }
        Message::JoinAccept {
            offer_id,
            issuer_pub,
            issuer_nonce,
            proof,
        } => {
            m.insert("offer_id", s(offer_id.as_str()));
            m.insert("issuer_pub", s(issuer_pub.as_str()));
            m.insert("issuer_nonce", s(issuer_nonce.as_str()));
            m.insert("proof", s(proof.to_string()));
            "join_accept"
        }
        Message::OwnerConfirm {
            offer_id,
            sas_match,
            owner_proof,
        } => {
            m.insert("offer_id", s(offer_id.as_str()));
            m.insert("sas_match", Json::Bool(*sas_match));
            m.insert("owner_proof", Json::Bool(*owner_proof));
            "owner_confirm"
        }
        Message::PinConfirm {
            offer_id,
            issuer_pub,
            joiner_pub,
            confirmed_at,
            sig: signature,
        } => {
            m.insert("offer_id", s(offer_id.as_str()));
            m.insert("issuer_pub", s(issuer_pub.as_str()));
            m.insert("joiner_pub", s(joiner_pub.as_str()));
            m.insert("confirmed_at", time(*confirmed_at));
            sig = Some(signature.as_str());
            "pin_confirm"
        }
        Message::CapabilityAdvertisement(c) => {
            m.insert("node_id", s(c.node_id.to_string()));
            m.insert("seq", Json::Int(c.seq));
            m.insert("issued_at", time(c.issued_at));
            m.insert("os", s(c.os.as_str()));
            m.insert("arch", s(c.arch.as_str()));
            m.insert("ram_mb", Json::Int(c.ram_mb));
            m.insert("gpu_kind", s(c.gpu_kind.as_str()));
            m.insert(
                "loopback_models",
                Json::List(c.loopback_models.iter().map(|n| s(n.as_str())).collect()),
            );
            m.insert("preemption_policy", s(c.preemption_policy.as_str()));
            m.insert("roles", words(&c.roles, NodeRole::as_str));
            m.insert(
                "effect_classes",
                words(&c.effect_classes, EffectClass::as_str),
            );
            m.insert("authority", s(c.authority.as_str()));
            // The domain keeps only the count; any claim is refused, so its content is moot.
            m.insert(
                "grants",
                Json::List(
                    std::iter::repeat_with(|| Json::Null)
                        .take(c.grants)
                        .collect(),
                ),
            );
            sig = Some(c.sig.as_str());
            "capability_advertisement"
        }
        Message::GrantNotice {
            grant_id,
            node_id,
            responsibility_id,
            effect_classes,
            not_after,
            seq,
            owner_proof_ref,
            sig: signature,
        } => {
            m.insert("grant_id", s(grant_id.as_str()));
            m.insert("node_id", s(node_id.to_string()));
            m.insert("responsibility_id", s(responsibility_id.as_str()));
            m.insert("effect_classes", words(effect_classes, EffectClass::as_str));
            m.insert("not_after", time(*not_after));
            m.insert("seq", Json::Int(*seq));
            m.insert("owner_proof_ref", s(owner_proof_ref.to_string()));
            sig = Some(signature.as_str());
            "grant_notice"
        }
        Message::Heartbeat {
            node_id,
            peer_id,
            counter,
            sent_at,
            software_version,
            schema_version,
            role,
            status,
            sig: signature,
        } => {
            m.insert("node_id", s(node_id.to_string()));
            m.insert("peer_id", s(peer_id.to_string()));
            m.insert("counter", Json::Int(*counter));
            m.insert("sent_at", time(*sent_at));
            m.insert("software_version", s(software_version.as_str()));
            m.insert("schema_version", Json::Int(*schema_version));
            m.insert("role", s(role.as_str()));
            m.insert("status", s(status.as_str()));
            sig = Some(signature.as_str());
            "heartbeat"
        }
        Message::Revoke {
            node_id,
            revoked_by,
            reason,
            seq,
            sig: signature,
        } => {
            m.insert("node_id", s(node_id.to_string()));
            m.insert("revoked_by", s(revoked_by.to_string()));
            m.insert("reason", s(reason.as_str()));
            m.insert("seq", Json::Int(*seq));
            sig = Some(signature.as_str());
            "revoke"
        }
        Message::Refusal { code, reference } => {
            m.insert("code", s(code.as_str()));
            m.insert("ref", s(reference.as_str()));
            "refusal"
        }
    };
    m.insert("type", s(kind));
    if let (Some(signature), true) = (sig, with_sig) {
        m.insert("sig", s(signature));
    }
    Json::Object(m)
}

fn write(json: &Json, out: &mut Vec<u8>) {
    match json {
        Json::Null => out.extend_from_slice(b"null"),
        Json::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Json::Int(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Json::Str(text) => write_str(text, out),
        Json::List(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write(item, out);
            }
            out.push(b']');
        }
        Json::Object(map) => {
            out.push(b'{');
            for (i, (key, item)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_str(key, out);
                out.push(b':');
                write(item, out);
            }
            out.push(b'}');
        }
    }
}

/// Every wire text is checked ASCII without quotes or backslashes, so escaping is a fallback.
fn write_str(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in text.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c as u8),
            c => out.extend_from_slice(format!("\\u{:04x}", u32::from(c)).as_bytes()),
        }
    }
    out.push(b'"');
}

/// The canonical bytes of a message, `sig` included.
#[must_use]
pub fn encode(message: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    write(&tree(message, true), &mut out);
    out
}

/// The bytes a signature covers: the canonical JSON of the message without its `sig` key.
#[must_use]
pub fn signing_bytes(message: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    write(&tree(message, false), &mut out);
    out
}

/// The bytes a grant notice's `owner_proof_ref` digests (Slice 8d, section 3): the canonical
/// JSON of the message without its `sig` and `owner_proof_ref` keys. For any other message it is
/// the same as [`signing_bytes`].
#[must_use]
pub fn grant_ref_bytes(message: &Message) -> Vec<u8> {
    let mut t = tree(message, false);
    if let Json::Object(m) = &mut t {
        m.remove("owner_proof_ref");
    }
    let mut out = Vec::new();
    write(&t, &mut out);
    out
}

/// The canonical bytes of a checked wire value (Slice 8d, the peer log frame): object keys sorted
/// by bytes, no whitespace, integers in decimal, the same string escaping as [`encode`]. A
/// [`WireValue::NonInteger`] (which no checked frame carries) is written as `null`.
#[must_use]
pub fn encode_value(value: &WireValue) -> Vec<u8> {
    let mut out = Vec::new();
    write_value(value, &mut out);
    out
}

fn write_value(value: &WireValue, out: &mut Vec<u8>) {
    match value {
        WireValue::Null | WireValue::NonInteger => out.extend_from_slice(b"null"),
        WireValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        WireValue::Int(n) => out.extend_from_slice(n.to_string().as_bytes()),
        WireValue::Str(text) => write_str(text, out),
        WireValue::List(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(item, out);
            }
            out.push(b']');
        }
        WireValue::Object(map) => {
            out.push(b'{');
            for (i, (key, item)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_str(key, out);
                out.push(b':');
                write_value(item, out);
            }
            out.push(b'}');
        }
    }
}

/// The body of `GET /v1/pairing/hello` (Slice 8c, 2.2), canonical:
/// `{"expires_at","issuer_pub","offer_id","v"}`.
#[must_use]
pub fn encode_hello(
    offer_id: &OfferId,
    issuer_pub: &PublicKey,
    expires_at: EpochSeconds,
) -> Vec<u8> {
    let mut m: BTreeMap<&'static str, Json> = BTreeMap::new();
    m.insert("v", Json::Int(crate::domain::pairing::WIRE_VERSION));
    m.insert("offer_id", s(offer_id.as_str()));
    m.insert("issuer_pub", s(issuer_pub.as_str()));
    m.insert("expires_at", time(expires_at));
    let mut out = Vec::new();
    write(&Json::Object(m), &mut out);
    out
}

/// `YYYY-MM-DDTHH:MM:SSZ` exactly (a real calendar time) as seconds since the epoch; `None`
/// for anything else. The `pair grant --until` parser (Slice 8d).
#[must_use]
pub fn utc_seconds(text: &str) -> Option<EpochSeconds> {
    epoch_seconds(text)
}

/// A hello body read back: exactly the four keys, version 1, a 16-byte offer id, a canonical
/// 32-byte key (no spare bits) and a real time. `None` for anything else.
#[must_use]
pub fn decode_hello(bytes: &[u8]) -> Option<(OfferId, PublicKey, EpochSeconds)> {
    let WireValue::Object(map) = decode(bytes).ok()? else {
        return None;
    };
    let text = |key: &str| match map.get(key) {
        Some(WireValue::Str(t)) => Some(t.as_str()),
        _ => None,
    };
    let version = map.get("v") == Some(&WireValue::Int(crate::domain::pairing::WIRE_VERSION));
    if map.len() != 4 || !version {
        return None;
    }
    let canonical = |t: &str, n: usize| {
        base64url_decode(t).is_some_and(|raw| raw.len() == n && base64url_encode(&raw) == t)
    };
    let offer = text("offer_id").filter(|t| canonical(t, 16))?;
    let key = text("issuer_pub").filter(|t| canonical(t, 32))?;
    Some((
        OfferId::from_wire(offer)?,
        PublicKey::from_wire(key)?,
        epoch_seconds(text("expires_at")?)?,
    ))
}

/// `YYYY-MM-DDTHH:MM:SSZ` for seconds since the epoch (civil from days, proleptic Gregorian).
fn rfc3339(at: EpochSeconds) -> String {
    let days = at.0.div_euclid(86_400);
    let secs = at.0.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3_600,
        secs % 3_600 / 60,
        secs % 60
    )
}
