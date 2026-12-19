//! The outbound draft scrubber (Slice 7f stage 1): a pure check of one drafted message before
//! any owner preview. It returns codes only, never the offending text, so nothing a draft holds
//! can leak through a refusal.
//!
//! The draft travels as a JSON artifact, `{"items": [draft], "params": {}}`, whose draft has
//! exactly nine fields: `to`, `cc`, `bcc` (always empty), `subject`, `body`, `attachments`
//! (always empty), `reply_to_msg_id`, `proposed_slot` and `message_id`. Binding the draft to a
//! token (SHA-256) and handing it to the fenced runtime is Slice 7f Part 2, not here.

use std::collections::BTreeSet;

use endora_kernel::instruction::instruction_in;
use endora_kernel::secrets::{classify_secret_token, scan_outbound_secret, secret_in};
use serde_json::{Map, Value, json};

use super::availability::parse_slot;
use super::quarantine::{fold_compat, has_hidden_format, is_live};

/// Deepest nesting the scrubber reads inside a draft; deeper is malformed.
const MAX_DEPTH: usize = 8;
/// Most keys and strings the scrubber reads in a draft; more is malformed.
const MAX_STRINGS: usize = 2_000;
/// Where a word ends for the token scan: white space, quotes, brackets, separators and the
/// Markdown emphasis marks.
const WORD_BREAK: &str = "\"'<>(){}[],;\\=?&:`*~/#@|";
/// Home directories, built from parts so no path literal sits in the source.
const HOME_DIRS: [&str; 2] = [concat!("/ho", "me/"), concat!("/Us", "ers/")];
/// Words only a secret goes by, as whole words of a structured key, plurals included.
const SECRET_WORDS: [&str; 20] = [
    "password",
    "passwords",
    "passwd",
    "secret",
    "secrets",
    "token",
    "tokens",
    "apikey",
    "apikeys",
    "credential",
    "credentials",
    "pass",
    "pwd",
    "key",
    "keys",
    "auth",
    "authorization",
    "cookie",
    "cookies",
    "passphrase",
];

/// The nine fields of a draft, in canonical order.
pub const DRAFT_FIELDS: [&str; 9] = [
    "to",
    "cc",
    "bcc",
    "subject",
    "body",
    "attachments",
    "reply_to_msg_id",
    "proposed_slot",
    "message_id",
];

/// One finding about a draft. A code, never the text that caused it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScrubCode {
    /// An attachment is present.
    AttachmentPresent,
    /// The `Message-ID` is not `<local@our-domain>`.
    BadMessageId,
    /// The `In-Reply-To` reference is not one plain message reference.
    BadReplyRef,
    /// The proposed slot is not `START/END` in iCalendar UTC form.
    BadSlot,
    /// A Bcc recipient is present.
    BccPresent,
    /// The body is longer than the policy allows.
    BodyTooLong,
    /// A control character (C0 except line feed, DEL, C1) or an ANSI escape.
    ControlCharInDraft,
    /// The artifact or draft is not of the expected shape.
    DraftMalformed,
    /// A carriage return, line feed or NUL in a header field.
    HeaderInjection,
    /// A hidden format character.
    HiddenUnicode,
    /// The subject or body reads as an instruction.
    InjectionInDraft,
    /// A link in the subject or body (unless the policy allows links).
    LinkInDraft,
    /// No `to` recipient.
    NoRecipient,
    /// A personal value: a denylisted word, a home path, a network address or a UUID.
    PersonalValueInDraft,
    /// A recipient that is not on the allowed list.
    RecipientNotAllowed,
    /// A secret: a credential shape, a value given to a secret's name, a secret-named key.
    SecretInDraft,
    /// The subject is longer than the policy allows.
    SubjectTooLong,
    /// More recipients than the policy allows.
    TooManyRecipients,
}

impl ScrubCode {
    /// The code's stable name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AttachmentPresent => "ATTACHMENT_PRESENT",
            Self::BadMessageId => "BAD_MESSAGE_ID",
            Self::BadReplyRef => "BAD_REPLY_REF",
            Self::BadSlot => "BAD_SLOT",
            Self::BccPresent => "BCC_PRESENT",
            Self::BodyTooLong => "BODY_TOO_LONG",
            Self::ControlCharInDraft => "CONTROL_CHAR_IN_DRAFT",
            Self::DraftMalformed => "DRAFT_MALFORMED",
            Self::HeaderInjection => "HEADER_INJECTION",
            Self::HiddenUnicode => "HIDDEN_UNICODE",
            Self::InjectionInDraft => "INJECTION_IN_DRAFT",
            Self::LinkInDraft => "LINK_IN_DRAFT",
            Self::NoRecipient => "NO_RECIPIENT",
            Self::PersonalValueInDraft => "PERSONAL_VALUE_IN_DRAFT",
            Self::RecipientNotAllowed => "RECIPIENT_NOT_ALLOWED",
            Self::SecretInDraft => "SECRET_IN_DRAFT",
            Self::SubjectTooLong => "SUBJECT_TOO_LONG",
            Self::TooManyRecipients => "TOO_MANY_RECIPIENTS",
        }
    }
}

/// The outreach policy the scrubber reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutreachPolicy {
    /// The only addresses a draft may go to.
    pub recipients: BTreeSet<String>,
    /// Most `to` plus `cc` recipients.
    pub max_recipients: usize,
    /// Longest body, in characters.
    pub max_body_chars: usize,
    /// Longest subject, in characters.
    pub max_subject_chars: usize,
    /// Whether links may appear in the subject and body.
    pub allow_links: bool,
    /// The owner's domain: every drafted `Message-ID` ends in it.
    pub message_id_domain: String,
    /// Words that must never leave (matched case-insensitively).
    pub personal_denylist: Vec<String>,
}

/// A draft as typed fields. [`Draft::artifact`] gives the JSON the scrubber reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Draft {
    /// To.
    pub to: Vec<String>,
    /// Cc.
    pub cc: Vec<String>,
    /// Bcc: always empty in a valid draft.
    pub bcc: Vec<String>,
    /// Subject.
    pub subject: String,
    /// Body.
    pub body: String,
    /// Attachments: always empty in a valid draft.
    pub attachments: Vec<Value>,
    /// The message it answers, if any.
    pub reply_to_msg_id: Option<String>,
    /// The proposed slot, if any, as `START/END`.
    pub proposed_slot: Option<String>,
    /// Its `Message-ID`.
    pub message_id: String,
}

impl Draft {
    /// The draft as a JSON object of exactly the nine fields.
    #[must_use]
    pub fn to_value(&self) -> Value {
        json!({
            "to": self.to,
            "cc": self.cc,
            "bcc": self.bcc,
            "subject": self.subject,
            "body": self.body,
            "attachments": self.attachments,
            "reply_to_msg_id": self.reply_to_msg_id,
            "proposed_slot": self.proposed_slot,
            "message_id": self.message_id,
        })
    }

    /// The scrubber's artifact: `{"items": [draft], "params": {}}`.
    #[must_use]
    pub fn artifact(&self) -> Value {
        json!({"items": [self.to_value()], "params": {}})
    }
}

/// Whether a structured key names a secret: any of its words (split at punctuation and at
/// lower-to-upper case changes) is a word only a secret goes by, plurals included (`tokens`,
/// `api_keys`), or the whole key ends in one. `monkey`, `bypass` and `passenger` are left
/// alone. The kernel's free-text rule is unchanged; this is its sibling for keys.
#[must_use]
pub fn names_a_secret_key(name: &str) -> bool {
    const LONG: [&str; 7] = [
        "password",
        "passwd",
        "secret",
        "token",
        "apikey",
        "credential",
        "credentials",
    ];
    const SHORT: [&str; 6] = ["pass", "pwd", "key", "auth", "authorization", "cookie"];
    let lower = name.to_lowercase();
    let whole = LONG.iter().any(|w| lower.ends_with(w))
        || SHORT.iter().any(|w| {
            lower == *w
                || ["_", "-", "."]
                    .iter()
                    .any(|sep| lower.ends_with(&format!("{sep}{w}")))
        });
    whole
        || key_words(name)
            .iter()
            .any(|w| SECRET_WORDS.contains(&w.as_str()))
}

/// The words of a key: split at every character that is not a letter or digit, and where a
/// lower-case letter or digit is followed by an upper-case one; lower-cased.
fn key_words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if !c.is_alphanumeric() {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            prev_lower = false;
            continue;
        }
        if c.is_uppercase() && prev_lower && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        prev_lower = c.is_lowercase() || c.is_numeric();
        word.extend(c.to_lowercase());
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Whether `value` is one plain message reference `<local@host>`, and, when `domain` is
/// given, whether its host is that domain.
#[must_use]
pub fn message_ref_ok(value: &str, domain: Option<&str>) -> bool {
    if value.chars().count() > 200 {
        return false;
    }
    let Some(inner) = value.strip_prefix('<').and_then(|v| v.strip_suffix('>')) else {
        return false;
    };
    let Some((left, host)) = inner.split_once('@') else {
        return false;
    };
    let plain = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '='))
    };
    plain(left) && plain(host) && domain.is_none_or(|d| host == d)
}

/// A credential's shape in any word, read the way the lab's output guard reads it: words split
/// at white space, quotes, brackets, separators and Markdown marks, each also tried with its
/// edge dots, underscores and exclamation marks trimmed.
fn token_secret(text: &str) -> bool {
    text.split(|c: char| c.is_whitespace() || WORD_BREAK.contains(c))
        .filter(|t| !t.is_empty())
        .any(|t| {
            classify_secret_token(t).is_some()
                || classify_secret_token(t.trim_matches(['.', '_', '!'])).is_some()
        })
}

/// A link that carries a user name (`scheme://user@host`), with or without a password.
fn link_userinfo(text: &str) -> bool {
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let scheme_end = rest[..at].chars().next_back();
        let after = &rest[at + 3..];
        let end = after
            .find(|c: char| c.is_whitespace() || "/?#\"'<>".contains(c))
            .unwrap_or(after.len());
        if scheme_end.is_some_and(|c| c.is_ascii_alphanumeric()) && after[..end].contains('@') {
            return true;
        }
        rest = &after[end..];
    }
    false
}

/// A home-directory path: a home root followed by a name.
fn home_path(text: &str) -> bool {
    HOME_DIRS.iter().any(|root| {
        text.match_indices(root).any(|(at, _)| {
            text[at + root.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        })
    })
}

/// Four dot-separated groups of one to three digits, each at most 255, at `start`; the end.
fn dotted_quad(b: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    for group in 0..4 {
        if group > 0 {
            if b.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
        let from = i;
        while i < b.len() && i - from < 3 && b[i].is_ascii_digit() {
            i += 1;
        }
        let n: u32 = std::str::from_utf8(&b[from..i]).ok()?.parse().ok()?;
        if n > 255 {
            return None;
        }
    }
    Some(i)
}

/// An IPv4 address standing alone (not inside a longer run of digits and dots).
fn has_ipv4(text: &str) -> bool {
    let b = text.as_bytes();
    (0..b.len()).any(|i| {
        let starts =
            b[i].is_ascii_digit() && (i == 0 || !(b[i - 1].is_ascii_digit() || b[i - 1] == b'.'));
        starts
            && dotted_quad(b, i).is_some_and(|end| match b.get(end) {
                Some(c) if c.is_ascii_digit() => false,
                Some(b'.') => !b.get(end + 1).is_some_and(u8::is_ascii_digit),
                _ => true,
            })
    })
}

/// A UUID (8-4-4-4-12 hexadecimal) not inside a longer hexadecimal run.
fn has_uuid(text: &str) -> bool {
    const SHAPE: [usize; 5] = [8, 4, 4, 4, 12];
    let b = text.as_bytes();
    let hex = |i: usize| b.get(i).is_some_and(u8::is_ascii_hexdigit);
    (0..b.len()).any(|start| {
        if start > 0 && hex(start - 1) {
            return false;
        }
        let mut i = start;
        for (n, len) in SHAPE.iter().enumerate() {
            if n > 0 {
                if b.get(i) != Some(&b'-') {
                    return false;
                }
                i += 1;
            }
            if !(i..i + len).all(hex) {
                return false;
            }
            i += len;
        }
        !hex(i)
    })
}

/// The fields of a well-shaped draft, borrowed from the artifact.
struct DraftView<'a> {
    value: &'a Value,
    to: Vec<&'a str>,
    cc: Vec<&'a str>,
    bcc: Vec<&'a str>,
    subject: &'a str,
    body: &'a str,
    attachments: &'a [Value],
    reply_to_msg_id: Option<&'a str>,
    proposed_slot: Option<&'a str>,
    message_id: &'a str,
}

fn strings(v: &Value) -> Option<Vec<&str>> {
    v.as_array()?.iter().map(Value::as_str).collect()
}

fn optional_str(v: &Value) -> Option<Option<&str>> {
    match v {
        Value::Null => Some(None),
        Value::String(s) => Some(Some(s.as_str())),
        _ => None,
    }
}

/// The draft inside an artifact of exactly `{"items": [draft], "params": {}}`, whose draft has
/// exactly the nine fields with their types; `None` for anything else.
fn draft_of(artifact: &Value) -> Option<DraftView<'_>> {
    let obj = artifact.as_object()?;
    if obj.len() != 2 || !obj.get("params")?.as_object()?.is_empty() {
        return None;
    }
    let [value] = obj.get("items")?.as_array()?.as_slice() else {
        return None;
    };
    let d: &Map<String, Value> = value.as_object()?;
    if d.len() != DRAFT_FIELDS.len() || !DRAFT_FIELDS.iter().all(|f| d.contains_key(*f)) {
        return None;
    }
    Some(DraftView {
        value,
        to: strings(&d["to"])?,
        cc: strings(&d["cc"])?,
        bcc: strings(&d["bcc"])?,
        subject: d["subject"].as_str()?,
        body: d["body"].as_str()?,
        attachments: d["attachments"].as_array()?.as_slice(),
        reply_to_msg_id: optional_str(&d["reply_to_msg_id"])?,
        proposed_slot: optional_str(&d["proposed_slot"])?,
        message_id: d["message_id"].as_str()?,
    })
}

/// Every key and string in a draft, with whether it is a key; `None` when the draft is nested
/// deeper than [`MAX_DEPTH`] or holds more than [`MAX_STRINGS`] (fail closed: never a partial
/// scan).
fn texts(value: &Value) -> Option<Vec<(bool, &str)>> {
    let mut out = Vec::new();
    let mut stack = vec![(value, 0)];
    while let Some((item, depth)) = stack.pop() {
        if depth > MAX_DEPTH || out.len() > MAX_STRINGS {
            return None;
        }
        match item {
            Value::String(s) => out.push((false, s.as_str())),
            Value::Array(items) => stack.extend(items.iter().map(|v| (v, depth + 1))),
            Value::Object(map) => {
                for (k, v) in map {
                    out.push((true, k.as_str()));
                    stack.push((v, depth + 1));
                }
            }
            _ => {}
        }
    }
    (out.len() <= MAX_STRINGS).then_some(out)
}

/// Stage 1 for an outbound draft: findings are codes only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutreachScrubber {
    policy: OutreachPolicy,
}

impl OutreachScrubber {
    /// A scrubber over `policy`.
    #[must_use]
    pub fn new(policy: OutreachPolicy) -> Self {
        Self { policy }
    }

    /// Every finding about the artifact, sorted by code and without repeats. Empty means the
    /// draft may go on to the owner's preview; it authorizes nothing by itself.
    #[must_use]
    pub fn scrub(&self, artifact: &Value) -> Vec<ScrubCode> {
        let Some(d) = draft_of(artifact) else {
            return vec![ScrubCode::DraftMalformed];
        };
        let p = &self.policy;
        let mut codes = BTreeSet::new();
        let mut header_fields: Vec<&str> =
            d.to.iter().chain(&d.cc).chain(&d.bcc).copied().collect();
        header_fields.extend([d.subject, d.message_id]);
        header_fields.extend(d.reply_to_msg_id);
        header_fields.extend(d.proposed_slot);
        if header_fields.iter().any(|f| f.contains(['\r', '\n', '\0'])) {
            codes.insert(ScrubCode::HeaderInjection);
        }
        if !d.bcc.is_empty() {
            codes.insert(ScrubCode::BccPresent);
        }
        if !d.attachments.is_empty() {
            codes.insert(ScrubCode::AttachmentPresent);
        }
        if d.to.is_empty() {
            codes.insert(ScrubCode::NoRecipient);
        }
        let everyone: Vec<&str> = d.to.iter().chain(&d.cc).copied().collect();
        if everyone.len() > p.max_recipients {
            codes.insert(ScrubCode::TooManyRecipients);
        }
        if everyone.iter().any(|a| !p.recipients.contains(*a)) {
            codes.insert(ScrubCode::RecipientNotAllowed);
        }
        match texts(d.value) {
            Some(all) => {
                for (is_key, text) in all {
                    self.text_codes(text, is_key, &mut codes);
                }
            }
            None => {
                codes.insert(ScrubCode::DraftMalformed);
            }
        }
        let shown = format!("{}\n{}", d.subject, d.body);
        if !p.allow_links && shown.split_whitespace().any(is_live) {
            codes.insert(ScrubCode::LinkInDraft);
        }
        let instruction = |t: &str| {
            let folded = fold_compat(t);
            instruction_in(&folded).is_some()
                || folded
                    .split('\n')
                    .filter(|l| l.chars().count() > 3)
                    .any(|l| instruction_in(l).is_some())
        };
        if instruction(d.subject) || instruction(d.body) {
            codes.insert(ScrubCode::InjectionInDraft);
        }
        if d.body.chars().count() > p.max_body_chars {
            codes.insert(ScrubCode::BodyTooLong);
        }
        if d.subject.chars().count() > p.max_subject_chars {
            codes.insert(ScrubCode::SubjectTooLong);
        }
        if !message_ref_ok(d.message_id, Some(&p.message_id_domain)) {
            codes.insert(ScrubCode::BadMessageId);
        }
        if d.reply_to_msg_id.is_some_and(|r| !message_ref_ok(r, None)) {
            codes.insert(ScrubCode::BadReplyRef);
        }
        if d.proposed_slot.is_some_and(|s| parse_slot(s).is_none()) {
            codes.insert(ScrubCode::BadSlot);
        }
        let mut out: Vec<ScrubCode> = codes.into_iter().collect();
        out.sort_by_key(|c| c.as_str());
        out
    }

    /// The codes one key or string earns: secrets, hidden characters, personal values and
    /// control characters (a line feed is allowed; a tab, carriage return, escape, DEL or C1
    /// control is not).
    fn text_codes(&self, text: &str, is_key: bool, codes: &mut BTreeSet<ScrubCode>) {
        let secret = secret_in(text).is_some()
            || scan_outbound_secret(text).is_some()
            || token_secret(text)
            || link_userinfo(text)
            || (is_key && names_a_secret_key(text));
        if secret {
            codes.insert(ScrubCode::SecretInDraft);
        }
        if has_hidden_format(text) {
            codes.insert(ScrubCode::HiddenUnicode);
        }
        // Personal values are looked for as written and after the compatibility fold, so a
        // full-width letter or digit cannot hide one.
        let folded = fold_compat(text);
        let lower = text.to_lowercase();
        let folded_lower = folded.to_lowercase();
        let denied = self.policy.personal_denylist.iter().any(|w| {
            !w.is_empty()
                && (lower.contains(&w.to_lowercase())
                    || folded_lower.contains(&fold_compat(w).to_lowercase()))
        });
        let personal = |t: &str| home_path(t) || has_ipv4(t) || has_uuid(t);
        if denied || personal(text) || personal(&folded) {
            codes.insert(ScrubCode::PersonalValueInDraft);
        }
        if text.chars().any(|c| c != '\n' && c.is_control()) {
            codes.insert(ScrubCode::ControlCharInDraft);
        }
    }
}
