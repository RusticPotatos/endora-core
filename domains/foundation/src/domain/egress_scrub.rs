//! The one egress walk (work #306 S2 and CF6): what must never leave the machine, found in EVERY
//! key and EVERY value of a structured document before it is hashed, shown or sent. Pure `std`
//! over the contract's `Raw`: an explicit stack (no recursion), a depth bound that marks a branch
//! too deep and goes on with its siblings, and a node bound. A finding is a rule name only: the
//! matched text is never returned, stored or raised.
//!
//! Value rules follow the certified oracle of Slice 7d (rev 2): text outside ASCII, control
//! characters, a UUID, a home directory path, an IPv4 address, a credential's shape (the kernel's
//! scanner, plus the shapes the oracle adds) or a value given to a secret's name, a credential in
//! a link or after `Bearer`/`Basic`, a denylisted term (any letter case), PEM armor in any letter
//! case, and a number that is not finite. Key names are judged by the kernel's structured-key rule
//! ([`names_a_secret_key`]) on each key, and an exempt path is compared on the RAW path (a dot in a
//! key is escaped, a list level is a `[]` step), so only an exempt EXACT map path (such as
//! `budget.max_tokens`) is let through: a dotted key or a list can never collapse onto it.

use std::collections::BTreeSet;

use endora_kernel::secrets::{classify_secret_token, names_a_secret_key, scrub_secrets};

use crate::domain::responsibility::Raw;

/// The deepest container the walk opens (the root container is depth 1).
pub const MAX_DEPTH: usize = 64;
/// The most keys, values and list items the walk counts before it refuses the whole document.
pub const MAX_NODES: usize = 200_000;

/// What the walk found: a rule name, never the text that matched it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EgressFinding {
    /// Text outside ASCII.
    NonAscii,
    /// A control character (DEL and an escape included).
    ControlChar,
    /// A UUID.
    Uuid,
    /// A home directory path.
    HomePath,
    /// An IPv4 address.
    Ipv4,
    /// A credential's shape, a private key marker, or a value given to a secret's name.
    SecretShape,
    /// A credential in a link (`scheme://user:pass@`) or after `Bearer` or `Basic`.
    CredentialUrl,
    /// A denylisted term, in any letter case.
    Denylist,
    /// PEM armor (`-----begin` or `-----end`), in any letter case.
    PemHeader,
    /// A key whose name says its value is secret.
    SecretKeyName,
    /// A number that is not finite.
    NonFiniteFloat,
    /// A container deeper than [`MAX_DEPTH`].
    TooDeep,
    /// More than [`MAX_NODES`] nodes.
    TooLarge,
}

impl EgressFinding {
    /// The rule's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NonAscii => "non_ascii",
            Self::ControlChar => "control_char",
            Self::Uuid => "uuid",
            Self::HomePath => "home_path",
            Self::Ipv4 => "ipv4",
            Self::SecretShape => "secret_shape",
            Self::CredentialUrl => "credential_url",
            Self::Denylist => "denylist",
            Self::PemHeader => "pem_header",
            Self::SecretKeyName => "secret_key_name",
            Self::NonFiniteFloat => "non_finite_float",
            Self::TooDeep => "too_deep",
            Self::TooLarge => "too_large",
        }
    }
}

/// The scrubber: a denylist (compared in lower case) and the exact key paths let through.
#[derive(Debug, Clone)]
pub struct EgressScrubber {
    denylist: Vec<String>,
    exempt_paths: Vec<String>,
}

impl EgressScrubber {
    /// A scrubber with `denylist` terms (empty terms are ignored) and exact `exempt_paths`.
    #[must_use]
    pub fn new(denylist: &[String], exempt_paths: &[&str]) -> Self {
        Self {
            denylist: denylist
                .iter()
                .filter(|t| !t.is_empty())
                .map(|t| t.to_lowercase())
                .collect(),
            exempt_paths: exempt_paths.iter().map(|p| (*p).to_owned()).collect(),
        }
    }

    /// Every finding in `value`, each once, sorted by name. Empty means clean.
    #[must_use]
    pub fn findings(&self, value: &Raw) -> Vec<EgressFinding> {
        let exempt: Vec<&str> = self.exempt_paths.iter().map(String::as_str).collect();
        let mut found = BTreeSet::new();
        let mut nodes = 0usize;
        let mut stack: Vec<(&Raw, usize, String)> = vec![(value, 1, String::new())];
        while let Some((item, depth, path)) = stack.pop() {
            match item {
                Raw::Null | Raw::Bool(_) | Raw::Int(_) | Raw::BigInt(_) => {}
                Raw::Float(f) => {
                    if !f.is_finite() {
                        found.insert(EgressFinding::NonFiniteFloat);
                    }
                }
                Raw::Text(points) => self.scan_points(points, &mut found),
                Raw::List(items) => {
                    if depth > MAX_DEPTH {
                        found.insert(EgressFinding::TooDeep);
                        continue;
                    }
                    nodes += items.len();
                    if nodes > MAX_NODES {
                        found.insert(EgressFinding::TooLarge);
                        break;
                    }
                    // A list level is a step of its own in the raw path (`[]`), so no list can stand
                    // in for the map key it replaced.
                    let below = format!("{path}[]");
                    stack.extend(items.iter().map(|c| (c, depth + 1, below.clone())));
                }
                Raw::Map(pairs) => {
                    if depth > MAX_DEPTH {
                        found.insert(EgressFinding::TooDeep);
                        continue;
                    }
                    nodes += pairs.len() * 2;
                    if nodes > MAX_NODES {
                        found.insert(EgressFinding::TooLarge);
                        break;
                    }
                    for (key, child) in pairs {
                        self.scan_text(key, &mut found);
                        // The exempt paths are compared on the raw path, in which a dot inside a
                        // key is escaped: `{"budget": {"max.tokens": _}}` never reads as
                        // `budget.max_tokens`. Only the words of the key are judged after that, with
                        // its dots as word breaks.
                        let segment = key.replace('\\', "\\\\").replace('.', "\\.");
                        let child_path = if path.is_empty() {
                            segment
                        } else {
                            format!("{path}.{segment}")
                        };
                        if !exempt.contains(&child_path.as_str())
                            && names_a_secret_key(&key.replace('.', "_"), &[])
                        {
                            found.insert(EgressFinding::SecretKeyName);
                        }
                        stack.push((child, depth + 1, child_path));
                    }
                }
            }
        }
        let mut out: Vec<EgressFinding> = found.into_iter().collect();
        out.sort_by_key(|f| f.name());
        out
    }

    /// Whether `value` is clean.
    #[must_use]
    pub fn is_clean(&self, value: &Raw) -> bool {
        self.findings(value).is_empty()
    }

    fn scan_points(&self, points: &[u32], found: &mut BTreeSet<EgressFinding>) {
        if points.iter().any(|&c| c > 0x7f) {
            found.insert(EgressFinding::NonAscii);
        }
        let text: String = points
            .iter()
            .map(|&c| char::from_u32(c).unwrap_or('\u{fffd}'))
            .collect();
        self.scan_text(&text, found);
    }

    fn scan_text(&self, text: &str, found: &mut BTreeSet<EgressFinding>) {
        if !text.is_ascii() {
            found.insert(EgressFinding::NonAscii);
        }
        if has_control(text) {
            found.insert(EgressFinding::ControlChar);
        }
        if has_uuid(text) {
            found.insert(EgressFinding::Uuid);
        }
        if after_any(text, "/home/") || after_any(text, "/Users/") {
            found.insert(EgressFinding::HomePath);
        }
        if has_ipv4(text) {
            found.insert(EgressFinding::Ipv4);
        }
        if has_secret_shape(text) || has_secret_assignment(text) {
            found.insert(EgressFinding::SecretShape);
        }
        if has_scheme_credential(text) || has_link_credential(text) {
            found.insert(EgressFinding::CredentialUrl);
        }
        let lower = text.to_lowercase();
        if self
            .denylist
            .iter()
            .any(|term| lower.contains(term.as_str()))
        {
            found.insert(EgressFinding::Denylist);
        }
        if lower.contains("-----begin") || lower.contains("-----end") {
            found.insert(EgressFinding::PemHeader);
        }
    }
}

/// A control character: `\x00`..`\x1f` (a newline included) and DEL.
fn has_control(text: &str) -> bool {
    text.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}')
}

/// Whether some occurrence of `prefix` is followed by a letter or `_` (a home directory name).
fn after_any(text: &str, prefix: &str) -> bool {
    text.match_indices(prefix).any(|(at, _)| {
        text[at + prefix.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    })
}

/// 8-4-4-4-12 hex digits with no hex digit right before or after.
fn has_uuid(text: &str) -> bool {
    const GROUPS: [usize; 5] = [8, 4, 4, 4, 12];
    let chars: Vec<char> = text.chars().collect();
    let hex = |i: usize| chars.get(i).is_some_and(char::is_ascii_hexdigit);
    (0..chars.len()).any(|start| {
        if start > 0 && hex(start - 1) {
            return false;
        }
        let mut at = start;
        for (n, len) in GROUPS.iter().enumerate() {
            if n > 0 {
                if chars.get(at) != Some(&'-') {
                    return false;
                }
                at += 1;
            }
            if !(at..at + len).all(hex) {
                return false;
            }
            at += len;
        }
        !hex(at)
    })
}

/// A dotted quad: not right after a digit or a dot, four runs of one to three digits, not
/// followed by a digit or a dot and a digit, every part at most 255.
fn has_ipv4(text: &str) -> bool {
    let b = text.as_bytes();
    let digit = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    (0..b.len()).any(|start| {
        if !digit(start) || (start > 0 && (digit(start - 1) || b[start - 1] == b'.')) {
            return false;
        }
        let mut at = start;
        for part in 0..4 {
            if part > 0 {
                if b.get(at) != Some(&b'.') {
                    return false;
                }
                at += 1;
            }
            let from = at;
            while digit(at) {
                at += 1;
            }
            let len = at - from;
            if !(1..=3).contains(&len) {
                return false;
            }
            let value: u32 = text[from..at].parse().unwrap_or(u32::MAX);
            if value > 255 {
                return false;
            }
        }
        !(b.get(at) == Some(&b'.') && digit(at + 1))
    })
}

/// What ends a word for the credential shapes: white space and the oracle's word breaks.
fn word_break(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\''
                | '<'
                | '>'
                | '('
                | ')'
                | '{'
                | '}'
                | '['
                | ']'
                | ','
                | ';'
                | '\\'
                | '='
                | '?'
                | '&'
                | ':'
                | '`'
                | '*'
                | '~'
        )
}

/// A credential's shape: the kernel's classifier, plus the temporary AWS key prefix and the two
/// GitHub token prefixes the oracle adds.
fn secret_token(t: &str) -> bool {
    if classify_secret_token(t).is_some() {
        return true;
    }
    if t.len() == 20
        && t.starts_with("ASIA")
        && t.bytes()
            .skip(4)
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return true;
    }
    ["ghu_", "ghr_"].iter().any(|prefix| {
        t.len() >= 20
            && t.starts_with(prefix)
            && t[prefix.len()..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    })
}

fn has_secret_shape(text: &str) -> bool {
    if text.contains("PRIVATE KEY-----")
        || (text.contains("-----BEGIN") && text.contains("PRIVATE KEY"))
    {
        return true;
    }
    text.split(|c: char| word_break(c) || matches!(c, '/' | '#' | '@' | '|'))
        .filter(|t| !t.is_empty())
        .any(|t| secret_token(t) || secret_token(t.trim_matches(|c| matches!(c, '.' | '_' | '!'))))
}

/// The free-text name rule of the oracle: a name that ends in a long secret word, or is (or ends
/// after `_`, `-` or `.` in) a short one.
fn names_a_secret(name: &str) -> bool {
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
    LONG.iter().any(|w| name.ends_with(w))
        || SHORT.iter().any(|w| {
            name == *w
                || ["_", "-", "."]
                    .iter()
                    .any(|sep| name.ends_with(&format!("{sep}{w}")))
        })
}

/// A value given to a secret's name (`DB_PASSWORD=...`, `"api_key": "..."`): a name run, a run
/// of only `=`, `:`, blanks and quotes holding `=` or `:` (and no empty quotes), then a value.
fn has_secret_assignment(text: &str) -> bool {
    let mut runs: Vec<&str> = Vec::new();
    let mut start = 0;
    let mut kind: Option<bool> = None;
    for (at, c) in text.char_indices() {
        let brk = word_break(c);
        if kind.is_some_and(|k| k != brk) {
            runs.push(&text[start..at]);
            start = at;
        }
        kind = Some(brk);
    }
    if kind.is_some() {
        runs.push(&text[start..]);
    }
    (0..runs.len().saturating_sub(2)).any(|i| {
        let given = runs[i + 1];
        names_a_secret(&runs[i].to_lowercase())
            && given
                .chars()
                .all(|c| matches!(c, '=' | ':' | ' ' | '\t' | '\n' | '"' | '\'' | '`' | '*'))
            && (given.contains('=') || given.contains(':'))
            && !given.contains("\"\"")
            && !given.contains("''")
    })
}

/// `bearer` or `basic` (any case) at a word start, white space, then eight or more token chars.
fn has_scheme_credential(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let lower: Vec<char> = chars.iter().map(char::to_ascii_lowercase).collect();
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let token =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '+' | '/' | '=' | '-');
    (0..chars.len()).any(|start| {
        if start > 0 && word(chars[start - 1]) {
            return false;
        }
        let mut at = start;
        let mut matched = false;
        for name in ["bearer", "basic"] {
            let n: Vec<char> = name.chars().collect();
            if lower.get(start..start + n.len()) == Some(&n[..]) {
                at = start + n.len();
                matched = true;
                break;
            }
        }
        if !matched || !chars.get(at).is_some_and(|c| c.is_whitespace()) {
            return false;
        }
        while chars.get(at).is_some_and(|c| c.is_whitespace()) {
            at += 1;
        }
        chars[at..].iter().take_while(|c| token(**c)).count() >= 8
    })
}

/// `scheme://...@` with no white space, `/`, `?`, `#`, quote or angle bracket before the `@`.
fn has_link_credential(text: &str) -> bool {
    let scheme = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-');
    text.match_indices("://").any(|(at, _)| {
        let has_letter = text[..at]
            .chars()
            .rev()
            .take_while(|c| scheme(*c))
            .any(|c| c.is_ascii_alphabetic());
        has_letter
            && text[at + 3..]
                .chars()
                .take_while(|c| {
                    !c.is_whitespace() && !matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>')
                })
                .any(|c| c == '@')
    })
}

/// Text from outside, safe to keep or show: bounded to `max_in` characters first, every
/// credential shape the kernel knows hidden (and every run of 32 or more hex characters), then
/// printable ASCII only and at most `max_out` characters.
#[must_use]
pub fn redact_text(text: &str, max_in: usize, max_out: usize) -> String {
    let bounded: String = text.chars().take(max_in).collect();
    hide_hex_runs(&scrub_secrets(&bounded))
        .chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .take(max_out)
        .collect()
}

/// Whether `text` holds a run of 32 or more hex characters anywhere (inside a longer word too):
/// the shape of a minted owner token or a digest, which the kernel's classifier does not flag
/// (review R326 R1).
#[must_use]
pub fn has_hex_run(text: &str) -> bool {
    let mut run = 0usize;
    for b in text.bytes() {
        run = if b.is_ascii_hexdigit() { run + 1 } else { 0 };
        if run >= 32 {
            return true;
        }
    }
    false
}

/// Whether `value` may be stored in clear (an owner acknowledgement, a preview document): clean
/// under a scrubber with no denylist and no exempt path, and no run of 32 or more hex characters
/// in its canonical bytes (Slice 7h, work #328). A value with no canonical form is not storable.
#[must_use]
pub fn storable_clean(value: &Raw) -> bool {
    if !EgressScrubber::new(&[], &[]).is_clean(value) {
        return false;
    }
    crate::domain::fenced_policy::canonical_bytes(value)
        .is_ok_and(|b| !has_hex_run(&String::from_utf8_lossy(&b)))
}

fn hide_hex_runs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= 32 && run.bytes().all(|b| b.is_ascii_hexdigit()) {
            out.push_str("[redacted]");
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            run.push(c);
            continue;
        }
        flush(&mut run, &mut out);
        out.push(c);
    }
    flush(&mut run, &mut out);
    out
}
