//! Owner requests (work #267), domain: the one strict JSON reader and the two encoders the owner
//! path needs. Pure: no IO, no clock, no randomness.
//!
//! The reader refuses what the owner path never accepts: a duplicate key, a float, `NaN` or
//! `Infinity`, a byte order mark, invalid UTF-8, a control character inside a string and anything
//! after the value. Integers are refused too unless the caller allows them (receipts carry
//! integers; request bodies carry strings only). A lone surrogate escape (`\ud800`) is not an error
//! of the syntax: it is reported beside the value, so the caller can refuse it with its own word,
//! as the reference mirror does.
//!
//! The encoders reproduce two Python encodings byte for byte for every value the owner path
//! writes: `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True)` (the canonical
//! request and the receipt's integrity hash) and `json.dumps(v, sort_keys=True, ensure_ascii=True)`
//! (the `task-request-v1` file, which keeps Python's default `", "` and `": "` separators).

/// A JSON value as the owner path reads it. Objects keep their keys in the order read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// An integer (only when the caller allows integers).
    Int(i64),
    /// A string.
    Str(String),
    /// An array.
    Arr(Vec<Self>),
    /// An object, keys in the order read (no key twice).
    Obj(Vec<(String, Self)>),
}

impl Json {
    /// The value under `key` when this is an object.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The string, when this is one.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The keys, when this is an object.
    #[must_use]
    pub fn keys(&self) -> Option<Vec<&str>> {
        match self {
            Self::Obj(pairs) => Some(pairs.iter().map(|(k, _)| k.as_str()).collect()),
            _ => None,
        }
    }

    /// An object from pairs (a helper for building documents in order).
    #[must_use]
    pub fn obj(pairs: &[(&str, Self)]) -> Self {
        Self::Obj(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect(),
        )
    }

    /// A string value.
    #[must_use]
    pub fn s(text: &str) -> Self {
        Self::Str(text.to_owned())
    }
}

/// Why a document was refused, in the order the reference mirror reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonError {
    /// Nesting deeper than allowed (found by the string-aware pre-scan, before parsing).
    TooDeep,
    /// An object names a key twice.
    Duplicate,
    /// A number where none is allowed (every float; an integer unless allowed).
    Number,
    /// `NaN`, `Infinity` or `-Infinity`.
    Constant,
    /// Anything else that is not one JSON value: syntax, UTF-8, a byte order mark, a control
    /// character in a string, trailing bytes.
    Syntax,
}

/// A parsed document and whether any string held a lone surrogate escape (replaced by U+FFFD).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    /// The value.
    pub value: Json,
    /// A string held a `\uD800`..`\uDFFF` escape that is not part of a pair.
    pub lone_surrogate: bool,
}

/// The string-aware depth pre-scan: `true` when no `[` or `{` outside a string nests deeper than
/// `max_depth`. It reads bytes only, so a hostile body never reaches the recursive parser.
#[must_use]
pub fn depth_ok(raw: &[u8], max_depth: usize) -> bool {
    let (mut depth, mut in_str, mut esc) = (0usize, false, false);
    for &b in raw {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max_depth {
                    return false;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

/// Parses one strict JSON document. `allow_ints` admits integers that fit an `i64`.
///
/// # Errors
/// [`JsonError`]: the first refusal met. Numbers and constants are refused where they are met;
/// duplicate keys when their object closes (the reference mirror's order).
pub fn parse(raw: &[u8], allow_ints: bool) -> Result<Parsed, JsonError> {
    let text = std::str::from_utf8(raw).map_err(|_| JsonError::Syntax)?;
    let mut p = Parser {
        s: text.as_bytes(),
        text,
        i: 0,
        allow_ints,
        lone: false,
        depth: 0,
    };
    p.ws();
    let value = p.value()?;
    p.ws();
    if p.i != p.s.len() {
        return Err(JsonError::Syntax);
    }
    Ok(Parsed {
        value,
        lone_surrogate: p.lone,
    })
}

/// Recursion bound for the parser itself (callers that need a tighter bound pre-scan).
const PARSE_DEPTH: usize = 64;

struct Parser<'a> {
    s: &'a [u8],
    text: &'a str,
    i: usize,
    allow_ints: bool,
    lone: bool,
    depth: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn lit(&mut self, word: &str) -> bool {
        if self.s[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            return true;
        }
        false
    }

    fn value(&mut self) -> Result<Json, JsonError> {
        let Some(&c) = self.s.get(self.i) else {
            return Err(JsonError::Syntax);
        };
        match c {
            b'{' => self.nested(Self::object),
            b'[' => self.nested(Self::array),
            b'"' => self.string().map(Json::Str),
            b't' if self.lit("true") => Ok(Json::Bool(true)),
            b'f' if self.lit("false") => Ok(Json::Bool(false)),
            b'n' if self.lit("null") => Ok(Json::Null),
            b'N' if self.lit("NaN") => Err(JsonError::Constant),
            b'I' if self.lit("Infinity") => Err(JsonError::Constant),
            b'-' if self.s[self.i..].starts_with(b"-Infinity") => Err(JsonError::Constant),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(JsonError::Syntax),
        }
    }

    fn nested(&mut self, f: fn(&mut Self) -> Result<Json, JsonError>) -> Result<Json, JsonError> {
        self.depth += 1;
        if self.depth > PARSE_DEPTH {
            return Err(JsonError::Syntax);
        }
        let out = f(self);
        self.depth -= 1;
        out
    }

    fn number(&mut self) -> Result<Json, JsonError> {
        let start = self.i;
        if self.s[self.i] == b'-' {
            self.i += 1;
        }
        let digits_from = self.i;
        match self.s.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while self.s.get(self.i).is_some_and(u8::is_ascii_digit) {
                    self.i += 1;
                }
            }
            _ => return Err(JsonError::Syntax),
        }
        let mut float = false;
        if self.s.get(self.i) == Some(&b'.') {
            self.i += 1;
            if !self.s.get(self.i).is_some_and(u8::is_ascii_digit) {
                return Err(JsonError::Syntax);
            }
            while self.s.get(self.i).is_some_and(u8::is_ascii_digit) {
                self.i += 1;
            }
            float = true;
        }
        if matches!(self.s.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.s.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !self.s.get(self.i).is_some_and(u8::is_ascii_digit) {
                return Err(JsonError::Syntax);
            }
            while self.s.get(self.i).is_some_and(u8::is_ascii_digit) {
                self.i += 1;
            }
            float = true;
        }
        if float || !self.allow_ints || digits_from == self.i {
            return Err(JsonError::Number);
        }
        self.text[start..self.i]
            .parse::<i64>()
            .map(Json::Int)
            .map_err(|_| JsonError::Number)
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let h = self.s.get(self.i..self.i + 4).ok_or(JsonError::Syntax)?;
        let mut v = 0u32;
        for &b in h {
            let d = char::from(b).to_digit(16).ok_or(JsonError::Syntax)?;
            v = v * 16 + d;
        }
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let Some(&b) = self.s.get(self.i) else {
                return Err(JsonError::Syntax);
            };
            match b {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = *self.s.get(self.i).ok_or(JsonError::Syntax)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            out.push(self.surrogate(hi)?);
                        }
                        _ => return Err(JsonError::Syntax),
                    }
                }
                0x00..=0x1f => return Err(JsonError::Syntax),
                _ => {
                    // A whole UTF-8 character (the input is valid UTF-8).
                    let ch = self.text[self.i..]
                        .chars()
                        .next()
                        .ok_or(JsonError::Syntax)?;
                    out.push(ch);
                    self.i += ch.len_utf8();
                }
            }
        }
    }

    fn surrogate(&mut self, hi: u32) -> Result<char, JsonError> {
        if (0xD800..0xDC00).contains(&hi) && self.s[self.i..].starts_with(b"\\u") {
            let save = self.i;
            self.i += 2;
            let lo = self.hex4()?;
            if (0xDC00..0xE000).contains(&lo) {
                let c = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                return char::from_u32(c).ok_or(JsonError::Syntax);
            }
            self.i = save;
        }
        if (0xD800..0xE000).contains(&hi) {
            self.lone = true;
            return Ok('\u{FFFD}');
        }
        char::from_u32(hi).ok_or(JsonError::Syntax)
    }

    fn array(&mut self) -> Result<Json, JsonError> {
        self.i += 1;
        let mut out = Vec::new();
        self.ws();
        if self.s.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Json::Arr(out));
        }
        loop {
            self.ws();
            out.push(self.value()?);
            self.ws();
            match self.s.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Json::Arr(out));
                }
                _ => return Err(JsonError::Syntax),
            }
        }
    }

    fn object(&mut self) -> Result<Json, JsonError> {
        self.i += 1;
        let mut out: Vec<(String, Json)> = Vec::new();
        self.ws();
        if self.s.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Json::Obj(out));
        }
        loop {
            self.ws();
            if self.s.get(self.i) != Some(&b'"') {
                return Err(JsonError::Syntax);
            }
            let k = self.string()?;
            self.ws();
            if self.s.get(self.i) != Some(&b':') {
                return Err(JsonError::Syntax);
            }
            self.i += 1;
            self.ws();
            let v = self.value()?;
            out.push((k, v));
            self.ws();
            match self.s.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    // Duplicates are judged when the object closes, as Python's pairs hook does.
                    let mut keys: Vec<&str> = out.iter().map(|(k, _)| k.as_str()).collect();
                    keys.sort_unstable();
                    if keys.windows(2).any(|w| w[0] == w[1]) {
                        return Err(JsonError::Duplicate);
                    }
                    return Ok(Json::Obj(out));
                }
                _ => return Err(JsonError::Syntax),
            }
        }
    }
}

/// Python's `ensure_ascii` string encoding.
fn push_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn encode(out: &mut String, v: &Json, item_sep: &str, key_sep: &str) {
    match v {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Int(n) => out.push_str(&n.to_string()),
        Json::Str(s) => push_str(out, s),
        Json::Arr(items) => {
            out.push('[');
            for (n, x) in items.iter().enumerate() {
                if n > 0 {
                    out.push_str(item_sep);
                }
                encode(out, x, item_sep, key_sep);
            }
            out.push(']');
        }
        Json::Obj(pairs) => {
            let mut sorted: Vec<&(String, Json)> = pairs.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (n, (k, x)) in sorted.into_iter().enumerate() {
                if n > 0 {
                    out.push_str(item_sep);
                }
                push_str(out, k);
                out.push_str(key_sep);
                encode(out, x, item_sep, key_sep);
            }
            out.push('}');
        }
    }
}

/// `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
#[must_use]
pub fn canonical(v: &Json) -> String {
    let mut out = String::new();
    encode(&mut out, v, ",", ":");
    out
}

/// `json.dumps(v, sort_keys=True, ensure_ascii=True)` (Python's default `", "` and `": "`).
#[must_use]
pub fn python_default(v: &Json) -> String {
    let mut out = String::new();
    encode(&mut out, v, ", ", ": ");
    out
}
