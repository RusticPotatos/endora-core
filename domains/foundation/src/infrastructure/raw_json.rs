//! The strict JSON decoder of a source document (Slice 7b.3): bytes in, the contract's `Raw`
//! out, std only. It exists because the workspace `serde_json` turns an integer past 64 bits into
//! a float (so `Raw::BigInt` would never be produced) and keeps the last of repeated keys while
//! `Raw::get` reads the first. Here a repeated key, NaN or an infinity, a lone surrogate, bytes
//! that are not UTF-8, nesting past [`MAX_DOCUMENT_DEPTH`] and anything but one object are each
//! refused with their own fault word: a malformed document is schema drift, never "no events".

use std::collections::HashSet;

use crate::application::ports::FetchFault;
use crate::domain::responsibility::{CodePoint, Raw};

/// The deepest nesting of objects and lists a document may have (the top object is depth 1).
pub const MAX_DOCUMENT_DEPTH: usize = 16;

type Res<T> = Result<T, FetchFault>;

/// Decodes one strict JSON object.
///
/// # Errors
/// The [`FetchFault`] `JSON_*` word of the first problem found, or `DOCUMENT_NOT_OBJECT`.
pub fn decode_document(bytes: &[u8]) -> Res<Raw> {
    let text = std::str::from_utf8(bytes).map_err(|_| FetchFault::JsonInvalidUtf8)?;
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
    };
    p.ws();
    let value = p.value(1)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(FetchFault::JsonSyntax);
    }
    match value {
        Raw::Map(_) => Ok(value),
        _ => Err(FetchFault::DocumentNotObject),
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, word: &[u8]) -> bool {
        if self.s[self.i..].starts_with(word) {
            self.i += word.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Res<Raw> {
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.list(depth),
            Some(b'"') => Ok(Raw::Text(self.string()?)),
            Some(b't') if self.eat(b"true") => Ok(Raw::Bool(true)),
            Some(b'f') if self.eat(b"false") => Ok(Raw::Bool(false)),
            Some(b'n') if self.eat(b"null") => Ok(Raw::Null),
            Some(b'N') if self.eat(b"NaN") => Err(FetchFault::JsonNonFinite),
            Some(b'I') if self.eat(b"Infinity") => Err(FetchFault::JsonNonFinite),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(FetchFault::JsonSyntax),
        }
    }

    fn object(&mut self, depth: usize) -> Res<Raw> {
        if depth > MAX_DOCUMENT_DEPTH {
            return Err(FetchFault::JsonTooDeep);
        }
        self.i += 1;
        let mut pairs: Vec<(String, Raw)> = Vec::new();
        // Keys seen so far: a set keeps the repeated-key check linear in the key count (R314 N2);
        // `pairs` keeps the document order.
        let mut seen: HashSet<String> = HashSet::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Raw::Map(pairs));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(FetchFault::JsonSyntax);
            }
            let points = self.string()?;
            let key: String = points
                .iter()
                .map(|&c| char::from_u32(c))
                .collect::<Option<_>>()
                .ok_or(FetchFault::JsonLoneSurrogate)?;
            if !seen.insert(key.clone()) {
                return Err(FetchFault::JsonDuplicateKey);
            }
            self.ws();
            if self.peek() != Some(b':') {
                return Err(FetchFault::JsonSyntax);
            }
            self.i += 1;
            self.ws();
            let v = self.value(depth + 1)?;
            pairs.push((key, v));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Raw::Map(pairs));
                }
                _ => return Err(FetchFault::JsonSyntax),
            }
        }
    }

    fn list(&mut self, depth: usize) -> Res<Raw> {
        if depth > MAX_DOCUMENT_DEPTH {
            return Err(FetchFault::JsonTooDeep);
        }
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Raw::List(items));
        }
        loop {
            self.ws();
            items.push(self.value(depth + 1)?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Raw::List(items));
                }
                _ => return Err(FetchFault::JsonSyntax),
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        self.i - start
    }

    fn number(&mut self) -> Res<Raw> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
            if self.eat(b"Infinity") {
                return Err(FetchFault::JsonNonFinite);
            }
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(FetchFault::JsonSyntax),
        }
        let mut float = false;
        if self.peek() == Some(b'.') {
            self.i += 1;
            if self.digits() == 0 {
                return Err(FetchFault::JsonSyntax);
            }
            float = true;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return Err(FetchFault::JsonSyntax);
            }
            float = true;
        }
        let text =
            std::str::from_utf8(&self.s[start..self.i]).map_err(|_| FetchFault::JsonSyntax)?;
        if float {
            let f: f64 = text.parse().map_err(|_| FetchFault::JsonSyntax)?;
            return if f.is_finite() {
                Ok(Raw::Float(f))
            } else {
                Err(FetchFault::JsonNonFinite)
            };
        }
        Ok(text
            .parse::<i64>()
            .map_or_else(|_| Raw::BigInt(text.to_owned()), Raw::Int))
    }

    fn hex4(&mut self) -> Res<u32> {
        let h = self
            .s
            .get(self.i..self.i + 4)
            .ok_or(FetchFault::JsonSyntax)?;
        let text = std::str::from_utf8(h).map_err(|_| FetchFault::JsonSyntax)?;
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(FetchFault::JsonSyntax);
        }
        self.i += 4;
        u32::from_str_radix(text, 16).map_err(|_| FetchFault::JsonSyntax)
    }

    fn string(&mut self) -> Res<Vec<CodePoint>> {
        self.i += 1;
        let mut out: Vec<CodePoint> = Vec::new();
        loop {
            let rest = &self.s[self.i..];
            // Copy a run of plain bytes at once (the input is valid UTF-8).
            let run = rest
                .iter()
                .position(|&b| b == b'"' || b == b'\\' || b < 0x20)
                .ok_or(FetchFault::JsonSyntax)?;
            let plain = std::str::from_utf8(&rest[..run]).map_err(|_| FetchFault::JsonSyntax)?;
            out.extend(plain.chars().map(u32::from));
            self.i += run;
            match self.peek() {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let e = self.peek().ok_or(FetchFault::JsonSyntax)?;
                    self.i += 1;
                    let point = match e {
                        b'"' => 0x22,
                        b'\\' => 0x5C,
                        b'/' => 0x2F,
                        b'b' => 0x08,
                        b'f' => 0x0C,
                        b'n' => 0x0A,
                        b'r' => 0x0D,
                        b't' => 0x09,
                        b'u' => self.unicode()?,
                        _ => return Err(FetchFault::JsonSyntax),
                    };
                    out.push(point);
                }
                _ => return Err(FetchFault::JsonSyntax),
            }
        }
    }

    /// The code point of a `\uXXXX` escape (the `\u` already read), joining a surrogate pair.
    fn unicode(&mut self) -> Res<u32> {
        let hi = self.hex4()?;
        if (0xDC00..0xE000).contains(&hi) {
            return Err(FetchFault::JsonLoneSurrogate);
        }
        if !(0xD800..0xDC00).contains(&hi) {
            return Ok(hi);
        }
        if !self.eat(b"\\u") {
            return Err(FetchFault::JsonLoneSurrogate);
        }
        let lo = self.hex4()?;
        if !(0xDC00..0xE000).contains(&lo) {
            return Err(FetchFault::JsonLoneSurrogate);
        }
        Ok(0x1_0000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
    }
}
