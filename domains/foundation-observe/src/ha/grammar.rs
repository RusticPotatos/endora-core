//! The identifier grammar, the stamp parser and the number check: plain code, no pattern
//! engine.

use endora_foundation::domain::responsibility::Raw;

use super::{HaError, HaResult};

const MAX_ENTITY_ID: usize = 64;
const MAX_WORD: usize = 32;
const MAX_LABEL: usize = 63;
const MAX_HOST: usize = 253;

fn id_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'
}

/// A domain, service, source or attribute word: 1 to 32 of `[a-z0-9_]`.
#[must_use]
pub fn word_ok(text: &str) -> bool {
    (1..=MAX_WORD).contains(&text.len()) && text.bytes().all(id_char)
}

/// An entity id: `domain.object`, both parts of `[a-z0-9_]`, one dot, 3 to 64 characters.
#[must_use]
pub fn entity_id_ok(text: &str) -> bool {
    let Some((left, right)) = text.split_once('.') else {
        return false;
    };
    (3..=MAX_ENTITY_ID).contains(&text.len())
        && !left.is_empty()
        && !right.is_empty()
        && left.bytes().all(id_char)
        && right.bytes().all(id_char)
}

/// A lower-case DNS name or dotted IPv4 literal: labels of `[a-z0-9-]`, none empty, none
/// starting or ending with a hyphen, a label at most 63 and the name at most 253 characters.
#[must_use]
pub fn dns_host_ok(host: &str) -> bool {
    if !(1..=MAX_HOST).contains(&host.len()) {
        return false;
    }
    host.split('.').all(|label| {
        (1..=MAX_LABEL).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// A real number, finite, inside the closed range `low..=high`, as a float. A bool, text or
/// null is not a number; NaN and both infinities never pass; an integer past 64 bits is out of
/// range.
///
/// # Errors
/// `PARAM_NOT_NUMBER`, `PARAM_NOT_FINITE` or `PARAM_OUT_OF_RANGE`.
#[allow(clippy::cast_precision_loss)]
pub fn finite_in_range(value: &Raw, low: f64, high: f64) -> HaResult<f64> {
    let v = match value {
        Raw::Int(i) => *i as f64,
        Raw::Float(f) if !f.is_finite() => return Err(HaError("PARAM_NOT_FINITE")),
        Raw::Float(f) => *f,
        Raw::BigInt(_) => return Err(HaError("PARAM_OUT_OF_RANGE")),
        _ => return Err(HaError("PARAM_NOT_NUMBER")),
    };
    if !(low..=high).contains(&v) {
        return Err(HaError("PARAM_OUT_OF_RANGE"));
    }
    Ok(v)
}

fn digits(b: &[u8], start: usize, count: usize) -> HaResult<i64> {
    let chunk = b
        .get(start..start + count)
        .ok_or(HaError("HA_TIME_UNPARSEABLE"))?;
    let mut n = 0i64;
    for &c in chunk {
        if !c.is_ascii_digit() {
            return Err(HaError("HA_TIME_UNPARSEABLE"));
        }
        n = n * 10 + i64::from(c - b'0');
    }
    Ok(n)
}

const fn leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

const fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        2 if leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to a civil date (proleptic Gregorian).
const fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A state stamp in UTC only, `YYYY-MM-DDTHH:MM:SS[.f]Z` or `+00:00` with 1 to 6 fraction
/// digits, as Unix milliseconds (the fraction truncated to milliseconds).
///
/// # Errors
/// `HA_TIME_UNPARSEABLE`.
pub fn stamp_ms(text: &str) -> HaResult<i64> {
    let bad = HaError("HA_TIME_UNPARSEABLE");
    let b = text.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(bad);
    }
    let (year, month, day) = (digits(b, 0, 4)?, digits(b, 5, 2)?, digits(b, 8, 2)?);
    let (hour, minute, second) = (digits(b, 11, 2)?, digits(b, 14, 2)?, digits(b, 17, 2)?);
    let mut rest = &b[19..];
    let mut millis = 0;
    if let Some(after) = rest.strip_prefix(b".") {
        let n = after.iter().take_while(|c| c.is_ascii_digit()).count();
        if !(1..=6).contains(&n) {
            return Err(bad);
        }
        for (i, &c) in after[..n.min(3)].iter().enumerate() {
            millis += i64::from(c - b'0') * [100, 10, 1][i];
        }
        rest = &after[n..];
    }
    if rest != b"Z" && rest != b"+00:00" {
        return Err(bad);
    }
    let valid = year >= 1
        && (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 59;
    if !valid {
        return Err(bad);
    }
    let days = days_from_civil(year, month, day);
    Ok(((days * 24 + hour) * 60 + minute) * 60_000 + second * 1000 + millis)
}

/// Base event id grammar (the compiled `is_event_id`): an ASCII letter or digit, then letters,
/// digits and hyphens, at most `max` characters.
pub(super) fn event_id_ok(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.len())
        && text.as_bytes()[0].is_ascii_alphanumeric()
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Printable ASCII text of 1 to 200 characters.
pub(super) fn text_ok(text: &str) -> bool {
    (1..=200).contains(&text.len()) && text.bytes().all(|b| (0x20..0x7f).contains(&b))
}
