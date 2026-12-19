//! Identity and time: responsibility ids, occurrence keys and UTC text (contract 4.1, 4.2).

use super::raw::{Raw, ToRaw};
use super::vocab::{Epoch, MAX_EPOCH, OCCURRENCE_EPOCH_LIMIT, Refusal, Refused};

/// The most characters of a responsibility id.
pub const MAX_ID_LEN: usize = 40;

/// Whether `text` matches `^[a-z][a-z0-9-]{0,39}$` (no trailing newline).
#[must_use]
pub fn is_id(text: &str) -> bool {
    let bytes = text.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    first.is_ascii_lowercase()
        && rest.len() < MAX_ID_LEN
        && rest
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The text of `value` when it is a valid id, else the refusal `code`.
///
/// # Errors
/// `code` unless `value` is text matching the id pattern.
pub fn need_id(value: &Raw, code: &'static str) -> Refused<String> {
    value
        .as_text()
        .filter(|t| is_id(t))
        .ok_or(Refusal::new(code))
}

/// A responsibility id: `^[a-z][a-z0-9-]{0,39}$`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResponsibilityId(String);

impl ResponsibilityId {
    /// Parse an id.
    ///
    /// # Errors
    /// `bad_responsibility_id` unless the value is text matching the pattern.
    pub fn parse(value: &Raw) -> Refused<Self> {
        need_id(value, "bad_responsibility_id").map(Self)
    }

    /// Parse an id from a Rust string.
    ///
    /// # Errors
    /// `bad_responsibility_id` unless the text matches the pattern.
    pub fn from_text(text: &str) -> Refused<Self> {
        if is_id(text) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Refusal::new("bad_responsibility_id"))
        }
    }

    /// The id text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl ToRaw for ResponsibilityId {
    fn to_raw(&self) -> Raw {
        Raw::text(&self.0)
    }
}

/// One occurrence: a responsibility and its scheduled second. Text form `id@epoch`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OccurrenceKey {
    rid: ResponsibilityId,
    scheduled_at_utc: Epoch,
}

/// The persistence slice's name for an occurrence key.
pub type OccurrenceId = OccurrenceKey;

impl OccurrenceKey {
    /// A key from raw parts.
    ///
    /// # Errors
    /// `bad_responsibility_id` (checked first), then `bad_epoch` unless the epoch is an integer
    /// (never a bool) in `0 .. 10^12`.
    pub fn new(rid: &Raw, scheduled_at_utc: &Raw) -> Refused<Self> {
        let rid = ResponsibilityId::parse(rid)?;
        let epoch = scheduled_at_utc
            .as_int()
            .filter(|e| (0..OCCURRENCE_EPOCH_LIMIT).contains(e))
            .ok_or(Refusal::new("bad_epoch"))?;
        Ok(Self {
            rid,
            scheduled_at_utc: epoch,
        })
    }

    /// A key from a typed id and whole seconds.
    ///
    /// # Errors
    /// `bad_epoch` unless `0 <= seconds < 10^12`.
    pub fn format(rid: &ResponsibilityId, seconds: Epoch) -> Refused<Self> {
        if !(0..OCCURRENCE_EPOCH_LIMIT).contains(&seconds) {
            return Err(Refusal::new("bad_epoch"));
        }
        Ok(Self {
            rid: rid.clone(),
            scheduled_at_utc: seconds,
        })
    }

    /// Parse `id@epoch`.
    ///
    /// # Errors
    /// `bad_occurrence_id` for anything but `^id@(0|[1-9][0-9]{0,11})$`: no sign, padding,
    /// space, newline, upper case, non ASCII digit or second `@`.
    pub fn parse(text: &Raw) -> Refused<Self> {
        let bad = || Refusal::new("bad_occurrence_id");
        let text = text.as_text().ok_or_else(bad)?;
        let (rid, digits) = text.split_once('@').ok_or_else(bad)?;
        let digits_ok = !digits.is_empty()
            && digits.len() <= 12
            && digits.bytes().all(|b| b.is_ascii_digit())
            && (digits == "0" || !digits.starts_with('0'));
        if !is_id(rid) || !digits_ok {
            return Err(bad());
        }
        let epoch = digits.parse::<Epoch>().map_err(|_| bad())?;
        Ok(Self {
            rid: ResponsibilityId(rid.to_owned()),
            scheduled_at_utc: epoch,
        })
    }

    /// The text form `id@epoch`.
    #[must_use]
    pub fn text(&self) -> String {
        format!("{}@{}", self.rid.as_str(), self.scheduled_at_utc)
    }

    /// The responsibility.
    #[must_use]
    pub const fn rid(&self) -> &ResponsibilityId {
        &self.rid
    }

    /// The scheduled second.
    #[must_use]
    pub const fn scheduled_at_utc(&self) -> Epoch {
        self.scheduled_at_utc
    }
}

impl ToRaw for OccurrenceKey {
    fn to_raw(&self) -> Raw {
        Raw::map(vec![
            ("rid", self.rid.to_raw()),
            ("epoch", Raw::Int(self.scheduled_at_utc)),
        ])
    }
}

/// The text key of an occurrence (`occurrence_id` of the engine).
///
/// # Errors
/// As [`OccurrenceKey::new`].
pub fn occurrence_key_format(rid: &Raw, epoch: &Raw) -> Refused<String> {
    OccurrenceKey::new(rid, epoch).map(|k| k.text())
}

/// Parse an occurrence key (`parse_occurrence_id` of the engine).
///
/// # Errors
/// As [`OccurrenceKey::parse`].
pub fn occurrence_key_parse(text: &Raw) -> Refused<OccurrenceKey> {
    OccurrenceKey::parse(text)
}

/// Check a responsibility id.
///
/// # Errors
/// `bad_responsibility_id` unless the value is a valid id.
pub fn responsibility_id_check(value: &Raw) -> Refused<ResponsibilityId> {
    ResponsibilityId::parse(value)
}

/// The text key `id@epoch` of a known-good id and epoch (no validation: internal use).
pub(crate) fn occ_text(rid: &str, epoch: Epoch) -> String {
    format!("{rid}@{epoch}")
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day count since 1970-01-01.
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

const fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Parse `YYYY-MM-DDTHH:MM:SSZ` with real calendar values into seconds since the epoch.
///
/// # Errors
/// `bad_timestamp` for any other text, an impossible date or time, year 0, or a moment
/// before the epoch.
pub fn parse_utc(text: &Raw) -> Refused<Epoch> {
    let bad = || Refusal::new("bad_timestamp");
    let text = text.as_text().ok_or_else(bad)?;
    let b = text.as_bytes();
    let shape = b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z';
    let digits_at = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
    if !shape || !digits_at.iter().all(|&i| b[i].is_ascii_digit()) {
        return Err(bad());
    }
    let num = |from: usize, to: usize| {
        b[from..to]
            .iter()
            .fold(0_i64, |acc, d| acc * 10 + i64::from(d - b'0'))
    };
    let (year, month, day) = (num(0, 4), num(5, 7), num(8, 10));
    let (hour, minute, second) = (num(11, 13), num(14, 16), num(17, 19));
    let valid = year >= 1
        && (1..=12).contains(&month)
        && day >= 1
        && day <= days_in_month(year, month)
        && hour <= 23
        && minute <= 59
        && second <= 59;
    if !valid {
        return Err(bad());
    }
    let seconds = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second;
    if seconds < 0 {
        return Err(bad());
    }
    Ok(seconds)
}

/// Format seconds since the epoch as `YYYY-MM-DDTHH:MM:SSZ`.
///
/// # Errors
/// `bad_epoch` unless the value is an integer (never a bool) in `0 ..= MAX_EPOCH`.
pub fn format_utc(epoch: &Raw) -> Refused<String> {
    let epoch = epoch
        .as_int()
        .filter(|e| (0..=MAX_EPOCH).contains(e))
        .ok_or(Refusal::new("bad_epoch"))?;
    Ok(format_epoch(epoch))
}

/// Format a known-good epoch.
fn format_epoch(epoch: Epoch) -> String {
    let (days, rest) = (epoch.div_euclid(86_400), epoch.rem_euclid(86_400));
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_follow_the_pattern() {
        assert!(is_id("a"));
        assert!(is_id(&format!("a{}", "b".repeat(39))));
        assert!(!is_id(&format!("a{}", "b".repeat(40))));
        assert!(!is_id("venue-watch\n"));
        assert!(!is_id("1abc"));
        assert!(!is_id(""));
    }

    #[test]
    fn time_round_trips_at_the_edges() {
        for epoch in [0, 1, 951_782_400, 1_799_539_200, MAX_EPOCH] {
            let text = format_utc(&Raw::Int(epoch)).unwrap();
            assert_eq!(parse_utc(&Raw::text(&text)), Ok(epoch));
        }
        assert_eq!(
            format_utc(&Raw::Int(MAX_EPOCH)).unwrap(),
            "9999-12-31T23:59:59Z"
        );
        assert!(parse_utc(&Raw::text("2027-02-29T00:00:00Z")).is_err());
        assert!(parse_utc(&Raw::text("2028-02-29T00:00:00Z")).is_ok());
        assert!(parse_utc(&Raw::text("1969-12-31T23:59:59Z")).is_err());
    }

    #[test]
    fn occurrence_keys_round_trip() {
        let key = OccurrenceKey::new(&Raw::text("venue-watch"), &Raw::Int(1_799_542_800)).unwrap();
        assert_eq!(key.text(), "venue-watch@1799542800");
        assert_eq!(
            OccurrenceKey::parse(&Raw::text(&key.text())),
            Ok(key.clone())
        );
        let rid = ResponsibilityId::from_text("venue-watch").unwrap();
        assert_eq!(OccurrenceId::format(&rid, 1_799_542_800), Ok(key));
        assert!(OccurrenceKey::parse(&Raw::text("venue-watch@01")).is_err());
        assert!(OccurrenceKey::parse(&Raw::text("venue-watch@1000000000000")).is_err());
    }
}
