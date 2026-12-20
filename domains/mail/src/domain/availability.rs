//! Read-only calendar availability (Slice 7f D4): a `WorldFactProbe` over iCalendar text.
//!
//! The calendar is only read: [`CalendarSource`] has one method, `fetch`, and nothing here can
//! write. Anything unreadable, stale, unreachable or stamped in the future abstains
//! ([`AvailabilityResult::Unknown`] or [`AvailabilityResult::Stale`]); it never guesses. A small
//! RFC 5545 subset is read with an explicit component stack; recurrence, time zones and floating
//! times abstain, which costs availability, not safety.
//!
//! This module is new beside `calendar.rs` (the bill-appointment matcher), which it does not
//! touch.

/// How far in the future an observation may be stamped before it is refused; a stamp inside
/// the skew is clipped to now.
pub const FUTURE_SKEW_MS: i64 = 5_000;
/// Largest calendar text read, in bytes.
pub const MAX_CALENDAR_BYTES: usize = 524_288;
/// Most events read from one calendar.
pub const MAX_EVENTS: usize = 2_000;
/// Component nesting bound: a `BEGIN` is refused once this many components are open.
pub const MAX_COMPONENT_DEPTH: usize = 6;
/// The world-fact name prefix: `calendar.slot_free:START/END` in iCalendar UTC form.
pub const SLOT_PREFIX: &str = "calendar.slot_free:";

/// Why a calendar text could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CalendarError {
    /// Larger than [`MAX_CALENDAR_BYTES`].
    TooLarge,
    /// Not one well-formed `VCALENDAR`: unclosed, stray or mismatched `END`, a nested event or
    /// free-busy block, concatenated calendars, too deep, or a repeated or conflicting property.
    NotIcal,
    /// More than [`MAX_EVENTS`] events.
    TooMany,
    /// An event without a start.
    NoStart,
    /// An event without an end, a duration or an all-day start.
    NoEnd,
    /// An interval that ends at or before it starts.
    BadInterval,
    /// A time or date that is not valid.
    BadTime,
    /// A floating (zone-less) local time.
    FloatingTime,
    /// A `TZID` parameter: only UTC is read.
    TzidUnsupported,
    /// A duration that is not a positive ISO 8601 duration of the supported subset.
    BadDuration,
    /// `RRULE`, `RDATE` or `EXRULE`.
    RecurrenceUnsupported,
}

impl CalendarError {
    /// The error's stable code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "TOO_LARGE",
            Self::NotIcal => "NOT_ICAL",
            Self::TooMany => "TOO_MANY",
            Self::NoStart => "NO_START",
            Self::NoEnd => "NO_END",
            Self::BadInterval => "BAD_INTERVAL",
            Self::BadTime => "BAD_TIME",
            Self::FloatingTime => "FLOATING_TIME",
            Self::TzidUnsupported => "TZID_UNSUPPORTED",
            Self::BadDuration => "BAD_DURATION",
            Self::RecurrenceUnsupported => "RECURRENCE_UNSUPPORTED",
        }
    }
}

/// A half-open interval of epoch milliseconds: `[start_ms, end_ms)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot {
    /// Its start.
    pub start_ms: i64,
    /// Its end (not included).
    pub end_ms: i64,
}

/// One read of the calendar: its iCalendar text and when it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalendarRead {
    /// The iCalendar text.
    pub ics: String,
    /// When it was read, by the source's clock.
    pub observed_ms: i64,
}

/// The calendar source could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreachable;

/// A read-only calendar source. One method; there is no write anywhere.
pub trait CalendarSource {
    /// The calendar as it is now, or [`Unreachable`].
    ///
    /// # Errors
    /// [`Unreachable`] when the calendar cannot be read.
    fn fetch(&self) -> Result<CalendarRead, Unreachable>;
}

/// Why availability is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnknownReason {
    /// A meeting length of zero or less.
    BadDuration,
    /// A step of zero or less.
    BadStep,
    /// A window that ends before it starts, or a negative age bound.
    BadWindow,
    /// A fact name that is not `calendar.slot_free:START/END`.
    BadName,
    /// The source could not be read.
    SourceUnreachable,
    /// The read is stamped beyond now plus [`FUTURE_SKEW_MS`].
    FutureObservation,
    /// The calendar text could not be read.
    Calendar(CalendarError),
}

impl UnknownReason {
    /// The reason's stable code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BadDuration => "bad_duration",
            Self::BadStep => "bad_step",
            Self::BadWindow => "bad_window",
            Self::BadName => "bad_name",
            Self::SourceUnreachable => "source_unreachable",
            Self::FutureObservation => "future_observation",
            Self::Calendar(e) => e.as_str(),
        }
    }
}

/// Free slots in a window, or an abstention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvailabilityResult {
    /// The calendar was read, fresh, and these slots are free.
    Known {
        /// Free slots, earliest first.
        free_slots: Vec<Slot>,
        /// When the calendar was read (clipped to now).
        observed_ms: i64,
    },
    /// Not known; nothing may be proposed.
    Unknown {
        /// Why not.
        reason: UnknownReason,
    },
    /// The read is older than the age bound; nothing may be proposed.
    Stale {
        /// When the calendar was read.
        observed_ms: i64,
    },
}

/// The window to search and the bounds to search it with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AvailabilityQuery {
    /// Window start.
    pub window_start_ms: i64,
    /// Window end.
    pub window_end_ms: i64,
    /// Meeting length.
    pub duration_ms: i64,
    /// Step between candidate starts.
    pub step_ms: i64,
    /// Most slots returned.
    pub max_slots: usize,
    /// Oldest acceptable read, relative to now.
    pub max_age_ms: i64,
}

/// The `calendar.slot_free:START/END` world fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotFact {
    /// The calendar was read, fresh: the slot is free or not.
    Known {
        /// Whether no busy interval overlaps the slot.
        free: bool,
        /// When the calendar was read (clipped to now).
        observed_ms: i64,
    },
    /// Not known.
    Unknown {
        /// Why not.
        reason: UnknownReason,
    },
    /// The read is older than the age bound.
    Stale {
        /// When the calendar was read.
        observed_ms: i64,
    },
}

const DAY_MS: i64 = 86_400_000;

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day count since 1970-01-01.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Whether a date is real and inside the supported years.
fn valid_date(y: i64, m: i64, d: i64) -> bool {
    if !(1970..=2200).contains(&y) || !(1..=12).contains(&m) || d < 1 {
        return false;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    usize::try_from(m - 1).is_ok_and(|i| d <= days[i])
}

/// The number an all-ASCII-digit text stands for.
fn digits(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// `YYYYMMDD` to the epoch milliseconds of that UTC day's start.
///
/// # Errors
/// [`CalendarError::BadTime`].
pub fn parse_ics_date(text: &str) -> Result<i64, CalendarError> {
    if text.len() != 8 {
        return Err(CalendarError::BadTime);
    }
    let part = |a: usize, b: usize| {
        text.get(a..b)
            .and_then(digits)
            .ok_or(CalendarError::BadTime)
    };
    let (y, m, d) = (part(0, 4)?, part(4, 6)?, part(6, 8)?);
    if !valid_date(y, m, d) {
        return Err(CalendarError::BadTime);
    }
    Ok(days_from_civil(y, m, d) * DAY_MS)
}

/// `YYYYMMDDTHHMMSSZ` to epoch milliseconds. Only UTC is read: a floating time is refused.
///
/// # Errors
/// [`CalendarError::BadTime`] or [`CalendarError::FloatingTime`].
pub fn parse_ics_time(text: &str) -> Result<i64, CalendarError> {
    let shaped = |len: usize| {
        text.len() == len
            && text.is_ascii()
            && text.as_bytes()[8] == b'T'
            && digits(&text[..8]).is_some()
            && digits(&text[9..15]).is_some()
    };
    if shaped(15) {
        return Err(CalendarError::FloatingTime);
    }
    if !shaped(16) || !text.ends_with('Z') {
        return Err(CalendarError::BadTime);
    }
    let day = parse_ics_date(&text[..8])?;
    let part = |a: usize, b: usize| digits(&text[a..b]).ok_or(CalendarError::BadTime);
    let (h, mi, s) = (part(9, 11)?, part(11, 13)?, part(13, 15)?);
    if h > 23 || mi > 59 || s > 59 {
        return Err(CalendarError::BadTime);
    }
    Ok(day + ((h * 60 + mi) * 60 + s) * 1_000)
}

/// Epoch milliseconds in iCalendar UTC form.
#[must_use]
pub fn format_ics_time(ms: i64) -> String {
    let secs = ms.div_euclid(1_000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// `START/END` in iCalendar UTC form, or `None` when malformed or empty.
#[must_use]
pub fn parse_slot(text: &str) -> Option<Slot> {
    let (a, b) = text.split_once('/')?;
    if b.contains('/') {
        return None;
    }
    let (start_ms, end_ms) = (parse_ics_time(a).ok()?, parse_ics_time(b).ok()?);
    (end_ms > start_ms).then_some(Slot { start_ms, end_ms })
}

/// The world-fact name of a slot.
#[must_use]
pub fn slot_name(slot: Slot) -> String {
    format!(
        "{SLOT_PREFIX}{}/{}",
        format_ics_time(slot.start_ms),
        format_ics_time(slot.end_ms)
    )
}

/// Whether any busy interval overlaps `[start_ms, end_ms)` (half open, symmetric).
#[must_use]
pub fn overlaps(busy: &[Slot], start_ms: i64, end_ms: i64) -> bool {
    busy.iter()
        .any(|b| b.start_ms < end_ms && start_ms < b.end_ms)
}

/// A positive ISO 8601 duration of the subset `PnW`, `PnD`, `PTnHnMnS` and their
/// combinations, in milliseconds.
fn duration_ms(text: &str) -> Result<i64, CalendarError> {
    let bad = CalendarError::BadDuration;
    let Some(rest) = text.strip_prefix('P') else {
        return Err(bad);
    };
    if text.len() < 3 {
        return Err(bad);
    }
    let mut total: i64 = 0;
    let mut num = String::new();
    let mut in_time = false;
    for c in rest.chars() {
        if c == 'T' && !in_time && num.is_empty() {
            in_time = true;
            continue;
        }
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let unit = match (in_time, c) {
            (false, 'W') => 604_800,
            (false, 'D') => 86_400,
            (true, 'H') => 3_600,
            (true, 'M') => 60,
            (true, 'S') => 1,
            _ => return Err(bad),
        };
        let n: i64 = num.parse().map_err(|_| bad)?;
        total = n
            .checked_mul(unit)
            .and_then(|v| total.checked_add(v))
            .ok_or(bad)?;
        num.clear();
    }
    if !num.is_empty() || total <= 0 {
        return Err(bad);
    }
    total.checked_mul(1_000).ok_or(bad)
}

/// Content lines with folds joined (a line starting with a space or a tab continues the last).
fn unfold(text: &str) -> Vec<String> {
    let unified = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut out: Vec<String> = Vec::new();
    for line in unified.split('\n') {
        match (line.strip_prefix([' ', '\t']), out.last_mut()) {
            (Some(rest), Some(last)) => last.push_str(rest),
            _ => out.push(line.to_owned()),
        }
    }
    out
}

/// One content line: its upper-case name, its upper-case parameters and its trimmed value.
fn property(line: &str) -> (String, Vec<(String, String)>, String) {
    let (head, value) = line.split_once(':').unwrap_or((line, ""));
    let mut pieces = head.split(';');
    let name = pieces.next().unwrap_or("").trim().to_ascii_uppercase();
    let params = pieces
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (k.trim().to_ascii_uppercase(), v.trim().to_ascii_uppercase())
        })
        .collect();
    (name, params, value.trim().to_owned())
}

fn param<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// A start or end: `(epoch ms, all-day)`. A `TZID` is refused; `VALUE=DATE` is a UTC day.
fn when(value: &str, params: &[(String, String)]) -> Result<(i64, bool), CalendarError> {
    if param(params, "TZID").is_some() {
        return Err(CalendarError::TzidUnsupported);
    }
    if param(params, "VALUE") == Some("DATE") {
        return Ok((parse_ics_date(value)?, true));
    }
    Ok((parse_ics_time(value)?, false))
}

/// The event being read.
#[derive(Default)]
struct Event {
    start: Option<(i64, bool)>,
    end: Option<i64>,
    duration: Option<i64>,
    status_seen: bool,
    cancelled: bool,
}

impl Event {
    /// Its busy interval, or `None` when cancelled.
    fn busy(&self) -> Result<Option<Slot>, CalendarError> {
        let (start, all_day) = self.start.ok_or(CalendarError::NoStart)?;
        let end = match (self.end, self.duration) {
            (Some(end), None) => end,
            (None, Some(d)) => start.checked_add(d).ok_or(CalendarError::BadDuration)?,
            (None, None) if all_day => start + DAY_MS,
            (None, None) => return Err(CalendarError::NoEnd),
            (Some(_), Some(_)) => return Err(CalendarError::NotIcal),
        };
        if end <= start {
            return Err(CalendarError::BadInterval);
        }
        Ok((!self.cancelled).then_some(Slot {
            start_ms: start,
            end_ms: end,
        }))
    }
}

/// The busy periods of one `FREEBUSY` value: `START/END` or `START/DURATION`, comma separated.
fn free_busy(value: &str, busy: &mut Vec<Slot>) -> Result<(), CalendarError> {
    for period in value.split(',') {
        let (a, b) = period.split_once('/').unwrap_or((period, ""));
        let start = parse_ics_time(a.trim())?;
        let b = b.trim();
        let end = if b.to_ascii_uppercase().starts_with('P') {
            start
                .checked_add(duration_ms(&b.to_ascii_uppercase())?)
                .ok_or(CalendarError::BadDuration)?
        } else {
            parse_ics_time(b)?
        };
        if end <= start {
            return Err(CalendarError::BadInterval);
        }
        busy.push(Slot {
            start_ms: start,
            end_ms: end,
        });
    }
    Ok(())
}

/// The busy intervals of an iCalendar text, sorted. Anything unreadable is an error.
///
/// One `VCALENDAR`, read with an explicit component stack bounded at
/// [`MAX_COMPONENT_DEPTH`]: events and free-busy blocks open only directly inside the calendar;
/// alarms, time zones and anything else open and close but are never read, so an alarm's
/// `DURATION`, `REPEAT` or `TRIGGER` never changes its event, and a `FREEBUSY` line counts only
/// directly inside a `VFREEBUSY`. A repeated `DTSTART`, `DTEND` or `DURATION` in one event, or
/// both an end and a duration, is ambiguous and refused.
///
/// # Errors
/// The [`CalendarError`] that stopped the read.
pub fn parse_busy(text: &str) -> Result<Vec<Slot>, CalendarError> {
    if text.len() > MAX_CALENDAR_BYTES {
        return Err(CalendarError::TooLarge);
    }
    let lines: Vec<String> = unfold(text)
        .into_iter()
        .filter(|l| !l.trim().is_empty())
        .collect();
    let is = |line: Option<&String>, want: &str| {
        line.is_some_and(|l| l.trim().eq_ignore_ascii_case(want))
    };
    if lines.len() < 2
        || !is(lines.first(), "BEGIN:VCALENDAR")
        || !is(lines.last(), "END:VCALENDAR")
    {
        return Err(CalendarError::NotIcal);
    }
    let mut busy = Vec::new();
    let mut event: Option<Event> = None;
    let mut events = 0;
    let mut stack: Vec<String> = vec!["VCALENDAR".to_owned()];
    for line in &lines[1..lines.len() - 1] {
        let (name, params, value) = property(line);
        let kind = value.to_ascii_uppercase();
        let top = stack.last().map_or("", String::as_str);
        if name == "BEGIN" {
            let misplaced = matches!(kind.as_str(), "VEVENT" | "VFREEBUSY") && top != "VCALENDAR";
            if kind.is_empty()
                || kind == "VCALENDAR"
                || stack.len() >= MAX_COMPONENT_DEPTH
                || misplaced
            {
                return Err(CalendarError::NotIcal);
            }
            if kind == "VEVENT" {
                events += 1;
                if events > MAX_EVENTS {
                    return Err(CalendarError::TooMany);
                }
                event = Some(Event::default());
            }
            stack.push(kind);
            continue;
        }
        if name == "END" {
            if stack.len() < 2 || top != kind {
                return Err(CalendarError::NotIcal);
            }
            stack.pop();
            if kind == "VEVENT" {
                if let Some(slot) = event.take().ok_or(CalendarError::NotIcal)?.busy()? {
                    busy.push(slot);
                }
            }
            continue;
        }
        if top == "VEVENT" {
            let ev = event.as_mut().ok_or(CalendarError::NotIcal)?;
            match name.as_str() {
                "RRULE" | "RDATE" | "EXRULE" => return Err(CalendarError::RecurrenceUnsupported),
                "DTSTART" if ev.start.is_some() => return Err(CalendarError::NotIcal),
                "DTSTART" => ev.start = Some(when(&value, &params)?),
                "DTEND" if ev.end.is_some() => return Err(CalendarError::NotIcal),
                "DTEND" => ev.end = Some(when(&value, &params)?.0),
                "DURATION" if ev.duration.is_some() => return Err(CalendarError::NotIcal),
                "DURATION" => ev.duration = Some(duration_ms(&value.to_ascii_uppercase())?),
                "STATUS" if ev.status_seen => return Err(CalendarError::NotIcal),
                "STATUS" => {
                    ev.status_seen = true;
                    ev.cancelled = value.eq_ignore_ascii_case("CANCELLED");
                }
                _ => {}
            }
        } else if top == "VFREEBUSY"
            && name == "FREEBUSY"
            && param(&params, "FBTYPE").unwrap_or("BUSY") != "FREE"
        {
            free_busy(&value, &mut busy)?;
        }
    }
    if stack.len() != 1 {
        return Err(CalendarError::NotIcal);
    }
    busy.sort_unstable();
    Ok(busy)
}

/// One read, checked: unreachable, future-stamped and stale reads abstain; a stamp inside the
/// skew is clipped to now.
fn fresh_read(
    source: &dyn CalendarSource,
    now_ms: i64,
    max_age_ms: i64,
) -> Result<(String, i64), Result<UnknownReason, i64>> {
    let read = source
        .fetch()
        .map_err(|Unreachable| Ok(UnknownReason::SourceUnreachable))?;
    if read.observed_ms > now_ms.saturating_add(FUTURE_SKEW_MS) {
        return Err(Ok(UnknownReason::FutureObservation));
    }
    let observed = read.observed_ms.min(now_ms);
    if now_ms.saturating_sub(observed) > max_age_ms {
        return Err(Err(observed));
    }
    Ok((read.ics, observed))
}

/// Free slots in a window, or an abstention. Never returns a slot that overlaps a busy
/// interval, never guesses, never writes.
#[must_use]
pub fn availability(
    source: &dyn CalendarSource,
    now_ms: i64,
    query: &AvailabilityQuery,
) -> AvailabilityResult {
    let unknown = |reason| AvailabilityResult::Unknown { reason };
    if query.duration_ms <= 0 {
        return unknown(UnknownReason::BadDuration);
    }
    if query.step_ms <= 0 {
        return unknown(UnknownReason::BadStep);
    }
    if query.window_end_ms < query.window_start_ms || query.max_age_ms < 0 {
        return unknown(UnknownReason::BadWindow);
    }
    let (ics, observed_ms) = match fresh_read(source, now_ms, query.max_age_ms) {
        Ok(read) => read,
        Err(Ok(reason)) => return unknown(reason),
        Err(Err(observed_ms)) => return AvailabilityResult::Stale { observed_ms },
    };
    let busy = match parse_busy(&ics) {
        Ok(busy) => busy,
        Err(e) => return unknown(UnknownReason::Calendar(e)),
    };
    let mut free_slots = Vec::new();
    let mut start = query.window_start_ms;
    while free_slots.len() < query.max_slots {
        let Some(end) = start.checked_add(query.duration_ms) else {
            break;
        };
        if end > query.window_end_ms {
            break;
        }
        if !overlaps(&busy, start, end) {
            free_slots.push(Slot {
                start_ms: start,
                end_ms: end,
            });
        }
        let Some(next) = start.checked_add(query.step_ms) else {
            break;
        };
        start = next;
    }
    AvailabilityResult::Known {
        free_slots,
        observed_ms,
    }
}

/// The read-only world-fact probe: is the slot a fact name names free? Known only from a
/// fresh, readable calendar; otherwise unknown or stale, never a guess.
#[must_use]
pub fn probe_slot_free(
    source: &dyn CalendarSource,
    name: &str,
    now_ms: i64,
    max_age_ms: i64,
) -> SlotFact {
    let Some(slot) = name.strip_prefix(SLOT_PREFIX).and_then(parse_slot) else {
        return SlotFact::Unknown {
            reason: UnknownReason::BadName,
        };
    };
    if max_age_ms < 0 {
        return SlotFact::Unknown {
            reason: UnknownReason::BadWindow,
        };
    }
    let (ics, observed_ms) = match fresh_read(source, now_ms, max_age_ms) {
        Ok(read) => read,
        Err(Ok(reason)) => return SlotFact::Unknown { reason },
        Err(Err(observed_ms)) => return SlotFact::Stale { observed_ms },
    };
    match parse_busy(&ics) {
        Ok(busy) => SlotFact::Known {
            free: !overlaps(&busy, slot.start_ms, slot.end_ms),
            observed_ms,
        },
        Err(e) => SlotFact::Unknown {
            reason: UnknownReason::Calendar(e),
        },
    }
}
