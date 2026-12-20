//! Slice 7f Part 1 (work #323): the read-only calendar availability `WorldFactProbe`. Covers B2
//! (an alarm inside an event never changes the event; nested, unclosed and stray components
//! abstain), Y4 (`TZID`), Y5 (floating times), the R2 item "`FREEBUSY` ignored outside
//! `VFREEBUSY`", non-positive lengths and steps, stale and future-stamped reads. Synthetic
//! calendars only.

use std::cell::Cell;

use endora_mail::domain::availability::{
    AvailabilityQuery, AvailabilityResult, CalendarError, CalendarRead, CalendarSource,
    FUTURE_SKEW_MS, Slot, SlotFact, UnknownReason, Unreachable, availability, format_ics_time,
    overlaps, parse_busy, parse_ics_date, parse_ics_time, parse_slot, probe_slot_free, slot_name,
};

const DAY: i64 = 1_797_811_200_000; // 2026-12-21T00:00:00Z
const HOUR: i64 = 3_600_000;
const NOW: i64 = DAY - 24 * HOUR;

struct Fixed {
    read: Result<CalendarRead, Unreachable>,
    calls: Cell<usize>,
}

impl Fixed {
    fn new(ics: &str, observed_ms: i64) -> Self {
        Self {
            read: Ok(CalendarRead {
                ics: ics.to_owned(),
                observed_ms,
            }),
            calls: Cell::new(0),
        }
    }

    fn down() -> Self {
        Self {
            read: Err(Unreachable),
            calls: Cell::new(0),
        }
    }
}

impl CalendarSource for Fixed {
    fn fetch(&self) -> Result<CalendarRead, Unreachable> {
        self.calls.set(self.calls.get() + 1);
        self.read.clone()
    }
}

fn cal(body: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//Test//EN\r\n{body}END:VCALENDAR\r\n"
    )
}

fn event(lines: &str) -> String {
    format!("BEGIN:VEVENT\r\nUID:e@example.com\r\n{lines}END:VEVENT\r\n")
}

fn at(h: i64) -> i64 {
    DAY + h * HOUR
}

fn slot(a: i64, b: i64) -> Slot {
    Slot {
        start_ms: a,
        end_ms: b,
    }
}

fn query() -> AvailabilityQuery {
    AvailabilityQuery {
        window_start_ms: at(9),
        window_end_ms: at(13),
        duration_ms: HOUR,
        step_ms: HOUR,
        max_slots: 10,
        max_age_ms: 10 * 60_000,
    }
}

fn err(ics: &str) -> CalendarError {
    parse_busy(ics).expect_err("must abstain")
}

// ------------------------------------------------------------------------------- times

#[test]
fn utc_times_and_dates_parse_and_format_exactly() {
    assert_eq!(parse_ics_time("19700101T000000Z"), Ok(0));
    assert_eq!(parse_ics_time("19700102T000001Z"), Ok(86_400_000 + 1_000));
    assert_eq!(parse_ics_time("20261221T100000Z"), Ok(at(10)));
    assert_eq!(parse_ics_date("20261221"), Ok(DAY));
    assert_eq!(format_ics_time(at(10)), "20261221T100000Z");
    assert_eq!(format_ics_time(0), "19700101T000000Z");
    for bad in [
        "20261321T100000Z",
        "20260230T100000Z",
        "20261221T250000Z",
        "20261221T106000Z",
        "2026122lT100000Z",
        "20261221 100000Z",
        "",
    ] {
        assert_eq!(parse_ics_time(bad), Err(CalendarError::BadTime), "{bad}");
    }
    assert_eq!(parse_ics_time("20240229T000000Z").map(|_| ()), Ok(()));
}

#[test]
fn y5_a_floating_time_is_refused_not_read_as_utc() {
    assert_eq!(
        parse_ics_time("20261221T100000"),
        Err(CalendarError::FloatingTime)
    );
    let ics = cal(&event(
        "DTSTART:20261221T100000\r\nDTEND:20261221T110000Z\r\n",
    ));
    assert_eq!(err(&ics), CalendarError::FloatingTime);
    let r = availability(&Fixed::new(&ics, NOW), NOW, &query());
    assert_eq!(
        r,
        AvailabilityResult::Unknown {
            reason: UnknownReason::Calendar(CalendarError::FloatingTime)
        }
    );
}

#[test]
fn y4_a_tzid_is_refused() {
    let ics = cal(&event(
        "DTSTART;TZID=America/New_York:20261221T100000\r\nDTEND;TZID=America/New_York:20261221T110000\r\n",
    ));
    assert_eq!(err(&ics), CalendarError::TzidUnsupported);
    let r = availability(&Fixed::new(&ics, NOW), NOW, &query());
    assert_eq!(
        r,
        AvailabilityResult::Unknown {
            reason: UnknownReason::Calendar(CalendarError::TzidUnsupported)
        }
    );
    assert_eq!(
        UnknownReason::Calendar(CalendarError::TzidUnsupported).as_str(),
        "TZID_UNSUPPORTED"
    );
}

// ------------------------------------------------------------------------------- B2: the component stack

#[test]
fn b2_an_alarm_inside_an_event_never_changes_the_event() {
    let ics = cal(&format!(
        "BEGIN:VTIMEZONE\r\nTZID:Example\r\nBEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nRRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n{}",
        event(
            "DTSTART:20261221T100000Z\r\nDURATION:PT2H\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nDURATION:PT15M\r\nREPEAT:2\r\nTRIGGER:-PT15M\r\nDTSTART:20261221T000000Z\r\nEND:VALARM\r\n"
        )
    ));
    assert_eq!(parse_busy(&ics), Ok(vec![slot(at(10), at(12))]));
    let r = availability(&Fixed::new(&ics, NOW), NOW, &query());
    assert_eq!(
        r,
        AvailabilityResult::Known {
            free_slots: vec![slot(at(9), at(10)), slot(at(12), at(13))],
            observed_ms: NOW
        }
    );
}

#[test]
fn b2_nested_unclosed_stray_and_concatenated_components_abstain() {
    let ev = event("DTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\n");
    let cases = [
        cal(
            "BEGIN:VEVENT\r\nDTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\nBEGIN:VEVENT\r\nDTSTART:20261221T120000Z\r\nDTEND:20261221T130000Z\r\nEND:VEVENT\r\nEND:VEVENT\r\n",
        ),
        cal(
            "BEGIN:VEVENT\r\nDTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\nBEGIN:VFREEBUSY\r\nEND:VFREEBUSY\r\nEND:VEVENT\r\n",
        ),
        cal(
            "BEGIN:VEVENT\r\nDTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\nBEGIN:VALARM\r\nBEGIN:VEVENT\r\nEND:VEVENT\r\nEND:VALARM\r\nEND:VEVENT\r\n",
        ),
        cal("BEGIN:VFREEBUSY\r\nFREEBUSY:20261221T100000Z/PT1H\r\n"),
        cal(
            "BEGIN:VEVENT\r\nDTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\nBEGIN:VALARM\r\nEND:VEVENT\r\n",
        ),
        cal(&format!("{ev}END:VEVENT\r\n")),
        cal("BEGIN:VEVENT\r\nDTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\nEND:VTODO\r\n"),
        format!("{}{}", cal(&ev), cal(&ev)),
        cal(&format!("END:VCALENDAR\r\nBEGIN:VCALENDAR\r\n{ev}")),
        cal("BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n"),
        cal("BEGIN:\r\nEND:\r\n"),
        "BEGIN:VEVENT\r\nEND:VEVENT\r\n".to_owned(),
        "hello".to_owned(),
        String::new(),
    ];
    for ics in &cases {
        assert_eq!(err(ics), CalendarError::NotIcal, "{ics}");
        let r = availability(&Fixed::new(ics, NOW), NOW, &query());
        assert!(
            matches!(r, AvailabilityResult::Unknown { .. }),
            "{ics}: {r:?}"
        );
    }
}

#[test]
fn b2_component_depth_is_bounded() {
    let open = |names: &[&str]| -> String {
        let mut s = String::new();
        for n in names {
            s.push_str(&format!("BEGIN:{n}\r\n"));
        }
        for n in names.iter().rev() {
            s.push_str(&format!("END:{n}\r\n"));
        }
        s
    };
    assert_eq!(
        parse_busy(&cal(&open(&["X-A", "X-B", "X-C", "X-D", "X-E"]))),
        Ok(vec![])
    );
    assert_eq!(
        err(&cal(&open(&["X-A", "X-B", "X-C", "X-D", "X-E", "X-F"]))),
        CalendarError::NotIcal
    );
}

#[test]
fn a_negative_zero_or_malformed_duration_abstains() {
    for d in [
        "-PT1H",
        "PT0S",
        "P",
        "PT",
        "P1Y",
        "PT1H30",
        "PTH",
        "+PT1H",
        "PT99999999999999999999H",
    ] {
        let ics = cal(&event(&format!(
            "DTSTART:20261221T100000Z\r\nDURATION:{d}\r\n"
        )));
        assert_eq!(err(&ics), CalendarError::BadDuration, "{d}");
    }
    let ok = cal(&event(
        "DTSTART:20261221T100000Z\r\nDURATION:P1DT1H30M15S\r\n",
    ));
    assert_eq!(
        parse_busy(&ok),
        Ok(vec![slot(
            at(10),
            at(10) + 25 * HOUR + 30 * 60_000 + 15_000
        )])
    );
    let weeks = cal(&event("DTSTART:20261221T000000Z\r\nDURATION:P1W\r\n"));
    assert_eq!(parse_busy(&weeks), Ok(vec![slot(DAY, DAY + 7 * 24 * HOUR)]));
}

// ------------------------------------------------------------------------------- R2: FREEBUSY placement

#[test]
fn r2_freebusy_counts_only_inside_a_vfreebusy_block() {
    let inside = cal(
        "BEGIN:VFREEBUSY\r\nFREEBUSY:20261221T100000Z/20261221T110000Z,20261221T120000Z/PT30M\r\nFREEBUSY;FBTYPE=FREE:20261221T090000Z/PT1H\r\nEND:VFREEBUSY\r\n",
    );
    assert_eq!(
        parse_busy(&inside),
        Ok(vec![
            slot(at(10), at(11)),
            slot(at(12), at(12) + 30 * 60_000)
        ])
    );
    let in_event = cal(&event(
        "DTSTART:20261221T080000Z\r\nDTEND:20261221T083000Z\r\nFREEBUSY:20261221T100000Z/PT1H\r\n",
    ));
    assert_eq!(
        parse_busy(&in_event),
        Ok(vec![slot(at(8), at(8) + 30 * 60_000)])
    );
    let at_top = cal("FREEBUSY:20261221T100000Z/PT1H\r\n");
    assert_eq!(parse_busy(&at_top), Ok(vec![]));
    let in_alarm = cal(&event(
        "DTSTART:20261221T080000Z\r\nDTEND:20261221T083000Z\r\nBEGIN:VALARM\r\nFREEBUSY:20261221T100000Z/PT1H\r\nEND:VALARM\r\n",
    ));
    assert_eq!(
        parse_busy(&in_alarm),
        Ok(vec![slot(at(8), at(8) + 30 * 60_000)])
    );
    let bad_period =
        cal("BEGIN:VFREEBUSY\r\nFREEBUSY:20261221T110000Z/20261221T100000Z\r\nEND:VFREEBUSY\r\n");
    assert_eq!(err(&bad_period), CalendarError::BadInterval);
}

// ------------------------------------------------------------------------------- event rules

#[test]
fn cancelled_events_are_free_tentative_ones_busy_and_all_day_blocks_the_day() {
    let cancelled = cal(&event(
        "DTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\nSTATUS:CANCELLED\r\n",
    ));
    assert_eq!(parse_busy(&cancelled), Ok(vec![]));
    let tentative = cal(&event(
        "DTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\nSTATUS:TENTATIVE\r\n",
    ));
    assert_eq!(parse_busy(&tentative), Ok(vec![slot(at(10), at(11))]));
    let all_day = cal(&event("DTSTART;VALUE=DATE:20261221\r\n"));
    assert_eq!(parse_busy(&all_day), Ok(vec![slot(DAY, DAY + 24 * HOUR)]));
    let two_days = cal(&event(
        "DTSTART;VALUE=DATE:20261221\r\nDTEND;VALUE=DATE:20261223\r\n",
    ));
    assert_eq!(parse_busy(&two_days), Ok(vec![slot(DAY, DAY + 48 * HOUR)]));
    let r = availability(&Fixed::new(&all_day, NOW), NOW, &query());
    assert_eq!(
        r,
        AvailabilityResult::Known {
            free_slots: vec![],
            observed_ms: NOW
        }
    );
}

#[test]
fn recurrence_missing_bounds_and_bad_intervals_abstain() {
    for rule in [
        "RRULE:FREQ=DAILY",
        "RDATE:20261222T100000Z",
        "EXRULE:FREQ=WEEKLY",
    ] {
        let ics = cal(&event(&format!(
            "DTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\n{rule}\r\n"
        )));
        assert_eq!(err(&ics), CalendarError::RecurrenceUnsupported, "{rule}");
    }
    assert_eq!(
        err(&cal(&event("DTEND:20261221T110000Z\r\n"))),
        CalendarError::NoStart
    );
    assert_eq!(
        err(&cal(&event("DTSTART:20261221T100000Z\r\n"))),
        CalendarError::NoEnd
    );
    assert_eq!(
        err(&cal(&event(
            "DTSTART:20261221T110000Z\r\nDTEND:20261221T110000Z\r\n"
        ))),
        CalendarError::BadInterval
    );
    assert_eq!(
        err(&cal(&event(
            "DTSTART:20261221T110000Z\r\nDTEND:20261221T100000Z\r\n"
        ))),
        CalendarError::BadInterval
    );
}

#[test]
fn a_repeated_or_conflicting_event_bound_abstains() {
    let twice = cal(&event(
        "DTSTART:20261221T100000Z\r\nDTSTART:20261221T120000Z\r\nDTEND:20261221T130000Z\r\n",
    ));
    assert_eq!(err(&twice), CalendarError::NotIcal);
    let both = cal(&event(
        "DTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\nDURATION:PT5H\r\n",
    ));
    assert_eq!(err(&both), CalendarError::NotIcal);
}

#[test]
fn oversized_or_crowded_calendars_abstain() {
    let huge = cal(&format!("X-PAD:{}\r\n", "a".repeat(600_000)));
    assert_eq!(err(&huge), CalendarError::TooLarge);
    let one = event("DTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\n");
    let crowded = cal(&one.repeat(2_001));
    assert_eq!(err(&crowded), CalendarError::TooMany);
    let full = cal(&one.repeat(2_000));
    assert_eq!(parse_busy(&full).map(|b| b.len()), Ok(2_000));
}

#[test]
fn folded_lines_and_bare_line_feeds_are_read() {
    let ics = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nDTSTART:20261221T1\n 00000Z\nDTEND:20261221T110000Z\nEND:VEVENT\nEND:VCALENDAR\n";
    assert_eq!(parse_busy(ics), Ok(vec![slot(at(10), at(11))]));
}

// ------------------------------------------------------------------------------- availability

#[test]
fn free_slots_never_overlap_a_busy_interval_and_overlap_is_half_open() {
    let ics = cal(&event(
        "DTSTART:20261221T103000Z\r\nDTEND:20261221T110000Z\r\n",
    ));
    let source = Fixed::new(&ics, NOW - 1_000);
    let r = availability(&source, NOW, &query());
    assert_eq!(
        r,
        AvailabilityResult::Known {
            free_slots: vec![
                slot(at(9), at(10)),
                slot(at(11), at(12)),
                slot(at(12), at(13))
            ],
            observed_ms: NOW - 1_000
        }
    );
    assert_eq!(source.calls.get(), 1, "one read, and only a read");
    let busy = [slot(at(10), at(11))];
    assert!(!overlaps(&busy, at(9), at(10)), "ends at the start: free");
    assert!(!overlaps(&busy, at(11), at(12)), "starts at the end: free");
    assert!(overlaps(&busy, at(9), at(10) + 1), "overlaps the start");
    assert!(overlaps(&busy, at(10) + 1, at(10) + 2), "inside");
    assert!(overlaps(&busy, at(9), at(12)), "around");
}

#[test]
fn max_slots_bounds_the_answer() {
    let r = availability(
        &Fixed::new(&cal(""), NOW),
        NOW,
        &AvailabilityQuery {
            max_slots: 2,
            ..query()
        },
    );
    assert_eq!(
        r,
        AvailabilityResult::Known {
            free_slots: vec![slot(at(9), at(10)), slot(at(10), at(11))],
            observed_ms: NOW
        }
    );
}

#[test]
fn a_non_positive_length_step_or_bad_window_is_unknown_without_reading() {
    let cases = [
        (
            AvailabilityQuery {
                duration_ms: 0,
                ..query()
            },
            UnknownReason::BadDuration,
        ),
        (
            AvailabilityQuery {
                duration_ms: -HOUR,
                ..query()
            },
            UnknownReason::BadDuration,
        ),
        (
            AvailabilityQuery {
                step_ms: 0,
                ..query()
            },
            UnknownReason::BadStep,
        ),
        (
            AvailabilityQuery {
                step_ms: -1,
                ..query()
            },
            UnknownReason::BadStep,
        ),
        (
            AvailabilityQuery {
                window_end_ms: at(8),
                ..query()
            },
            UnknownReason::BadWindow,
        ),
        (
            AvailabilityQuery {
                max_age_ms: -1,
                ..query()
            },
            UnknownReason::BadWindow,
        ),
    ];
    for (q, reason) in cases {
        let source = Fixed::new(&cal(""), NOW);
        assert_eq!(
            availability(&source, NOW, &q),
            AvailabilityResult::Unknown { reason }
        );
        assert_eq!(source.calls.get(), 0);
    }
    assert_eq!(UnknownReason::BadDuration.as_str(), "bad_duration");
    assert_eq!(UnknownReason::BadStep.as_str(), "bad_step");
}

#[test]
fn an_unreachable_source_is_unknown() {
    assert_eq!(
        availability(&Fixed::down(), NOW, &query()),
        AvailabilityResult::Unknown {
            reason: UnknownReason::SourceUnreachable
        }
    );
}

#[test]
fn a_future_stamped_read_is_refused_and_a_stamp_inside_the_skew_is_clipped() {
    let ics = cal("");
    assert_eq!(
        availability(&Fixed::new(&ics, NOW + FUTURE_SKEW_MS + 1), NOW, &query()),
        AvailabilityResult::Unknown {
            reason: UnknownReason::FutureObservation
        }
    );
    assert_eq!(
        availability(&Fixed::new(&ics, i64::MAX), NOW, &query()),
        AvailabilityResult::Unknown {
            reason: UnknownReason::FutureObservation
        }
    );
    let r = availability(&Fixed::new(&ics, NOW + FUTURE_SKEW_MS), NOW, &query());
    assert!(
        matches!(r, AvailabilityResult::Known { observed_ms, .. } if observed_ms == NOW),
        "{r:?}"
    );
}

#[test]
fn an_old_read_is_stale() {
    let observed = NOW - 10 * 60_000 - 1;
    assert_eq!(
        availability(&Fixed::new(&cal(""), observed), NOW, &query()),
        AvailabilityResult::Stale {
            observed_ms: observed
        }
    );
    let edge = NOW - 10 * 60_000;
    assert!(matches!(
        availability(&Fixed::new(&cal(""), edge), NOW, &query()),
        AvailabilityResult::Known { .. }
    ));
}

// ------------------------------------------------------------------------------- the world-fact probe

#[test]
fn the_slot_free_probe_answers_known_unknown_or_stale_and_never_guesses() {
    let ics = cal(&event(
        "DTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\n",
    ));
    let src = Fixed::new(&ics, NOW);
    let age = 60_000;
    let busy_name = slot_name(slot(at(10), at(11)));
    assert_eq!(
        busy_name,
        "calendar.slot_free:20261221T100000Z/20261221T110000Z"
    );
    assert_eq!(
        probe_slot_free(&src, &busy_name, NOW, age),
        SlotFact::Known {
            free: false,
            observed_ms: NOW
        }
    );
    let free_name = slot_name(slot(at(11), at(12)));
    assert_eq!(
        probe_slot_free(&src, &free_name, NOW, age),
        SlotFact::Known {
            free: true,
            observed_ms: NOW
        }
    );
    for bad in [
        "calendar.slot_free:nonsense",
        "calendar.slot_free:20261221T110000Z/20261221T100000Z",
        "mail.dkim",
        "",
    ] {
        assert_eq!(
            probe_slot_free(&src, bad, NOW, age),
            SlotFact::Unknown {
                reason: UnknownReason::BadName
            },
            "{bad}"
        );
    }
    assert_eq!(
        probe_slot_free(&Fixed::down(), &free_name, NOW, age),
        SlotFact::Unknown {
            reason: UnknownReason::SourceUnreachable
        }
    );
    assert_eq!(
        probe_slot_free(&Fixed::new(&ics, NOW + 60_000), &free_name, NOW, age),
        SlotFact::Unknown {
            reason: UnknownReason::FutureObservation
        }
    );
    assert_eq!(
        probe_slot_free(&Fixed::new(&ics, NOW - 2 * age), &free_name, NOW, age),
        SlotFact::Stale {
            observed_ms: NOW - 2 * age
        }
    );
    let hostile = cal(&event(
        "DTSTART:20261221T100000Z\r\nRRULE:FREQ=DAILY\r\nDTEND:20261221T110000Z\r\n",
    ));
    assert_eq!(
        probe_slot_free(&Fixed::new(&hostile, NOW), &free_name, NOW, age),
        SlotFact::Unknown {
            reason: UnknownReason::Calendar(CalendarError::RecurrenceUnsupported)
        }
    );
}

#[test]
fn slots_parse_only_as_utc_start_before_end() {
    assert_eq!(
        parse_slot("20261221T100000Z/20261221T110000Z"),
        Some(slot(at(10), at(11)))
    );
    for bad in [
        "20261221T110000Z/20261221T100000Z",
        "20261221T100000Z/20261221T100000Z",
        "20261221T100000Z",
        "20261221T100000Z/20261221T110000Z/20261221T120000Z",
        "20261221T100000/20261221T110000",
        "",
    ] {
        assert_eq!(parse_slot(bad), None, "{bad}");
    }
}

// ------------------------------------------------------------------- hardening pass (N4)

#[test]
fn n4_a_repeated_status_abstains_whichever_order_it_comes_in() {
    for status in [
        "STATUS:CANCELLED\r\nSTATUS:CONFIRMED\r\n",
        "STATUS:CONFIRMED\r\nSTATUS:CANCELLED\r\n",
        "STATUS:TENTATIVE\r\nSTATUS:TENTATIVE\r\n",
    ] {
        let ics = cal(&event(&format!(
            "DTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\n{status}"
        )));
        assert_eq!(err(&ics), CalendarError::NotIcal, "{status}");
    }
    let one = cal(&event(
        "DTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\nSTATUS:CANCELLED\r\n",
    ));
    assert_eq!(parse_busy(&one), Ok(vec![]));
}

#[test]
fn n4_a_negative_max_age_is_a_bad_window_for_the_probe_as_for_the_query() {
    let ics = cal(&event(
        "DTSTART:20261221T100000Z\r\nDTEND:20261221T110000Z\r\n",
    ));
    let src = Fixed::new(&ics, NOW);
    let name = slot_name(slot(at(11), at(12)));
    for age in [-1, -60_000, i64::MIN] {
        assert_eq!(
            probe_slot_free(&src, &name, NOW, age),
            SlotFact::Unknown {
                reason: UnknownReason::BadWindow
            },
            "{age}"
        );
        let q = AvailabilityQuery {
            max_age_ms: age,
            ..query()
        };
        assert_eq!(
            availability(&src, NOW, &q),
            AvailabilityResult::Unknown {
                reason: UnknownReason::BadWindow
            },
            "{age}"
        );
    }
    assert_eq!(
        probe_slot_free(&src, &name, NOW, 0),
        SlotFact::Known {
            free: true,
            observed_ms: NOW
        }
    );
}
