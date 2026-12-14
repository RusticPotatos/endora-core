//! Failure episodes, derived from Core's own notice keys, with the deterministic fan-out line.

mod common;
use common::{MIN, world};
use endora_desk::episode::{EpisodeState, advice_sources, episodes, fan_out_line, signature};
use endora_desk::view::{EvidenceRow, parse_snapshot};

const SAID: &str = "pull access denied: image is not present locally";

fn row(id: i64, call: &str, output: &str) -> EvidenceRow {
    EvidenceRow {
        id,
        call: call.into(),
        actor: "core".into(),
        output: output.into(),
        at_ms: id * 1000,
        kind: "result".into(),
        band: "observe".into(),
        allowed: true,
    }
}

#[test]
fn a_failing_watch_is_one_episode_with_core_notice_key_and_its_newest_failed_item() {
    let w = world(&[("web", SAID, false), ("db", "all fine", true)]);
    w.fail_for_a_while();
    let s = parse_snapshot(&w.snapshot()).unwrap();
    let eps = episodes(&s);
    assert_eq!(eps.len(), 1, "{eps:?}");
    let e = &eps[0];
    assert_eq!(e.state, EpisodeState::Failing);
    assert_eq!(e.routine_title, "web");
    assert!(e.key.starts_with("r1-failing-"), "{}", e.key);
    assert_eq!(e.leader_key, e.key);
    assert!(e.shared_with.is_empty());
    assert!(fan_out_line(e).is_none());
    // The item is the newest failed item of that routine.
    let newest = s
        .items
        .iter()
        .filter(|i| i.routine == Some(e.routine) && i.state == "failed")
        .map(|i| i.id)
        .max();
    assert_eq!(e.item, newest);
    assert!(e.item.is_some());
    assert!(e.signature.is_some());
    assert!(e.failures >= 3);
}

#[test]
fn watches_that_fail_in_one_tick_with_identical_text_are_one_fan_out() {
    let w = world(&[
        ("web", SAID, false),
        ("db", SAID, false),
        ("cam", SAID, false),
    ]);
    w.fail_for_a_while();
    let s = parse_snapshot(&w.snapshot()).unwrap();
    let eps = episodes(&s);
    assert_eq!(eps.len(), 3);
    let sig = eps[0].signature.clone().unwrap();
    assert!(
        eps.iter()
            .all(|e| e.signature.as_deref() == Some(sig.as_str()))
    );
    let leader = &eps[0].leader_key;
    assert!(eps.iter().all(|e| &e.leader_key == leader));
    for e in &eps {
        assert_eq!(e.shared_with.len(), 2, "{e:?}");
        assert_eq!(
            fan_out_line(e).as_deref(),
            Some("3 watches began failing within one tick with identical failure text")
        );
    }
}

#[test]
fn different_failure_text_is_not_a_fan_out() {
    let w = world(&[
        ("web", SAID, false),
        ("db", "connection reset by peer", false),
    ]);
    w.fail_for_a_while();
    let eps = episodes(&parse_snapshot(&w.snapshot()).unwrap());
    assert_eq!(eps.len(), 2);
    assert_ne!(eps[0].signature, eps[1].signature);
    assert!(
        eps.iter()
            .all(|e| e.shared_with.is_empty() && fan_out_line(e).is_none())
    );
    assert_ne!(eps[0].leader_key, eps[1].leader_key);
}

#[test]
fn identical_text_that_began_far_apart_is_not_one_fan_out() {
    let w = world(&[("web", SAID, false), ("db", SAID, true)]);
    for _ in 0..140 {
        w.pass(MIN);
    }
    w.core.sweep_notices().unwrap();
    // The second watch only starts failing two hours later.
    w.set("db", SAID, false);
    for _ in 0..14 {
        w.pass(MIN);
    }
    w.core.sweep_notices().unwrap();
    let eps = episodes(&parse_snapshot(&w.snapshot()).unwrap());
    assert_eq!(eps.len(), 2, "{eps:?}");
    assert!(eps.iter().all(|e| e.shared_with.is_empty()), "{eps:?}");
}

#[test]
fn a_recovery_closes_the_episode_it_belongs_to() {
    let w = world(&[("web", SAID, false)]);
    w.fail_for_a_while();
    w.set("web", "fine now", true);
    for _ in 0..3 {
        w.pass(MIN);
    }
    w.core.sweep_notices().unwrap();
    let eps = episodes(&parse_snapshot(&w.snapshot()).unwrap());
    assert_eq!(eps.len(), 1, "{eps:?}");
    assert_eq!(eps[0].state, EpisodeState::Recovered);
    assert!(eps[0].recovered_ms.is_some());
}

#[test]
fn the_signature_ignores_ids_and_counters_and_timestamps_but_not_the_cause() {
    let a = [
        row(10, "core.start", "item started"),
        row(
            11,
            "p.web",
            "image missing since 2026-12-13T09:30:27Z (exit 125)",
        ),
        row(
            12,
            "core.watch",
            "watch failed: criterion 1 not met (failure 4 of 96 in a row)",
        ),
    ];
    let b = [
        row(900, "core.start", "item started"),
        row(
            901,
            "p.web",
            "image missing since 2026-12-14T01:02:03Z (exit 125)",
        ),
        row(
            902,
            "core.watch",
            "watch failed: criterion 1 not met (failure 40 of 96 in a row)",
        ),
    ];
    let c = [row(
        901,
        "p.web",
        "image missing since 2026-12-14T01:02:03Z (exit 127)",
    )];
    assert!(signature(&a).is_some());
    assert_eq!(signature(&a), signature(&b));
    assert_ne!(signature(&a), signature(&c));
    // Whitespace layout is not a cause.
    let d = [row(
        5,
        "p.web",
        "image  missing since 2026-12-14T01:02:03Z\n(exit 125)",
    )];
    assert_eq!(signature(&b[1..2]), signature(&d));
    // No probe text at all: nothing to sign.
    assert_eq!(signature(&[row(1, "core.start", "item started")]), None);
}

#[test]
fn advice_sources_are_the_nonempty_probe_rows_named_by_row_id_oldest_first_without_core_rows() {
    let rows = [
        row(10, "core.start", "item started"),
        row(11, "p.web", "  "),
        row(12, "p.web", "boom"),
        row(
            13,
            "core.watch",
            "watch failed: criterion 1 not met (failure 3 of 96 in a row)",
        ),
        row(14, "p.db", "bang"),
    ];
    let src = advice_sources(&rows);
    // Core's own control rows are tautologies ("criterion 1 not met"), never evidence of a cause.
    assert_eq!(
        src,
        vec![
            ("evidence-12".to_owned(), "boom".to_owned()),
            ("evidence-14".to_owned(), "bang".to_owned())
        ]
    );
    // An item with only control rows has nothing to be asked about.
    assert!(advice_sources(&rows[..1]).is_empty());
}
