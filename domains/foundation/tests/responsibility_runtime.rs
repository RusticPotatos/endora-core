//! The durable responsibility runtime (Slice 7b.3, ADR 0158): one tick makes one authoritative
//! `node_step` over a batch inside one write transaction, persists what it appended in that same
//! transaction, and only then delivers through the `DeliverySink` port and writes the answers
//! back. Every source is a port answer: nothing here touches a network. The crash tests unwind
//! out of the tick at the delivery seam (before and after the effect landed) and run a fresh
//! process-like tick afterwards: the effect lands exactly once, under the same key.

mod responsibility_support;

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use endora_foundation::application::ports::{
    Delivery, DeliveryFault, DeliveryOutcome, DeliverySink, FetchFault, FetchResult, SlotView,
    SourceFetcher,
};
use endora_foundation::application::{
    MAX_EVERY_S, SourceConfig, TickCaps, TickParams, TickReport, TickRun, TickState,
    retry_horizon_s,
};
use endora_foundation::domain::responsibility::{Node, Raw, Settings};
use endora_foundation::infrastructure::OutboxSink;

use responsibility_support::{
    CADENCE_S, FIRST_S, Lab, START_MS, WINDOW_S, record, record_raw, set,
};

use endora_foundation::domain::responsibility::Responsibility;

// ---------------------------------------------------------------- port doubles

/// A source port that answers a scripted document and counts every fetch.
struct Feed {
    answer: Mutex<FetchResult>,
    hits: AtomicUsize,
    during: Mutex<Option<Box<dyn Fn() + Send>>>,
}

impl Feed {
    fn new(answer: FetchResult) -> Self {
        Self {
            answer: Mutex::new(answer),
            hits: AtomicUsize::new(0),
            during: Mutex::new(None),
        }
    }
    fn set(&self, answer: FetchResult) {
        *self.answer.lock().unwrap() = answer;
    }
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl SourceFetcher for Feed {
    fn fetch(&self, _source: &str) -> FetchResult {
        self.hits.fetch_add(1, Ordering::SeqCst);
        if let Some(f) = self.during.lock().unwrap().as_ref() {
            f();
        }
        self.answer.lock().unwrap().clone()
    }
}

/// A sink that records every request and answers from a script (default Delivered).
#[derive(Default)]
struct Recorder {
    seen: Mutex<Vec<Delivery>>,
    script: Mutex<Vec<DeliveryOutcome>>,
}

impl Recorder {
    fn seen(&self) -> Vec<Delivery> {
        self.seen.lock().unwrap().clone()
    }
    fn script(&self, outcomes: Vec<DeliveryOutcome>) {
        *self.script.lock().unwrap() = outcomes;
    }
}

impl DeliverySink for Recorder {
    fn deliver(&self, d: &Delivery) -> DeliveryOutcome {
        self.seen.lock().unwrap().push(d.clone());
        let mut s = self.script.lock().unwrap();
        if s.is_empty() {
            DeliveryOutcome::Delivered
        } else {
            s.remove(0)
        }
    }
}

/// A sink that crashes the process-like tick: before the effect, or after it landed.
struct Crash {
    inner: OutboxSink,
    after_effect: bool,
    armed: AtomicUsize,
}

impl DeliverySink for Crash {
    fn deliver(&self, d: &Delivery) -> DeliveryOutcome {
        if self.armed.swap(0, Ordering::SeqCst) == 1 {
            if self.after_effect {
                let _ = self.inner.deliver(d);
            }
            panic!("simulated crash at the delivery seam");
        }
        self.inner.deliver(d)
    }
}

struct Slot(Option<Node>);
impl SlotView for Slot {
    fn bound_slot(&self) -> Option<Node> {
        self.0
    }
}

const PRIMARY: Slot = Slot(Some(Node::Primary));

fn params() -> TickParams {
    let mut sources = BTreeMap::new();
    sources.insert(
        "feed".to_owned(),
        SourceConfig {
            schema: "feed-v1".to_owned(),
            max_age_s: 3600,
        },
    );
    TickParams {
        every_s: 60,
        sources,
        caps: TickCaps::default(),
    }
}

fn event(id: &str, title: &str, start: i64) -> Raw {
    Raw::map(vec![
        ("event_id", Raw::text(id)),
        ("title", Raw::text(title)),
        ("venue", Raw::text("Main Hall")),
        ("city", Raw::text("New York")),
        ("start_epoch", Raw::Int(start)),
        ("status", Raw::text("scheduled")),
    ])
}

fn document(generated_at: i64, events: Vec<Raw>) -> FetchResult {
    FetchResult::Document(Raw::map(vec![
        ("schema", Raw::text("feed-v1")),
        ("generated_at", Raw::Int(generated_at)),
        ("events", Raw::List(events)),
    ]))
}

fn one_event() -> FetchResult {
    document(FIRST_S - 10, vec![event("e1", "Opening", FIRST_S + 3600)])
}

fn ran(r: TickReport) -> TickRun {
    match r {
        TickReport::Ran(run) => run,
        TickReport::Unbound => panic!("the tick was unbound"),
    }
}

fn kinds(lab: &Lab) -> Vec<String> {
    let c = lab.raw();
    let mut st = c
        .prepare("SELECT kind FROM responsibility_log ORDER BY seq")
        .unwrap();
    st.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn count_kind(lab: &Lab, kind: &str) -> i64 {
    lab.raw()
        .query_row(
            "SELECT COUNT(*) FROM responsibility_log WHERE kind = ?1",
            [kind],
            |r| r.get(0),
        )
        .unwrap()
}

fn outbox(lab: &Lab) -> OutboxSink {
    OutboxSink::beside(lab.db.to_str().unwrap()).unwrap()
}

fn outbox_files(lab: &Lab) -> usize {
    let dir = format!("{}.outbox", lab.db.display());
    std::fs::read_dir(dir)
        .map(|d| {
            d.filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".json")
            })
            .count()
        })
        .unwrap_or(0)
}

fn add(lab: &Lab, r: Responsibility) {
    lab.core.add_responsibility(&lab.proof(), r).unwrap();
}

fn tick(
    lab: &Lab,
    state: &mut TickState,
    feed: &dyn SourceFetcher,
    sink: &dyn DeliverySink,
) -> TickRun {
    ran(lab
        .core
        .tick_responsibilities(&params(), state, feed, sink, &PRIMARY)
        .unwrap())
}

// ---------------------------------------------------------------- gating

#[test]
fn an_unbound_machine_fetches_writes_and_sends_nothing() {
    let lab = Lab::new("rt-unbound");
    add(&lab, record("rt-a"));
    lab.at(FIRST_S * 1000);
    let before = lab.core.store().dump_hash().unwrap();
    let feed = Feed::new(one_event());
    let sink = Recorder::default();
    let report = lab
        .core
        .tick_responsibilities(
            &params(),
            &mut TickState::fresh(),
            &feed,
            &sink,
            &Slot(None),
        )
        .unwrap();
    assert_eq!(report, TickReport::Unbound);
    assert_eq!(feed.hits(), 0);
    assert!(sink.seen().is_empty());
    assert_eq!(lab.core.store().dump_hash().unwrap(), before);
}

#[test]
fn an_empty_batch_writes_not_even_a_heartbeat() {
    let lab = Lab::new("rt-empty");
    lab.at(FIRST_S * 1000);
    let feed = Feed::new(one_event());
    let run = tick(&lab, &mut TickState::fresh(), &feed, &Recorder::default());
    assert!(run.stepped.is_empty());
    assert!(kinds(&lab).is_empty());
    assert_eq!(feed.hits(), 0);
}

#[test]
fn a_fenced_responsibility_is_refused_before_the_step_and_writes_no_row() {
    let lab = Lab::new("rt-fenced");
    let fenced = Responsibility::validate(&record_raw("rt-fenced", |r| {
        set(r, "effect_class", Raw::text("fenced_consequential"));
        set(r, "max_fault_duplicate_bound", Raw::Int(0));
        // A fenced responsibility never allows takeover (refused by Core and the store).
        set(r, "takeover_allowed", Raw::Bool(false));
        set(r, "params", Raw::map(vec![("target", Raw::text("door"))]));
    }))
    .unwrap();
    add(&lab, fenced);
    lab.at(FIRST_S * 1000);
    let before = lab.core.store().dump_hash().unwrap();
    let feed = Feed::new(one_event());
    let run = tick(&lab, &mut TickState::fresh(), &feed, &Recorder::default());
    assert_eq!(
        run.skipped,
        vec![("rt-fenced".to_owned(), "fenced_unsupported")]
    );
    assert!(run.stepped.is_empty());
    assert_eq!(lab.core.store().dump_hash().unwrap(), before);
}

#[test]
fn a_window_below_the_tick_is_skipped_with_its_reason() {
    let lab = Lab::new("rt-window");
    let narrow = Responsibility::validate(&record_raw("rt-narrow", |r| {
        set(r, "window_s", Raw::Int(30));
    }))
    .unwrap();
    add(&lab, narrow);
    add(&lab, record("rt-wide"));
    lab.at(FIRST_S * 1000);
    let feed = Feed::new(one_event());
    let run = tick(&lab, &mut TickState::fresh(), &feed, &Recorder::default());
    assert_eq!(
        run.skipped,
        vec![("rt-narrow".to_owned(), "window_below_tick")]
    );
    assert_eq!(run.stepped, vec!["rt-wide".to_owned()]);
}

#[test]
fn the_every_limit_keeps_three_missed_ticks_under_the_owner_timeout() {
    assert_eq!(MAX_EVERY_S, 80);
    assert_eq!(retry_horizon_s(&Settings::DEFAULT), 1320);
    let caps = TickCaps::default();
    assert_eq!(
        (caps.responsibilities, caps.fetches, caps.deliveries),
        (16, 8, 32)
    );
}

// ---------------------------------------------------------------- the happy path

#[test]
fn a_due_source_is_fetched_once_the_effect_is_delivered_once_and_confirmed() {
    let lab = Lab::new("rt-normal");
    add(&lab, record("rt-a"));
    lab.at(FIRST_S * 1000);
    let feed = Feed::new(one_event());
    let sink = Recorder::default();
    let mut state = TickState::fresh();
    let run = tick(&lab, &mut state, &feed, &sink);
    assert_eq!(run.stepped, vec!["rt-a".to_owned()]);
    assert_eq!(feed.hits(), 1);
    let seen = sink.seen();
    assert_eq!(seen.len(), 1);
    let d = &seen[0];
    assert_eq!(d.responsibility, "rt-a");
    assert_eq!(d.occurrence, format!("rt-a@{FIRST_S}"));
    assert_eq!(d.kind, "new");
    assert_eq!(d.channel, "chat");
    assert_eq!(d.attempt, 1);
    assert!(d.key.starts_with("e1:"), "{}", d.key);
    assert_eq!(run.confirmed_rows, 1);
    assert_eq!(count_kind(&lab, "heartbeat"), 1);
    assert_eq!(count_kind(&lab, "effect_attempted"), 1);
    assert_eq!(count_kind(&lab, "effect_confirmed"), 1);
    // The write-back row has the exact columns.
    let (sched, key, detail, state_col, at): (i64, String, String, Option<String>, i64) = lab
        .raw()
        .query_row(
            "SELECT scheduled_ms, dedupe_key, detail, state, at_ms FROM responsibility_log WHERE kind = 'effect_confirmed'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(sched, FIRST_S * 1000);
    assert_eq!(key, d.key);
    assert_eq!(detail, r#"{"channel":"chat","no":1}"#);
    assert_eq!(state_col, None);
    assert_eq!(at % 1000, 0);
    // The next tick closes it done, reads no source and sends nothing.
    lab.at(FIRST_S * 1000 + 60_000);
    let run = tick(&lab, &mut state, &feed, &sink);
    assert_eq!(run.stepped, vec!["rt-a".to_owned()]);
    assert_eq!(feed.hits(), 1, "a source that is not due is not fetched");
    assert_eq!(sink.seen().len(), 1);
    let closed: (String, String) = lab
        .raw()
        .query_row(
            "SELECT state, reason FROM responsibility_log WHERE kind = 'occurrence_closed'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(closed, ("done".to_owned(), "confirmed".to_owned()));
}

#[test]
fn a_source_is_not_fetched_between_slots() {
    let lab = Lab::new("rt-idle");
    add(&lab, record("rt-a"));
    lab.at(FIRST_S * 1000 - 500);
    let feed = Feed::new(one_event());
    let run = tick(&lab, &mut TickState::fresh(), &feed, &Recorder::default());
    assert_eq!(feed.hits(), 0);
    assert_eq!(run.stepped, vec!["rt-a".to_owned()]);
}

#[test]
fn two_responsibilities_in_one_tick_write_one_heartbeat() {
    let lab = Lab::new("rt-hb");
    add(&lab, record("rt-a"));
    add(&lab, record("rt-b"));
    lab.at(FIRST_S * 1000);
    let feed = Feed::new(one_event());
    let sink = Recorder::default();
    let run = tick(&lab, &mut TickState::fresh(), &feed, &sink);
    assert_eq!(run.stepped, vec!["rt-a".to_owned(), "rt-b".to_owned()]);
    assert_eq!(count_kind(&lab, "heartbeat"), 1);
    assert_eq!(feed.hits(), 1, "one fetch per source per tick");
    assert_eq!(sink.seen().len(), 2);
}

#[test]
fn a_changed_event_is_delivered_as_an_update_under_a_new_key() {
    let lab = Lab::new("rt-update");
    add(&lab, record("rt-a"));
    lab.at(FIRST_S * 1000);
    let feed = Feed::new(one_event());
    let sink = Recorder::default();
    let mut state = TickState::fresh();
    tick(&lab, &mut state, &feed, &sink);
    lab.at(FIRST_S * 1000 + 60_000);
    tick(&lab, &mut state, &feed, &sink);
    // The next slot sees the same event with a new title.
    lab.at((FIRST_S + CADENCE_S) * 1000);
    feed.set(document(
        FIRST_S + CADENCE_S - 5,
        vec![event("e1", "Opening, moved", FIRST_S + 2 * CADENCE_S)],
    ));
    tick(&lab, &mut state, &feed, &sink);
    let seen = sink.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].kind, "update");
    assert_ne!(seen[0].key, seen[1].key);
    assert!(seen[1].key.starts_with("e1:"));
}

#[test]
fn steady_silence_sends_nothing_again() {
    let lab = Lab::new("rt-steady");
    add(&lab, record("rt-a"));
    let feed = Feed::new(one_event());
    let sink = Recorder::default();
    let mut state = TickState::fresh();
    for k in 0..4 {
        let slot = FIRST_S + k * CADENCE_S;
        feed.set(document(
            slot - 1,
            vec![event("e1", "Opening", FIRST_S + 4 * CADENCE_S)],
        ));
        lab.at(slot * 1000);
        tick(&lab, &mut state, &feed, &sink);
        lab.at(slot * 1000 + 60_000);
        tick(&lab, &mut state, &feed, &sink);
    }
    assert_eq!(sink.seen().len(), 1, "an unchanged event is never re-sent");
    assert_eq!(count_kind(&lab, "occurrence_closed"), 4);
}

// ---------------------------------------------------------------- sources that fail

fn closure_of(lab: &Lab) -> (String, String) {
    lab.raw()
        .query_row(
            "SELECT state, reason FROM responsibility_log WHERE kind = 'occurrence_closed' ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

fn drive_to_closure(lab: &Lab, feed: &Feed, sink: &Recorder) -> Vec<TickRun> {
    let mut state = TickState::fresh();
    let mut runs = Vec::new();
    let mut t = FIRST_S;
    while t <= FIRST_S + WINDOW_S + 120 {
        lab.at(t * 1000);
        runs.push(tick(lab, &mut state, feed, sink));
        t += 60;
    }
    runs
}

#[test]
fn an_unreachable_source_closes_source_unreachable_and_sends_nothing() {
    let lab = Lab::new("rt-unreach");
    add(&lab, record("rt-a"));
    let feed = Feed::new(FetchResult::Unreachable(FetchFault::Timeout));
    let sink = Recorder::default();
    let runs = drive_to_closure(&lab, &feed, &sink);
    assert_eq!(
        closure_of(&lab),
        (
            "pending_or_unknown".to_owned(),
            "source_unreachable".to_owned()
        )
    );
    assert!(sink.seen().is_empty());
    assert_eq!(
        count_kind(&lab, "intent_written") - count_occurrence_intents(&lab),
        0
    );
    assert_eq!(
        runs[0].fetches,
        vec![("feed".to_owned(), Some(FetchFault::Timeout))]
    );
}

fn count_occurrence_intents(lab: &Lab) -> i64 {
    lab.raw()
        .query_row(
            "SELECT COUNT(*) FROM responsibility_log WHERE kind = 'intent_written' AND dedupe_key IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn a_malformed_body_is_schema_drift_never_no_events() {
    let lab = Lab::new("rt-drift");
    add(&lab, record("rt-a"));
    let feed = Feed::new(FetchResult::Malformed(FetchFault::JsonDuplicateKey));
    let sink = Recorder::default();
    drive_to_closure(&lab, &feed, &sink);
    assert_eq!(
        closure_of(&lab),
        (
            "pending_or_unknown".to_owned(),
            "source_schema_drift".to_owned()
        )
    );
    assert_eq!(count_kind(&lab, "repair_requested"), 1);
    assert!(sink.seen().is_empty());
}

#[test]
fn a_stale_document_closes_source_stale_and_alerts_nothing() {
    let lab = Lab::new("rt-stale");
    add(&lab, record("rt-a"));
    let feed = Feed::new(document(
        FIRST_S - 7200,
        vec![event("e1", "Opening", FIRST_S + 3600)],
    ));
    let sink = Recorder::default();
    drive_to_closure(&lab, &feed, &sink);
    assert_eq!(
        closure_of(&lab),
        ("pending_or_unknown".to_owned(), "source_stale".to_owned())
    );
    assert!(sink.seen().is_empty());
}

#[test]
fn a_source_over_the_fetch_cap_is_unreachable_never_skipped() {
    let lab = Lab::new("rt-fetchcap");
    add(&lab, record("rt-a"));
    lab.at(FIRST_S * 1000);
    let feed = Feed::new(one_event());
    let mut p = params();
    p.caps.fetches = 0;
    let run = ran(lab
        .core
        .tick_responsibilities(
            &p,
            &mut TickState::fresh(),
            &feed,
            &Recorder::default(),
            &PRIMARY,
        )
        .unwrap());
    assert_eq!(feed.hits(), 0);
    assert_eq!(
        run.fetches,
        vec![("feed".to_owned(), Some(FetchFault::FetchCap))]
    );
    let reason: String = lab
        .raw()
        .query_row(
            "SELECT reason FROM responsibility_log WHERE kind = 'source_check'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(reason, "unreachable");
}

// ---------------------------------------------------------------- delivery faults

#[test]
fn uncertain_then_retry_reuses_the_key_and_lands_once() {
    let lab = Lab::new("rt-uncertain");
    add(&lab, record("rt-a"));
    let feed = Feed::new(one_event());
    let sink = Recorder::default();
    sink.script(vec![DeliveryOutcome::Uncertain(DeliveryFault::Timeout)]);
    let mut state = TickState::fresh();
    lab.at(FIRST_S * 1000);
    tick(&lab, &mut state, &feed, &sink);
    assert_eq!(count_kind(&lab, "effect_confirmed"), 0);
    // Before the ack timeout: no second request.
    lab.at(FIRST_S * 1000 + 60_000);
    tick(&lab, &mut state, &feed, &sink);
    assert_eq!(sink.seen().len(), 1);
    // After it: the same key again, attempt 2.
    lab.at(FIRST_S * 1000 + 120_000);
    tick(&lab, &mut state, &feed, &sink);
    let seen = sink.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].key, seen[1].key);
    assert_eq!(seen[1].attempt, 2);
    assert_eq!(count_kind(&lab, "effect_confirmed"), 1);
}

#[test]
fn a_refused_delivery_writes_effect_failed_and_retries_after_backoff() {
    let lab = Lab::new("rt-refused");
    add(&lab, record("rt-a"));
    let feed = Feed::new(one_event());
    let sink = Recorder::default();
    sink.script(vec![DeliveryOutcome::Refused(DeliveryFault::Status)]);
    let mut state = TickState::fresh();
    lab.at(FIRST_S * 1000);
    let run = tick(&lab, &mut state, &feed, &sink);
    assert_eq!(run.failed_rows, 1);
    assert_eq!(count_kind(&lab, "effect_failed"), 1);
    lab.at(FIRST_S * 1000 + 120_000);
    tick(&lab, &mut state, &feed, &sink);
    assert_eq!(sink.seen().len(), 2);
    assert_eq!(count_kind(&lab, "effect_confirmed"), 1);
}

#[test]
fn the_delivery_cap_defers_without_dropping_or_duplicating() {
    let lab = Lab::new("rt-cap");
    // A deferred send is a committed attempt with no answer (the domain retries it after its ack
    // timeout and counts it), so the burst needs the fallback channel's attempts to finish.
    add(
        &lab,
        Responsibility::validate(&record_raw("rt-a", |r| {
            set(
                r,
                "params",
                Raw::map(vec![
                    ("source", Raw::text("feed")),
                    ("channel", Raw::text("chat")),
                    ("fallback_channel", Raw::text("mail")),
                ]),
            );
        }))
        .unwrap(),
    );
    let feed = Feed::new(document(
        FIRST_S - 10,
        vec![
            event("e1", "One", FIRST_S + 3600),
            event("e2", "Two", FIRST_S + 3600),
            event("e3", "Three", FIRST_S + 3600),
        ],
    ));
    let sink = outbox(&lab);
    let mut p = params();
    p.caps.deliveries = 1;
    let mut state = TickState::fresh();
    let mut deferred = 0;
    let mut t = FIRST_S;
    while t <= FIRST_S + WINDOW_S {
        lab.at(t * 1000);
        let run = ran(lab
            .core
            .tick_responsibilities(&p, &mut state, &feed, &sink, &PRIMARY)
            .unwrap());
        deferred += run.deferred;
        t += 60;
    }
    assert!(deferred >= 2, "deferred {deferred}");
    assert_eq!(outbox_files(&lab), 3, "every key landed once");
    assert_eq!(
        closure_of(&lab),
        ("done".to_owned(), "confirmed".to_owned())
    );
}

// ---------------------------------------------------------------- crashes

fn crash_case(name: &str, after_effect: bool) {
    let lab = Lab::new(name);
    add(&lab, record("rt-a"));
    let feed = Feed::new(one_event());
    let sink = Crash {
        inner: outbox(&lab),
        after_effect,
        armed: AtomicUsize::new(1),
    };
    lab.at(FIRST_S * 1000);
    let crashed = catch_unwind(AssertUnwindSafe(|| {
        tick(&lab, &mut TickState::fresh(), &feed, &sink)
    }));
    assert!(crashed.is_err(), "the tick crashed at the delivery seam");
    // Write before send: the attempt is durable, its answer is not.
    assert_eq!(count_kind(&lab, "effect_attempted"), 1);
    assert_eq!(count_kind(&lab, "effect_confirmed"), 0);
    assert_eq!(outbox_files(&lab), usize::from(after_effect));
    // A fresh process after the ack timeout re-sends the same key; the effect happens once.
    lab.at(FIRST_S * 1000 + 120_000);
    let run = tick(&lab, &mut TickState::fresh(), &feed, &sink);
    let expected = if after_effect {
        DeliveryOutcome::Duplicate
    } else {
        DeliveryOutcome::Delivered
    };
    assert_eq!(run.deliveries.len(), 1);
    assert_eq!(run.deliveries[0].1, expected);
    assert_eq!(outbox_files(&lab), 1);
    assert_eq!(count_kind(&lab, "effect_confirmed"), 1);
    lab.at(FIRST_S * 1000 + 180_000);
    tick(&lab, &mut TickState::fresh(), &feed, &sink);
    assert_eq!(
        closure_of(&lab),
        ("done".to_owned(), "confirmed".to_owned())
    );
    assert_eq!(outbox_files(&lab), 1, "0 physical duplicates");
}

#[test]
fn a_crash_after_commit_before_delivery_lands_the_effect_once_on_retry() {
    crash_case("rt-crash-before", false);
}

#[test]
fn a_crash_after_delivery_before_write_back_is_answered_duplicate_on_retry() {
    crash_case("rt-crash-after", true);
}

// ---------------------------------------------------------------- revocation

#[test]
fn a_revoke_made_during_the_fetch_is_seen_inside_the_transaction() {
    let lab = Lab::new("rt-revoke-fetch");
    add(&lab, record("rt-a"));
    lab.at(FIRST_S * 1000);
    let db = lab.db.clone();
    let feed = Feed::new(one_event());
    *feed.during.lock().unwrap() = Some(Box::new(move || {
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute(
            "UPDATE responsibilities SET revoked_ms = ?1 WHERE id = 'rt-a'",
            [FIRST_S * 1000 - 500],
        )
        .unwrap();
    }));
    let sink = Recorder::default();
    tick(&lab, &mut TickState::fresh(), &feed, &sink);
    assert_eq!(feed.hits(), 1);
    assert!(sink.seen().is_empty(), "no delivery after the revoke");
    assert_eq!(count_kind(&lab, "effect_attempted"), 0);
    assert_eq!(count_kind(&lab, "intent_written"), 0);
}

#[test]
fn a_revoked_responsibility_is_retired_once_every_earlier_slot_settled() {
    let lab = Lab::new("rt-retire");
    add(&lab, record("rt-a"));
    lab.at(START_MS + 10);
    lab.core
        .revoke_responsibility(&lab.proof(), &responsibility_support::rid("rt-a"))
        .unwrap();
    lab.at(FIRST_S * 1000);
    let before = lab.core.store().dump_hash().unwrap();
    let feed = Feed::new(one_event());
    let run = tick(&lab, &mut TickState::fresh(), &feed, &Recorder::default());
    assert_eq!(run.skipped, vec![("rt-a".to_owned(), "retired")]);
    assert_eq!(feed.hits(), 0);
    assert_eq!(lab.core.store().dump_hash().unwrap(), before);
}

#[test]
fn a_confirmation_after_a_revoke_is_kept_for_an_earlier_occurrence_only() {
    // The revoke lands while the receiver is answering (after the attempt was committed).
    struct RevokeWhileSending(std::path::PathBuf, i64);
    impl DeliverySink for RevokeWhileSending {
        fn deliver(&self, _d: &Delivery) -> DeliveryOutcome {
            let c = rusqlite::Connection::open(&self.0).unwrap();
            c.execute(
                "UPDATE responsibilities SET revoked_ms = ?1 WHERE id = 'rt-a'",
                [self.1],
            )
            .unwrap();
            DeliveryOutcome::Delivered
        }
    }
    for (name, revoked_ms, kept) in [
        ("rt-revoke-ack-after", FIRST_S * 1000 + 1, true),
        ("rt-revoke-ack-at", FIRST_S * 1000, false),
    ] {
        let lab = Lab::new(name);
        add(&lab, record("rt-a"));
        lab.at(FIRST_S * 1000);
        let feed = Feed::new(one_event());
        let sink = RevokeWhileSending(lab.db.clone(), revoked_ms);
        let run = tick(&lab, &mut TickState::fresh(), &feed, &sink);
        assert_eq!(run.confirmed_rows, u32::from(kept), "{run:?}");
        assert_eq!(run.writeback_refused, u32::from(!kept), "{run:?}");
        assert!(!run.writeback_failed);
        assert_eq!(count_kind(&lab, "effect_confirmed"), i64::from(kept));
    }
}

// ---------------------------------------------------------------- the anchored clock

#[test]
fn a_long_outage_loses_no_slot() {
    let lab = Lab::new("rt-outage");
    add(&lab, record("rt-a"));
    // Ten days of downtime: 240 slots were never driven.
    let feed = Feed::new(FetchResult::Unreachable(FetchFault::Connect));
    let sink = Recorder::default();
    let now = FIRST_S + 240 * CADENCE_S;
    let mut state = TickState::fresh();
    for i in 0..4 {
        lab.at((now + i * 60) * 1000);
        tick(&lab, &mut state, &feed, &sink);
    }
    let closed: i64 = lab
        .raw()
        .query_row(
            "SELECT COUNT(DISTINCT scheduled_ms) FROM responsibility_log WHERE kind = 'occurrence_closed'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(closed >= 240, "every missed slot was closed, got {closed}");
    assert!(sink.seen().is_empty());
}

#[test]
fn a_catch_up_beyond_the_slot_limit_is_cut_into_batches_and_loses_nothing() {
    let lab = Lab::new("rt-catchup");
    let fast = Responsibility::validate(&record_raw("rt-fast", |r| {
        set(r, "cadence_s", Raw::Int(60));
        set(r, "window_s", Raw::Int(60));
    }))
    .unwrap();
    add(&lab, fast);
    let feed = Feed::new(FetchResult::Unreachable(FetchFault::Connect));
    let sink = Recorder::default();
    // Seven days at one slot a minute: 10080 slots, over MAX_OCCURRENCES (10000).
    let now = FIRST_S + 10_080 * 60;
    let mut state = TickState::fresh();
    let mut catch_up = 0;
    for i in 0..4 {
        lab.at((now + i * 60) * 1000);
        let run = tick(&lab, &mut state, &feed, &sink);
        assert!(run.refused.is_empty(), "{:?}", run.refused);
        if run.catch_up {
            catch_up += 1;
        }
    }
    assert!(catch_up >= 1);
    let closed: i64 = lab
        .raw()
        .query_row(
            "SELECT COUNT(DISTINCT scheduled_ms) FROM responsibility_log WHERE kind = 'occurrence_closed'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(closed >= 10_080, "0 silent losses, got {closed}");
}

#[test]
fn round_robin_takes_at_most_sixteen_and_comes_back_for_the_rest() {
    let lab = Lab::new("rt-rr");
    for i in 0..20 {
        add(&lab, record(&format!("rt-{i:02}")));
    }
    lab.at(FIRST_S * 1000 - 500);
    let feed = Feed::new(one_event());
    let mut state = TickState::fresh();
    let first = tick(&lab, &mut state, &feed, &Recorder::default());
    assert_eq!(first.stepped.len(), 16);
    lab.at(FIRST_S * 1000 - 400);
    let second = tick(&lab, &mut state, &feed, &Recorder::default());
    assert_eq!(second.stepped.len(), 16);
    assert!(second.stepped.contains(&"rt-19".to_owned()));
    assert!(second.stepped.contains(&"rt-00".to_owned()));
}

// ---------------------------------------------------------------- the default spool

#[test]
fn the_outbox_spool_is_private_and_a_repeat_key_is_duplicate() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Lab::new("rt-outbox");
    let sink = outbox(&lab);
    let d = Delivery {
        responsibility: "rt-a".into(),
        occurrence: format!("rt-a@{FIRST_S}"),
        key: "e1:0123456789ab".into(),
        kind: "new".into(),
        channel: "chat".into(),
        attempt: 1,
    };
    assert_eq!(sink.deliver(&d), DeliveryOutcome::Delivered);
    assert_eq!(sink.deliver(&d), DeliveryOutcome::Duplicate);
    let dir = format!("{}.outbox", lab.db.display());
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
    let file = std::fs::read_dir(&dir).unwrap().next().unwrap().unwrap();
    let name = file.file_name().to_string_lossy().into_owned();
    assert_eq!(
        name,
        format!(
            "{}.json",
            endora_foundation::infrastructure::sha256_hex(d.key.as_bytes())
        )
    );
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let body = std::fs::read_to_string(file.path()).unwrap();
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "attempt",
            "channel",
            "key",
            "kind",
            "occurrence",
            "responsibility",
            "schema"
        ]
    );
    assert_eq!(v["schema"], "responsibility-outbox-v1");
    // A retry on the fallback channel is the same effect: still a duplicate, never clobbered.
    let fallback = Delivery {
        channel: "mail".into(),
        attempt: 3,
        ..d.clone()
    };
    assert_eq!(sink.deliver(&fallback), DeliveryOutcome::Duplicate);
    assert_eq!(std::fs::read_to_string(file.path()).unwrap(), body);
}

#[test]
fn a_hostile_or_oversized_key_is_refused_and_never_names_a_path() {
    let lab = Lab::new("rt-outbox-key");
    let sink = outbox(&lab);
    let base = Delivery {
        responsibility: "rt-a".into(),
        occurrence: format!("rt-a@{FIRST_S}"),
        key: String::new(),
        kind: "new".into(),
        channel: "chat".into(),
        attempt: 1,
    };
    for key in ["", "a\nb", "caf\u{e9}", &"k".repeat(129)] {
        let d = Delivery {
            key: key.to_owned(),
            ..base.clone()
        };
        assert_eq!(
            sink.deliver(&d),
            DeliveryOutcome::Refused(DeliveryFault::KeyRefused),
            "{key:?}"
        );
    }
    let d = Delivery {
        key: "../../etc/passwd".into(),
        ..base
    };
    assert_eq!(sink.deliver(&d), DeliveryOutcome::Delivered);
    assert_eq!(outbox_files(&lab), 1);
    assert!(!lab.dir.join("etc").exists());
}

#[test]
fn eight_racing_writers_of_one_key_give_exactly_one_delivered() {
    let lab = Lab::new("rt-outbox-race");
    let sink = Arc::new(outbox(&lab));
    let d = Delivery {
        responsibility: "rt-a".into(),
        occurrence: format!("rt-a@{FIRST_S}"),
        key: "e9:race".into(),
        kind: "new".into(),
        channel: "chat".into(),
        attempt: 1,
    };
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let sink = Arc::clone(&sink);
            let d = d.clone();
            std::thread::spawn(move || sink.deliver(&d))
        })
        .collect();
    let outcomes: Vec<DeliveryOutcome> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let delivered = outcomes
        .iter()
        .filter(|o| **o == DeliveryOutcome::Delivered)
        .count();
    assert_eq!(delivered, 1, "{outcomes:?}");
    assert_eq!(outbox_files(&lab), 1);
}

#[test]
fn the_snapshot_file_source_reads_one_strict_document() {
    use endora_foundation::infrastructure::SnapshotFileSource;
    let lab = Lab::new("rt-snapfile");
    let src = SnapshotFileSource::beside(lab.db.to_str().unwrap());
    assert_eq!(
        src.fetch("feed"),
        FetchResult::Unreachable(FetchFault::NotConfigured)
    );
    let dir = format!("{}.sources", lab.db.display());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        format!("{dir}/feed.json"),
        br#"{"schema":"feed-v1","generated_at":1,"events":[]}"#,
    )
    .unwrap();
    assert!(matches!(src.fetch("feed"), FetchResult::Document(_)));
    std::fs::write(format!("{dir}/feed.json"), br#"{"a":1,"a":2}"#).unwrap();
    assert_eq!(
        src.fetch("feed"),
        FetchResult::Malformed(FetchFault::JsonDuplicateKey)
    );
    assert_eq!(
        src.fetch("../feed"),
        FetchResult::Unreachable(FetchFault::NotConfigured)
    );
}

#[test]
fn the_runtime_module_names_no_domain_and_imports_no_io() {
    let src = include_str!("../src/application/responsibility_runtime.rs");
    for word in [
        "ureq",
        "rusqlite",
        "std::net",
        "std::fs",
        "venue",
        "city",
        "concert",
        "certificate",
    ] {
        assert!(!src.contains(word), "the runtime names `{word}`");
    }
    let url = include_str!("../src/domain/source_url.rs");
    for line in url.lines().filter(|l| l.starts_with("use ")) {
        assert!(
            line.contains("std::") || line.contains("endora_kernel"),
            "source_url imports {line}"
        );
    }
    let foundation = include_str!("../Cargo.toml");
    assert!(!foundation.contains("ureq"));
}

// ---------------------------------------------------------------- sub-second revocation (R314 B1)

/// A revoke that lands in the same whole second as a slot (`slot * 1000 < revoked_ms <
/// (slot + 1) * 1000`) leaves that slot a pre-revoke occurrence: the runtime must settle it (the
/// SQLite trigger, `anchor_of` and `prefetch` all see the revoke at `ceil_s(revoked_ms)`), then
/// retire the responsibility. It must not strand the slot unclosed forever.
fn closed_rows(lab: &Lab) -> Vec<(String, String)> {
    let c = lab.raw();
    let mut st = c
        .prepare(
            "SELECT state, COALESCE(reason, '') FROM responsibility_log \
             WHERE kind = 'occurrence_closed' ORDER BY seq",
        )
        .unwrap();
    st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn a_sub_second_revoke_closes_an_unconfirmed_attempt_in_flight_escalates_and_retires() {
    let lab = Lab::new("rt-subsec-inflight");
    add(&lab, record("rt-a"));
    let feed = Feed::new(one_event());
    let sink = Recorder::default();
    sink.script(vec![DeliveryOutcome::Uncertain(DeliveryFault::Timeout)]);
    let mut state = TickState::fresh();
    lab.at(FIRST_S * 1000);
    tick(&lab, &mut state, &feed, &sink);
    assert_eq!(count_kind(&lab, "effect_attempted"), 1);
    assert_eq!(count_kind(&lab, "effect_confirmed"), 0);
    // The owner revokes half a second into the slot's second.
    lab.at(FIRST_S * 1000 + 500);
    lab.core
        .revoke_responsibility(&lab.proof(), &responsibility_support::rid("rt-a"))
        .unwrap();
    for s in [60, 120, 180] {
        lab.at((FIRST_S + s) * 1000);
        tick(&lab, &mut state, &feed, &sink);
    }
    assert_eq!(
        closed_rows(&lab),
        vec![(
            "pending_or_unknown".to_owned(),
            "revoked_in_flight".to_owned()
        )],
        "the in-flight occurrence is closed once, revoked_in_flight"
    );
    assert_eq!(count_kind(&lab, "escalation"), 1);
    assert_eq!(sink.seen().len(), 1, "no effect after the revoke");
    lab.at((FIRST_S + 240) * 1000);
    let run = tick(&lab, &mut state, &feed, &sink);
    assert_eq!(run.skipped, vec![("rt-a".to_owned(), "retired")]);
}

#[test]
fn a_sub_second_revoke_after_a_confirmed_delivery_closes_it_done_and_retires() {
    struct RevokeWhileSending(std::path::PathBuf);
    impl DeliverySink for RevokeWhileSending {
        fn deliver(&self, _d: &Delivery) -> DeliveryOutcome {
            let c = rusqlite::Connection::open(&self.0).unwrap();
            c.execute(
                "UPDATE responsibilities SET revoked_ms = ?1 WHERE id = 'rt-a'",
                [FIRST_S * 1000 + 1],
            )
            .unwrap();
            DeliveryOutcome::Delivered
        }
    }
    let lab = Lab::new("rt-subsec-confirmed");
    add(&lab, record("rt-a"));
    let feed = Feed::new(one_event());
    let mut state = TickState::fresh();
    lab.at(FIRST_S * 1000);
    let run = tick(&lab, &mut state, &feed, &RevokeWhileSending(lab.db.clone()));
    assert_eq!(run.confirmed_rows, 1, "{run:?}");
    let sink = Recorder::default();
    for s in [60, 120] {
        lab.at((FIRST_S + s) * 1000);
        tick(&lab, &mut state, &feed, &sink);
    }
    assert_eq!(
        closed_rows(&lab),
        vec![("done".to_owned(), "confirmed".to_owned())],
        "the confirmed pre-revoke delivery is closed done"
    );
    lab.at((FIRST_S + 180) * 1000);
    let run = tick(&lab, &mut state, &feed, &sink);
    assert_eq!(run.skipped, vec![("rt-a".to_owned(), "retired")]);
    assert!(sink.seen().is_empty());
}

#[test]
fn a_tick_in_the_revoke_second_emits_nothing_and_the_next_second_settles_the_slot() {
    let lab = Lab::new("rt-subsec-same-second");
    add(&lab, record("rt-a"));
    let feed = Feed::new(one_event());
    let sink = Recorder::default();
    let mut state = TickState::fresh();
    lab.at(FIRST_S * 1000 + 500);
    lab.core
        .revoke_responsibility(&lab.proof(), &responsibility_support::rid("rt-a"))
        .unwrap();
    // Same whole second, after the revoke: no effect may be emitted.
    lab.at(FIRST_S * 1000 + 800);
    tick(&lab, &mut state, &feed, &sink);
    assert!(sink.seen().is_empty());
    assert_eq!(count_kind(&lab, "intent_written"), 0);
    assert_eq!(count_kind(&lab, "effect_attempted"), 0);
    // The next ticks close the pre-revoke slot as revoked, still with no effect, and retire.
    for s in [60, 120] {
        lab.at((FIRST_S + s) * 1000);
        tick(&lab, &mut state, &feed, &sink);
    }
    assert!(sink.seen().is_empty());
    assert_eq!(
        closed_rows(&lab),
        vec![("skipped_with_reason".to_owned(), "revoked".to_owned())]
    );
    lab.at((FIRST_S + 180) * 1000);
    let run = tick(&lab, &mut state, &feed, &sink);
    assert_eq!(run.skipped, vec![("rt-a".to_owned(), "retired")]);
}

// ---------------------------------------------------------------- mixed cadences (R314 N1)

#[test]
fn a_lagging_slow_sibling_never_cuts_a_healthy_fast_one_short_of_now() {
    // `rt-slow` lags by 600 000 s but still reaches now on its own (its slot limit is far off);
    // beside `rt-fast` (anchored at now, its schedule begun long ago) the shared clock would start
    // 600 000 s back and `rt-fast` would hit its slot limit 60 s short of now.
    let lab = Lab::new("rt-mixed-cadence");
    add(&lab, record("rt-slow"));
    let now_s = FIRST_S + 600_000;
    lab.at(now_s * 1000);
    add(
        &lab,
        Responsibility::validate(&record_raw("rt-fast", |r| {
            set(r, "cadence_s", Raw::Int(60));
            set(r, "window_s", Raw::Int(60));
        }))
        .unwrap(),
    );
    let feed = Feed::new(document(
        now_s - 10,
        vec![event("e1", "Opening", now_s + 3600)],
    ));
    let sink = Recorder::default();
    let run = tick(&lab, &mut TickState::fresh(), &feed, &sink);
    assert!(run.stepped.contains(&"rt-fast".to_owned()), "{run:?}");
    assert!(run.stepped.contains(&"rt-slow".to_owned()), "{run:?}");
    assert!(!run.catch_up, "the fast one reaches now: {run:?}");
    let fast_at_now = lab.count(&format!(
        "SELECT COUNT(*) FROM responsibility_log \
         WHERE responsibility_id = 'rt-fast' AND scheduled_ms = {}",
        now_s * 1000
    ));
    assert!(fast_at_now > 0, "the fast live slot was stepped");
}
