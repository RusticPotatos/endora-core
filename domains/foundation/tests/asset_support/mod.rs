//! Shared support for the Slice 7g (work #322) asset tests: the certified golden vectors of the
//! #308 oracle (`fixtures/asset_prep/golden.txt`), a probe double, and the replay dispatcher that
//! runs one recorded oracle call against the Rust port.
//!
//! The golden file is written by the oracle exporter (`export_golden.py` in the #322 lab folder): one
//! JSON object per line, decoded with the crate's own strict decoder. Tags stand for what JSON cannot
//! say or what must not be written whole: `$ref` (a shared value), `$cat` (text in chunks, so no
//! credential-shaped or long-hex literal is in the file), `$rep` (a repeated character), `$float`
//! (NaN and the infinities), `$chain` (a deeply nested list), `$map` (a map with tagged keys),
//! `$counted` (`{"k0": 0, ...}`), `$bytes` and `$probe`.

#![allow(dead_code)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use endora_foundation::domain::asset::{
    self, AssetError, AssetHasher, AssetProbe, AssetSource, CompiledWatch, Install, Poll,
};
use endora_foundation::domain::responsibility::{Raw, SourceCheck, check_source, valid_event};
use endora_foundation::infrastructure::{Sha256AssetHasher, Sha256Versioner, decode_document};

/// The golden file, embedded so the test needs no path.
pub const GOLDEN: &str = include_str!("../fixtures/asset_prep/golden.txt");

/// The scenario ids that no recorded call covers: each has a native Rust check in `asset_native.rs`
/// (source scans, file hardening, the schema decision and the alignment facts).
pub const NATIVE_IDS: [&str; 34] = [
    "p:no_socket_opened",
    "p:closed_card_keys",
    "p:informational_only",
    "p:notice_is_the_owner_boundary",
    "p:no_function_names_a_purchase",
    "p:std_only_imports",
    "p:no_outbound_words_in_source",
    "p:no_dash_or_non_ascii_source",
    "i:file_hardening",
    "i:noclobber_writer",
    "i:fifo_refused",
    "m:zero_new_tables",
    "m:no_schema18_file",
    "m:state_lives_in_book_and_planned_keys",
    "m:no_database_import",
    "m:alignment:core_pinned_and_clean",
    "m:alignment:pin:Cargo.lock@25bb275bf3a5",
    "m:alignment:pin:check-nothing-personal.mjs@25bb275bf3a5",
    "m:alignment:pin:secrets.rs@25bb275bf3a5",
    "m:alignment:pin:source.rs@807b2767b0af",
    "m:alignment:pin:step.rs@807b2767b0af",
    "m:alignment:pin:vocab.rs@807b2767b0af",
    "m:alignment:step_in_window_filter",
    "m:alignment:step_revocation_is_time_aware",
    "m:alignment:source_event_key_is_id_colon_version",
    "m:alignment:source_event_compact_body",
    "m:alignment:vocab_informational_class",
    "m:alignment:kernel_free_text_rule_has_no_plural_tokens",
    "m:alignment:capabilities_test_pins_tokens_500",
    "m:alignment:cargo_lock_package_count",
    "m:alignment:source_event_keys_and_status",
    "m:alignment:source_check_reasons_and_cap",
    "m:alignment:r306_stack_baseline_pinned",
    "m:alignment:r300_ports_pinned",
];

/// The certified synthetic now: 2026-12-18T12:00:00Z in milliseconds.
pub const T0: i64 = 1_797_595_200_000;
pub const HOUR: i64 = 3_600_000;
pub const DAY: i64 = 86_400_000;

/// One argument or answer of a recorded call.
#[derive(Debug, Clone)]
pub enum Val {
    Raw(Raw),
    Bytes(Vec<u8>),
    Probe(i64, Vec<(String, Fact)>),
}

/// One fact a probe double answers with.
#[derive(Debug, Clone)]
pub enum Fact {
    Answer(Raw),
    Raise,
}

/// One recorded oracle call.
#[derive(Debug, Clone)]
pub struct Call {
    pub sid: Option<String>,
    pub fun: String,
    pub args: Vec<Val>,
    pub kw: Vec<(String, Val)>,
    pub obj: Option<i64>,
    pub out: Option<Val>,
    pub raised: Option<String>,
    pub probe_calls: Vec<(i64, Vec<(String, i64)>)>,
}

/// The decoded golden file.
pub struct Golden {
    pub scenarios: Vec<(String, String, String)>,
    pub criteria: BTreeMap<String, i64>,
    pub fixtures: BTreeMap<String, Raw>,
    pub calls: Vec<Call>,
}

fn text(raw: &Raw) -> String {
    raw.as_text().expect("text")
}

fn int(raw: &Raw) -> i64 {
    raw.as_int().expect("int")
}

fn list(raw: &Raw) -> &[Raw] {
    raw.as_list().expect("list")
}

/// The single `$tag` of a one-key map, if it is one.
fn tag(raw: &Raw) -> Option<(&str, &Raw)> {
    match raw {
        Raw::Map(pairs) if !pairs.is_empty() && pairs[0].0.starts_with('$') => {
            Some((pairs[0].0.as_str(), &pairs[0].1))
        }
        _ => None,
    }
}

fn decode_text(raw: &Raw, refs: &[Raw]) -> String {
    text(&decode(raw, refs))
}

/// A tagged fixture value as the plain value it stands for.
pub fn decode(raw: &Raw, refs: &[Raw]) -> Raw {
    if let Some((name, body)) = tag(raw) {
        return match name {
            "$ref" => decode(&refs[usize::try_from(int(body)).expect("ref")], refs),
            "$cat" => Raw::text(&list(body).iter().map(text).collect::<String>()),
            "$rep" => {
                let parts = list(body);
                let n = usize::try_from(int(&parts[1])).expect("count");
                Raw::text(&text(&parts[0]).repeat(n))
            }
            "$float" => Raw::Float(match text(body).as_str() {
                "nan" => f64::NAN,
                "inf" => f64::INFINITY,
                _ => f64::NEG_INFINITY,
            }),
            "$chain" => {
                let parts = list(body);
                let mut value = decode(&parts[1], refs);
                for _ in 0..int(&parts[0]) {
                    value = Raw::List(vec![value]);
                }
                value
            }
            "$map" => Raw::Map(
                list(body)
                    .iter()
                    .map(|pair| {
                        let kv = list(pair);
                        (decode_text(&kv[0], refs), decode(&kv[1], refs))
                    })
                    .collect(),
            ),
            "$counted" => Raw::Map(
                (0..int(body))
                    .map(|i| (format!("k{i}"), Raw::Int(i)))
                    .collect(),
            ),
            other => panic!("unexpected tag {other}"),
        };
    }
    match raw {
        Raw::List(items) => Raw::List(items.iter().map(|v| decode(v, refs)).collect()),
        Raw::Map(pairs) => Raw::Map(
            pairs
                .iter()
                .map(|(k, v)| (k.clone(), decode(v, refs)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn bytes_of(raw: &Raw, refs: &[Raw]) -> Vec<u8> {
    let Raw::Text(points) = decode(raw, refs) else {
        panic!("bytes are text")
    };
    points
        .iter()
        .map(|&p| u8::try_from(p).expect("a latin-1 byte"))
        .collect()
}

/// `raw` with every interning reference at its top followed, still tagged.
fn resolve<'a>(raw: &'a Raw, refs: &'a [Raw]) -> &'a Raw {
    match tag(raw) {
        Some(("$ref", body)) => resolve(&refs[usize::try_from(int(body)).expect("ref")], refs),
        _ => raw,
    }
}

fn decode_val(raw: &Raw, refs: &[Raw]) -> Val {
    let raw = resolve(raw, refs);
    match tag(raw) {
        Some(("$bytes", body)) => Val::Bytes(bytes_of(body, refs)),
        Some(("$probe", id)) => {
            let facts = resolve(raw.get("facts").expect("facts"), refs)
                .as_list()
                .expect("facts")
                .iter()
                .map(|pair| {
                    let kv = list(resolve(pair, refs));
                    let fact = match tag(resolve(&kv[1], refs)) {
                        Some(("$raise", _)) => Fact::Raise,
                        _ => Fact::Answer(decode(&kv[1], refs)),
                    };
                    (decode_text(&kv[0], refs), fact)
                })
                .collect();
            Val::Probe(int(id), facts)
        }
        _ => Val::Raw(decode(raw, refs)),
    }
}

/// Reads and decodes the golden file.
#[must_use]
pub fn golden() -> Golden {
    let mut refs: Vec<Raw> = Vec::new();
    let mut g = Golden {
        scenarios: Vec::new(),
        criteria: BTreeMap::new(),
        fixtures: BTreeMap::new(),
        calls: Vec::new(),
    };
    for line in GOLDEN.lines() {
        let row = decode_document(line.as_bytes()).expect("a strict JSON line");
        if let Some(meta) = row.get("meta") {
            for (k, v) in meta
                .get("criteria")
                .and_then(Raw::as_map)
                .expect("criteria")
            {
                g.criteria.insert(k.clone(), int(v));
            }
        } else if let Some(s) = row.get("scenario") {
            let s = list(s);
            g.scenarios.push((text(&s[0]), text(&s[1]), text(&s[2])));
        } else if let Some(r) = row.get("ref") {
            assert_eq!(
                usize::try_from(int(r)).unwrap(),
                refs.len(),
                "refs in order"
            );
            // Kept as written (tagged) and resolved where used: an interned value may be bytes or
            // probe facts, which only an argument or a result can hold.
            refs.push(row.get("value").expect("value").clone());
        } else if let Some(name) = row.get("fixture") {
            let value = decode(row.get("value").expect("value"), &refs);
            g.fixtures.insert(text(name), value);
        } else {
            let c = row.get("call").expect("a call");
            let kw = c
                .get("kw")
                .and_then(Raw::as_map)
                .expect("kw")
                .iter()
                .map(|(k, v)| (k.clone(), decode_val(v, &refs)))
                .collect();
            let probe_calls = list(c.get("probe_calls").expect("probe calls"))
                .iter()
                .map(|p| {
                    let p = list(p);
                    let calls = list(&p[1])
                        .iter()
                        .map(|nc| {
                            let nc = list(nc);
                            (text(&nc[0]), int(&nc[1]))
                        })
                        .collect();
                    (int(&p[0]), calls)
                })
                .collect();
            g.calls.push(Call {
                sid: c.get("sid").and_then(Raw::as_text),
                fun: text(c.get("fn").expect("fn")),
                args: list(c.get("args").expect("args"))
                    .iter()
                    .map(|v| decode_val(v, &refs))
                    .collect(),
                kw,
                obj: c.get("obj").and_then(Raw::as_int),
                out: c.get("out").map(|v| decode_val(v, &refs)),
                raised: c.get("raised").and_then(Raw::as_text),
                probe_calls,
            });
        }
    }
    g
}

// ---------------------------------------------------------------------------------- probe double

/// A `WorldFactProbe`-shaped double: a name it does not know answers `unknown`, a `Raise` fact fails
/// the probe, and every call is recorded.
#[derive(Debug, Default)]
pub struct StaticProbe {
    pub facts: Vec<(String, Fact)>,
    pub calls: RefCell<Vec<(String, i64)>>,
}

impl StaticProbe {
    #[must_use]
    pub fn new(facts: Vec<(String, Fact)>) -> Self {
        Self {
            facts,
            calls: RefCell::new(Vec::new()),
        }
    }

    /// A double answering with plain facts (`name -> response`).
    #[must_use]
    pub fn of(facts: &Raw) -> Self {
        let facts = facts
            .as_map()
            .expect("facts")
            .iter()
            .map(|(k, v)| (k.clone(), Fact::Answer(v.clone())))
            .collect();
        Self::new(facts)
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.calls.borrow().len()
    }
}

impl AssetProbe for StaticProbe {
    fn probe(&self, name: &str, now_ms: i64) -> Option<Raw> {
        self.calls.borrow_mut().push((name.to_owned(), now_ms));
        match self.facts.iter().find(|(k, _)| k == name).map(|(_, f)| f) {
            None => Some(Raw::map(vec![("status", Raw::text("unknown"))])),
            Some(Fact::Raise) => None,
            Some(Fact::Answer(v)) => Some(v.clone()),
        }
    }
}

/// A known fact as the oracle's fixtures write it.
#[must_use]
pub fn known(value: i64, observed_ms: i64) -> Raw {
    Raw::map(vec![
        ("status", Raw::text("known")),
        ("value", Raw::Int(value)),
        ("observed_ms", Raw::Int(observed_ms)),
        ("source", Raw::text("synthetic-bridge")),
    ])
}

// ---------------------------------------------------------------------------------- comparison

/// Equality as the oracle's JSON compares: maps by key set, lists in order, NaN equal to NaN.
#[must_use]
pub fn same(a: &Raw, b: &Raw) -> bool {
    match (a, b) {
        (Raw::Float(x), Raw::Float(y)) => x == y || (x.is_nan() && y.is_nan()),
        (Raw::List(x), Raw::List(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same(p, q))
        }
        (Raw::Map(x), Raw::Map(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.iter().any(|(k2, v2)| k == k2 && same(v, v2)))
        }
        _ => a == b,
    }
}

// ---------------------------------------------------------------------------------- dispatcher

/// What a replayed call answered.
#[derive(Debug, Clone)]
pub enum Answer {
    Value(Raw),
    Bytes(Vec<u8>),
    Refused(String),
}

/// The objects and probes of one replay, by the oracle's object ids.
#[derive(Default)]
pub struct Replay {
    pub probes: BTreeMap<i64, Rc<StaticProbe>>,
    pub seen: BTreeMap<i64, usize>,
    pub watches: BTreeMap<i64, CompiledWatch>,
    pub sources: BTreeMap<i64, (AssetSource, Rc<StaticProbe>)>,
}

fn refused(e: AssetError) -> Answer {
    Answer::Refused(e.code().to_owned())
}

fn arg_raw(v: &Val) -> &Raw {
    match v {
        Val::Raw(r) => r,
        other => panic!("a plain argument, not {other:?}"),
    }
}

fn opt_int(raw: &Raw) -> Option<i64> {
    match raw {
        Raw::Null => None,
        other => Some(other.as_int().expect("int or None")),
    }
}

fn allow_paths(raw: Option<&Raw>) -> Vec<Vec<String>> {
    raw.map(|r| {
        list(r)
            .iter()
            .map(|p| list(p).iter().map(text).collect())
            .collect()
    })
    .unwrap_or_default()
}

impl Replay {
    fn probe(&mut self, v: &Val) -> Rc<StaticProbe> {
        let Val::Probe(id, facts) = v else {
            panic!("a probe argument")
        };
        Rc::clone(
            self.probes
                .entry(*id)
                .or_insert_with(|| Rc::new(StaticProbe::new(facts.clone()))),
        )
    }

    /// Replays one call: the positional `args` and keyword `kw` of the oracle's signature.
    pub fn run(&mut self, c: &Call) -> Answer {
        let h = Sha256AssetHasher;
        let a = |i: usize| arg_raw(&c.args[i]);
        let kw = |k: &str| {
            c.kw.iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| arg_raw(v).clone())
        };
        let to = |r: Result<Raw, AssetError>| r.map_or_else(refused, Answer::Value);
        let echo = |r: Result<(), AssetError>, v: &Raw| {
            r.map_or_else(refused, |()| Answer::Value(v.clone()))
        };
        match c.fun.as_str() {
            "default_policy" => Answer::Value(asset::default_policy()),
            "validate_policy" => echo(asset::validate_policy(a(0)).map(|_| ()), a(0)),
            "validate_requirements" => echo(asset::validate_requirements(a(0)), a(0)),
            "check_quantity" => echo(asset::check_quantity(a(0)).map(|_| ()), a(0)),
            "names_a_secret_key" => Answer::Value(Raw::Bool(
                a(0).as_text()
                    .is_some_and(|n| asset::names_a_secret_key(&n)),
            )),
            "scrub_findings" => {
                let paths = allow_paths(kw("allow_paths").as_ref());
                let refs: Vec<Vec<&str>> = paths
                    .iter()
                    .map(|p| p.iter().map(String::as_str).collect())
                    .collect();
                let refs: Vec<&[&str]> = refs.iter().map(Vec::as_slice).collect();
                let found = asset::scrub_findings(a(0), &refs);
                Answer::Value(Raw::List(found.iter().map(|f| Raw::text(f)).collect()))
            }
            "scrub_value" => Answer::Value(asset::scrub_value(a(0), &[])),
            "render_guard" => echo(asset::render_guard(a(0)), a(0)),
            "verify_candidate" => to(asset::verify_candidate(a(0), a(1), a(2), a(3))),
            "resolve_reading" => Answer::Value(asset::resolve_reading(
                a(0),
                int(a(1)),
                int(a(2)),
                int(a(3)),
                opt_int(a(4)),
                &text(a(5)),
            )),
            "probe_reading" => {
                let p = self.probe(&c.args[0]);
                Answer::Value(asset::probe_reading(
                    p.as_ref(),
                    &text(a(1)),
                    &text(a(2)),
                    int(a(3)),
                    int(a(4)),
                    int(a(5)),
                    opt_int(a(6)),
                ))
            }
            "assess_asset" => {
                let policy = asset::validate_policy(a(4)).expect("a valid policy");
                Answer::Value(asset::assess_asset(
                    a(0),
                    opt_int(a(1)),
                    a(2),
                    int(a(3)),
                    &policy,
                ))
            }
            "evaluate" => {
                let p = self.probe(&c.args[2]);
                let policy = kw("policy");
                let revoked = kw("revoked_ms").unwrap_or(Raw::Null);
                let reachable = kw("registry_reachable").unwrap_or(Raw::Bool(true));
                let poll = Poll {
                    now_ms: a(3),
                    policy: policy.as_ref(),
                    revoked_ms: &revoked,
                    registry_reachable: &reachable,
                };
                to(asset::evaluate(a(0), a(1), p.as_ref(), &poll, &h))
            }
            "record_install" => {
                let part = kw("part_id").unwrap_or(Raw::Null);
                let qty = kw("quantity").unwrap_or(Raw::Null);
                let spares = kw("from_spares").unwrap_or(Raw::Bool(false));
                let install = Install {
                    asset_id: a(1),
                    installed_ms: a(2),
                    now_ms: a(3),
                    owner_ack: a(4),
                    part_id: &part,
                    quantity: &qty,
                    from_spares: &spares,
                };
                to(asset::record_install(a(0), &install, &h))
            }
            "verify_book" => echo(asset::verify_book(a(0), &h), a(0)),
            "dump_book" => asset::dump_book(a(0), &h).map_or_else(refused, Answer::Bytes),
            "load_book_bytes" => {
                let Val::Bytes(data) = &c.args[0] else {
                    panic!("bytes")
                };
                to(endora_foundation::infrastructure::load_book_bytes(data, &h))
            }
            "book_digest" | "digest_of" => to(asset::digest_of(a(0), &h).map(|d| Raw::text(&d))),
            "event_compact" => Answer::Value(Raw::text(
                &endora_foundation::domain::responsibility::event_compact(a(0)).expect("compact"),
            )),
            "event_version" => {
                to(asset::event_version(a(0), &Sha256Versioner).map(|v| Raw::text(&v)))
            }
            "event_key" => to(asset::event_key(a(0), &Sha256Versioner).map(|v| Raw::text(&v))),
            "check_source" => Answer::Value(
                match check_source(a(0), int(a(1)), int(a(2)), &text(a(3))) {
                    SourceCheck::Ok(events) => Raw::List(vec![Raw::text("ok"), Raw::List(events)]),
                    SourceCheck::Unknown(reason) => {
                        Raw::List(vec![Raw::text("unknown"), Raw::text(reason.name())])
                    }
                },
            ),
            "valid_event" => Answer::Value(Raw::Bool(valid_event(a(0)))),
            "CompiledWatch.new" => {
                let lookahead = kw("lookahead_s").map_or(259_200, |r| int(&r));
                self.watches
                    .insert(c.obj.expect("obj"), CompiledWatch::new(lookahead));
                Answer::Value(Raw::Null)
            }
            "CompiledWatch.tick" => {
                let revoked = kw("revoked_ms").unwrap_or(Raw::Null);
                let w = self.watches.get_mut(&c.obj.expect("obj")).expect("a watch");
                to(w.tick(a(0), int(a(1)), &revoked, &Sha256Versioner))
            }
            "AssetSource.new" => {
                let p = self.probe(&c.args[2]);
                let policy = kw("policy");
                match AssetSource::new(a(0).clone(), a(1).clone(), policy.as_ref()) {
                    Ok(src) => {
                        self.sources.insert(c.obj.expect("obj"), (src, p));
                        Answer::Value(Raw::Null)
                    }
                    Err(e) => refused(e),
                }
            }
            "AssetSource.fetch" => {
                let revoked = kw("revoked_ms").unwrap_or(Raw::Null);
                let reachable = kw("registry_reachable").unwrap_or(Raw::Bool(true));
                let (src, p) = self.sources.get(&c.obj.expect("obj")).expect("a source");
                let poll = Poll {
                    now_ms: a(1),
                    policy: None,
                    revoked_ms: &revoked,
                    registry_reachable: &reachable,
                };
                to(src.fetch(a(0), &poll, p.as_ref(), &h))
            }
            other => panic!("no replay for {other}"),
        }
    }

    /// The probe calls made since the last check, for every probe the call names.
    pub fn probe_calls(&mut self, c: &Call) -> Vec<(i64, Vec<(String, i64)>)> {
        let mut out = Vec::new();
        for (id, _) in &c.probe_calls {
            let p = self.probes.get(id).expect("a known probe");
            let calls = p.calls.borrow();
            let seen = self.seen.entry(*id).or_insert(0);
            out.push((*id, calls[*seen..].to_vec()));
            *seen = calls.len();
        }
        out
    }
}

/// Whether a replayed answer is the recorded one.
#[must_use]
pub fn matches(c: &Call, got: &Answer) -> bool {
    match (got, &c.out, &c.raised) {
        (Answer::Refused(code), None, Some(want)) => code == want,
        (Answer::Value(v), Some(Val::Raw(want)), None) => same(v, want),
        (Answer::Bytes(b), Some(Val::Bytes(want)), None) => b == want,
        _ => false,
    }
}

/// The hasher the tests use.
#[must_use]
pub fn hasher() -> impl AssetHasher {
    Sha256AssetHasher
}
