//! The derived view of a node: everything it believes, folded from log records only
//! (contract 4.11). Volatile: rebuilt from both logs on restart.

use std::collections::BTreeMap;

use super::log::{DurableLog, LogRecord, sorted_records};
use super::raw::{Raw, ToRaw};
use super::vocab::{Epoch, NodeId, OccurrenceState, RecordKind, Refused};

/// A node's occurrence intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Intent {
    /// When it was written (the first one counts).
    pub t: Epoch,
    /// Whether it was a takeover.
    pub takeover: bool,
}

/// The answer an attempt got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    /// `effect_confirmed`.
    Confirmed,
    /// `effect_failed` (informational) : the only proof of non delivery.
    Failed,
    /// `effect_rejected` (fenced token).
    Rejected,
}

impl Response {
    /// The wire word.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Failed => "fail",
            Self::Rejected => "rejected",
        }
    }
}

fn response_raw(response: Option<Response>) -> Raw {
    Raw::opt(response, |r| Raw::text(r.name()))
}

/// One informational attempt.
#[derive(Debug, Clone, PartialEq)]
pub struct Attempt {
    /// The node that made it.
    pub node: String,
    /// When.
    pub t: Epoch,
    /// The channel.
    pub channel: Raw,
    /// The attempt number.
    pub no: Raw,
    /// The answer, if any.
    pub resp: Option<Response>,
}

/// One confirmation of an informational effect.
#[derive(Debug, Clone, PartialEq)]
pub struct Confirm {
    /// The node that logged it.
    pub node: String,
    /// When.
    pub t: Epoch,
    /// The channel.
    pub channel: Raw,
    /// The attempt number it answers.
    pub no: Raw,
}

/// One informational effect key of an occurrence.
#[derive(Debug, Clone, PartialEq)]
pub struct Effect {
    /// The nodes that planned it, in order.
    pub intent_nodes: Vec<String>,
    /// Every attempt, in order.
    pub attempts: Vec<Attempt>,
    /// Every confirmation, in order.
    pub confirms: Vec<Confirm>,
    /// Whether any confirmation was seen.
    pub confirmed: bool,
    /// `new` or `update`, from the planning intent.
    pub kind: Raw,
}

impl Effect {
    fn empty(kind: Raw) -> Self {
        Self {
            intent_nodes: Vec::new(),
            attempts: Vec::new(),
            confirms: Vec::new(),
            confirmed: false,
            kind,
        }
    }
}

/// One fenced token attempt.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenAttempt {
    /// The node that made it.
    pub node: String,
    /// When.
    pub t: Epoch,
    /// The token.
    pub token: Raw,
    /// The answer, if any.
    pub resp: Option<Response>,
}

/// One closure record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closure {
    /// The state it closed with.
    pub state: OccurrenceState,
    /// Its reason word.
    pub reason: String,
    /// The node that wrote it.
    pub node: String,
    /// When.
    pub t: Epoch,
}

/// One source check record.
#[derive(Debug, Clone, PartialEq)]
pub struct Check {
    /// The node that read.
    pub node: String,
    /// When.
    pub t: Epoch,
    /// `ok` or `unknown`.
    pub status: Raw,
    /// `notify`, `no_events` or `no_changes` for an ok read.
    pub result: Raw,
    /// The reason of an unknown read.
    pub reason: Raw,
    /// The keys the read planned.
    pub new_keys: Raw,
}

/// The reconcile notes of one node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileCount {
    /// Notes written.
    pub n: i64,
    /// When the last one was written.
    pub last: Option<Epoch>,
}

/// An escalation as the view keeps it.
#[derive(Debug, Clone, PartialEq)]
pub struct EscalationEvent {
    /// When.
    pub t: Epoch,
    /// The responsibility, as written.
    pub rid: Raw,
    /// The occurrence text.
    pub occ: String,
    /// The reason, as written.
    pub reason: Raw,
}

impl ToRaw for EscalationEvent {
    fn to_raw(&self) -> Raw {
        Raw::map(vec![
            ("t", Raw::Int(self.t)),
            ("rid", self.rid.clone()),
            ("occ", Raw::text(&self.occ)),
            ("reason", self.reason.clone()),
        ])
    }
}

/// What a view knows about one occurrence.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OccurrenceView {
    /// Occurrence intents per node.
    pub intents: BTreeMap<String, Intent>,
    /// Informational effects per key.
    pub effects: BTreeMap<String, Effect>,
    /// Fenced token attempts, in order.
    pub tokens: Vec<TokenAttempt>,
    /// Closures, in ingest order.
    pub closures: Vec<Closure>,
    /// The strongest closure's state (`None`: open).
    pub state: Option<OccurrenceState>,
    /// The strongest closure's reason.
    pub reason: Option<String>,
    /// The node that wrote the strongest closure.
    pub closed_by: Option<String>,
    /// When the strongest closure was written.
    pub closed_t: Option<Epoch>,
    /// The first miss detection per node.
    pub detected: BTreeMap<String, Epoch>,
    /// Source checks, in order.
    pub checks: Vec<Check>,
    /// Reconcile notes per node.
    pub reconcile: BTreeMap<String, ReconcileCount>,
    /// Whether any escalation was written.
    pub escalated: bool,
    /// Whether a repair was requested.
    pub repair: bool,
    /// Whether any effect was attempted.
    pub attempted: bool,
}

impl OccurrenceView {
    fn settle(&mut self) {
        let mut best: Option<&Closure> = None;
        for closure in &self.closures {
            if best.is_none_or(|b| (closure.state.rank(), closure.t) >= (b.state.rank(), b.t)) {
                best = Some(closure);
            }
        }
        if let Some(best) = best {
            self.state = Some(best.state);
            self.reason = Some(best.reason.clone());
            self.closed_by = Some(best.node.clone());
            self.closed_t = Some(best.t);
        }
    }

    /// B1: whether the effect may have happened. True with any fenced token, or any
    /// informational attempt not explicitly answered with a failure.
    #[must_use]
    pub fn has_unproven_attempt(&self) -> bool {
        !self.tokens.is_empty()
            || self
                .effects
                .values()
                .flat_map(|e| e.attempts.iter())
                .any(|a| a.resp != Some(Response::Failed))
    }

    /// Whether the intent of `node` was a takeover.
    #[must_use]
    pub fn takeover_of(&self, node: &str) -> bool {
        self.intents.get(node).is_some_and(|i| i.takeover)
    }
}

impl ToRaw for OccurrenceView {
    fn to_raw(&self) -> Raw {
        let text_map = |pairs: Vec<(String, Raw)>| Raw::Map(pairs);
        let intents = self
            .intents
            .iter()
            .map(|(n, i)| {
                (
                    n.clone(),
                    Raw::map(vec![
                        ("t", Raw::Int(i.t)),
                        ("takeover", Raw::Bool(i.takeover)),
                    ]),
                )
            })
            .collect();
        let effects = self
            .effects
            .iter()
            .map(|(k, e)| {
                let attempts = e
                    .attempts
                    .iter()
                    .map(|a| {
                        Raw::map(vec![
                            ("node", Raw::text(&a.node)),
                            ("t", Raw::Int(a.t)),
                            ("channel", a.channel.clone()),
                            ("no", a.no.clone()),
                            ("resp", response_raw(a.resp)),
                        ])
                    })
                    .collect();
                let confirms = e
                    .confirms
                    .iter()
                    .map(|c| {
                        Raw::map(vec![
                            ("node", Raw::text(&c.node)),
                            ("t", Raw::Int(c.t)),
                            ("channel", c.channel.clone()),
                            ("no", c.no.clone()),
                        ])
                    })
                    .collect();
                let nodes = e.intent_nodes.iter().map(|n| Raw::text(n)).collect();
                (
                    k.clone(),
                    Raw::map(vec![
                        ("intent_nodes", Raw::List(nodes)),
                        ("attempts", Raw::List(attempts)),
                        ("confirms", Raw::List(confirms)),
                        ("confirmed", Raw::Bool(e.confirmed)),
                        ("kind", e.kind.clone()),
                    ]),
                )
            })
            .collect();
        let tokens = self
            .tokens
            .iter()
            .map(|t| {
                Raw::map(vec![
                    ("node", Raw::text(&t.node)),
                    ("t", Raw::Int(t.t)),
                    ("token", t.token.clone()),
                    ("resp", response_raw(t.resp)),
                ])
            })
            .collect();
        let closures = self
            .closures
            .iter()
            .map(|c| {
                Raw::map(vec![
                    ("state", Raw::text(c.state.name())),
                    ("reason", Raw::text(&c.reason)),
                    ("node", Raw::text(&c.node)),
                    ("t", Raw::Int(c.t)),
                ])
            })
            .collect();
        let detected = self
            .detected
            .iter()
            .map(|(n, t)| (n.clone(), Raw::Int(*t)))
            .collect();
        let checks = self
            .checks
            .iter()
            .map(|c| {
                Raw::map(vec![
                    ("node", Raw::text(&c.node)),
                    ("t", Raw::Int(c.t)),
                    ("status", c.status.clone()),
                    ("result", c.result.clone()),
                    ("reason", c.reason.clone()),
                    ("new_keys", c.new_keys.clone()),
                ])
            })
            .collect();
        let reconcile = self
            .reconcile
            .iter()
            .map(|(n, rc)| {
                (
                    n.clone(),
                    Raw::map(vec![("n", Raw::Int(rc.n)), ("last", rc.last.to_raw())]),
                )
            })
            .collect();
        Raw::map(vec![
            ("intents", text_map(intents)),
            ("effects", text_map(effects)),
            ("tokens", Raw::List(tokens)),
            ("closures", Raw::List(closures)),
            ("state", self.state.to_raw()),
            ("reason", Raw::opt(self.reason.as_deref(), Raw::text)),
            ("closed_by", Raw::opt(self.closed_by.as_deref(), Raw::text)),
            ("closed_t", self.closed_t.to_raw()),
            ("detected", text_map(detected)),
            ("checks", Raw::List(checks)),
            ("reconcile", text_map(reconcile)),
            ("escalated", Raw::Bool(self.escalated)),
            ("repair", Raw::Bool(self.repair)),
            ("attempted", Raw::Bool(self.attempted)),
            ("unproven_attempt", Raw::Bool(self.has_unproven_attempt())),
        ])
    }
}

/// Everything a node believes (engine `View`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct View {
    /// Per occurrence text.
    pub occ: BTreeMap<String, OccurrenceView>,
    /// Planned effect keys: `(responsibility, key)` to the occurrence that planned it.
    pub planned: BTreeMap<(String, String), String>,
    /// The newest heartbeat seen per other node.
    pub peer_hb: BTreeMap<String, Epoch>,
    /// This node's last coverage note.
    pub cov: Option<Raw>,
    /// Every escalation, in ingest order.
    pub escalations: Vec<EscalationEvent>,
}

impl View {
    /// The view of one occurrence.
    #[must_use]
    pub fn get(&self, occ: &str) -> Option<&OccurrenceView> {
        self.occ.get(occ)
    }

    /// The state of one occurrence (`None`: unknown or open).
    #[must_use]
    pub fn state_of(&self, occ: &str) -> Option<OccurrenceState> {
        self.occ.get(occ).and_then(|v| v.state)
    }

    /// Fold one record as node `me` sees it (`None`: an outside observer).
    pub fn ingest(&mut self, rec: &LogRecord, me: Option<&str>) {
        let node = rec.node.as_str();
        let mine = me == Some(node);
        match rec.kind {
            RecordKind::Heartbeat => {
                if !mine {
                    let seen = self.peer_hb.entry(node.to_owned()).or_insert(0);
                    *seen = (*seen).max(rec.t);
                }
                return;
            }
            RecordKind::CoverageNote => {
                if mine {
                    self.cov = Some(rec.get("note").clone());
                }
                return;
            }
            _ => {}
        }
        let Some(occ) = rec.occ() else {
            return;
        };
        let v = self.occ.entry(occ.clone()).or_default();
        match rec.kind {
            RecordKind::IntentWritten => {
                if rec.get("scope").eq_text("occurrence") {
                    v.intents.entry(node.to_owned()).or_insert(Intent {
                        t: rec.t,
                        takeover: rec.get("takeover").truthy(),
                    });
                } else if let Some(key) = rec.text("key") {
                    let e = v
                        .effects
                        .entry(key.clone())
                        .or_insert_with(|| Effect::empty(rec.get("effect_kind").clone()));
                    if !e.intent_nodes.iter().any(|n| n == node) {
                        e.intent_nodes.push(node.to_owned());
                    }
                    if let Some(rid) = rec.text("rid") {
                        self.planned.insert((rid, key), occ);
                    }
                }
            }
            RecordKind::EffectAttempted => {
                v.attempted = true;
                if rec.has("key") {
                    if let Some(key) = rec.text("key") {
                        v.effects
                            .entry(key)
                            .or_insert_with(|| Effect::empty(Raw::Null))
                            .attempts
                            .push(Attempt {
                                node: node.to_owned(),
                                t: rec.t,
                                channel: rec.get("channel").clone(),
                                no: rec.get("no").clone(),
                                resp: None,
                            });
                    }
                } else {
                    v.tokens.push(TokenAttempt {
                        node: node.to_owned(),
                        t: rec.t,
                        token: rec.get("token").clone(),
                        resp: None,
                    });
                }
            }
            RecordKind::EffectConfirmed => {
                if rec.has("key") {
                    if let Some(key) = rec.text("key") {
                        let e = v
                            .effects
                            .entry(key)
                            .or_insert_with(|| Effect::empty(Raw::Null));
                        e.confirmed = true;
                        e.confirms.push(Confirm {
                            node: node.to_owned(),
                            t: rec.t,
                            channel: rec.get("channel").clone(),
                            no: rec.get("no").clone(),
                        });
                        for a in &mut e.attempts {
                            if a.node == node && a.no.loose_eq(rec.get("no")) {
                                a.resp = Some(Response::Confirmed);
                            }
                        }
                    }
                } else if !rec.get("reconciled").truthy() {
                    for tok in &mut v.tokens {
                        if tok.node == node && tok.token.loose_eq(rec.get("token")) {
                            tok.resp = Some(Response::Confirmed);
                        }
                    }
                }
            }
            RecordKind::EffectFailed => {
                if let Some(e) = rec.text("key").and_then(|k| v.effects.get_mut(&k)) {
                    for a in &mut e.attempts {
                        if a.node == node && a.no.loose_eq(rec.get("no")) {
                            a.resp = Some(Response::Failed);
                        }
                    }
                }
            }
            RecordKind::EffectRejected => {
                for tok in &mut v.tokens {
                    if tok.node == node && tok.token.loose_eq(rec.get("token")) {
                        tok.resp = Some(Response::Rejected);
                    }
                }
            }
            RecordKind::OccurrenceClosed => {
                if let (Some(state), Some(reason)) = (
                    OccurrenceState::from_raw(rec.get("state")),
                    rec.text("reason"),
                ) {
                    v.closures.push(Closure {
                        state,
                        reason,
                        node: node.to_owned(),
                        t: rec.t,
                    });
                    v.settle();
                }
            }
            RecordKind::SourceCheck => v.checks.push(Check {
                node: node.to_owned(),
                t: rec.t,
                status: rec.get("status").clone(),
                result: rec.get("result").clone(),
                reason: rec.get("reason").clone(),
                new_keys: rec
                    .field("new_keys")
                    .cloned()
                    .unwrap_or(Raw::List(Vec::new())),
            }),
            RecordKind::MissedDetected => {
                v.detected.entry(node.to_owned()).or_insert(rec.t);
            }
            RecordKind::Escalation => {
                v.escalated = true;
                self.escalations.push(EscalationEvent {
                    t: rec.t,
                    rid: rec.get("rid").clone(),
                    occ,
                    reason: rec.get("reason").clone(),
                });
            }
            RecordKind::ReconcileNote => {
                let rc = v
                    .reconcile
                    .entry(node.to_owned())
                    .or_insert(ReconcileCount { n: 0, last: None });
                rc.n = rc.n.saturating_add(1);
                rc.last = Some(rec.t);
            }
            RecordKind::RepairRequested => v.repair = true,
            RecordKind::Heartbeat | RecordKind::CoverageNote | RecordKind::DowntimeGap => {}
        }
    }

    /// A view folded from records in `(t, node, seq)` order.
    #[must_use]
    pub fn fold(lists: &[&[LogRecord]], me: Option<&str>) -> Self {
        let mut view = Self::default();
        for rec in sorted_records(lists) {
            view.ingest(&rec, me);
        }
        view
    }
}

/// Whether the occurrence may have taken effect (engine `has_unproven_attempt`).
#[must_use]
pub fn has_unproven_attempt(v: &OccurrenceView) -> bool {
    v.has_unproven_attempt()
}

/// The logs of both nodes.
#[derive(Debug, Clone, PartialEq)]
pub struct LogPair {
    /// The primary's log.
    pub primary: DurableLog,
    /// The watchdog's log.
    pub watchdog: DurableLog,
}

impl LogPair {
    /// Both logs from `{node-primary: [records], node-watchdog: [records]}` in wire form (each
    /// appended through the log's own checks; a missing node is an empty log).
    ///
    /// # Errors
    /// The first refused append.
    pub fn from_raw(logs: &Raw) -> Refused<Self> {
        let mut pair = Self {
            primary: DurableLog::of(NodeId::Primary),
            watchdog: DurableLog::of(NodeId::Watchdog),
        };
        for node in NodeId::ALL {
            let log = match node {
                NodeId::Primary => &mut pair.primary,
                NodeId::Watchdog => &mut pair.watchdog,
            };
            for rec in logs.get(node.name()).and_then(Raw::as_list).unwrap_or(&[]) {
                log.append_wire(rec)?;
            }
        }
        Ok(pair)
    }
}

/// The digest of a folded view: what the `view_fold` vectors pin.
#[derive(Debug, Clone, PartialEq)]
pub struct ViewDigest {
    /// The view.
    pub view: View,
}

impl ToRaw for ViewDigest {
    fn to_raw(&self) -> Raw {
        let v = &self.view;
        let occurrences = v
            .occ
            .iter()
            .map(|(o, ov)| (o.clone(), ov.to_raw()))
            .collect();
        let peer_hb = v
            .peer_hb
            .iter()
            .map(|(n, t)| (n.clone(), Raw::Int(*t)))
            .collect();
        let planned = v
            .planned
            .iter()
            .map(|((rid, key), occ)| {
                Raw::List(vec![Raw::text(rid), Raw::text(key), Raw::text(occ)])
            })
            .collect();
        Raw::map(vec![
            ("occurrences", Raw::Map(occurrences)),
            ("peer_hb", Raw::Map(peer_hb)),
            ("cov", v.cov.clone().unwrap_or(Raw::Null)),
            ("escalations", v.escalations.to_raw()),
            ("planned", Raw::List(planned)),
        ])
    }
}

/// Merge both logs in `(t, node, seq)` order and fold them as `me` sees them.
#[must_use]
pub fn view_fold(me: Option<NodeId>, logs: &LogPair) -> ViewDigest {
    ViewDigest {
        view: View::fold(
            &[logs.primary.records(), logs.watchdog.records()],
            me.map(NodeId::name),
        ),
    }
}
