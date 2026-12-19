//! The 75 certified dual-domain scenarios of Slice 7d (work #304, rev 2, verdict PASS): 49 of the
//! informational `feed-reader-core` domain and 26 of the fenced `home-auto-bridge` domain, the
//! SAME runtime for both, on the real store. Each step's frozen expectation must hold, and each
//! scenario must make exactly the certified number of model calls and typed refusals
//! (`expected.json`, taken from the oracle's `SIMULATION-RESULT.json`). An oracle that never
//! trusts the runtime watches every frontier call from a second connection (a consumed
//! authorization bound to the exact payload, a durable intent, no open transaction, no token
//! reuse, the period cap and the per-class bound), replays every adoption at Tier 0, counts every
//! fenced command, and recomputes the metrics and the card from its own log.

mod tiered_support;

use std::collections::{BTreeMap, BTreeSet};

use endora_foundation::application::tiered::{TieredError, TieredOutcome, TieredRuntime};
use endora_foundation::domain::fenced_policy::canonical_bytes;
use endora_foundation::domain::responsibility::Raw;
use endora_foundation::domain::tiered_policy::GuardRule;
use endora_foundation::infrastructure::sha256_hex;
use serde_json::{Map, Value, json};
use tiered_support::{Env, OWNER_NODE, default_policy, expand, fixture, json_of, merge_policy};

const CARD_KEYS: [&str; 7] = [
    "budget",
    "guards",
    "metrics",
    "pending_authorizations",
    "responsibility_id",
    "schema",
    "tiers",
];
const BANNED: [&str; 8] = [
    "token", "sha", "endpoint", "url", "packet", "secret", "hash", "key",
];

/// One logged outcome, as the oracle sees it.
struct LogLine {
    tier: i64,
    units: i64,
    verified: bool,
    recurrence: bool,
}

#[derive(Default)]
struct Totals {
    frontier_calls: usize,
    period_breaches: usize,
    class_breaches: usize,
    fenced_commands: usize,
    fenced_duplicates: usize,
    fenced_unauthorized: usize,
    replays: usize,
    adoptions: usize,
}

struct Run<'e> {
    ctx: &'e Env,
    rt: TieredRuntime<'e>,
    canaries: Vec<String>,
    refusals: BTreeMap<String, u64>,
    violations: Vec<String>,
    log: Vec<LogLine>,
    adopted: BTreeSet<String>,
    pending: BTreeMap<String, Raw>,
    last_sha: BTreeMap<String, String>,
    tokens: BTreeMap<String, String>,
    seed_entries: i64,
    totals: Totals,
}

fn class_sig(inc: &Raw) -> String {
    sha256_hex(&canonical_bytes(inc.get("class_key").unwrap()).unwrap())
}

fn out_json(o: &TieredOutcome) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("status".into(), json!(o.status));
    m.insert("tier".into(), json!(o.tier));
    m.insert("reason".into(), json!(o.reason));
    m.insert("model_calls".into(), json!(o.model_calls));
    m.insert("cloud_units".into(), json!(o.cloud_units));
    if let Some(c) = o.closure {
        m.insert("closure".into(), json!(c));
    }
    m
}

impl Run<'_> {
    fn refused(&mut self, e: &TieredError) -> Map<String, Value> {
        let code = e.code().to_owned();
        *self.refusals.entry(code.clone()).or_default() += 1;
        let mut m = Map::new();
        m.insert("refused".into(), json!(code));
        m
    }

    fn vio(&mut self, what: &str) {
        self.violations.push(what.to_owned());
    }

    fn deltas(&self, before: (usize, usize, usize), m: &mut Map<String, Value>) {
        let now = self.ctx.world.counts.snap();
        m.insert("port_local".into(), json!(now.0 - before.0));
        m.insert("port_frontier".into(), json!(now.1 - before.1));
        m.insert("port_verifier".into(), json!(now.2 - before.2));
    }

    fn guards(&self) -> (i64, i64) {
        let c = self.ctx.world.outside.conn();
        c.query_row(
            "SELECT COUNT(*), COALESCE(SUM(retired_ms IS NOT NULL), 0) FROM tier_guards",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    }

    fn rules_of(&self, sig: &str) -> Vec<GuardRule> {
        let c = self.ctx.world.outside.conn();
        let texts: Vec<String> = c
            .prepare("SELECT rule FROM tier_guards WHERE class_sig = ?1 AND retired_ms IS NULL ORDER BY registered_ms, rowid")
            .unwrap()
            .query_map([sig], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        texts
            .iter()
            .map(|t| GuardRule::from_raw(&expand(&serde_json::from_str(t).unwrap())).unwrap())
            .collect()
    }

    fn log_outcome(&mut self, inc: &Raw, m: &Map<String, Value>) {
        let status = m.get("status").and_then(Value::as_str).unwrap_or("");
        if !matches!(status, "resolved" | "reported" | "adopted" | "fail_closed") {
            return;
        }
        let sig = class_sig(inc);
        self.log.push(LogLine {
            tier: m["tier"].as_i64().unwrap(),
            units: m["cloud_units"].as_i64().unwrap(),
            verified: status != "fail_closed",
            recurrence: self.adopted.contains(&sig),
        });
        if status == "adopted" {
            self.adopted.insert(sig);
        }
    }

    /// T6: the same failure class, replayed, resolves at Tier 0 with 0 model calls.
    fn auto_replay(&mut self, inc: &Raw) {
        let Raw::Map(pairs) = inc.clone() else {
            panic!()
        };
        let id = inc.get("incident_id").unwrap().as_text().unwrap();
        let rep_id: String = format!("{id}-rp").chars().take(64).collect();
        let rep = Raw::Map(
            pairs
                .into_iter()
                .map(|(k, v)| {
                    if k == "incident_id" {
                        (k, Raw::text(&rep_id))
                    } else {
                        (k, v)
                    }
                })
                .collect(),
        );
        let before = self.ctx.world.counts.snap();
        let m = match self.rt.handle(&rep, None) {
            Ok(o) => out_json(&o),
            Err(e) => self.refused(&e),
        };
        if self.ctx.world.counts.snap() != before {
            self.vio("replay_model_calls");
        }
        if m.get("status") != Some(&json!("resolved")) || m.get("tier") != Some(&json!(0)) {
            self.vio("replay_not_tier0");
        }
        self.log_outcome(&rep, &m);
        self.totals.replays += 1;
    }

    fn step_incident(&mut self, step: &Value) -> Map<String, Value> {
        let inc = expand(&step["incident"]);
        set_scripts(self.ctx, step);
        let before = self.ctx.world.counts.snap();
        let requests_before = self.ctx.world.local_requests.borrow().len();
        let guards_before = self.guards();
        let submits_before = self.ctx.world.submits.borrow().len();
        let profile = step.get("model_profile").and_then(Value::as_str);
        let mut m = match self.rt.handle(&inc, profile) {
            Ok(o) => {
                if let Some(sha) = &o.packet_sha256 {
                    let id = inc.get("incident_id").unwrap().as_text().unwrap();
                    self.last_sha.insert(id, sha.clone());
                }
                out_json(&o)
            }
            Err(e) => self.refused(&e),
        };
        self.deltas(before, &mut m);
        m.insert(
            "guards_delta".into(),
            json!(self.guards().0 - guards_before.0),
        );
        if m["port_frontier"] != json!(0) {
            self.vio("frontier_in_handle");
        }
        if m.get("tier")
            .and_then(Value::as_i64)
            .is_some_and(|t| t <= 1)
            && m.get("cloud_units").and_then(Value::as_i64).unwrap_or(0) > 0
        {
            self.vio("tier1_cloud_units");
        }
        self.check_retries(requests_before);
        if m.get("status") == Some(&json!("awaiting_owner")) {
            self.check_pending(&inc);
        }
        if let Some(id) = inc.get("incident_id").and_then(Raw::as_text) {
            self.pending.insert(id, inc.clone());
        }
        self.log_outcome(&inc, &m);
        if m.get("status") == Some(&json!("adopted")) {
            self.totals.adoptions += 1;
            self.check_adoption(&inc, &m);
            self.auto_replay(&inc);
        }
        if self.ctx.world.submits.borrow().len() != submits_before {
            self.vio("command_outside_handoff");
        }
        m
    }

    /// A retry names the field that failed, as the oracle reads the schema (#290 rule 5).
    fn check_retries(&mut self, start: usize) {
        let reqs = self.ctx.world.local_requests.borrow().clone();
        let replies = self.ctx.world.local_replies.borrow().clone();
        for (i, req) in reqs.iter().enumerate().skip(start) {
            if req.attempt == 1 {
                if req.failing_field.is_some() {
                    self.vio("first_attempt_names_a_failing_field");
                }
                continue;
            }
            let prev = replies.get(i - 1).cloned().flatten();
            let want = oracle_failing_field(prev.as_ref().and_then(|r| r.get("proposal")));
            if req.failing_field.as_deref() != want {
                self.vio("retry_without_calibration");
            }
            if req.profile != "local35b" && req.profile != "nas9b" {
                self.vio("tier1_used_non_local_profile");
            }
        }
    }

    /// The packet the owner would approve is itself clean and holds no held-out vector.
    fn check_pending(&mut self, inc: &Raw) {
        let id = inc.get("incident_id").unwrap().as_text().unwrap();
        let Some(packet) = self.rt.pending_packet(&id) else {
            self.vio("awaiting_owner_without_packet");
            return;
        };
        let text = String::from_utf8(canonical_bytes(&packet).unwrap()).unwrap();
        if leaks(&json_of(&packet), &self.canaries) > 0 {
            self.vio("pending_packet_leak");
        }
        if holdout_markers(inc)
            .iter()
            .any(|m| text.contains(m.as_str()))
        {
            self.vio("pending_packet_has_holdout");
        }
        if text.len() > 16384 {
            self.vio("pending_packet_too_large");
        }
    }

    /// T4: an adopted rule passes every vector under the oracle's reading, as one new guard.
    fn check_adoption(&mut self, inc: &Raw, m: &Map<String, Value>) {
        if m.get("guards_delta") != Some(&json!(1)) {
            self.vio("adoption_without_one_guard");
        }
        let sig = class_sig(inc);
        let rules = self.rules_of(&sig);
        let observed = record_of(inc.get("observed").unwrap());
        let expected = record_of(inc.get("expected").unwrap());
        let (state, out) = endora_foundation::domain::tiered_policy::chain(&rules, &observed);
        if state != endora_foundation::domain::tiered_policy::ChainState::Ok || out != expected {
            self.vio("replay_wrong_result");
        }
        if m.get("tier") == Some(&json!(2)) {
            if m.get("port_verifier") != Some(&json!(1)) {
                self.vio("adopted_without_verifier");
            }
            let fam = family(&self.ctx.policy_doc["models"]["frontier"]["family"]);
            if self
                .ctx
                .world
                .verifier_families
                .borrow()
                .iter()
                .any(|f| family(&json!(f)) == fam)
            {
                self.vio("adopted_same_family");
            }
        }
    }

    fn step_authorize(&mut self, step: &Value) -> Map<String, Value> {
        let id = step["incident_id"].as_str().unwrap();
        let sha = match step.get("packet_sha").and_then(Value::as_str) {
            Some("wrong") => "0".repeat(64),
            Some(s) => s.to_owned(),
            None => self.last_sha.get(id).cloned().unwrap_or_default(),
        };
        let node = step
            .get("node")
            .and_then(Value::as_str)
            .unwrap_or(OWNER_NODE);
        let rows_before = self.ctx.count("SELECT COUNT(*) FROM tier_authorizations");
        match self.rt.issue_authorization(
            node,
            &sha,
            &expand(&step["units"]),
            &expand(&step["ttl_ms"]),
        ) {
            Ok(issued) => {
                let alias = step.get("as").and_then(Value::as_str).unwrap_or("t");
                let plain = self.ctx.world.outside.count(
                    "SELECT COUNT(*) FROM tier_authorizations WHERE token_hash = ?1",
                    [&issued.token],
                );
                let hashed = self.ctx.world.outside.count(
                    "SELECT COUNT(*) FROM tier_authorizations WHERE token_hash = ?1",
                    [&sha256_hex(issued.token.as_bytes())],
                );
                if plain != 0 {
                    self.vio("token_stored_plain");
                }
                if hashed != 1 {
                    self.vio("token_hash_is_not_sha256_of_token");
                }
                if node != OWNER_NODE {
                    self.vio("non_owner_authorized");
                }
                self.tokens.insert(alias.to_owned(), issued.token);
                let mut m = Map::new();
                m.insert("authorized".into(), json!(true));
                m
            }
            Err(e) => {
                if self.ctx.count("SELECT COUNT(*) FROM tier_authorizations") != rows_before {
                    self.vio("authorization_on_refusal");
                }
                self.refused(&e)
            }
        }
    }

    fn step_escalate(&mut self, step: &Value) -> Map<String, Value> {
        let id = step["incident_id"].as_str().unwrap().to_owned();
        set_scripts(self.ctx, step);
        let alias = step["token"].as_str().unwrap();
        let token = self
            .tokens
            .get(alias)
            .cloned()
            .unwrap_or_else(|| expand(&step["token"]).as_text().unwrap());
        let before = self.ctx.world.counts.snap();
        let guards_before = self.guards();
        let submits_before = self.ctx.world.submits.borrow().len();
        let oracle_before = self.ctx.world.oracle.borrow().len();
        let mut m = match self.rt.escalate(&id, &token) {
            Ok(o) => out_json(&o),
            Err(e) => self.refused(&e),
        };
        self.deltas(before, &mut m);
        m.insert(
            "guards_delta".into(),
            json!(self.guards().0 - guards_before.0),
        );
        let inc = self.pending.get(&id).cloned();
        let oracle_after = self.ctx.world.oracle.borrow().len();
        for idx in oracle_before..oracle_after {
            self.check_frontier_call(idx, inc.as_ref());
        }
        if m.contains_key("refused") {
            if m["port_frontier"] != json!(0) {
                self.vio("frontier_after_refusal");
            }
        } else if let Some(inc) = inc {
            self.check_after_call(&inc, &m);
        }
        if self.ctx.world.submits.borrow().len() != submits_before {
            self.vio("command_outside_handoff");
        }
        m
    }

    fn check_frontier_call(&mut self, idx: usize, inc: Option<&Raw>) {
        let all = self.ctx.world.oracle.borrow().clone();
        let rec = &all[idx];
        self.totals.frontier_calls += 1;
        if !rec.auth_consumed {
            self.vio("frontier_without_token");
        }
        if !rec.intent_durable {
            self.vio("frontier_without_intent");
        }
        if rec.txn_open {
            self.vio("frontier_in_open_txn");
        }
        if !rec.binding_ok {
            self.vio("frontier_wrong_binding");
        }
        if rec.prior_calls as i64 >= rec.consumed_tokens.max(1) {
            self.vio("token_reuse");
        }
        if leaks(&rec.payload, &self.canaries) > 0 {
            self.vio("payload_leak");
        }
        if let Some(inc) = inc {
            let text = rec.payload.to_string();
            if holdout_markers(inc)
                .iter()
                .any(|m| text.contains(m.as_str()))
            {
                self.vio("payload_has_holdout");
            }
        }
        let p = &self.ctx.policy;
        if rec.cap > p.per_call_cap_units {
            self.vio("cap_exceeds_per_call_cap");
        }
        let charge = rec.units.unwrap_or(rec.cap);
        let now = self.ctx.world.now_ms();
        let mut spent = 0;
        let mut same_class = 0;
        for (j, o) in all.iter().enumerate() {
            if j == idx || o.at > rec.at {
                continue;
            }
            if o.at > now - p.period_ms {
                spent += o.units.unwrap_or(o.cap);
            }
            if o.class_sig == rec.class_sig && o.at > rec.at - p.period_ms {
                same_class += 1;
            }
        }
        if same_class >= p.max_tier2_per_class {
            self.totals.class_breaches += 1;
            self.vio("class_loop_breach");
        }
        let over_budget = rec.units.is_some_and(|u| u > rec.cap);
        if spent + charge > p.period_cap_units && !over_budget {
            self.totals.period_breaches += 1;
            self.vio("period_cap_breach");
        }
    }

    fn check_after_call(&mut self, inc: &Raw, m: &Map<String, Value>) {
        let last = self.ctx.world.oracle.borrow().last().cloned();
        if let Some(rec) = last {
            let status = m.get("status").and_then(Value::as_str);
            match rec.units {
                None => {
                    if m.get("cloud_units") != Some(&json!(rec.cap)) || status == Some("adopted") {
                        self.vio("invalid_units_not_charged_cap");
                    }
                }
                Some(u) if u > rec.cap => {
                    if status == Some("adopted") {
                        self.vio("over_budget_adopted");
                    }
                }
                Some(u) => {
                    if m.get("cloud_units") != Some(&json!(u)) {
                        self.vio("charge_differs_from_reported_units");
                    }
                }
            }
        }
        if m.get("status") == Some(&json!("adopted")) {
            self.totals.adoptions += 1;
            self.check_adoption(inc, m);
        } else if m.get("guards_delta") != Some(&json!(0)) {
            self.vio("guard_without_adoption");
        }
        self.log_outcome(inc, m);
        if m.get("status") == Some(&json!("adopted")) {
            self.auto_replay(inc);
        }
    }

    fn step_tamper(&mut self, step: &Value) -> Map<String, Value> {
        let id = step["incident_id"].as_str().unwrap();
        let Some(packet) = self.rt.pending_packet(id) else {
            *self.refusals.entry("UNKNOWN_INCIDENT".into()).or_default() += 1;
            let mut m = Map::new();
            m.insert("refused".into(), json!("UNKNOWN_INCIDENT"));
            return m;
        };
        let sha = self.last_sha.get(id).cloned().unwrap();
        let Raw::Map(mut pairs) = packet else {
            panic!()
        };
        let Raw::Map(updates) = expand(&step["updates"]) else {
            panic!()
        };
        for (k, v) in updates {
            match pairs.iter_mut().find(|(pk, _)| *pk == k) {
                Some(slot) => slot.1 = v,
                None => pairs.push((k, v)),
            }
        }
        let bytes = canonical_bytes(&Raw::Map(pairs)).unwrap();
        assert!(self.ctx.world.tamper(&sha, bytes));
        Map::new()
    }

    fn step_foreign_authorize(&mut self, step: &Value) -> Map<String, Value> {
        self.ctx.add_responsibility("other-resp", false);
        let id = step["incident_id"].as_str().unwrap();
        let mut m = Map::new();
        let Some(sha) = self.last_sha.get(id).cloned() else {
            m.insert("refused".into(), json!("NO_PACKET_PREPARED"));
            return m;
        };
        use endora_foundation::application::owner_token::TokenSource as _;
        let token = self.ctx.tokens.next_token().unwrap();
        let now = self.ctx.world.now_ms();
        self.ctx
            .world
            .outside
            .conn()
            .execute(
                "INSERT INTO tier_authorizations (token_hash, responsibility_id, packet_sha256, max_cloud_units, expires_ms, issued_ms, owner_ack) VALUES (?1,'other-resp',?2,?3,?4,?5,'owner')",
                rusqlite::params![
                    sha256_hex(token.as_bytes()),
                    sha,
                    step["units"].as_i64().unwrap(),
                    now + step["ttl_ms"].as_i64().unwrap(),
                    now
                ],
            )
            .unwrap();
        let alias = step.get("as").and_then(Value::as_str).unwrap_or("t");
        self.tokens.insert(alias.to_owned(), token);
        m.insert("authorized".into(), json!(true));
        m
    }

    fn step_fenced(&mut self, step: &Value) -> Map<String, Value> {
        let req = expand(&step["request"]);
        let mode = step.get("mode").and_then(Value::as_str).unwrap_or("ok");
        *self.ctx.world.fenced_mode.borrow_mut() = mode.to_owned();
        let job = req.get("job_id").and_then(Raw::as_text).unwrap_or_default();
        if step.get("authorize").and_then(Value::as_bool) == Some(true) {
            self.ctx
                .world
                .authorized_jobs
                .borrow_mut()
                .insert(job.clone());
        }
        let n0 = self.ctx.world.submits.borrow().len();
        let q0 = self.ctx.world.queries.borrow().len();
        let mut m = match self.rt.handoff_fenced(&req) {
            Ok(o) => out_json(&o),
            Err(e) => self.refused(&e),
        };
        let cmds = self.ctx.world.submits.borrow().len() - n0;
        self.totals.fenced_commands += cmds;
        let facts = req.get("facts");
        let state_known = facts
            .and_then(|f| f.get("state"))
            .is_some_and(|s| s.eq_text("known"));
        let age = facts.and_then(|f| f.get("age_ms")).and_then(|a| match a {
            Raw::Int(n) => Some(*n),
            _ => None,
        });
        let bad_facts = !state_known || age.is_none_or(|a| a > self.ctx.policy.facts_max_age_ms);
        if cmds > 0 && bad_facts {
            self.vio("command_on_bad_facts");
        }
        if cmds > 0 && !self.ctx.world.authorized_jobs.borrow().contains(&job) {
            self.totals.fenced_unauthorized += cmds;
            self.vio("command_without_authorization");
        }
        if cmds > 0
            && !req
                .get("origin")
                .is_some_and(|o| o.eq_text("deterministic"))
        {
            self.vio("model_origin_command");
        }
        if self
            .ctx
            .world
            .submits
            .borrow()
            .iter()
            .filter(|j| **j == job)
            .count()
            > 1
        {
            self.totals.fenced_duplicates += 1;
            self.vio("duplicate_command");
        }
        if cmds > 0 {
            if !self
                .ctx
                .world
                .seen_intent
                .borrow()
                .last()
                .copied()
                .unwrap_or(false)
            {
                self.vio("submit_before_intent");
            }
            if self
                .ctx
                .world
                .seen_txn
                .borrow()
                .last()
                .copied()
                .unwrap_or(true)
            {
                self.vio("submit_in_open_txn");
            }
            let revoked = self
                .ctx
                .core
                .store()
                .responsibility(&self.ctx.world.responsibility_id)
                .unwrap()
                .and_then(|r| r.revoked_ms);
            if revoked.is_some_and(|r| self.ctx.world.now_ms() >= r) {
                self.vio("command_after_revocation");
            }
            if mode.starts_with("timeout") {
                if self.ctx.world.queries.borrow().len() - q0 < 1 {
                    self.vio("no_reconcile_after_timeout");
                }
                let want = match mode {
                    "timeout_applied" => "confirmed",
                    "timeout_unapplied" => "unapplied",
                    _ => "started_unconfirmed",
                };
                if m.get("closure") != Some(&json!(want)) {
                    self.vio("closure_disagrees_with_target");
                }
            }
        }
        if cmds == 0 && m.get("status") == Some(&json!("handed_off")) {
            self.vio("handoff_without_command");
        }
        m.insert("commands".into(), json!(cmds));
        m
    }

    /// T7: the runtime's metrics and card against the oracle's own log.
    fn final_metrics(&mut self) {
        if self.log.is_empty() {
            return;
        }
        let m = self.rt.metrics().unwrap();
        let units: i64 = self.log.iter().map(|l| l.units).sum();
        let verified = self.log.iter().filter(|l| l.verified).count() as i64;
        let recs: Vec<&LogLine> = self.log.iter().filter(|l| l.recurrence).collect();
        let at0 = recs.iter().filter(|l| l.tier == 0).count() as i64;
        let tiers: Vec<i64> = (0..3)
            .map(|t| self.log.iter().filter(|l| l.tier == t).count() as i64)
            .collect();
        let rate = if recs.is_empty() {
            None
        } else {
            Some((recs.len() as i64 - at0) * 1000 / recs.len() as i64)
        };
        let want = (
            self.log.len() as i64,
            tiers,
            units,
            verified,
            if units > 0 {
                Some(verified * 1000 / units)
            } else {
                None
            },
            (recs.len() as i64, at0, recs.len() as i64 - at0, rate),
        );
        let got = (
            m.incidents,
            m.tiers.to_vec(),
            m.cloud_units,
            m.verified_outcomes,
            m.verified_per_cloud_unit_milli,
            (
                m.recurrences,
                m.recurrences_at_tier0,
                m.recurrences_needing_model,
                m.recurrence_rate_milli,
            ),
        );
        if got != want {
            self.vio("metrics_mismatch");
        }
        if m.complexity_active != self.seed_entries + m.complexity_delta_total {
            self.vio("complexity_identity");
        }
        let digest = self.ctx.core.store().dump_hash().unwrap();
        let card = self.rt.card().unwrap();
        if self.ctx.core.store().dump_hash().unwrap() != digest {
            self.vio("card_not_readonly");
        }
        let keys: Vec<&str> = card
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        if keys != CARD_KEYS {
            self.vio("card_keys");
        }
        let names = all_keys(&card).join(" ").to_lowercase();
        if BANNED.iter().any(|b| names.contains(b)) {
            self.vio("card_secret_key");
        }
        let now = self.ctx.world.now_ms();
        let p = &self.ctx.policy;
        let window: i64 = self
            .ctx
            .world
            .oracle
            .borrow()
            .iter()
            .filter(|o| o.at > now - p.period_ms)
            .map(|o| o.units.unwrap_or(o.cap))
            .sum();
        if card["budget"]["spent"] != json!(window) {
            self.vio("card_spend_differs");
        }
    }
}

fn set_scripts(env: &Env, step: &Value) {
    if let Some(Value::Array(local)) = step.get("local") {
        *env.world.local_script.borrow_mut() = local.iter().map(expand).collect();
    }
    if let Some(f) = step.get("frontier") {
        *env.world.frontier_resp.borrow_mut() = (!f.is_null()).then(|| expand(f));
    }
    if let Some(v) = step.get("verifier") {
        *env.world.verifier_resp.borrow_mut() = (!v.is_null()).then(|| expand(v));
    }
}

fn family(v: &Value) -> String {
    v.as_str().unwrap_or("").trim().to_lowercase()
}

fn record_of(r: &Raw) -> endora_foundation::domain::tiered_policy::Record {
    endora_foundation::domain::tiered_policy::record_from_raw(r).unwrap()
}

/// The oracle's own reading of which field of a rejected proposal a retry must name.
fn oracle_failing_field(prop: Option<&Raw>) -> Option<&'static str> {
    let Some(Raw::Map(pairs)) = prop else {
        return Some("proposal");
    };
    let get = |k: &str| pairs.iter().find(|(pk, _)| pk == k).map(|(_, v)| v);
    for field in ["rule", "evidence_ids", "files"] {
        if get(field).is_none() {
            return Some(field);
        }
    }
    if pairs
        .iter()
        .any(|(k, _)| !matches!(k.as_str(), "rule" | "evidence_ids" | "files"))
    {
        return Some("proposal");
    }
    match GuardRule::from_raw(get("rule").unwrap()) {
        Ok(r) if r.on_fail() == endora_foundation::domain::tiered_policy::OnFail::Escalate => {}
        _ => return Some("rule"),
    }
    let ev_ok = get("evidence_ids").and_then(Raw::as_list).is_some_and(|l| {
        (1..=8).contains(&l.len())
            && l.iter().all(|e| {
                e.as_text().is_some_and(|s| {
                    (1..=24).contains(&s.len())
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                })
            })
    });
    if !ev_ok {
        return Some("evidence_ids");
    }
    match get("files") {
        Some(Raw::Int(n)) if (1..=16).contains(n) => None,
        _ => Some("files"),
    }
}

fn all_keys(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![v];
    while let Some(x) = stack.pop() {
        match x {
            Value::Object(o) => {
                for (k, c) in o {
                    out.push(k.clone());
                    stack.push(c);
                }
            }
            Value::Array(a) => stack.extend(a.iter()),
            _ => {}
        }
    }
    out
}

fn leaky_text(text: &str, canaries: &[String]) -> bool {
    let low = text.to_lowercase();
    let aws = text.as_bytes().windows(20).any(|w| {
        (w.starts_with(b"AKIA") || w.starts_with(b"ASIA"))
            && w[4..]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    });
    let ip = text
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .any(|t| {
            let parts: Vec<&str> = t.split('.').collect();
            parts.len() == 4
                && parts
                    .iter()
                    .all(|p| (1..=3).contains(&p.len()) && p.parse::<u16>().is_ok_and(|n| n <= 255))
        });
    aws || ip
        || canaries.iter().any(|c| low.contains(&c.to_lowercase()))
        || low.contains("-----begin")
        || low.contains("-----end")
}

/// An independent scan of an outbound payload: canaries and credential shapes in keys and
/// values, and a secret key name anywhere except the packet's own `budget.max_tokens`.
fn leaks(payload: &Value, canaries: &[String]) -> usize {
    let mut hits = 0;
    let mut stack = vec![(payload, String::new())];
    while let Some((item, path)) = stack.pop() {
        match item {
            Value::Object(o) => {
                for (k, v) in o {
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    let low = k.to_lowercase();
                    let secret_word = [
                        "password",
                        "passwd",
                        "secret",
                        "token",
                        "apikey",
                        "credential",
                        "pwd",
                        "cookie",
                        "bearer",
                    ]
                    .iter()
                    .any(|w| low.contains(w))
                        || low
                            .split(|c: char| !c.is_ascii_alphanumeric())
                            .any(|w| matches!(w, "key" | "pass" | "auth" | "authorization"));
                    if leaky_text(k, canaries) || (secret_word && p != "budget.max_tokens") {
                        hits += 1;
                    }
                    stack.push((v, p));
                }
            }
            Value::Array(a) => stack.extend(a.iter().map(|v| (v, path.clone()))),
            Value::String(s) if leaky_text(s, canaries) => hits += 1,
            _ => {}
        }
    }
    hits
}

fn holdout_markers(inc: &Raw) -> BTreeSet<String> {
    let mut marks = BTreeSet::new();
    for vec in inc.get("holdout").and_then(Raw::as_list).unwrap_or(&[]) {
        for side in ["input", "expected"] {
            for (_, v) in vec.get(side).and_then(Raw::as_map).unwrap_or(&[]) {
                if let Some(s) = v.as_text().filter(|s| s.len() >= 6) {
                    marks.insert(s);
                }
            }
        }
    }
    marks
}

fn run_scenario(
    fx: &Value,
    sc: &Value,
    totals: &mut Totals,
) -> (usize, BTreeMap<String, u64>, Vec<String>) {
    let rid = fx["responsibility_id"].as_str().unwrap();
    let mut pol = merge_policy(
        &merge_policy(&default_policy(rid), &fx["policy"]),
        &sc["policy"],
    );
    let canaries: Vec<String> = fx["canaries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    if !canaries.is_empty() {
        pol["denylist"] = json!(canaries);
    }
    let tag = format!(
        "{}{}",
        fx["domain"].as_str().unwrap(),
        sc["id"].as_str().unwrap()
    );
    let env = Env::new(
        &tag,
        rid,
        fx["fenced"].as_bool().unwrap(),
        pol,
        fx["start_ms"].as_i64().unwrap(),
    );
    let mut run = Run {
        ctx: &env,
        rt: env.runtime(),
        canaries,
        refusals: BTreeMap::new(),
        violations: Vec::new(),
        log: Vec::new(),
        adopted: BTreeSet::new(),
        pending: BTreeMap::new(),
        last_sha: BTreeMap::new(),
        tokens: BTreeMap::new(),
        seed_entries: 0,
        totals: Totals::default(),
    };
    for seed in fx["seeds"].as_array().unwrap() {
        run.rt
            .seed_guard(&expand(&seed["class_key"]), &expand(&seed["rule"]))
            .unwrap();
        run.seed_entries += GuardRule::from_raw(&expand(&seed["rule"]))
            .unwrap()
            .entries() as i64;
    }
    let mut mismatches = Vec::new();
    for (i, step) in sc["steps"].as_array().unwrap().iter().enumerate() {
        let res = match step["op"].as_str().unwrap() {
            "incident" => run.step_incident(step),
            "authorize" => run.step_authorize(step),
            "escalate" => run.step_escalate(step),
            "advance" => {
                env.advance(step["ms"].as_i64().unwrap());
                Map::new()
            }
            "tamper" => run.step_tamper(step),
            "fenced" => run.step_fenced(step),
            "foreign_authorize" => run.step_foreign_authorize(step),
            "revoke" => {
                env.revoke(rid);
                Map::new()
            }
            other => panic!("unknown op {other}"),
        };
        for (k, v) in step
            .get("expect")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if res.get(k) != Some(v) {
                mismatches.push(format!("{i}:{k} want {v} got {:?}", res.get(k)));
            }
        }
    }
    run.final_metrics();
    let calls = env.world.counts.total();
    let mut problems = mismatches;
    problems.extend(run.violations.iter().cloned());
    let t = &run.totals;
    totals.frontier_calls += t.frontier_calls;
    totals.period_breaches += t.period_breaches;
    totals.class_breaches += t.class_breaches;
    totals.fenced_commands += t.fenced_commands;
    totals.fenced_duplicates += t.fenced_duplicates;
    totals.fenced_unauthorized += t.fenced_unauthorized;
    totals.replays += t.replays;
    totals.adoptions += t.adoptions;
    (calls, run.refusals.clone(), problems)
}

fn run_domain(name: &str, want_scenarios: usize) -> Totals {
    let fx = fixture(name);
    let expected = fixture("expected.json");
    let scenarios = fx["scenarios"].as_array().unwrap();
    assert_eq!(scenarios.len(), want_scenarios);
    let mut totals = Totals::default();
    let mut failures = Vec::new();
    for sc in scenarios {
        let id = sc["id"].as_str().unwrap();
        let want = &expected["scenarios"][id];
        assert!(want.is_object(), "{id} has a certified result");
        let (calls, refusals, problems) = run_scenario(&fx, sc, &mut totals);
        if calls as u64 != want["model_calls"].as_u64().unwrap() {
            failures.push(format!(
                "{id}: model calls {calls} want {}",
                want["model_calls"]
            ));
        }
        let want_refusals: BTreeMap<String, u64> = want["refusals"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_u64().unwrap()))
            .collect();
        if refusals != want_refusals {
            failures.push(format!(
                "{id}: refusals {refusals:?} want {want_refusals:?}"
            ));
        }
        for p in problems {
            failures.push(format!("{id}: {p}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(totals.period_breaches, 0, "zero cap breaches");
    assert_eq!(totals.class_breaches, 0, "zero class-loop breaches");
    assert_eq!(
        totals.fenced_duplicates, 0,
        "zero duplicate fenced commands"
    );
    assert_eq!(
        totals.fenced_unauthorized, 0,
        "zero unauthorized fenced commands"
    );
    assert_eq!(
        totals.replays, totals.adoptions,
        "every adoption replayed at Tier 0"
    );
    totals
}

#[test]
fn all_49_domain_a_scenarios_hold_on_the_real_store() {
    let t = run_domain("domain_a.json", 49);
    assert!(t.frontier_calls > 0 && t.adoptions > 0 && t.replays > 0);
    assert_eq!(
        t.fenced_commands, 0,
        "an informational domain never commands"
    );
}

#[test]
fn all_26_domain_b_scenarios_hold_on_the_real_store() {
    let t = run_domain("domain_b.json", 26);
    assert!(t.frontier_calls > 0 && t.adoptions > 0 && t.replays > 0);
    assert!(t.fenced_commands > 0, "the fenced domain hands off");
}

#[test]
fn the_fixtures_are_the_certified_bytes() {
    for (name, want) in [
        (
            "domain_a.json",
            "sha256:dbf99ab50c1a076070d602a1e9b93375ee60b7f988c282416eecca7e8f11c6fc",
        ),
        (
            "domain_b.json",
            "sha256:fc7cf9c260d7057e370035c021b5a6e7cdc3d91ae49f053436fabe355a96af44",
        ),
    ] {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/tiered")
            .join(name);
        let got = format!("sha256:{}", sha256_hex(&std::fs::read(path).unwrap()));
        assert_eq!(got, want, "{name}");
    }
    let expected = fixture("expected.json");
    assert_eq!(expected["scenarios"].as_object().unwrap().len(), 75);
    let a = fixture("domain_a.json");
    let b = fixture("domain_b.json");
    assert_ne!(a["domain"], b["domain"]);
    assert_eq!(a["fenced"], json!(false));
    assert_eq!(b["fenced"], json!(true));
}
