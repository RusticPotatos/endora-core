//! The `desk-v1` snapshot (work #233): the one read-only export a separate viewer process reads.
//! It is built from Core's own store, is bounded, scrubs secrets, never carries the owner's
//! credential, and is written to its file atomically.

mod common;
use common::{TOKEN, actor_named, owner};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use endora_foundation::application::{
    CallFailure, CallOutput, Capability, Core, NewGoal, SnapshotLimits,
};
use endora_foundation::domain::{
    CallSpec, Check, Criterion, Diagnosis, DiagnosisOutcome, Fact, Field, GoalId, ItemState,
    NoticeState, PolicyRow, RoutineId,
};
use endora_foundation::infrastructure::{ManualClock, write_snapshot_file};
use endora_kernel::{Reversibility, Tier};
use serde_json::Value;

const MIN: i64 = 60_000;
const SAID: &str = "port 8080 refused the connection";

/// A watch probe that prints `text` and is up or down.
struct Look {
    up: AtomicBool,
    text: String,
}
impl Capability for Look {
    fn offers(&self) -> Vec<CallSpec> {
        vec![CallSpec::new("p.look", Reversibility::Observe).with_facts(vec![Field::bool("up")])]
    }
    fn call(&self, _c: &str, _i: &str) -> Result<CallOutput, CallFailure> {
        let mut o = CallOutput::text(&self.text);
        o.evidence.clone_from(&self.text);
        o.facts = vec![Fact::bool("up", self.up.load(Ordering::SeqCst))];
        Ok(o)
    }
}

struct Lab {
    core: Core,
    clock: Arc<ManualClock>,
    look: Arc<Look>,
    routine: RoutineId,
    goal: GoalId,
}

fn lab(text: &str) -> Lab {
    lab_with(text, 50)
}

fn lab_with(text: &str, max_failures: u32) -> Lab {
    let clock = Arc::new(ManualClock::new(1_000_000));
    let look = Arc::new(Look {
        up: AtomicBool::new(false),
        text: text.into(),
    });
    let mut core = Core::open(":memory:", clock.clone()).unwrap();
    core.register(look.clone()).unwrap();
    let goal = core
        .add_goal(
            &owner(&core),
            NewGoal {
                title: "watch the web front".into(),
                why: "so the owner knows".into(),
                criteria: vec![Criterion {
                    text: "up".into(),
                    check: Some(Check {
                        call: "p.look".into(),
                        input: String::new(),
                        field: "up".into(),
                        expect: "true".into(),
                    }),
                }],
                scope: vec!["p.look".into()],
                tier: Tier::Internal,
                spend_cap_micros: 0,
            },
        )
        .unwrap();
    core.grant(
        &owner(&core),
        PolicyRow {
            actor: "core".into(),
            call: "p.look".into(),
            band: Reversibility::Observe,
            tier: Tier::Internal,
            max_uses_per_item: None,
        },
    )
    .unwrap();
    let routine = core
        .add_routine_limited(
            &owner(&core),
            goal,
            "web front",
            1_000,
            false,
            1_000_000,
            max_failures,
        )
        .unwrap();
    Lab {
        core,
        clock,
        look,
        routine,
        goal,
    }
}

impl Lab {
    fn pass(&self, by: i64, up: bool) {
        self.look.up.store(up, Ordering::SeqCst);
        self.clock.advance(by);
        self.core.fire_due().unwrap();
        for it in self.core.store().items_in(ItemState::Open).unwrap() {
            self.core.start(&actor_named("runner"), it.id).unwrap();
            self.core.check_watch(it.id).unwrap();
        }
    }
    /// Enough failing passes to make the "failing" notice.
    fn fail_for_a_while(&self) {
        for _ in 0..14 {
            self.pass(MIN, false);
        }
        self.core.sweep_notices().unwrap();
    }
    fn snapshot(&self, limits: SnapshotLimits) -> Value {
        serde_json::from_str(&self.core.desk_snapshot(limits).unwrap()).expect("valid JSON")
    }
}

fn limits() -> SnapshotLimits {
    SnapshotLimits::default()
}

#[test]
fn the_snapshot_names_its_schema_and_carries_goals_routines_items_notices_and_evidence() {
    let l = lab(SAID);
    l.fail_for_a_while();
    let v = l.snapshot(limits());
    assert_eq!(v["schema"], "desk-v1");
    assert!(v["generated_at_ms"].as_i64().unwrap() >= 1_000_000);
    assert_eq!(v["stop_switch"], false);
    assert_eq!(v["core"]["version"], env!("CARGO_PKG_VERSION"));
    let goal = &v["goals"][0];
    assert_eq!(goal["id"], l.goal.0);
    assert_eq!(goal["title"], "watch the web front");
    assert_eq!(goal["acceptance"], "owner");
    assert!(goal["items_total"].as_u64().unwrap() >= 3);
    let r = &v["routines"][0];
    assert_eq!(r["id"], l.routine.0);
    assert_eq!(r["status"], "running");
    assert!(r["consecutive_failures"].as_u64().unwrap() >= 3);
    assert_eq!(r["max_failures"], 50);
    // The failing notice, with Core's own key (the one dedupe key for an episode).
    let n = v["notices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["state"] == "failing")
        .expect("a failing notice");
    assert!(n["key"].as_str().unwrap().starts_with("r1-failing-"));
    assert_eq!(n["routine"], l.routine.0);
    // A failed item with its evidence verbatim.
    let failed = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["state"] == "failed")
        .expect("a failed item");
    let id = failed["id"].as_i64().unwrap().to_string();
    let rows = v["evidence"][&id].as_array().expect("evidence for it");
    assert!(
        rows.iter()
            .any(|e| e["output"].as_str().unwrap().contains(SAID)),
        "{rows:?}"
    );
    assert!(rows.iter().all(|e| e["id"].is_i64() && e["at_ms"].is_i64()));
}

#[test]
fn the_owner_credential_and_its_hash_are_never_in_the_snapshot() {
    let l = lab(SAID);
    l.fail_for_a_while();
    let text = l.core.desk_snapshot(limits()).unwrap();
    assert!(!text.contains(TOKEN));
    let (a, b) = l
        .core
        .store()
        .owner_credential()
        .unwrap()
        .expect("enrolled");
    for secret in [a, b] {
        assert!(!secret.is_empty());
        assert!(!text.contains(&secret), "the stored credential leaked");
    }
    assert!(!text.contains("owner.token"));
}

#[test]
fn a_secret_a_probe_printed_is_scrubbed_from_the_evidence_in_the_snapshot() {
    // Built at run time so no literal key sits in the source.
    let key = format!("{}ant-api03-{}", ["sk", "-"].concat(), "A1b2C3d4".repeat(4));
    let l = lab(&format!(
        "connect failed\nAuthorization: Bearer {key}\ndone"
    ));
    l.fail_for_a_while();
    let text = l.core.desk_snapshot(limits()).unwrap();
    assert!(text.contains("connect failed"));
    assert!(!text.contains(&key), "a secret reached the snapshot");
}

#[test]
fn the_listing_is_bounded_and_says_how_many_items_there_are() {
    let l = lab(SAID);
    l.fail_for_a_while();
    let all = l.core.store().items().unwrap().len();
    assert!(all > 3);
    let v = l.snapshot(SnapshotLimits {
        items_per_goal: 3,
        ..limits()
    });
    assert_eq!(v["items"].as_array().unwrap().len(), 3);
    assert_eq!(v["goals"][0]["items_total"].as_u64().unwrap() as usize, all);
    // The three listed are the newest.
    let newest = l.core.store().items().unwrap().last().unwrap().id.0;
    assert!(
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == newest)
    );
}

#[test]
fn evidence_is_capped_per_row_per_item_and_in_all() {
    let long = "x".repeat(5_000);
    let l = lab(&long);
    l.fail_for_a_while();
    let v = l.snapshot(SnapshotLimits {
        evidence_rows_per_item: 2,
        evidence_rows_total: 5,
        evidence_chars_per_row: 100,
        ..limits()
    });
    let ev = v["evidence"].as_object().unwrap();
    let mut total = 0;
    for rows in ev.values() {
        let rows = rows.as_array().unwrap();
        assert!(rows.len() <= 2);
        for r in rows {
            assert!(r["output"].as_str().unwrap().chars().count() <= 100 + 60);
        }
        total += rows.len();
    }
    assert!(total <= 5, "{total}");
    assert!(total > 0);
}

#[test]
fn the_stop_switch_is_reported() {
    let l = lab(SAID);
    assert_eq!(l.snapshot(limits())["stop_switch"], false);
    l.core.stop(&actor_named("owner-test")).unwrap();
    assert_eq!(l.snapshot(limits())["stop_switch"], true);
}

#[test]
fn a_routine_paused_by_its_failures_says_so() {
    let l = lab_with(SAID, 3);
    for _ in 0..8 {
        l.pass(MIN, false);
    }
    let v = l.snapshot(limits());
    assert_eq!(v["routines"][0]["status"], "paused_failures");
    assert_eq!(v["routines"][0]["paused"], true);
}

#[test]
fn an_item_that_waits_for_the_owner_is_listed_as_needing_them() {
    let l = lab(SAID);
    l.pass(MIN, true);
    let v = l.snapshot(limits());
    let n = v["needs_owner"].as_array().unwrap();
    assert_eq!(n.len(), 1, "{n:?}");
    assert_eq!(n[0]["kind"], "accept");
    assert_eq!(n[0]["criteria_met"], 1);
    assert_eq!(n[0]["criteria_total"], 1);
    // Nothing is listed as needing the owner when nothing waits.
    let quiet = lab(SAID);
    assert!(
        quiet.snapshot(limits())["needs_owner"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn the_snapshot_file_is_written_atomically_and_replaced_whole() {
    let dir = std::env::temp_dir().join(format!("endora-snap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("snapshot.json");
    write_snapshot_file(&path, "{\"a\":1}").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"a\":1}");
    write_snapshot_file(&path, "{\"a\":2}").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"a\":2}");
    // No temporary file is left beside it.
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["snapshot.json".to_owned()], "{names:?}");
    // A directory that is not there is an error, not a partial file elsewhere.
    assert!(write_snapshot_file(&dir.join("missing/snapshot.json"), "{}").is_err());
    // A reader never sees a half file: the old one stays whole if the new write cannot be made.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "readable by the viewer, writable by Core only");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The temporary entry an old writer would have used (`.NAME.tmp-PID`), pre-planted as a symlink
/// at a sentinel file: the writer must neither follow it nor touch the sentinel.
#[cfg(unix)]
#[test]
fn a_planted_symlink_at_the_old_temporary_name_never_clobbers_another_file() {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
    let dir = std::env::temp_dir().join(format!("endora-snap-sym-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sentinel = dir.join("sentinel.txt");
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&sentinel)
            .unwrap();
        f.write_all(b"KEEP THIS").unwrap();
    }
    let path = dir.join("snapshot.json");
    write_snapshot_file(&path, "{\"old\":true}").unwrap();
    // Plant the predictable names (this process id, and counter-free forms) as symlinks.
    let pid = std::process::id();
    for planted in [
        format!(".snapshot.json.tmp-{pid}"),
        format!(".snapshot.json.tmp-{pid}-0"),
        format!(".snapshot.json.tmp-{pid}-1"),
    ] {
        symlink(&sentinel, dir.join(planted)).unwrap();
    }
    write_snapshot_file(&path, "{\"new\":true}").unwrap();
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"KEEP THIS");
    let mode = std::fs::metadata(&sentinel).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "the sentinel's mode is untouched");
    // The snapshot is a whole regular file (not the symlink), holding the new document.
    let meta = std::fs::symlink_metadata(&path).unwrap();
    assert!(
        meta.file_type().is_file(),
        "snapshot.json is a regular file"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"new\":true}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A write that cannot be made leaves the old snapshot whole and removes only what it created.
#[cfg(unix)]
#[test]
fn a_failed_write_leaves_the_old_snapshot_whole_and_no_temporary_behind() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("endora-snap-ro-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("snapshot.json");
    write_snapshot_file(&path, "{\"old\":true}").unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    // Root ignores directory modes; only assert when the directory really is unwritable.
    let writable_anyway = std::fs::File::create(dir.join("probe")).is_ok();
    let result = write_snapshot_file(&path, "{\"new\":true}");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    if !writable_anyway {
        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"old\":true}");
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["snapshot.json".to_owned()], "{names:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Credential shapes, built at run time so no literal key sits in the source.
fn credential_shapes() -> Vec<(String, String)> {
    let key = format!("{}ant-api03-{}", ["sk", "-"].concat(), "A1b2C3d4".repeat(4));
    vec![
        (
            "DB_PASSWORD=SYNTHETIC-ONLY".to_owned(),
            "SYNTHETIC-ONLY".to_owned(),
        ),
        (format!("Authorization: Bearer {key}"), key.clone()),
        (format!("deploy with {key} today"), key),
    ]
}

#[test]
fn a_credential_shape_in_any_free_text_field_is_scrubbed_from_the_snapshot() {
    for (text, secret) in credential_shapes() {
        let clock = Arc::new(ManualClock::new(1_000_000));
        let core = Core::open(":memory:", clock.clone()).unwrap();
        let goal = core
            .add_goal(
                &owner(&core),
                NewGoal {
                    title: format!("goal {text}"),
                    why: format!("why {text}"),
                    criteria: vec![Criterion {
                        text: format!("criterion {text}"),
                        check: None,
                    }],
                    scope: vec![format!("p.look {text}")],
                    tier: Tier::Internal,
                    spend_cap_micros: 0,
                },
            )
            .unwrap();
        let routine = core
            .add_routine_limited(
                &owner(&core),
                goal,
                &format!("routine {text}"),
                1_000,
                false,
                1_000_000,
                50,
            )
            .unwrap();
        let item = core.add_item(goal, &format!("item {text}")).unwrap();
        core.start(&actor_named("runner"), item).unwrap();
        core.decline(&owner(&core), item, &format!("reason {text}"))
            .unwrap();
        // A second item still running, so it is listed as needing the owner.
        let running = core.add_item(goal, &format!("waiting {text}")).unwrap();
        core.start(&actor_named("runner"), running).unwrap();
        core.store()
            .add_diagnosis(&Diagnosis {
                item,
                outcome: DiagnosisOutcome::Refused,
                answer: Some(format!("answer {text}")),
                citations: vec![],
                faults: vec![format!("fault {text}")],
                at_ms: 1_000_000,
            })
            .unwrap();
        // A notice about the routine, carrying its title.
        core.store()
            .raise_notice(routine, NoticeState::Failing, 1, 1_000_000)
            .unwrap();
        let out = core.desk_snapshot(limits()).unwrap();
        assert!(
            !out.contains(&secret),
            "`{secret}` reached the snapshot of `{text}`:\n{out}"
        );
        // Every field is still there, with its plain words.
        let v: Value = serde_json::from_str(&out).unwrap();
        assert!(
            v["goals"][0]["title"]
                .as_str()
                .unwrap()
                .starts_with("goal ")
        );
        assert!(v["goals"][0]["why"].as_str().unwrap().starts_with("why "));
        assert!(
            v["goals"][0]["criteria"][0]["text"]
                .as_str()
                .unwrap()
                .starts_with("criterion ")
        );
        assert!(
            v["routines"][0]["title"]
                .as_str()
                .unwrap()
                .starts_with("routine ")
        );
        assert!(
            v["items"][1]["title"]
                .as_str()
                .unwrap()
                .starts_with("item ")
        );
        assert!(
            v["items"][1]["reason"]
                .as_str()
                .unwrap()
                .starts_with("reason ")
        );
        assert!(
            v["notices"][0]["routine_title"]
                .as_str()
                .unwrap()
                .starts_with("routine ")
        );
        assert!(
            v["diagnoses"][0]["faults"][0]
                .as_str()
                .unwrap()
                .starts_with("fault ")
        );
        // Protocol ids and enums are untouched.
        assert_eq!(v["needs_owner"][0]["kind"], "confirm");
        assert!(
            v["needs_owner"][0]["title"]
                .as_str()
                .unwrap()
                .starts_with("waiting ")
        );
        assert_eq!(v["goals"][0]["id"], goal.0);
        assert_eq!(v["items"][1]["state"], "failed");
        assert_eq!(v["notices"][0]["key"], format!("r{}-failing-1", routine.0));
    }
}

/// A capability whose result and failure both report a confinement profile, as a sandboxed
/// capability would. The profile is free text from the capability, not a closed protocol enum.
struct Profiled {
    profile: Option<String>,
}
impl Capability for Profiled {
    fn offers(&self) -> Vec<CallSpec> {
        vec![
            CallSpec::new("p.ok", Reversibility::Observe),
            CallSpec::new("p.bad", Reversibility::Observe),
        ]
    }
    fn call(&self, call: &str, _input: &str) -> Result<CallOutput, CallFailure> {
        if call == "p.ok" {
            let mut o = CallOutput::text("probe returned normally");
            o.profile.clone_from(&self.profile);
            Ok(o)
        } else {
            Err(CallFailure {
                reason: "probe failed".into(),
                cost_micros: Some(0),
                facts: Vec::new(),
                profile: self.profile.clone(),
            })
        }
    }
}

/// The snapshot document and its two result rows (only a result carries the profile).
fn exported_profiles(profile: Option<&str>) -> (String, Vec<Value>) {
    let clock = Arc::new(ManualClock::new(1_000_000));
    let mut core = Core::open(":memory:", clock).unwrap();
    core.register(Arc::new(Profiled {
        profile: profile.map(str::to_owned),
    }))
    .unwrap();
    let goal = core
        .add_goal(
            &owner(&core),
            NewGoal {
                title: "profile probe".into(),
                why: "profiles are free text".into(),
                criteria: vec![Criterion {
                    text: "both probes ran".into(),
                    check: None,
                }],
                scope: vec!["p.ok".into(), "p.bad".into()],
                tier: Tier::Internal,
                spend_cap_micros: 0,
            },
        )
        .unwrap();
    for call in ["p.ok", "p.bad"] {
        core.grant(
            &owner(&core),
            PolicyRow {
                actor: "runner".into(),
                call: call.into(),
                band: Reversibility::Observe,
                tier: Tier::Internal,
                max_uses_per_item: None,
            },
        )
        .unwrap();
    }
    let item = core.add_item(goal, "run the probes").unwrap();
    core.start(&actor_named("runner"), item).unwrap();
    for call in ["p.ok", "p.bad"] {
        core.call(&actor_named("runner"), item, call, "").unwrap();
    }
    let out = core.desk_snapshot(limits()).unwrap();
    let v: Value = serde_json::from_str(&out).unwrap();
    let rows = v["evidence"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|rows| rows.as_array().unwrap())
        .filter(|e| e["kind"] == "result" && (e["call"] == "p.ok" || e["call"] == "p.bad"))
        .cloned()
        .collect();
    (out, rows)
}

/// Work #233 re-check B3: `profile` is free text a capability reports, on a success and on a
/// failure, so a credential shape in it must not reach the raw snapshot.
#[test]
fn a_credential_shape_in_an_evidence_profile_is_scrubbed_on_success_and_failure() {
    for (text, secret) in credential_shapes() {
        let (out, rows) = exported_profiles(Some(&text));
        assert!(
            !out.contains(&secret),
            "`{secret}` reached the snapshot through a profile `{text}`:\n{out}"
        );
        let calls: Vec<&str> = rows.iter().map(|e| e["call"].as_str().unwrap()).collect();
        assert!(
            calls.contains(&"p.ok") && calls.contains(&"p.bad"),
            "both a CallOutput and a CallFailure row are present: {calls:?}"
        );
        for e in &rows {
            assert!(
                e["profile"].is_string(),
                "the profile is still exported: {e}"
            );
        }
    }
}

/// Ordinary profile labels and an absent profile are exported unchanged.
#[test]
fn ordinary_evidence_profiles_and_no_profile_are_exported_unchanged() {
    for label in ["bwrap-readonly-v2", "net:none/fs:ro", "sandbox"] {
        let (_, rows) = exported_profiles(Some(label));
        assert_eq!(rows.len(), 2, "{rows:?}");
        for e in &rows {
            assert_eq!(e["profile"], label, "{e}");
        }
    }
    let (_, rows) = exported_profiles(None);
    assert_eq!(rows.len(), 2);
    for e in &rows {
        assert!(e["profile"].is_null(), "{e}");
    }
}
