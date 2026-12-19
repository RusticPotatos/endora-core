//! The two read-only responsibility commands (ADR 0158), default off: without the config line
//! `responsibilities on` both exit 2 before anything is opened; any other spelling of the line
//! refuses the config (exit 1) before the database opens; with it, they list and show what Core
//! holds. The line changes nothing else: `run-due`, `status` and the snapshot file are the same
//! with and without it.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::domain::responsibility::{
    ClosureState, Node, Raw, Reason, RecordKind, Responsibility, ResponsibilityId,
};
use endora_foundation::infrastructure::ManualClock;

const OFF: &str = "refused: responsibilities are off (no `responsibilities on` line in the config); nothing was opened";

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}
fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}
fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}
fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

struct Lab {
    dir: PathBuf,
}

impl Lab {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("resp-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }
    fn config(&self, name: &str, body: &str) -> PathBuf {
        let p = self.dir.join(format!("{name}.conf"));
        std::fs::write(&p, body).unwrap();
        p
    }
    fn run(&self, db: &Path, cfg: Option<&Path>, args: &[&str]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_endora-foundation"));
        c.arg("--db").arg(db);
        if let Some(cfg) = cfg {
            c.arg("--config").arg(cfg);
        }
        c.env_remove("ENDORA_FOUNDATION_CONFIG")
            .env_remove("ENDORA_FOUNDATION_DB")
            .env_remove("ENDORA_OWNER_TOKEN_FILE")
            .args(args)
            .output()
            .unwrap()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn now_s() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

/// A database with two responsibilities made through the Core API; the first has a done
/// occurrence, the second is revoked.
fn fixture(db: &Path) -> i64 {
    let first = (now_s() / 3600 - 6) * 3600;
    let clock = Arc::new(ManualClock::new(first * 1000 - 1000));
    let core = Core::open(db.to_str().unwrap(), clock.clone()).unwrap();
    let token = "f".repeat(64);
    core.enroll_owner(&token).unwrap();
    let p = core.authenticate_owner(&token).unwrap();
    let make = |id: &str| {
        Responsibility::validate(&Raw::map(vec![
            ("responsibility_id", Raw::text(id)),
            ("owner_node", Raw::text("node-primary")),
            ("watchdog_node", Raw::text("node-watchdog")),
            ("first_epoch_utc", Raw::Int(first)),
            ("cadence_s", Raw::Int(3600)),
            ("window_s", Raw::Int(600)),
            ("effect_class", Raw::text("idempotent_informational")),
            ("max_fault_duplicate_bound", Raw::Int(1)),
            ("takeover_allowed", Raw::Bool(false)),
            ("revoked", Raw::Bool(false)),
            (
                "slo_target",
                Raw::map(vec![
                    ("coverage_permille", Raw::Int(900)),
                    ("freshness_max_s", Raw::Int(7200)),
                    ("missed_run_budget", Raw::Int(2)),
                ]),
            ),
            (
                "params",
                Raw::map(vec![
                    ("source", Raw::text("feed")),
                    ("channel", Raw::text("chat")),
                ]),
            ),
        ]))
        .unwrap()
    };
    core.add_responsibility(&p, make("show-a")).unwrap();
    core.add_responsibility(&p, make("show-b")).unwrap();
    clock.set(first * 1000 + 1000);
    let ev = |kind: RecordKind| endora_foundation::application::OccurrenceEvent {
        responsibility: Some(ResponsibilityId::from_text("show-a").unwrap()),
        scheduled_epoch_s: Some(first),
        kind,
        state: None,
        reason: None,
        dedupe_key: Some("k-0".into()),
        fence_token: None,
        detail: [("no".to_owned(), serde_json::Value::from(1))]
            .into_iter()
            .collect(),
    };
    let mut intent = ev(RecordKind::IntentWritten);
    intent.detail = [("scope".to_owned(), serde_json::Value::from("effect"))]
        .into_iter()
        .collect();
    core.record_occurrence_event(Node::Primary, intent).unwrap();
    core.record_occurrence_event(Node::Primary, ev(RecordKind::EffectAttempted))
        .unwrap();
    core.record_occurrence_event(Node::Primary, ev(RecordKind::EffectConfirmed))
        .unwrap();
    let mut done = ev(RecordKind::OccurrenceClosed);
    done.dedupe_key = None;
    done.detail.clear();
    done.state = Some(ClosureState::Done);
    done.reason = Some(Reason::Confirmed);
    core.record_occurrence_event(Node::Primary, done).unwrap();
    clock.set(first * 1000 + 2000);
    core.revoke_responsibility(&p, &ResponsibilityId::from_text("show-b").unwrap())
        .unwrap();
    first
}

#[test]
fn any_other_spelling_of_the_line_refuses_the_config_before_the_database_opens() {
    let lab = Lab::new("matrix");
    for (n, body) in [
        "responsibilities\n",
        "responsibilities off\n",
        "responsibilities ON\n",
        "responsibilities on on\n",
        "responsibilities on\nresponsibilities on\n",
    ]
    .into_iter()
    .enumerate()
    {
        let cfg = lab.config(&format!("bad-{n}"), body);
        let db = lab.dir.join(format!("never-{n}.db"));
        for args in [&["responsibilities"][..], &["status"][..]] {
            let o = lab.run(&db, Some(&cfg), args);
            assert_eq!(code(&o), 1, "{body:?} {args:?}: {}", text(&o));
            assert!(stderr(&o).contains("config line"), "{}", text(&o));
            assert!(!db.exists(), "the database is never created");
        }
    }
}

#[test]
fn without_the_line_both_commands_exit_2_and_open_nothing() {
    let lab = Lab::new("off");
    let db = lab.dir.join("never.db");
    let cfg = lab.config("plain", "# nothing here\n");
    for cfg in [None, Some(cfg.as_path())] {
        for args in [
            &["responsibilities"][..],
            &["responsibility", "show", "show-a"][..],
        ] {
            let o = lab.run(&db, cfg, args);
            assert_eq!(code(&o), 2, "{}", text(&o));
            assert_eq!(stderr(&o).trim_end(), OFF);
            assert!(stdout(&o).is_empty());
            assert!(!db.exists(), "the database is never opened or created");
        }
    }
}

#[test]
fn with_the_line_they_list_and_show_what_core_holds() {
    let lab = Lab::new("on");
    let db = lab.dir.join("core.db");
    let first = fixture(&db);
    let cfg = lab.config("on", "responsibilities on\n");
    let o = lab.run(&db, Some(&cfg), &["responsibilities"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let out = stdout(&o);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert!(
        lines[0].starts_with(
            "show-a  idempotent_informational  every 3600 s, window 600 s  owner node-primary watchdog node-watchdog  active  coverage "
        ),
        "{out}"
    );
    assert!(
        lines[0].contains(" permille, pending 0, missed 0, unclosed "),
        "{out}"
    );
    assert!(lines[1].starts_with("show-b  "), "{out}");
    assert!(
        lines[1].contains(&format!("  revoked at_ms {}  ", first * 1000 + 2000)),
        "{out}"
    );

    let o = lab.run(&db, Some(&cfg), &["responsibility", "show", "show-a"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let out = stdout(&o);
    for want in [
        "id show-a",
        "owner node-primary",
        "watchdog node-watchdog",
        &format!("first_epoch_ms {}", first * 1000),
        "cadence_ms 3600000",
        "window_ms 600000",
        "effect_class idempotent_informational",
        "params {\"channel\":\"chat\",\"source\":\"feed\"}",
        "state active",
        "expected ",
        "done 1",
        "recovery_latency_s ",
        "targets_met coverage ",
        "occurrences (newest first, at most 20):",
        &format!(
            "show-a@{first}  done  confirmed  by node-primary at_ms {}",
            first * 1000 + 1000
        ),
    ] {
        assert!(out.contains(want), "missing `{want}` in:\n{out}");
    }

    let o = lab.run(&db, Some(&cfg), &["responsibility", "show", "BADid"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(stderr(&o).contains(
        "not a responsibility id (a lowercase letter, then lowercase letters, digits or -, at most 40)"
    ));
    assert!(!text(&o).contains("BADid"), "the input is not echoed");
    let o = lab.run(&db, Some(&cfg), &["responsibility", "show", "nope"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(
        stderr(&o).contains("no responsibility nope"),
        "{}",
        text(&o)
    );
    let o = lab.run(&db, Some(&cfg), &["responsibility", "bogus"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(
        stderr(&o).contains("unknown command `responsibility bogus`"),
        "{}",
        text(&o)
    );
}

#[test]
fn the_help_lists_both_commands_and_the_line() {
    let lab = Lab::new("help");
    let o = lab.run(&lab.dir.join("never.db"), None, &["--help"]);
    assert_eq!(code(&o), 0);
    let out = stdout(&o);
    assert!(out.contains("  responsibilities    the recorded responsibilities"));
    assert!(out.contains("  responsibility show ID   one responsibility"));
    assert!(out.contains("responsibilities: a config line `responsibilities on`"));
    let o = lab.run(
        &lab.dir.join("never.db"),
        None,
        &["responsibility", "--help"],
    );
    assert_eq!(code(&o), 0, "{}", text(&o));
}

/// Removes every `at_ms` (evidence rows are stamped with the wall clock of the run).
fn drop_wall_clock(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(m) => {
            m.remove("at_ms");
            m.values_mut().for_each(drop_wall_clock);
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(drop_wall_clock),
        _ => {}
    }
}

/// Without the line and with it, the existing commands answer the same: the flag gates only
/// the two new commands (the snapshot is compared without its write time and the evidence rows'
/// `at_ms`, which are the wall clock's).
#[test]
fn the_line_changes_nothing_else() {
    let lab = Lab::new("same");
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let base = lab.dir.join("base.db");
    let token = lab.dir.join("owner.token");
    let plain_cfg = lab.config("plain", &format!("probe web tcp 127.0.0.1:{port} 60\n"));
    let init = lab.run(
        &base,
        Some(&plain_cfg),
        &["init", "--token-out", token.to_str().unwrap()],
    );
    assert_eq!(code(&init), 0, "{}", text(&init));
    for args in [
        &[
            "goal",
            "add",
            "--title",
            "web answers",
            "--probe",
            "web",
            "--acceptance",
            "auto-observe",
        ][..],
        &[
            "routine",
            "add",
            "--goal",
            "1",
            "--every",
            "1",
            "--title",
            "web front",
        ][..],
    ] {
        let mut full = vec!["--token-file", token.to_str().unwrap()];
        full.extend_from_slice(args);
        let o = lab.run(&base, Some(&plain_cfg), &full);
        assert_eq!(code(&o), 0, "{}", text(&o));
    }
    let mut answers = Vec::new();
    for (name, extra) in [("without", ""), ("with", "responsibilities on\n")] {
        let db = lab.dir.join(format!("{name}.db"));
        std::fs::copy(&base, &db).unwrap();
        let snap = lab.dir.join(format!("{name}.json"));
        let cfg = lab.config(
            name,
            &format!(
                "probe web tcp 127.0.0.1:{port} 60\nsnapshot-file {}\n{extra}",
                snap.display()
            ),
        );
        let run_due = lab.run(&db, Some(&cfg), &["run-due"]);
        let status = lab.run(&db, Some(&cfg), &["status", "--short"]);
        let mut doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&snap).unwrap()).unwrap();
        doc.as_object_mut().unwrap().remove("generated_at_ms");
        drop_wall_clock(&mut doc);
        assert!(doc.get("responsibilities").is_none());
        answers.push((
            (code(&run_due), stdout(&run_due), stderr(&run_due)),
            (code(&status), stdout(&status), stderr(&status)),
            doc,
        ));
    }
    assert_eq!(answers[0], answers[1]);
}
