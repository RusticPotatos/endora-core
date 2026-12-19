//! The runtime's commands (Slice 7b.3): `responsibility tick --once` and `responsibility audit ID`
//! stay behind `responsibilities on`; a machine with no `responsibility-node` line is unbound and
//! does nothing; with both lines a tick reads the local snapshot file source and delivers to the
//! local `DB.outbox/` spool, never the network; `serve` refuses an `--every` above 80.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::domain::responsibility::{Raw, Responsibility};
use endora_foundation::infrastructure::ManualClock;

const OFF: &str = "refused: responsibilities are off (no `responsibilities on` line in the config); nothing was opened";
const TOKEN: &str = concat!(
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef",
    "0123456789abcdef"
);

struct Lab {
    dir: PathBuf,
}

impl Lab {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rt-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }
    fn db(&self) -> PathBuf {
        self.dir.join("core.db")
    }
    fn config(&self, body: &str) -> PathBuf {
        let p = self.dir.join("c.conf");
        std::fs::write(&p, body).unwrap();
        p
    }
    fn run(&self, cfg: Option<&Path>, args: &[&str]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_endora-foundation"));
        c.arg("--db").arg(self.db());
        if let Some(cfg) = cfg {
            c.arg("--config").arg(cfg);
        }
        c.env_remove("ENDORA_FOUNDATION_CONFIG")
            .env_remove("ENDORA_FOUNDATION_DB")
            .env_remove("ENDORA_OWNER_TOKEN_FILE")
            .envs([("HTTPS_PROXY", proxy()), ("HTTP_PROXY", proxy())])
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

/// A proxy the environment names (a private address built at run time): it must never be used.
fn proxy() -> String {
    format!(
        "http://{}:9",
        [192, 168, 1, 10].map(|o: u8| o.to_string()).join(".")
    )
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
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

/// One responsibility whose slot is due now (first slot 30 s ago, hourly, ten-minute window).
fn seed(db: &Path) -> i64 {
    let first = now_s() - 30;
    let clock = Arc::new(ManualClock::new((first - 60) * 1000));
    let core = Core::open(db.to_str().unwrap(), clock).unwrap();
    core.enroll_owner(TOKEN).unwrap();
    let proof = core.authenticate_owner(TOKEN).unwrap();
    let r = Responsibility::validate(&Raw::map(vec![
        ("responsibility_id", Raw::text("cli-a")),
        ("owner_node", Raw::text("node-primary")),
        ("watchdog_node", Raw::text("node-watchdog")),
        ("first_epoch_utc", Raw::Int(first)),
        ("cadence_s", Raw::Int(3600)),
        ("window_s", Raw::Int(600)),
        ("effect_class", Raw::text("idempotent_informational")),
        ("max_fault_duplicate_bound", Raw::Int(1)),
        ("takeover_allowed", Raw::Bool(true)),
        ("revoked", Raw::Bool(false)),
        (
            "slo_target",
            Raw::map(vec![
                ("coverage_permille", Raw::Int(1000)),
                ("freshness_max_s", Raw::Int(7200)),
                ("missed_run_budget", Raw::Int(0)),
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
    .unwrap();
    core.add_responsibility(&proof, r).unwrap();
    first
}

fn log_rows(db: &Path) -> i64 {
    rusqlite::Connection::open(db)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM responsibility_log", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn without_the_line_tick_and_audit_exit_2_and_open_nothing() {
    let lab = Lab::new("off");
    for args in [
        &["responsibility", "tick", "--once"][..],
        &["responsibility", "audit", "cli-a"][..],
    ] {
        let o = lab.run(None, args);
        assert_eq!(o.status.code(), Some(2), "{}", out(&o));
        assert!(out(&o).contains(OFF));
    }
    assert!(!lab.db().exists());
}

#[test]
fn a_machine_with_no_node_line_is_unbound_and_writes_nothing() {
    let lab = Lab::new("unbound");
    seed(&lab.db());
    let cfg = lab.config("responsibilities on\nresponsibility-source feed feed-v1 3600\n");
    let o = lab.run(Some(&cfg), &["responsibility", "tick", "--once"]);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert!(out(&o).contains("unbound"), "{}", out(&o));
    assert_eq!(log_rows(&lab.db()), 0);
    // R314 B3: an unbound tick has no filesystem side effect either (no spool is made).
    assert!(
        !Path::new(&format!("{}.outbox", lab.db().display())).exists(),
        "an unbound tick made the outbox directory"
    );
}

#[test]
fn an_unbound_run_due_makes_no_outbox_directory() {
    let lab = Lab::new("unbound-run-due");
    seed(&lab.db());
    let cfg = lab.config("responsibilities on\nresponsibility-source feed feed-v1 3600\n");
    let o = lab.run(Some(&cfg), &["run-due"]);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert_eq!(log_rows(&lab.db()), 0);
    assert!(
        !Path::new(&format!("{}.outbox", lab.db().display())).exists(),
        "an unbound run-due made the outbox directory"
    );
}

#[test]
fn serve_refuses_an_every_above_80_when_responsibilities_are_on() {
    let lab = Lab::new("serve");
    let cfg = lab.config("responsibilities on\n");
    let o = lab.run(Some(&cfg), &["serve", "--every", "81"]);
    assert_eq!(o.status.code(), Some(2), "{}", out(&o));
    assert!(out(&o).contains("80"), "{}", out(&o));
}

#[test]
fn a_tick_reads_the_local_file_and_delivers_to_the_local_spool_only() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Lab::new("tick");
    let first = seed(&lab.db());
    let sources = format!("{}.sources", lab.db().display());
    std::fs::create_dir_all(&sources).unwrap();
    std::fs::write(
        format!("{sources}/feed.json"),
        format!(
            r#"{{"schema":"feed-v1","generated_at":{},"events":[{{"event_id":"e1","title":"Opening","venue":"Main Hall","city":"New York","start_epoch":{},"status":"scheduled"}}]}}"#,
            first - 5,
            first + 3000
        ),
    )
    .unwrap();
    let cfg = lab.config(
        "responsibilities on\nresponsibility-node node-primary\nresponsibility-source feed feed-v1 3600\n",
    );
    let o = lab.run(Some(&cfg), &["responsibility", "tick", "--once"]);
    let text = out(&o);
    assert_eq!(o.status.code(), Some(0), "{text}");
    assert!(text.contains("slot node-primary"), "{text}");
    assert!(text.contains("stepped cli-a"), "{text}");
    assert!(text.contains("delivered 1"), "{text}");
    let outbox = format!("{}.outbox", lab.db().display());
    let files: Vec<_> = std::fs::read_dir(&outbox).unwrap().collect();
    assert_eq!(files.len(), 1);
    let meta = files[0].as_ref().unwrap().metadata().unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert!(!text.contains(&proxy()), "no proxy is ever used or named");
    // A second tick in the same process-less way confirms nothing twice.
    let o = lab.run(Some(&cfg), &["responsibility", "tick", "--once"]);
    assert_eq!(o.status.code(), Some(0), "{}", out(&o));
    assert_eq!(std::fs::read_dir(&outbox).unwrap().count(), 1);
    // The audit prints persisted evidence and names what no store can know.
    let o = lab.run(Some(&cfg), &["responsibility", "audit", "cli-a"]);
    let text = out(&o);
    assert_eq!(o.status.code(), Some(0), "{text}");
    assert!(text.contains("effect_attempted 1"), "{text}");
    assert!(text.contains("effect_confirmed 1"), "{text}");
    for word in ["deliveries", "effects_truth", "source_truth", "alive_ticks"] {
        assert!(text.contains(&format!("{word} not_observable")), "{text}");
    }
}

#[test]
fn the_help_lists_the_runtime_commands_and_lines() {
    let lab = Lab::new("help");
    let o = lab.run(None, &["--help"]);
    let text = out(&o);
    for word in [
        "responsibility tick --once",
        "responsibility audit ID",
        "responsibility-node",
        "responsibility-source",
    ] {
        assert!(text.contains(word), "{word}");
    }
}
