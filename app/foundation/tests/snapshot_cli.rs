//! The `snapshot-file` config line through the real binary (work #233): each tick of `run-due`
//! and `serve` writes the `desk-v1` JSON for a read-only viewer, atomically, never holding the
//! owner token, and a sink that cannot be written never fails the run.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use rusqlite::Connection;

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

struct Lab {
    dir: PathBuf,
    db: PathBuf,
    port: u16,
}

impl Lab {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("snapshot-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let lab = Self {
            db: dir.join("live.db"),
            dir,
            port,
        };
        let cfg = lab.config(None);
        let init = lab.plain(
            &cfg,
            &["init", "--token-out", lab.token().to_str().unwrap()],
        );
        assert_eq!(code(&init), 0, "{}", text(&init));
        for args in [
            vec![
                "goal",
                "add",
                "--title",
                "web answers",
                "--probe",
                "web",
                "--acceptance",
                "auto-observe",
            ],
            vec![
                "routine",
                "add",
                "--goal",
                "1",
                "--every",
                "1",
                "--title",
                "web front",
                "--max-failures",
                "50",
            ],
        ] {
            let o = lab.run(&cfg, &args);
            assert_eq!(code(&o), 0, "{}", text(&o));
        }
        lab
    }
    fn config(&self, snapshot: Option<&Path>) -> PathBuf {
        let name = snapshot.map_or_else(
            || "none".to_owned(),
            |p| {
                p.to_string_lossy()
                    .chars()
                    .rev()
                    .take(30)
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect()
            },
        );
        let p = self.dir.join(format!("foundation-{name}.conf"));
        let line = snapshot.map_or(String::new(), |s| {
            format!("snapshot-file {}\n", s.display())
        });
        std::fs::write(
            &p,
            format!("probe web tcp 127.0.0.1:{} 60\n{line}", self.port),
        )
        .unwrap();
        p
    }
    fn token(&self) -> PathBuf {
        self.dir.join("owner.token")
    }
    fn plain(&self, cfg: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_endora-foundation"))
            .arg("--db")
            .arg(&self.db)
            .arg("--config")
            .arg(cfg)
            .args(args)
            .output()
            .unwrap()
    }
    fn run(&self, cfg: &Path, args: &[&str]) -> Output {
        let token = self.token();
        let mut full = vec!["--token-file", token.to_str().unwrap()];
        full.extend_from_slice(args);
        self.plain(cfg, &full)
    }
    fn run_due(&self, cfg: &Path) -> Output {
        Connection::open(&self.db)
            .unwrap()
            .execute(
                "UPDATE routines SET next_due_ms = 1 + COALESCE((SELECT MAX(due_ms) FROM firings WHERE routine_id = routines.id), 0)",
                [],
            )
            .unwrap();
        self.run(cfg, &["run-due"])
    }
}

fn snapshot(p: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(p).expect("the snapshot file")).unwrap()
}

#[test]
fn a_tick_writes_the_desk_v1_snapshot_without_the_owner_token() {
    let lab = Lab::new("write");
    let file = lab.dir.join("snapshot.json");
    let cfg = lab.config(Some(&file));
    let d = lab.run_due(&cfg);
    assert_eq!(code(&d), 0, "{}", text(&d));
    let v = snapshot(&file);
    assert_eq!(v["schema"], "desk-v1");
    assert_eq!(v["goals"][0]["title"], "web answers");
    assert_eq!(v["routines"][0]["title"], "web front");
    assert_eq!(v["stop_switch"], false);
    // The failing watch's own evidence is in it, verbatim.
    let any_evidence = v["evidence"]
        .as_object()
        .unwrap()
        .values()
        .any(|rows| !rows.as_array().unwrap().is_empty());
    assert!(any_evidence, "{v}");
    let token = std::fs::read_to_string(lab.token()).unwrap();
    let whole = std::fs::read_to_string(&file).unwrap();
    assert!(!whole.contains(token.trim()), "the owner token is in it");
    assert!(!whole.contains("owner.token"));
    // No temporary file is left beside it.
    let others: Vec<String> = std::fs::read_dir(&lab.dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".snapshot.json"))
        .collect();
    assert!(others.is_empty(), "{others:?}");
}

#[test]
fn the_snapshot_follows_the_state_even_when_the_stop_switch_refuses_the_run() {
    let lab = Lab::new("stopped");
    let file = lab.dir.join("snapshot.json");
    let cfg = lab.config(Some(&file));
    assert_eq!(code(&lab.run_due(&cfg)), 0);
    assert_eq!(snapshot(&file)["stop_switch"], false);
    assert_eq!(code(&lab.plain(&cfg, &["stop"])), 0);
    let d = lab.run_due(&cfg);
    assert_eq!(code(&d), 2, "{}", text(&d));
    assert_eq!(snapshot(&file)["stop_switch"], true);
}

#[test]
fn a_snapshot_that_cannot_be_written_is_said_and_never_fails_the_run() {
    let lab = Lab::new("bad");
    let bad = lab.dir.join("no-such-dir").join("snapshot.json");
    let cfg = lab.config(Some(&bad));
    let d = lab.run_due(&cfg);
    assert_eq!(code(&d), 0, "{}", text(&d));
    assert!(text(&d).contains("snapshot"), "{}", text(&d));
    assert!(!bad.exists());
}

#[test]
fn without_the_line_no_snapshot_is_written_and_the_help_names_it() {
    let lab = Lab::new("off");
    let cfg = lab.config(None);
    assert_eq!(code(&lab.run_due(&cfg)), 0);
    let none: Vec<_> = std::fs::read_dir(&lab.dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("snapshot") && !n.ends_with(".conf"))
        .collect();
    assert!(none.is_empty(), "{none:?}");
    let h = lab.plain(&cfg, &["--help"]);
    assert!(text(&h).contains("snapshot-file"), "{}", text(&h));
}

#[test]
fn the_line_needs_exactly_one_path() {
    let lab = Lab::new("syntax");
    let cfg = lab.dir.join("bad.conf");
    std::fs::write(&cfg, "snapshot-file\n").unwrap();
    let o = lab.plain(&cfg, &["status"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(text(&o).contains("snapshot-file"), "{}", text(&o));
}
