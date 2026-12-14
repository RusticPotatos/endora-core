//! Bounded tasks end to end (work #235, Slice 3): the real `endora-foundation` binary reads a
//! host-written receipt with no network, runs `task.receipt` watches and writes its real `desk-v1`
//! snapshot; the real Desk code reads that file and shows the cards, read-only. A profile with no
//! receipt is a "could not be checked" card, and a deliberately damaged block is shown as unreadable,
//! never guessed at. Nothing here leaves the machine and no model is called.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, UNIX_EPOCH};

use endora_desk::advisor::Advisor;
use endora_desk::config::AdvisorMode;
use endora_desk::desk::{Desk, Settings, SystemClock};
use endora_desk::http::route;
use endora_desk::reader_file::FileSnapshotReader;
use endora_desk::store::DeskStore;

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

struct Lab {
    dir: PathBuf,
    db: PathBuf,
    cfg: PathBuf,
}

impl Lab {
    fn plain(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_endora-foundation"))
            .arg("--db")
            .arg(&self.db)
            .arg("--config")
            .arg(&self.cfg)
            .args(args)
            .output()
            .unwrap()
    }
    fn run(&self, args: &[&str]) -> Output {
        let token = self.dir.join("owner.token");
        let mut full = vec!["--token-file", token.to_str().unwrap()];
        full.extend_from_slice(args);
        self.plain(&full)
    }
}

fn desk_over(snapshot: &Path) -> Desk {
    Desk::new(
        Box::new(FileSnapshotReader::new(snapshot)),
        DeskStore::open_memory().unwrap(),
        Advisor::new(vec![]),
        Box::new(SystemClock),
        Settings {
            stale_ms: 600_000,
            mode: AdvisorMode::Shadow,
            validated: Vec::new(),
            allow_logins: Vec::new(),
            models: Vec::new(),
        },
    )
}

fn body(desk: &Desk, target: &str) -> String {
    let r = route(desk, target);
    assert_eq!(r.status, 200, "{target}");
    String::from_utf8(r.body).unwrap()
}

/// 2026-12-14T15:31:10Z, the golden receipt's finish time, in epoch seconds.
const FINISHED: u64 = 1_797_262_270;

#[test]
fn a_real_core_task_receipt_becomes_a_desk_card_and_a_damaged_block_is_unreadable() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("task-desk-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let receipts = dir.join("receipts");
    let profile = receipts.join("sandbox-roster").join("py-unittest");
    std::fs::create_dir_all(&profile).unwrap();
    // the second profile exists but the host runner has not written a receipt for it yet
    std::fs::create_dir_all(receipts.join("empty-copy").join("py-unittest")).unwrap();
    let golden = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../domains/foundation-observe/tests/fixtures/task/valid-verified.json");
    let latest = profile.join("latest.json");
    std::fs::copy(&golden, &latest).unwrap();
    // written just after the receipt's own finish time, which is in the past on any real clock
    std::fs::OpenOptions::new()
        .write(true)
        .open(&latest)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(FINISHED + 5))
        .unwrap();
    let snapshot = dir.join("snapshot.json");
    let cfg = dir.join("foundation.conf");
    std::fs::write(
        &cfg,
        format!(
            "task-receipts {}\ntask-profile sandbox-roster py-unittest\ntask-profile empty-copy py-unittest\nsnapshot-file {}\n",
            receipts.display(),
            snapshot.display()
        ),
    )
    .unwrap();
    let lab = Lab {
        db: dir.join("live.db"),
        cfg,
        dir,
    };
    let init = lab.plain(&[
        "init",
        "--token-out",
        lab.dir.join("owner.token").to_str().unwrap(),
    ]);
    assert_eq!(init.status.code(), Some(0), "{}", text(&init));
    for (i, label) in ["sandbox-roster", "empty-copy"].iter().enumerate() {
        let input = format!("{label}\npy-unittest");
        let g = lab.run(&[
            "goal",
            "add",
            "--title",
            &format!("task {label}"),
            "--why",
            "w",
            "--criteria",
            "checked",
            "--acceptance",
            "auto-observe",
            "--check",
            "task.receipt",
            &input,
            "checked",
            "true",
        ]);
        assert_eq!(g.status.code(), Some(0), "{}", text(&g));
        let r = lab.run(&[
            "routine",
            "add",
            "--goal",
            &(i + 1).to_string(),
            "--every",
            "1",
            "--title",
            &format!("task {label}"),
            "--max-failures",
            "50",
        ]);
        assert_eq!(r.status.code(), Some(0), "{}", text(&r));
    }
    let d = lab.run(&["run-due"]);
    assert_eq!(d.status.code(), Some(0), "{}", text(&d));

    let desk = desk_over(&snapshot);
    let page = body(&desk, "/tasks");
    assert!(page.contains("sandbox-roster/py-unittest"), "{page}");
    assert!(
        page.contains("Verified means the named check passed."),
        "{page}"
    );
    assert!(page.contains("could not be checked"), "{page}");
    assert!(
        !page.contains("<form") && !page.contains("<button"),
        "{page}"
    );
    let home = body(&desk, "/");
    assert!(home.contains("<h2>Bounded tasks</h2>"), "{home}");
    let json: serde_json::Value =
        serde_json::from_slice(&route(&desk, "/api/v1/tasks").body).unwrap();
    let states: Vec<&str> = json["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["state"].as_str().unwrap())
        .collect();
    assert!(states.contains(&"verified"), "{states:?}");
    assert!(states.contains(&"check_failed"), "{states:?}");
    assert_eq!(states.len(), 2, "{states:?}");
    let verified = json["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["state"] == "verified")
        .unwrap();
    assert_eq!(verified["task_id"], "t-20261214T153000Z-a1b2c3");
    assert_eq!(verified["diff"]["bytes"], 212);
    assert_eq!(verified["output_lines"].as_array().unwrap().len(), 3);

    // a deliberately damaged block: the stop word is not one of the ten
    let raw = std::fs::read_to_string(&snapshot).unwrap();
    assert!(raw.contains("stop: finish"));
    std::fs::write(&snapshot, raw.replace("stop: finish", "stop: because")).unwrap();
    let json: serde_json::Value =
        serde_json::from_slice(&route(&desk, "/api/v1/tasks").body).unwrap();
    let damaged = json["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["state"] == "unreadable")
        .expect("an unreadable card");
    assert!(
        damaged["detail"]
            .as_str()
            .unwrap()
            .starts_with("sandbox-roster/py-unittest task t-20261214T153000Z-a1b2c3: verified")
    );
}
