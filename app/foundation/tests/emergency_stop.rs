//! Work #240, slice 2b: the config-free emergency stop. A new binary refuses an over-budget
//! adapter line wherever that config is read, so the stop switch must stay reachable without
//! reading one: omit `--config`, unset `ENDORA_FOUNDATION_CONFIG`, and pass the database. Admission
//! stays strict: the same config handed in explicitly is refused by every command. Scratch
//! database and scratch directory only; the canary probe would leave a marker if anything ran.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

// Written as a digest (`sha256:...`): the pin of a fixture tree, not a secret.
const PIN: &str = "sha256:985ec9b33979706f4a26a1e03ffdc689e3d06eb182c9a689f982d4e5c278811b";
const HASH: &str = PIN.split_at("sha256:".len()).1;

struct Lab {
    dir: PathBuf,
}

impl Lab {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("emergency-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("data")).unwrap();
        Self { dir }
    }
    fn db(&self) -> PathBuf {
        self.dir.join("data").join("live.db")
    }
    fn marker(&self) -> PathBuf {
        self.dir.join("canary-ran")
    }
    /// A command with the database given and the config variable unset.
    fn bin(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_endora-foundation"));
        c.env_remove("ENDORA_FOUNDATION_CONFIG")
            .env_remove("ENDORA_FOUNDATION_DB")
            .arg("--db")
            .arg(self.db());
        c
    }
}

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

fn control(db: &Path, key: &str) -> i64 {
    let conn = rusqlite::Connection::open(db).unwrap();
    conn.query_row("SELECT value FROM control WHERE key=?1", [key], |r| {
        r.get(0)
    })
    .unwrap_or(0)
}

fn count(db: &Path, sql: &str) -> i64 {
    rusqlite::Connection::open(db)
        .unwrap()
        .query_row(sql, [], |r| r.get(0))
        .unwrap()
}

#[test]
fn the_stop_switch_works_without_a_config_beside_an_over_budget_one_and_the_config_is_refused_when_handed_in()
 {
    let lab = Lab::new("stop");
    let marker = lab.marker();
    // The config that would run a canary probe and an adapter: bare `int` is 64 bits, so over budget.
    let bad = lab.dir.join("data").join("over-budget.conf");
    std::fs::write(
        &bad,
        format!(
            "probe canary command touch {} 60\nadapter rowcount canary {HASH} observe fact=rows:int fact=has_rows:bool\n",
            marker.display()
        ),
    )
    .unwrap();
    // A scratch database, made with no config at all.
    let token = lab.dir.join("owner-proof.txt");
    let init = lab
        .bin()
        .args(["init", "--token-out", token.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(code(&init), 0, "{}", text(&init));
    assert_eq!(control(&lab.db(), "stop"), 0, "not stopped before");

    // The emergency route: no --config, the variable unset, the same database.
    let stop = lab.bin().arg("stop").output().unwrap();
    assert_eq!(code(&stop), 0, "{}", text(&stop));
    assert!(text(&stop).contains("stop switch ON"), "{}", text(&stop));
    assert_eq!(control(&lab.db(), "stop"), 1, "the stored stop state");
    assert!(!marker.exists(), "no probe ran");
    assert_eq!(
        count(
            &lab.db(),
            "SELECT COUNT(*) FROM evidence WHERE call LIKE 'adapter.%'"
        ),
        0
    );
    assert_eq!(
        count(
            &lab.db(),
            "SELECT COUNT(*) FROM evidence WHERE call LIKE 'probe.%'"
        ),
        0
    );
    // And a config-free run refuses to work while it is on: the state is real.
    let due = lab
        .bin()
        .args(["--token-file", token.to_str().unwrap(), "run-due"])
        .output()
        .unwrap();
    assert_eq!(code(&due), 2, "{}", text(&due));
    assert!(text(&due).contains("stop switch"), "{}", text(&due));

    // Negative controls: the same config handed in is refused, whatever the command, and nothing runs.
    let commands: [&[&str]; 5] = [
        &["serve", "--every", "60"],
        &["run-due"],
        &["capabilities"],
        &["stop"],
        &["status"],
    ];
    for cmd in commands {
        let r = lab
            .bin()
            .arg("--config")
            .arg(&bad)
            .args(cmd)
            .output()
            .unwrap();
        assert_eq!(code(&r), 1, "{cmd:?}: {}", text(&r));
        let t = text(&r);
        assert!(
            t.contains("config line 2") && t.contains("different answers (more than 2^64)"),
            "{cmd:?}: {t}"
        );
        assert!(!marker.exists(), "{cmd:?}: nothing ran");
    }
    // The variable is read the same way: it too is refused.
    let r = lab
        .bin()
        .envs([("ENDORA_FOUNDATION_CONFIG", &bad)])
        .arg("capabilities")
        .output()
        .unwrap();
    assert_eq!(code(&r), 1, "{}", text(&r));
    assert!(text(&r).contains("config line 2"), "{}", text(&r));
    assert!(!marker.exists());
    assert_eq!(
        count(
            &lab.db(),
            "SELECT COUNT(*) FROM evidence WHERE call LIKE 'adapter.%'"
        ),
        0
    );
}
