//! The pairing commands (ADR 0159, Slice 8b), default off and without a transport: without the
//! config line `pairing on`, `pair start` and `join` exit 2 before the database opens; any other
//! spelling of the line refuses the config (exit 1); with it, both still exit 2 after every local
//! check and write nothing. `pair list` and `pair revoke` always work (revoking only removes
//! trust). Bad input is refused without echo, the owner token never appears, and the line changes
//! nothing else: `run-due`, `status --short` and the snapshot file are the same with and without it.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::infrastructure::{ManualClock, RingPairingCrypto};

const OFF: &str =
    "refused: pairing is off (no `pairing on` line in the config); nothing was opened";
const ABSENT: &str =
    "refused: the pairing transport is not in this build (Slice 8c); nothing was written";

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
            .join(format!("pair-cli-{name}-{}", std::process::id()));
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
    /// A database with an owner token file (mode 600).
    fn enrolled(&self, name: &str) -> (PathBuf, PathBuf, String) {
        let db = self.dir.join(format!("{name}.db"));
        let token = self.dir.join(format!("{name}.token"));
        let o = self.run(&db, None, &["init", "--token-out", token.to_str().unwrap()]);
        assert_eq!(code(&o), 0, "{}", text(&o));
        let secret = std::fs::read_to_string(&token).unwrap().trim().to_owned();
        (db, token, secret)
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn keys_of(db: &Path) -> PathBuf {
    PathBuf::from(format!("{}.pairing-keys", db.display()))
}

fn rows(db: &Path) -> i64 {
    rusqlite::Connection::open(db)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM pairings", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn any_other_spelling_of_the_line_refuses_the_config_before_the_database_opens() {
    let lab = Lab::new("matrix");
    for (n, body) in [
        "pairing\n",
        "pairing off\n",
        "pairing ON\n",
        "pairing on on\n",
        "pairing on\npairing on\n",
    ]
    .into_iter()
    .enumerate()
    {
        let cfg = lab.config(&format!("bad-{n}"), body);
        let db = lab.dir.join(format!("never-{n}.db"));
        for args in [&["pair", "list"][..], &["status"][..]] {
            let o = lab.run(&db, Some(&cfg), args);
            assert_eq!(code(&o), 1, "{body:?} {args:?}: {}", text(&o));
            assert!(stderr(&o).contains("config line"), "{}", text(&o));
            assert!(!db.exists(), "the database is never created");
        }
    }
}

#[test]
fn without_the_line_start_and_join_exit_2_and_open_nothing() {
    let lab = Lab::new("off");
    let db = lab.dir.join("never.db");
    let cfg = lab.config("plain", "# nothing here\n");
    for cfg in [None, Some(cfg.as_path())] {
        for args in [
            &["pair", "start", "--role", "watch"][..],
            &["join", "https://[fd00::1]:8443"][..],
        ] {
            let o = lab.run(&db, cfg, args);
            assert_eq!(code(&o), 2, "{}", text(&o));
            assert_eq!(stderr(&o).trim_end(), OFF);
            assert!(stdout(&o).is_empty());
            assert!(!db.exists(), "the database is never opened or created");
            assert!(!keys_of(&db).exists());
        }
    }
}

#[test]
fn with_the_line_start_and_join_check_everything_then_exit_2_writing_nothing() {
    let lab = Lab::new("on");
    let (db, token, secret) = lab.enrolled("core");
    let cfg = lab.config("on", "pairing on\n");
    let t = token.to_str().unwrap();
    for args in [
        &["--token-file", t, "pair", "start", "--role", "watch"][..],
        &[
            "--token-file",
            t,
            "pair",
            "start",
            "--role",
            "watch",
            "--ttl",
            "60",
            "--label",
            "box-b",
        ][..],
        &[
            "--token-file",
            t,
            "join",
            "https://[fd00::1]:8443",
            "--label",
            "node-b",
        ][..],
    ] {
        let o = lab.run(&db, Some(&cfg), args);
        assert_eq!(code(&o), 2, "{args:?}: {}", text(&o));
        assert_eq!(stderr(&o).trim_end(), ABSENT);
        assert!(!text(&o).contains(&secret));
    }
    assert_eq!(rows(&db), 0, "0 rows written");
    assert!(!keys_of(&db).exists(), "0 key files made");
    // Without the token: refused by authority (exit 2) before the transport answer.
    let o = lab.run(&db, Some(&cfg), &["pair", "start", "--role", "watch"]);
    assert_eq!(code(&o), 2, "{}", text(&o));
    assert!(stderr(&o).contains("owner token"), "{}", text(&o));
    // Bad input: exit 1, nothing opened, the input never echoed.
    let fresh = lab.dir.join("fresh.db");
    for (args, want) in [
        (&["pair", "start", "--role", "executor"][..], "--role"),
        (
            &["pair", "start", "--role", "watch", "--ttl", "59"][..],
            "--ttl",
        ),
        (
            &["pair", "start", "--role", "watch", "--ttl", "901"][..],
            "--ttl",
        ),
        (
            &["pair", "start", "--role", "watch", "--label", "Bad_Label"][..],
            "--label",
        ),
        (
            &["join", "https://[fd00::1]:8443", "--label", "UPPER"][..],
            "--label",
        ),
        (
            &["join", "http://[fd00::1]:8443"][..],
            "ENDPOINT_CLEARTEXT_REFUSED",
        ),
        (
            &["join", "https://203.0.113.9:8443"][..],
            "ENDPOINT_SCOPE_REFUSED",
        ),
        (
            &["join", "https://user@[fd00::1]:8443"][..],
            "ENDPOINT_USERINFO_REFUSED",
        ),
    ] {
        let o = lab.run(&fresh, Some(&cfg), args);
        assert_eq!(code(&o), 1, "{args:?}: {}", text(&o));
        assert!(stderr(&o).contains(want), "{args:?}: {}", text(&o));
        for word in ["executor", "Bad_Label", "UPPER", "203.0.113.9", "user@"] {
            if args.contains(&word) || args.iter().any(|a| a.contains(word)) {
                assert!(!text(&o).contains(word), "{word} echoed: {}", text(&o));
            }
        }
        assert!(!fresh.exists(), "nothing opened");
    }
}

#[test]
fn list_and_revoke_work_with_the_line_off_and_on() {
    let lab = Lab::new("listrevoke");
    let (db, token, secret) = lab.enrolled("core");
    let t = token.to_str().unwrap();
    let on = lab.config("on", "pairing on\n");
    for cfg in [None, Some(on.as_path())] {
        let o = lab.run(&db, cfg, &["pair", "list"]);
        assert_eq!(code(&o), 0, "{}", text(&o));
        assert_eq!(stdout(&o), "no pairings\n");
        assert!(
            !keys_of(&db).exists(),
            "a read never creates the key directory"
        );
        // A bad peer id: exit 1, not echoed. An unknown one: exit 1.
        let o = lab.run(
            &db,
            cfg,
            &["--token-file", t, "pair", "revoke", "NOT-A-PEER"],
        );
        assert_eq!(code(&o), 1, "{}", text(&o));
        assert!(stderr(&o).contains("not a peer id (32 lowercase hex characters)"));
        assert!(!text(&o).contains("NOT-A-PEER"));
        let unknown = "ab".repeat(16);
        let o = lab.run(&db, cfg, &["--token-file", t, "pair", "revoke", &unknown]);
        assert_eq!(code(&o), 1, "{}", text(&o));
        assert!(
            stderr(&o).contains("no pairing with that peer"),
            "{}",
            text(&o)
        );
        assert!(!text(&o).contains(&secret));
        // Without the token, revoke is refused by authority.
        let o = lab.run(&db, cfg, &["pair", "revoke", &unknown]);
        assert_eq!(code(&o), 2, "{}", text(&o));
    }
}

#[test]
fn list_shows_a_pairing_and_revoke_ends_it_offline() {
    let lab = Lab::new("lifecycle");
    let (db, token, _secret) = lab.enrolled("core");
    // An active pairing made through the store's own guards (no transport exists in 8b).
    {
        let core = Core::open(
            db.to_str().unwrap(),
            Arc::new(ManualClock::new(1_797_508_800_000)),
        )
        .unwrap();
        drop(core);
        let crypto = RingPairingCrypto::open(keys_of(&db)).unwrap();
        let me = endora_foundation::application::PairingCrypto::generate_identity(&crypto).unwrap();
        let peer =
            endora_foundation::application::PairingCrypto::generate_identity(&crypto).unwrap();
        let c = rusqlite::Connection::open(&db).unwrap();
        let now = 1_797_508_800_000_i64;
        c.execute(
            "INSERT INTO pairings (role, state, own_id, own_pub, offer_id, issuer_pub, code_sha256, expires_ms, created_ms) VALUES ('issuer', 'code_issued', ?1, ?2, ?3, ?2, ?4, ?5, ?6)",
            rusqlite::params![
                me.peer_id.to_string(),
                me.public.as_str(),
                "AAAAAAAAAAAAAAAAAAAAAA",
                "0".repeat(64),
                now + 600_000,
                now
            ],
        )
        .unwrap();
        c.execute(
            "UPDATE pairings SET state = 'key_pinned', consumed = 1, peer_id = ?1, peer_pub = ?2, peer_label = 'box-b', pinned_ms = ?3",
            rusqlite::params![peer.peer_id.to_string(), peer.public.as_str(), now + 1000],
        )
        .unwrap();
        c.execute(
            "UPDATE pairings SET state = 'active', activated_ms = ?1, last_counter = 1",
            [now + 2000],
        )
        .unwrap();
        // Only this node's own key stays (the peer's private key is never on this machine).
        endora_foundation::application::PairingCrypto::forget(&crypto, &peer.peer_id).unwrap();
        std::fs::write(lab.dir.join("peer.id"), peer.peer_id.to_string()).unwrap();
        std::fs::write(lab.dir.join("me.id"), me.peer_id.to_string()).unwrap();
    }
    let peer = std::fs::read_to_string(lab.dir.join("peer.id")).unwrap();
    let me = std::fs::read_to_string(lab.dir.join("me.id")).unwrap();
    let o = lab.run(&db, None, &["pair", "list"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let out = stdout(&o);
    assert!(out.starts_with("1  issuer  active  peer "), "{out}");
    assert!(
        out.contains(&format!(
            "peer {peer}  label box-b  slot -  grants 0  since at_ms "
        )),
        "{out}"
    );
    assert!(!out.contains("key missing"), "{out}");
    // Remove the key file: list says so, revoke still works.
    std::fs::remove_file(keys_of(&db).join(format!("{me}.pk8"))).unwrap();
    let o = lab.run(&db, None, &["pair", "list"]);
    assert!(
        stdout(&o).trim_end().ends_with("key missing"),
        "{}",
        text(&o)
    );
    let t = token.to_str().unwrap();
    let o = lab.run(&db, None, &["--token-file", t, "pair", "revoke", &peer]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(
        stdout(&o).starts_with("pairing 1 revoked at_ms "),
        "{}",
        text(&o)
    );
    assert!(
        stdout(&o).contains("; 0 grants dropped, 0 slots unbound"),
        "{}",
        text(&o)
    );
    let o = lab.run(&db, None, &["--token-file", t, "pair", "revoke", &peer]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(
        stderr(&o).contains("that pairing already ended at_ms "),
        "{}",
        text(&o)
    );
    let o = lab.run(&db, None, &["pair", "list"]);
    assert!(
        stdout(&o).starts_with("1  issuer  revoked  peer "),
        "{}",
        text(&o)
    );
}

#[test]
fn the_help_lists_the_four_commands_and_the_line() {
    let lab = Lab::new("help");
    let o = lab.run(&lab.dir.join("x.db"), None, &["--help"]);
    assert_eq!(code(&o), 0);
    let out = stdout(&o);
    for want in [
        "pair start --role watch [--ttl SECONDS] [--label NAME]",
        "join ENDPOINT [--label NAME]",
        "pair list ",
        "pair revoke PEER_ID",
        "pairing: a config line `pairing on` enables `pair start` and `join`",
        "(pairing keys are not included)",
    ] {
        assert!(out.contains(want), "{want}");
    }
    let o = lab.run(&lab.dir.join("x.db"), None, &["pair", "--help"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let o = lab.run(&lab.dir.join("x.db"), None, &["pair", "bogus"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(
        stderr(&o).contains("unknown command `pair bogus`"),
        "{}",
        text(&o)
    );
}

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
/// `pair start` and `join`.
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
    for (name, extra) in [("without", ""), ("with", "pairing on\n")] {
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
        assert!(doc.get("pairings").is_none());
        assert!(!keys_of(&db).exists());
        answers.push((
            (code(&run_due), stdout(&run_due), stderr(&run_due)),
            (code(&status), stdout(&status), stderr(&status)),
            doc,
        ));
    }
    assert_eq!(answers[0], answers[1]);
}
