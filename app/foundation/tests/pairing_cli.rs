//! The pairing commands (ADR 0159, Slices 8b and 8c), default off: without the config line
//! `pairing on`, `pair start`, `join` and `pair bind-slot` exit 2 before the database opens; any
//! other spelling of the line refuses the config (exit 1), and so does `pairing-listen` without it
//! or out of scope. With it, `join` checks everything locally and then needs a live issuer; `pair
//! list` and `pair revoke` always work (revoking only removes trust). Bad input is refused without
//! echo, the owner token never appears, and the line changes nothing else: `run-due`, `status
//! --short` and the snapshot file are the same with and without it. Two real processes pair over
//! TLS 1.3 on loopback, heartbeat through `serve` and `run-due`, and hear a revoke.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::infrastructure::{ManualClock, RingPairingCrypto};

const OFF: &str =
    "refused: pairing is off (no `pairing on` line in the config); nothing was opened";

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
fn with_the_line_join_checks_everything_then_fails_on_the_transport_writing_nothing() {
    let lab = Lab::new("on");
    let (db, token, secret) = lab.enrolled("core");
    let cfg = lab.config("on", "pairing on\n");
    let t = token.to_str().unwrap();
    // Nothing listens on this loopback port: the hello fails before the code is read.
    let closed = free_port();
    let endpoint = format!("https://127.0.0.1:{closed}");
    for args in [
        &["--token-file", t, "join", endpoint.as_str()][..],
        &[
            "--token-file",
            t,
            "join",
            endpoint.as_str(),
            "--label",
            "node-b",
        ][..],
    ] {
        let o = lab.run(&db, Some(&cfg), args);
        assert_eq!(code(&o), 1, "{args:?}: {}", text(&o));
        assert!(
            stderr(&o).contains("TRANSPORT_CONNECT_FAILED"),
            "{args:?}: {}",
            text(&o)
        );
        assert!(!text(&o).contains(&secret));
        assert!(!text(&o).contains(&closed.to_string()), "not echoed");
    }
    assert_eq!(rows(&db), 0, "0 rows written");
    assert!(!keys_of(&db).exists(), "0 key files made");
    // Without the token: refused by authority (exit 2) before any socket.
    for args in [
        &["pair", "start", "--role", "watch"][..],
        &["join", endpoint.as_str()][..],
    ] {
        let o = lab.run(&db, Some(&cfg), args);
        assert_eq!(code(&o), 2, "{}", text(&o));
        assert!(stderr(&o).contains("owner token"), "{}", text(&o));
    }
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
            &["pair", "start", "--role", "watch", "--bind", "203.0.113.9"][..],
            "--bind",
        ),
        (
            &[
                "pair",
                "start",
                "--role",
                "watch",
                "--bind",
                "localhost:8443",
            ][..],
            "--bind",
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
        for word in [
            "executor",
            "Bad_Label",
            "UPPER",
            "203.0.113.9",
            "user@",
            "localhost",
        ] {
            if args.iter().any(|a| a.contains(word)) {
                assert!(!text(&o).contains(word), "{word} echoed: {}", text(&o));
            }
        }
        assert!(!fresh.exists(), "nothing opened");
    }
    // The code is never a word of the command line.
    let o = lab.run(
        &fresh,
        Some(&cfg),
        &["join", "https://[fd00::1]:8443", "ABCD-EFGH-JKMN-PQRS"],
    );
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(!fresh.exists());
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
fn the_help_lists_the_pairing_commands_and_lines() {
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
        "pair start ... [--bind ADDR]",
        "join ENDPOINT [--label NAME]   reads the code from the keyboard or stdin, never from the command line",
        "pair bind-slot SLOT this-machine|PEER_ID",
        "pairing-listen ADDR: with pairing on, serve listens on ADDR for paired machines",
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

/// A loopback port nothing listens on (bound once by the OS, then released).
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn the_pairing_listen_line_is_checked_before_the_database_opens() {
    let lab = Lab::new("listen");
    for (n, body, want) in [
        (
            0,
            "pairing-listen 127.0.0.1:8443\n",
            "pairing-listen needs pairing on",
        ),
        (
            1,
            "pairing on\npairing-listen 127.0.0.1\npairing-listen 127.0.0.1\n",
            "pairing-listen is given twice",
        ),
        (
            2,
            "pairing on\npairing-listen 203.0.113.9:8443\n",
            "pairing-listen",
        ),
        (
            3,
            "pairing on\npairing-listen localhost\n",
            "pairing-listen",
        ),
        (
            4,
            "pairing on\npairing-listen 127.0.0.1:99999\n",
            "pairing-listen",
        ),
        (5, "pairing on\npairing-listen\n", "pairing-listen"),
    ] {
        let cfg = lab.config(&format!("listen-{n}"), body);
        let db = lab.dir.join(format!("never-{n}.db"));
        let o = lab.run(&db, Some(&cfg), &["status"]);
        assert_eq!(code(&o), 1, "{body:?}: {}", text(&o));
        assert!(stderr(&o).contains(want), "{body:?}: {}", text(&o));
        assert!(!text(&o).contains("203.0.113.9"), "not echoed");
        assert!(!db.exists(), "the database is never created");
    }
    // In scope, with and without a port: accepted.
    for (n, line) in ["pairing-listen 127.0.0.1", "pairing-listen [::1]:9443"]
        .into_iter()
        .enumerate()
    {
        let cfg = lab.config(&format!("ok-{n}"), &format!("pairing on\n{line}\n"));
        let o = lab.run(
            &lab.dir.join(format!("ok-{n}.db")),
            Some(&cfg),
            &["pair", "list"],
        );
        assert_eq!(code(&o), 0, "{line}: {}", text(&o));
    }
}

#[test]
fn bind_slot_is_gated_validated_and_works_offline() {
    let lab = Lab::new("slot");
    let (db, token, _) = lab.enrolled("core");
    let t = token.to_str().unwrap();
    let never = lab.dir.join("never.db");
    let o = lab.run(
        &never,
        None,
        &[
            "--token-file",
            t,
            "pair",
            "bind-slot",
            "node-primary",
            "this-machine",
        ],
    );
    assert_eq!(code(&o), 2, "{}", text(&o));
    assert_eq!(stderr(&o).trim_end(), OFF);
    assert!(!never.exists(), "gated before the database opens");
    let cfg = lab.config("on", "pairing on\n");
    for (args, want) in [
        (
            &["pair", "bind-slot", "node-boss", "this-machine"][..],
            "node-primary or node-watchdog",
        ),
        (
            &["pair", "bind-slot", "node-primary", "THAT-MACHINE"][..],
            "this-machine or a peer id",
        ),
        (&["pair", "bind-slot", "node-primary"][..], "pair bind-slot"),
    ] {
        let o = lab.run(&never, Some(&cfg), args);
        assert_eq!(code(&o), 1, "{args:?}: {}", text(&o));
        assert!(stderr(&o).contains(want), "{args:?}: {}", text(&o));
        assert!(!text(&o).contains("node-boss") || want == "pair bind-slot");
        assert!(!text(&o).contains("THAT-MACHINE"));
        assert!(!never.exists());
    }
    let o = lab.run(
        &db,
        Some(&cfg),
        &["pair", "bind-slot", "node-primary", "this-machine"],
    );
    assert_eq!(code(&o), 2, "the owner token: {}", text(&o));
    let o = lab.run(
        &db,
        Some(&cfg),
        &[
            "--token-file",
            t,
            "pair",
            "bind-slot",
            "node-primary",
            "this-machine",
        ],
    );
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!(
        stdout(&o).trim_end(),
        "slot node-primary bound to this machine (seq 1)"
    );
    let o = lab.run(
        &db,
        Some(&cfg),
        &[
            "--token-file",
            t,
            "pair",
            "bind-slot",
            "node-watchdog",
            concat!("0011223344556677", "8899aabbccddeeff"),
        ],
    );
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(
        stderr(&o).contains("no active pairing with that peer"),
        "{}",
        text(&o)
    );
}

/// One running command: its stdin, and its stdout and stderr lines as they come.
struct Proc {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    lines: std::sync::mpsc::Receiver<String>,
    seen: Vec<String>,
}

impl Proc {
    fn spawn(db: &Path, cfg: &Path, args: &[&str]) -> Self {
        use std::io::BufRead as _;
        use std::process::Stdio;
        let mut child = Command::new(env!("CARGO_BIN_EXE_endora-foundation"))
            .arg("--db")
            .arg(db)
            .arg("--config")
            .arg(cfg)
            .env_remove("ENDORA_FOUNDATION_CONFIG")
            .env_remove("ENDORA_FOUNDATION_DB")
            .env_remove("ENDORA_OWNER_TOKEN_FILE")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, lines) = std::sync::mpsc::channel();
        let out = child.stdout.take().unwrap();
        let err = child.stderr.take().unwrap();
        let tx2 = tx.clone();
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(l);
            }
        });
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(err).lines().map_while(Result::ok) {
                let _ = tx2.send(format!("stderr: {l}"));
            }
        });
        let stdin = child.stdin.take();
        Self {
            child,
            stdin,
            lines,
            seen: Vec::new(),
        }
    }
    /// The first line starting with `prefix`, waiting at most 20 s.
    fn wait_for(&mut self, prefix: &str) -> String {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while let Some(left) = until.checked_duration_since(std::time::Instant::now()) {
            match self.lines.recv_timeout(left) {
                Ok(l) => {
                    self.seen.push(l.clone());
                    if l.starts_with(prefix) {
                        return l;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = self.child.kill();
        panic!("no line starting {prefix:?}; saw {:?}", self.seen);
    }
    fn send(&mut self, text: &str) {
        use std::io::Write as _;
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(text.as_bytes()).unwrap();
        stdin.flush().unwrap();
    }
    fn terminate(&self) {
        let o = Command::new("kill")
            .arg("-TERM")
            .arg(self.child.id().to_string())
            .output()
            .unwrap();
        assert!(o.status.success());
    }
    /// The exit code and every line, waiting at most 30 s.
    fn finish(mut self) -> (i32, Vec<String>) {
        drop(self.stdin.take());
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let status = loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                break s;
            }
            if std::time::Instant::now() > until {
                let _ = self.child.kill();
                panic!("did not finish; saw {:?}", self.seen);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        std::thread::sleep(std::time::Duration::from_millis(100));
        while let Ok(l) = self.lines.try_recv() {
            self.seen.push(l);
        }
        (status.code().unwrap_or(-1), self.seen)
    }
}

fn peer_of(list: &str) -> String {
    list.split_whitespace()
        .skip_while(|w| *w != "peer")
        .nth(1)
        .unwrap()
        .to_owned()
}

/// Two real processes pair over TLS 1.3 on loopback (the code typed on the joiner's stdin, the
/// owner's `y` on the issuer's), then `serve` answers the joiner's heartbeat from `run-due`, and an
/// issuer revoke made while `serve` was down reaches the joiner after a restart.
#[test]
fn two_processes_pair_heartbeat_and_hear_a_revoke() {
    let lab = Lab::new("e2e");
    let (a_db, a_token, a_secret) = lab.enrolled("issuer");
    let (b_db, b_token, b_secret) = lab.enrolled("joiner");
    let port = free_port();
    let a_cfg = lab.config(
        "issuer",
        &format!("pairing on\npairing-listen 127.0.0.1:{port}\n"),
    );
    let b_cfg = lab.config("joiner", "pairing on\n");
    let (at, bt) = (a_token.to_str().unwrap(), b_token.to_str().unwrap());
    let mut issuer = Proc::spawn(
        &a_db,
        &a_cfg,
        &[
            "--token-file",
            at,
            "pair",
            "start",
            "--role",
            "watch",
            "--ttl",
            "120",
        ],
    );
    let endpoint_line = issuer.wait_for("endpoint ");
    assert_eq!(endpoint_line, format!("endpoint https://127.0.0.1:{port}"));
    let code_line = issuer.wait_for("code ");
    let code_text = code_line.trim_start_matches("code ").to_owned();
    let mut joiner = Proc::spawn(
        &b_db,
        &b_cfg,
        &[
            "--token-file",
            bt,
            "join",
            &format!("https://127.0.0.1:{port}"),
            "--label",
            "node-b",
        ],
    );
    joiner.send(&format!("{code_text}\n"));
    let sas_b = joiner.wait_for("SAS ");
    let sas_a = issuer.wait_for("SAS ");
    assert_eq!(sas_a, sas_b, "the same six digits on both screens");
    issuer.send("y\n");
    let (jc, jlines) = joiner.finish();
    let (ic, ilines) = issuer.finish();
    assert_eq!(jc, 0, "{jlines:?}");
    assert_eq!(ic, 0, "{ilines:?}");
    assert!(
        jlines.iter().any(|l| l == "pairing 1: HEARTBEAT_OK (200)"),
        "{jlines:?}"
    );
    for (db, cfg) in [(&a_db, &a_cfg), (&b_db, &b_cfg)] {
        let o = lab.run(db, Some(cfg), &["pair", "list"]);
        assert!(stdout(&o).contains(" active "), "{}", text(&o));
    }
    // The code was shown once and lives in no file.
    for f in [&a_db, &b_db] {
        let bytes = std::fs::read(f).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(&code_text));
    }
    let all: Vec<&String> = jlines.iter().chain(ilines.iter()).collect();
    assert_eq!(all.iter().filter(|l| l.contains(&code_text)).count(), 1);
    assert!(
        all.iter()
            .all(|l| !l.contains(&a_secret) && !l.contains(&b_secret))
    );

    // serve listens on the pairing-listen address and answers the joiner's run-due tick.
    let mut serve = Proc::spawn(&a_db, &a_cfg, &["serve", "--every", "3600"]);
    serve.wait_for("pairing: listening on 127.0.0.1:");
    let o = lab.run(&b_db, Some(&b_cfg), &["run-due"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(
        stdout(&o).contains("pairing 1: HEARTBEAT_OK (200)"),
        "{}",
        text(&o)
    );
    serve.terminate();
    let (sc, slines) = serve.finish();
    assert_eq!(sc, 0, "{slines:?}");

    // The issuer's owner revokes while serve is down: the signed notice is kept beside the keys.
    let a_list = stdout(&lab.run(&a_db, Some(&a_cfg), &["pair", "list"]));
    let joiner_id = peer_of(&a_list);
    let o = lab.run(
        &a_db,
        Some(&a_cfg),
        &["--token-file", at, "pair", "revoke", &joiner_id],
    );
    assert_eq!(code(&o), 0, "{}", text(&o));
    let kept: Vec<_> = std::fs::read_dir(keys_of(&a_db))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".notice"))
        .collect();
    assert_eq!(kept.len(), 1, "one kept notice");
    // serve restarts (a fresh route table) and serves the notice; the joiner applies it.
    let mut serve = Proc::spawn(&a_db, &a_cfg, &["serve", "--every", "3600"]);
    serve.wait_for("pairing: listening on 127.0.0.1:");
    let o = lab.run(&b_db, Some(&b_cfg), &["run-due"]);
    assert!(
        stdout(&o).contains("pairing 1: REVOKED (410)"),
        "{}",
        text(&o)
    );
    serve.terminate();
    let (sc, slines) = serve.finish();
    assert_eq!(sc, 0, "{slines:?}");
    let o = lab.run(&b_db, Some(&b_cfg), &["pair", "list"]);
    assert!(stdout(&o).contains(" revoked "), "{}", text(&o));
    // No notice key or notice.id is left behind by a clean stop.
    assert!(!keys_of(&a_db).join("notice.id").exists());
}

/// `pair grant` (Slice 8d, work #299): one durable grant per class from its own process with
/// the owner token, the receipt line, refusals with exit 2 and the code only, bad input exit 1
/// without echo, and no `pairing on` needed (like `pair revoke`).
#[test]
fn pair_grant_issues_a_durable_grant_and_refuses_without_echo() {
    use endora_foundation::domain::responsibility::{Raw, Responsibility};
    let lab = Lab::new("grant");
    let (db, token, secret) = lab.enrolled("core");
    let t = token.to_str().unwrap();
    let peer = {
        let core = Core::open(
            db.to_str().unwrap(),
            Arc::new(ManualClock::new(1_797_508_800_000)),
        )
        .unwrap();
        let proof = core.authenticate_owner(&secret).unwrap();
        let record = Responsibility::validate(&Raw::map(vec![
            ("responsibility_id", Raw::text("match-alerts")),
            ("owner_node", Raw::text("node-primary")),
            ("watchdog_node", Raw::text("node-watchdog")),
            ("first_epoch_utc", Raw::Int(1_799_539_200)),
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
        core.add_responsibility(&proof, record).unwrap();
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
        endora_foundation::application::PairingCrypto::forget(&crypto, &peer.peer_id).unwrap();
        peer.peer_id.to_string()
    };
    let grants = || -> i64 {
        rusqlite::Connection::open(&db)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM pairing_grants", [], |r| r.get(0))
            .unwrap()
    };
    let until = "2099-01-01T00:00:00Z";
    let grant = |extra: &[&str]| {
        let mut args = vec!["--token-file", t, "pair", "grant"];
        args.extend_from_slice(extra);
        lab.run(&db, None, &args)
    };
    // Issued: one row per class, the receipt line, exit 0.
    let o = grant(&[
        &peer,
        "match-alerts",
        "idempotent_informational",
        "read_only",
        "--until",
        until,
    ]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(
        stdout(&o).starts_with("pair grant: GRANT_ISSUED match-alerts seq "),
        "{}",
        text(&o)
    );
    assert_eq!(grants(), 2);
    // Refused by the rules: exit 2, the code on stderr, nothing written.
    for (class, until, want) in [
        (
            "fenced_consequential",
            until,
            "GRANT_CLASS_NOT_SUPPORTED_V1",
        ),
        ("read_only", "2001-01-01T00:00:00Z", "GRANT_EXPIRED"),
    ] {
        let o = grant(&[&peer, "match-alerts", class, "--until", until]);
        assert_eq!(code(&o), 2, "{}", text(&o));
        assert!(stderr(&o).contains(want), "{}", text(&o));
        assert_eq!(grants(), 2, "{want}: 0 writes");
    }
    // Bad input: exit 1, never echoed.
    for bad in [
        vec!["NOT-A-PEER", "match-alerts", "read_only", "--until", until],
        vec![&peer, "match-alerts", "BOGUS-CLASS", "--until", until],
        vec![&peer, "match-alerts", "read_only", "--until", "BAD-TIME"],
        vec![&peer, "match-alerts", "read_only"],
    ] {
        let o = grant(&bad);
        assert_eq!(code(&o), 1, "{bad:?}: {}", text(&o));
        for word in ["NOT-A-PEER", "BOGUS-CLASS", "BAD-TIME"] {
            assert!(!text(&o).contains(word), "{word} echoed");
        }
        assert_eq!(grants(), 2);
    }
    // N3: `--until` may come before or between the positional words, in any position.
    for form in [
        vec!["--until", until, &peer, "match-alerts", "read_only"],
        vec![&peer, "--until", until, "match-alerts", "read_only"],
        vec![&peer, "match-alerts", "--until", until, "read_only"],
    ] {
        let before = grants();
        let o = grant(&form);
        assert_eq!(code(&o), 0, "{form:?}: {}", text(&o));
        assert!(
            stdout(&o).starts_with("pair grant: GRANT_ISSUED match-alerts seq "),
            "{form:?}: {}",
            text(&o)
        );
        assert_eq!(grants(), before + 1, "{form:?}");
    }
    assert_eq!(grants(), 5);
    // Without the token: refused by authority, exit 2.
    let o = lab.run(
        &db,
        None,
        &[
            "pair",
            "grant",
            &peer,
            "match-alerts",
            "read_only",
            "--until",
            until,
        ],
    );
    assert_eq!(code(&o), 2, "{}", text(&o));
    assert_eq!(grants(), 5);
    assert!(!text(&o).contains(&secret));
    // The help lists it.
    let o = lab.run(&lab.dir.join("x.db"), None, &["--help"]);
    assert!(
        stdout(&o).contains("pair grant PEER_ID RESPONSIBILITY_ID CLASS... --until UTC"),
        "{}",
        text(&o)
    );
}
