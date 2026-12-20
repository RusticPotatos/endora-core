//! Slice 9a (work #311): `onboard`, `doctor`, `models discover` and `models add`, driven as a real
//! process. Every verb is answered before a database is opened (no `--db`, no `Core::open`), so none
//! of them can create `foundation.db` or its `.holders` directory. Model servers are mocks on an
//! ephemeral loopback port; nothing else is ever contacted.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

const BIN: &str = env!("CARGO_BIN_EXE_endora-foundation");

struct Lab {
    parent: PathBuf,
    root: PathBuf,
}

impl Lab {
    fn new(name: &str) -> Self {
        // Canonical: on macOS `/tmp` and `/var` are links, and the setup verbs refuse a home whose
        // path passes through one (PATH_SYMLINK).
        let parent = std::fs::canonicalize(env!("CARGO_TARGET_TMPDIR"))
            .unwrap()
            .join(format!("setup-{name}-{}", std::process::id()));
        if parent.exists() {
            let _ = make_writable(&parent);
            std::fs::remove_dir_all(&parent).unwrap();
        }
        std::fs::create_dir_all(&parent).unwrap();
        chmod(&parent, 0o700);
        let home = parent.join("endora");
        Self { parent, root: home }
    }
    fn h(&self) -> &str {
        self.root.to_str().unwrap()
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
    fn onboard(&self) {
        let o = run(&["onboard", "--home", self.h()]);
        assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    }
    fn doctor(&self, extra: &[&str]) -> (Option<i32>, serde_json::Value, String) {
        let mut args = vec!["doctor", "--home", self.h(), "--json"];
        args.extend_from_slice(extra);
        let o = run(&args);
        let out = String::from_utf8(o.stdout.clone()).unwrap();
        let doc = serde_json::from_str(out.trim()).unwrap_or_else(|_| panic!("{}", text(&o)));
        (o.status.code(), doc, out)
    }
}

fn make_writable(p: &Path) -> std::io::Result<()> {
    for e in walk(p) {
        if let Ok(m) = std::fs::symlink_metadata(&e) {
            if m.is_dir() {
                let _ = std::fs::set_permissions(&e, std::fs::Permissions::from_mode(0o700));
            }
        }
    }
    Ok(())
}

fn walk(p: &Path) -> Vec<PathBuf> {
    let mut out = vec![p.to_path_buf()];
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let q = e.path();
            if std::fs::symlink_metadata(&q).is_ok_and(|m| m.is_dir()) {
                out.extend(walk(&q));
            } else {
                out.push(q);
            }
        }
    }
    out
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Gives `p` the caller's own group. On macOS a new file takes its directory's group (`wheel` under
/// `/tmp`), and an unprivileged `chmod` silently drops the set-group-id bit of a file whose group the
/// caller is not in; the unsafe-binary cases below need the bit to stay.
fn own_group(p: &Path) {
    let out = Command::new("id").arg("-g").output().unwrap();
    let gid: u32 = String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    std::os::unix::fs::chown(p, None, Some(gid)).unwrap();
}

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).env_clear().output().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "exit {:?}\nstdout: {}\nstderr: {}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Every entry under `root` with its mode, size and modification time (a change of any is seen).
fn tree(root: &Path) -> BTreeMap<PathBuf, (u32, u64, i64, i64)> {
    walk(root)
        .into_iter()
        .filter_map(|p| {
            let m = std::fs::symlink_metadata(&p).ok()?;
            Some((p, (m.mode(), m.len(), m.mtime(), m.mtime_nsec())))
        })
        .collect()
}

fn check<'a>(doc: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no check {id}: {doc}"))
}

fn codes(doc: &serde_json::Value, id: &str) -> Vec<String> {
    check(doc, id)["codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect()
}

fn status(doc: &serde_json::Value, id: &str) -> String {
    check(doc, id)["status"].as_str().unwrap().to_owned()
}

fn schema_version() -> u64 {
    let o = run(&["--version"]);
    let s = String::from_utf8(o.stdout).unwrap();
    let n = s
        .split("(schema ")
        .nth(1)
        .unwrap()
        .trim_end_matches([')', '\n']);
    n.parse().unwrap()
}

// ------------------------------------------------------------------------------------- onboard

#[test]
fn onboard_creates_the_layout_owner_only_and_never_a_database_or_a_token() {
    let lab = Lab::new("onboard");
    let o = run(&["onboard", "--home", lab.h()]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(
        out.contains("endora-foundation --db $ENDORA_HOME/core/foundation.db init --token-out $ENDORA_HOME/core/owner.token"),
        "{out}"
    );
    assert!(
        !out.contains(lab.h()),
        "an absolute path was printed: {out}"
    );
    assert_eq!(mode(&lab.root), 0o700);
    for d in [
        "bin", "core", "snapshot", "desk", "backups", "service", "logs",
    ] {
        assert_eq!(mode(&lab.p(d)), 0o700, "{d}");
    }
    let core = std::fs::read_to_string(lab.p("core/foundation.conf")).unwrap();
    assert_eq!(
        core,
        format!(
            "# Core config written by onboard. One setting per line; a path cannot hold whitespace or a hash sign.\n\
             # Core publishes the read-only desk-v1 snapshot here; the Desk reads the same file.\n\
             snapshot-file {}/snapshot/snapshot.json\n",
            lab.h()
        )
    );
    let desk = std::fs::read_to_string(lab.p("desk/desk.conf")).unwrap();
    assert_eq!(
        desk,
        format!(
            "# Desk config written by onboard. One setting per line; a path cannot hold whitespace or a hash sign.\n\
             # The Desk reads Core's snapshot read only and writes only its own database.\n\
             snapshot {h}/snapshot/snapshot.json\ndb {h}/desk/desk.db\nlisten 127.0.0.1:10002\nadvisor shadow\n",
            h = lab.h()
        )
    );
    for f in ["core/foundation.conf", "desk/desk.conf"] {
        assert_eq!(mode(&lab.p(f)), 0o600, "{f}");
    }
    let units = if cfg!(target_os = "macos") {
        ["service/launchd-core.plist", "service/launchd-desk.plist"]
    } else {
        [
            "service/systemd-core.service",
            "service/systemd-desk.service",
        ]
    };
    for u in units {
        assert_eq!(mode(&lab.p(u)), 0o600, "{u}");
        let t = std::fs::read_to_string(lab.p(u)).unwrap();
        assert!(!t.contains("{{"), "{u}: a placeholder is left");
    }
    for absent in [
        "core/foundation.db",
        "core/foundation.db.holders",
        "core/owner.token",
        "desk/desk.db",
    ] {
        assert!(!lab.p(absent).exists(), "{absent} was created");
    }
    // The generated Desk file is one the real Desk parser accepts, listening on loopback only.
    let cfg = endora_desk::config::parse_config(&desk).unwrap();
    assert!(endora_desk::config::resolve_listen(&cfg.listen).is_ok());
    assert!(cfg.models.is_empty());
}

#[test]
fn a_second_onboard_is_io_exists_exit_2_and_every_byte_is_kept() {
    let lab = Lab::new("again");
    lab.onboard();
    let conf = lab.p("desk/desk.conf");
    std::fs::write(&conf, "snapshot /x\ndb /y\n# the owner edited this\n").unwrap();
    chmod(&conf, 0o600);
    let before = tree(&lab.root);
    let o = run(&["onboard", "--home", lab.h()]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(o.stdout.is_empty());
    assert!(String::from_utf8_lossy(&o.stderr).contains("error: IO_EXISTS"));
    assert_eq!(tree(&lab.root), before);
}

#[test]
fn onboard_refuses_unsafe_homes_with_a_fixed_code_and_creates_nothing() {
    let lab = Lab::new("unsafe");
    let base = lab.parent.to_str().unwrap().to_owned();
    let cases: Vec<(String, &str)> = vec![
        (format!("{base}/with space"), "PATH_WHITESPACE"),
        (format!("{base}/with#hash"), "PATH_HASH"),
        ("relative/endora".to_owned(), "PATH_NOT_ABSOLUTE"),
        (format!("{base}/a/../endora"), "PATH_DOTDOT"),
        (format!("{base}//endora"), "PATH_NOT_NORMAL"),
        (format!("{base}/endora/"), "PATH_NOT_NORMAL"),
        (format!("{base}/pct%h"), "PATH_CHAR_NOT_ALLOWED"),
        (format!("{base}/no-parent/endora"), "PARENT_MISSING"),
        (String::new(), "PATH_EMPTY"),
    ];
    for (home, want) in &cases {
        let before = tree(&lab.parent);
        let o = run(&["onboard", "--home", home]);
        assert_eq!(o.status.code(), Some(1), "{home}: {}", text(&o));
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(
            err.contains("refused: ") && err.contains(want),
            "{home}: {err}"
        );
        assert!(!err.contains(&base), "the path was echoed: {err}");
        assert_eq!(tree(&lab.parent), before, "{home}: something was created");
    }
    // A symlinked home (or a symlinked parent) is refused.
    let real = lab.parent.join("real");
    std::fs::create_dir(&real).unwrap();
    chmod(&real, 0o700);
    std::os::unix::fs::symlink(&real, lab.parent.join("link")).unwrap();
    for home in [format!("{base}/link"), format!("{base}/link/endora")] {
        let o = run(&["onboard", "--home", &home]);
        assert_eq!(o.status.code(), Some(1), "{home}");
        assert!(String::from_utf8_lossy(&o.stderr).contains("PATH_SYMLINK"));
    }
    assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
    // An existing root that others can write is refused, never chmod-ed.
    std::fs::create_dir(&lab.root).unwrap();
    chmod(&lab.root, 0o777);
    let o = run(&["onboard", "--home", lab.h()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("ROOT_WRITABLE"));
    assert_eq!(mode(&lab.root), 0o777);
    assert_eq!(std::fs::read_dir(&lab.root).unwrap().count(), 0);
}

#[test]
fn onboard_refuses_loose_pre_existing_layout_directories_before_creating_anything() {
    for (name, setup, want) in [
        ("core777", "core:777", "DIR_MODE"),
        ("core750", "core:750", "DIR_MODE"),
        ("core755", "core:755", "DIR_MODE"),
        ("desksym", "desk:symlink", "DIR_SYMLINK"),
        ("deskfile", "desk:file", "DIR_NOT_DIR"),
    ] {
        let lab = Lab::new(name);
        std::fs::create_dir(&lab.root).unwrap();
        chmod(&lab.root, 0o700);
        let (dir, how) = setup.split_once(':').unwrap();
        let p = lab.p(dir);
        match how {
            "symlink" => {
                let victim = lab.parent.join("victim");
                std::fs::create_dir(&victim).unwrap();
                std::os::unix::fs::symlink(&victim, &p).unwrap();
            }
            "file" => std::fs::write(&p, "x").unwrap(),
            octal => {
                std::fs::create_dir(&p).unwrap();
                chmod(&p, u32::from_str_radix(octal, 8).unwrap());
            }
        }
        let before = tree(&lab.parent);
        let o = run(&["onboard", "--home", lab.h()]);
        assert_eq!(o.status.code(), Some(1), "{name}: {}", text(&o));
        assert!(
            String::from_utf8_lossy(&o.stderr).contains(want),
            "{name}: {}",
            text(&o)
        );
        assert_eq!(tree(&lab.parent), before, "{name}: something was created");
    }
}

// ------------------------------------------------------------------------------------- doctor

#[test]
fn doctor_before_init_warns_creates_nothing_prints_no_path_and_is_deterministic() {
    let lab = Lab::new("doctor-fresh");
    lab.onboard();
    let before = tree(&lab.parent);
    let (code, doc, out) = lab.doctor(&[]);
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(doc["schema"], "endora-doctor-v1");
    assert_eq!(doc["status"], "warn", "{out}");
    assert!(codes(&doc, "core.token").contains(&"TOKEN_MISSING_PREINIT".to_owned()));
    assert!(codes(&doc, "core.db").contains(&"DB_ABSENT_PREINIT".to_owned()));
    assert!(
        codes(&doc, "desk.config").contains(&"DESK_BINARY_ABSENT".to_owned()),
        "{out}"
    );
    for id in [
        "home.path",
        "home.root",
        "home.layout",
        "home.tree",
        "cross.snapshot",
        "cross.paths",
        "desk.listen",
        "service.units",
    ] {
        assert_eq!(status(&doc, id), "pass", "{id}: {out}");
    }
    assert_eq!(status(&doc, "models.live"), "skipped");
    assert!(
        !out.contains(lab.parent.to_str().unwrap()),
        "a path was printed: {out}"
    );
    assert!(out.is_ascii() && out.lines().count() == 1);
    assert_eq!(tree(&lab.parent), before, "doctor changed the tree");
    for absent in ["core/foundation.db", "core/foundation.db.holders"] {
        assert!(!lab.p(absent).exists(), "{absent}");
    }
    let (_, _, again) = lab.doctor(&[]);
    assert_eq!(out, again, "not byte-identical on a repeat run");
    // The human report: a header line and one line per check, no path.
    let o = run(&["doctor", "--home", lab.h()]);
    let human = String::from_utf8(o.stdout).unwrap();
    assert!(human.starts_with("doctor: WARN ("), "{human}");
    assert!(human.contains("[PASS] home.path"), "{human}");
    assert!(!human.contains(lab.parent.to_str().unwrap()));
    // --strict turns the warnings into a failure.
    let o = run(&["doctor", "--home", lab.h(), "--strict"]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn the_new_verbs_never_take_the_database_options_and_need_no_database() {
    let lab = Lab::new("no-db");
    lab.onboard();
    let db = lab.p("core/foundation.db");
    for args in [
        vec!["--db", db.to_str().unwrap(), "doctor", "--home", lab.h()],
        vec!["doctor", "--home", lab.h(), "--config", "/x"],
        vec!["onboard", "--home", lab.h(), "--token-file", "/x"],
        vec![
            "models",
            "discover",
            "--target",
            "ollama=127.0.0.1:1",
            "--db",
            "/x",
        ],
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(1), "{args:?}: {}", text(&o));
        assert!(!db.exists(), "{args:?} created the database");
    }
    // An unknown option is a usage error naming the option, nothing is opened.
    let o = run(&["doctor", "--home", lab.h(), "--repair"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--repair"));
    // ENDORA_FOUNDATION_DB in the environment is ignored by the new verbs.
    let o = Command::new(BIN)
        .args(["doctor", "--home", lab.h(), "--json"])
        .env_clear()
        .envs([("ENDORA_FOUNDATION_DB", &db)])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(!db.exists());
    assert!(!lab.p("core/foundation.db.holders").exists());
    // --help lists the verbs; per-verb help needs no database either.
    let o = run(&["--help"]);
    let help = String::from_utf8(o.stdout).unwrap();
    for verb in ["onboard", "doctor", "models discover", "models add"] {
        assert!(help.contains(verb), "help lacks {verb}");
    }
    let o = run(&["doctor", "--help"]);
    assert_eq!(o.status.code(), Some(0));
}

#[test]
fn the_home_comes_from_endora_home_or_the_platform_default_and_empty_is_refused() {
    let lab = Lab::new("env-home");
    lab.onboard();
    let o = Command::new(BIN)
        .args(["doctor", "--json"])
        .env_clear()
        .envs([("ENDORA_HOME", lab.h())])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let o = Command::new(BIN)
        .args(["doctor", "--json"])
        .env_clear()
        .envs([("ENDORA_HOME", "")])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(codes(&doc, "home.path").contains(&"PATH_EMPTY".to_owned()));
    // The Linux default: $XDG_DATA_HOME/endora when absolute.
    if !cfg!(target_os = "macos") {
        let xdg = lab.parent.join("xdg");
        std::fs::create_dir(&xdg).unwrap();
        chmod(&xdg, 0o700);
        let o = Command::new(BIN)
            .args(["onboard"])
            .env_clear()
            .envs([("HOME", &lab.parent)])
            .envs([("XDG_DATA_HOME", &xdg)])
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(0), "{}", text(&o));
        assert!(xdg.join("endora/desk/desk.conf").exists());
    }
}

#[test]
fn doctor_fails_a_loose_owner_token_without_ever_opening_it() {
    let lab = Lab::new("token");
    lab.onboard();
    let token = lab.p("core/owner.token");
    std::fs::write(&token, "a-secret-token-value-never-printed").unwrap();
    for (m, want) in [
        (0o644, "fail"),
        (0o640, "fail"),
        (0o604, "fail"),
        (0o660, "fail"),
        (0o777, "fail"),
        (0o700, "fail"),
        (0o000, "fail"),
        (0o600, "pass"),
        (0o400, "pass"),
    ] {
        chmod(&token, m);
        let (_, doc, out) = lab.doctor(&[]);
        assert_eq!(status(&doc, "core.token"), want, "{m:o}: {out}");
        if want == "fail" {
            assert!(
                codes(&doc, "core.token").contains(&"TOKEN_MODE".to_owned()),
                "{m:o}"
            );
        }
        assert!(!out.contains("a-secret-token"), "the token leaked");
    }
    chmod(&token, 0o600);
    std::fs::write(&token, "").unwrap();
    let (_, doc, _) = lab.doctor(&[]);
    assert!(codes(&doc, "core.token").contains(&"TOKEN_EMPTY".to_owned()));
}

#[test]
fn doctor_compares_the_database_with_the_linked_schema_version_not_a_literal() {
    let lab = Lab::new("schema");
    lab.onboard();
    let db = lab.p("core/foundation.db");
    let token = lab.p("core/owner.token");
    let o = run(&[
        "--db",
        db.to_str().unwrap(),
        "init",
        "--token-out",
        token.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    chmod(&db, 0o600);
    let want = schema_version();
    let (_, doc, out) = lab.doctor(&[]);
    let c = check(&doc, "core.db");
    assert_eq!(c["detail"]["expected"].as_u64(), Some(want), "{out}");
    assert_eq!(c["detail"]["found"].as_u64(), Some(want), "{out}");
    assert_eq!(c["status"], "pass", "{out}");
    assert_eq!(status(&doc, "core.token"), "pass", "{out}");
    // One newer: DB_NEWER (fail). One older: DB_OLDER (warn). The header is big-endian at 60.
    let original = std::fs::read(&db).unwrap();
    for (found, code, st) in [
        (want + 1, "DB_NEWER", "fail"),
        (want - 1, "DB_OLDER", "warn"),
    ] {
        let mut bytes = original.clone();
        bytes[60..64].copy_from_slice(&u32::try_from(found).unwrap().to_be_bytes());
        std::fs::write(&db, &bytes).unwrap();
        let (_, doc, out) = lab.doctor(&[]);
        assert!(codes(&doc, "core.db").contains(&code.to_owned()), "{out}");
        assert_eq!(status(&doc, "core.db"), st, "{out}");
    }
    std::fs::write(&db, b"not a database at all, just some bytes padded out to one hundred bytes long......................").unwrap();
    let (_, doc, _) = lab.doctor(&[]);
    assert!(codes(&doc, "core.db").contains(&"DB_NOT_SQLITE".to_owned()));
}

#[test]
fn doctor_reads_the_desk_schema_through_the_real_desk_store_without_writing() {
    let lab = Lab::new("deskdb");
    lab.onboard();
    let db = lab.p("desk/desk.db");
    drop(endora_desk::store::DeskStore::open(&db).unwrap());
    chmod(&db, 0o600);
    let before = tree(&lab.root);
    let (_, doc, out) = lab.doctor(&[]);
    assert_eq!(status(&doc, "desk.db"), "pass", "{out}");
    assert_eq!(check(&doc, "desk.db")["detail"]["found"], 1);
    assert_eq!(tree(&lab.root), before, "reading desk.db changed the tree");
    std::fs::write(&db, b"SQLite format 3\0garbage that is not a database").unwrap();
    let (_, doc, _) = lab.doctor(&[]);
    assert!(codes(&doc, "desk.db").contains(&"DESKDB_NOT_SQLITE".to_owned()));
}

#[test]
fn doctor_catches_snapshot_drift_swaps_escapes_and_symlinks() {
    let lab = Lab::new("cross");
    lab.onboard();
    let h = lab.h().to_owned();
    // A path beside the home that no link crosses (on macOS `/tmp` is itself a link, which is
    // SNAPSHOT_PATH_UNSAFE before containment is judged).
    let outside = format!("{}/snapshot.json", lab.parent.display());
    let desk = lab.p("desk/desk.conf");
    let core = lab.p("core/foundation.conf");
    let set = |p: &Path, t: &str| {
        std::fs::write(p, t).unwrap();
        chmod(p, 0o600);
    };
    let good_core = format!("snapshot-file {h}/snapshot/snapshot.json\n");
    let cases: Vec<(String, String, &str, &str)> = vec![
        (
            good_core.clone(),
            format!("snapshot {h}/snapshot/other.json\ndb {h}/desk/desk.db\n"),
            "cross.snapshot",
            "SNAPSHOT_MISMATCH",
        ),
        (
            good_core.clone(),
            format!("snapshot-file {h}/snapshot/snapshot.json\ndb {h}/desk/desk.db\n"),
            "cross.snapshot",
            "SNAPSHOT_KEYWORD_SWAPPED",
        ),
        (
            format!("snapshot {h}/snapshot/snapshot.json\n"),
            format!("snapshot {h}/snapshot/snapshot.json\ndb {h}/desk/desk.db\n"),
            "cross.snapshot",
            "SNAPSHOT_KEYWORD_SWAPPED",
        ),
        (
            format!("snapshot-file {h}/snapshot/../core/owner.token\n"),
            format!("snapshot {h}/snapshot/../core/owner.token\ndb {h}/desk/desk.db\n"),
            "cross.snapshot",
            "SNAPSHOT_PATH_UNSAFE",
        ),
        (
            good_core.clone(),
            format!("snapshot {h}/snapshot/snapshot.json\ndb {h}/desk/../../outside.db\n"),
            "cross.paths",
            "DESK_DB_PATH_UNSAFE",
        ),
        (
            good_core.clone(),
            format!("snapshot {h}/snapshot/snapshot.json\ndb {h}/core/desk.db\n"),
            "cross.paths",
            "DESK_DB_OUTSIDE_HOME",
        ),
        (
            good_core.clone(),
            format!("snapshot {h}/snapshot/snapshot.json\ndb {h}/desk\n"),
            "cross.paths",
            "DESK_DB_OUTSIDE_HOME",
        ),
        (
            good_core.clone(),
            format!("snapshot {h}/snapshot/snapshot.json\ndb {h}//desk/desk.db\n"),
            "cross.paths",
            "DESK_DB_PATH_UNSAFE",
        ),
        (
            format!("snapshot-file {outside}\n"),
            format!("snapshot {outside}\ndb {h}/desk/desk.db\n"),
            "cross.snapshot",
            "SNAPSHOT_OUTSIDE_HOME",
        ),
        (
            format!("{good_core}snapshot-file {h}/snapshot/snapshot.json\n"),
            format!("snapshot {h}/snapshot/snapshot.json\ndb {h}/desk/desk.db\n"),
            "cross.snapshot",
            "CORE_SNAPSHOT_DUPLICATE",
        ),
        (
            format!("{good_core}notice-file {h}/core/../../notices.log\n"),
            format!("snapshot {h}/snapshot/snapshot.json\ndb {h}/desk/desk.db\n"),
            "cross.paths",
            "NOTICE_PATH_UNSAFE",
        ),
        (
            good_core.clone(),
            format!(
                "snapshot {h}/snapshot/snapshot.json\ndb {h}/desk/desk.db\nenvelope-dir //a/b\n"
            ),
            "cross.paths",
            "ENVELOPE_PATH_UNSAFE",
        ),
        (
            good_core.clone(),
            format!(
                "snapshot {h}/snapshot/snapshot.json\ndb {h}/desk/desk.db\nlisten 0.0.0.0:10002\n"
            ),
            "desk.listen",
            "LISTEN_NOT_LOOPBACK",
        ),
        (
            good_core.clone(),
            format!(
                "snapshot {h}/snapshot/snapshot.json\ndb {h}/desk/desk.db\nlisten [127.0.0.1]:10002\n"
            ),
            "desk.listen",
            "LISTEN_FORMAT",
        ),
        (
            good_core.clone(),
            format!(
                "snapshot {h}/snapshot/snapshot.json\ndb {h}/desk/desk.db\nlisten [::1]:10002\n"
            ),
            "desk.listen",
            "OK",
        ),
        (
            "bogus line\n".to_owned(),
            format!("snapshot {h}/snapshot/snapshot.json\ndb {h}/desk/desk.db\n"),
            "core.config",
            "CONF_UNKNOWN_LINE",
        ),
    ];
    for (c, d, id, want) in &cases {
        set(&core, c);
        set(&desk, d);
        let (_, doc, out) = lab.doctor(&[]);
        assert!(
            codes(&doc, id).contains(&(*want).to_owned()),
            "{id} {want}: {out}"
        );
        assert!(!out.contains(&h), "a path was printed: {out}");
    }
    // A symbolic link inside snapshot/ makes the configured path unsafe (judged before containment).
    set(&core, &good_core);
    set(
        &desk,
        &format!("snapshot {h}/snapshot/s/snapshot.json\ndb {h}/desk/desk.db\n"),
    );
    set(
        &core,
        &format!("snapshot-file {h}/snapshot/s/snapshot.json\n"),
    );
    std::os::unix::fs::symlink(lab.p("core"), lab.p("snapshot/s")).unwrap();
    let (_, doc, out) = lab.doctor(&[]);
    assert!(
        codes(&doc, "cross.snapshot").contains(&"SNAPSHOT_PATH_UNSAFE".to_owned()),
        "{out}"
    );
    assert!(
        codes(&doc, "home.tree").contains(&"TREE_SYMLINK".to_owned()),
        "{out}"
    );
}

#[test]
fn doctor_revalidates_rendered_units_against_this_home() {
    if cfg!(target_os = "macos") {
        return;
    }
    let lab = Lab::new("units");
    lab.onboard();
    let desk = lab.p("service/systemd-desk.service");
    let core = lab.p("service/systemd-core.service");
    let original_desk = std::fs::read_to_string(&desk).unwrap();
    let original_core = std::fs::read_to_string(&core).unwrap();
    let h = lab.h();
    let edits: Vec<(&Path, String, &str)> = vec![
        (
            &desk,
            original_desk.replace(
                "[Install]",
                &format!("Environment=ENDORA_OWNER_TOKEN_FILE={h}/core/owner.token\n[Install]"),
            ),
            "UNIT_ENV_NOT_ALLOWED",
        ),
        (
            &desk,
            original_desk
                .replace("InaccessiblePaths=", "InaccessiblePaths=\nX=")
                .replace("X=", "InaccessiblePaths=x"),
            "UNIT_EMPTY_VALUE",
        ),
        (
            &core,
            original_core.replace("[Install]", "NoNewPrivileges=false\n[Install]"),
            "UNIT_DUPLICATE_KEY",
        ),
        (
            &core,
            original_core.replace("[Install]", "BindPaths=/\n[Install]"),
            "UNIT_KEY_NOT_ALLOWED",
        ),
        (
            &core,
            original_core.replace("[Install]", "User=root\n[Install]"),
            "UNIT_KEY_NOT_ALLOWED",
        ),
        (
            &core,
            original_core.replace("[Install]", "EnvironmentFile=/x\n[Install]"),
            "UNIT_ENV_NOT_ALLOWED",
        ),
        (
            &core,
            original_core.replace("serve --every 60", "serve --every 60 %h"),
            "UNIT_SPECIFIER",
        ),
        (
            &core,
            original_core.replace(h, "/srv/other"),
            "UNIT_HOME_MISMATCH",
        ),
        (
            &desk,
            original_desk.replace("InaccessiblePaths=", "ReadWritePaths=x\nY="),
            "UNIT_DUPLICATE_KEY",
        ),
        (
            &core,
            original_core
                .replace("NoNewPrivileges=true\n", "")
                .replace("[Unit]\n", "[Unit]\nNoNewPrivileges=true\n"),
            "UNIT_HARDENING_MISSING",
        ),
    ];
    for (file, text, want) in &edits {
        std::fs::write(file, text).unwrap();
        chmod(file, 0o600);
        let (code, doc, out) = lab.doctor(&[]);
        assert_eq!(code, Some(1), "{want}: {out}");
        assert!(
            codes(&doc, "service.units").contains(&(*want).to_owned()),
            "{want}: {out}"
        );
        std::fs::write(&desk, &original_desk).unwrap();
        std::fs::write(&core, &original_core).unwrap();
    }
    chmod(&desk, 0o666);
    let (_, doc, _) = lab.doctor(&[]);
    assert!(codes(&doc, "service.units").contains(&"UNIT_FILE_MODE".to_owned()));
}

/// A stand-in `endora-desk` that records its environment and arguments, then prints `reply`.
fn fake_desk(lab: &Lab, reply: &str, exit: i32) -> PathBuf {
    let marker = lab.parent.join("desk-ran");
    let _ = std::fs::remove_file(&marker);
    let bin = lab.p("bin/endora-desk");
    let script = format!(
        "#!/bin/sh\nenv > {m}.vars\necho \"$@\" > {m}\nprintf '%s\\n' '{reply}'\nexit {exit}\n",
        m = marker.display()
    );
    std::fs::write(&bin, script).unwrap();
    chmod(&bin, 0o700);
    marker
}

#[test]
fn doctor_asks_the_installed_desk_to_check_its_own_config_with_a_fixed_argv_and_no_environment() {
    let lab = Lab::new("desk-check");
    lab.onboard();
    let marker = fake_desk(
        &lab,
        &format!(
            r#"{{"db":"{h}/desk/desk.db","envelope_dir":null,"listen":"127.0.0.1:10002","model_count":0,"ok":true,"owner_lines":false,"schema":"desk-config-v1","snapshot":"{h}/snapshot/snapshot.json"}}"#,
            h = lab.h()
        ),
        0,
    );
    let (_, doc, out) = Command::new(BIN)
        .args(["doctor", "--home", lab.h(), "--json"])
        .env_clear()
        .envs([("ENDORA_OWNER_TOKEN", "must-not-reach-the-desk")])
        .envs([("HOME", &lab.parent)])
        .output()
        .map(|o| {
            let s = String::from_utf8(o.stdout).unwrap();
            (
                o.status.code(),
                serde_json::from_str::<serde_json::Value>(s.trim()).unwrap(),
                s,
            )
        })
        .unwrap();
    assert_eq!(status(&doc, "desk.config"), "pass", "{out}");
    let argv = std::fs::read_to_string(&marker).unwrap();
    assert_eq!(
        argv.trim(),
        format!("--check-config {}/desk/desk.conf --json", lab.h())
    );
    let env = std::fs::read_to_string(marker.with_extension("vars")).unwrap();
    for banned in ["ENDORA", "HOME=", "must-not-reach"] {
        assert!(!env.contains(banned), "the Desk got `{banned}`: {env}");
    }
    // A refusal from the Desk is reported with its code and line, never its text.
    fake_desk(
        &lab,
        r#"{"code":"CONF_DUPLICATE","line":3,"ok":false,"schema":"desk-config-v1"}"#,
        1,
    );
    let (code, doc, out) = lab.doctor(&[]);
    assert_eq!(code, Some(1));
    assert!(
        codes(&doc, "desk.config").contains(&"CONF_DUPLICATE".to_owned()),
        "{out}"
    );
    assert_eq!(check(&doc, "desk.config")["detail"]["line"], 3);
    // Garbage, a contradiction between exit code and answer, or a non-CONF code: invalid output.
    for (reply, exit) in [
        ("not json", 0),
        (
            r#"{"code":"CONF_X","line":1,"ok":false,"schema":"desk-config-v1"}"#,
            0,
        ),
        (
            r#"{"code":"rm -rf","line":1,"ok":false,"schema":"desk-config-v1"}"#,
            1,
        ),
        (r#"{"ok":true,"schema":"desk-config-v1"}"#, 0),
        (
            r#"{"ok":true,"schema":"other","snapshot":"a","db":"b","listen":"c","model_count":0,"owner_lines":false,"envelope_dir":null}"#,
            0,
        ),
    ] {
        fake_desk(&lab, reply, exit);
        let (_, doc, out) = lab.doctor(&[]);
        assert!(
            codes(&doc, "desk.config").contains(&"DESK_BINARY_OUTPUT_INVALID".to_owned()),
            "{reply}: {out}"
        );
    }
    // An unsafe binary (or a loose bin/ directory) is refused without being run.
    for (bin_mode, dir_mode) in [
        (0o777, 0o700),
        (0o722, 0o700),
        (0o700, 0o755),
        // A set-user-id or set-group-id bit is no way to be "not writable by others" (N4).
        (0o4700, 0o700),
        (0o2700, 0o700),
    ] {
        let marker = fake_desk(&lab, "{}", 0);
        own_group(&lab.p("bin/endora-desk"));
        chmod(&lab.p("bin/endora-desk"), bin_mode);
        assert_eq!(
            mode(&lab.p("bin/endora-desk")),
            bin_mode,
            "the system dropped a mode bit the case needs"
        );
        chmod(&lab.p("bin"), dir_mode);
        let (_, doc, out) = lab.doctor(&[]);
        assert!(
            codes(&doc, "desk.config").contains(&"DESK_BINARY_UNSAFE".to_owned()),
            "{bin_mode:o} {dir_mode:o}: {out}"
        );
        assert!(!marker.exists(), "an unsafe binary was run");
        chmod(&lab.p("bin"), 0o700);
    }
    std::fs::remove_file(lab.p("bin/endora-desk")).unwrap();
    std::os::unix::fs::symlink("/bin/true", lab.p("bin/endora-desk")).unwrap();
    let (_, doc, _) = lab.doctor(&[]);
    assert!(codes(&doc, "desk.config").contains(&"DESK_BINARY_UNSAFE".to_owned()));
}

#[test]
fn doctor_runs_the_real_desk_check_config_end_to_end() {
    let real = Path::new(BIN).with_file_name("endora-desk");
    if !real.exists() {
        eprintln!("SKIPPED: the endora-desk binary was not built beside endora-foundation");
        return;
    }
    let lab = Lab::new("real-desk");
    lab.onboard();
    std::fs::copy(&real, lab.p("bin/endora-desk")).unwrap();
    chmod(&lab.p("bin/endora-desk"), 0o700);
    let (_, doc, out) = lab.doctor(&[]);
    assert_eq!(status(&doc, "desk.config"), "pass", "{out}");
    let conf = lab.p("desk/desk.conf");
    let mut t = std::fs::read_to_string(&conf).unwrap();
    t.push_str("advisor visible\n");
    std::fs::write(&conf, t).unwrap();
    let (_, doc, out) = lab.doctor(&[]);
    assert!(
        codes(&doc, "desk.config").contains(&"CONF_DUPLICATE".to_owned()),
        "{out}"
    );
    assert_eq!(check(&doc, "desk.config")["detail"]["line"], 7, "{out}");
}

// ------------------------------------------------------------------------------------- models

/// A loopback mock that answers every connection with `reply` and records each request.
struct Mock {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

fn mock(reply: Vec<u8>) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = Arc::clone(&seen);
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut c) = conn else { continue };
            let _ = c.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = Vec::new();
            let mut b = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match c.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&b[..n]),
                }
            }
            s.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf).into_owned());
            let _ = c.write_all(&reply);
        }
    });
    Mock { port, seen }
}

fn http(body: &str, extra: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn hits(m: &Mock) -> usize {
    m.seen.lock().unwrap().len()
}

#[test]
fn discover_lists_loopback_models_with_one_plain_get_and_writes_nothing() {
    let ollama = mock(http(
        r#"{"models":[{"name":"small-model:1b"},{"name":"bad id\u001b[31m"}]}"#,
        "",
    ));
    let llama = mock(http(
        r#"{"data":[{"id":"q4-model","owned_by":"llamacpp"}]}"#,
        "",
    ));
    let o = run(&[
        "models",
        "discover",
        "--target",
        &format!("ollama=127.0.0.1:{}", ollama.port),
        "--target",
        &format!("llama-or-mlx=127.0.0.1:{}", llama.port),
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let out = String::from_utf8(o.stdout).unwrap();
    assert!(
        out.contains(&format!(
            "model ollama-1 127.0.0.1:{} small-model:1b",
            ollama.port
        )),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "model llama-server-1 127.0.0.1:{} q4-model",
            llama.port
        )),
        "{out}"
    );
    assert!(out.contains("entry 2 refused: "), "{out}");
    assert!(
        !out.contains("bad id") && !out.contains('\u{1b}'),
        "a hostile id was echoed: {out}"
    );
    for m in [&ollama, &llama] {
        let seen = m.seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "one request per probe");
        let req = &seen[0];
        assert!(req.starts_with("GET /"), "{req}");
        let lower = req.to_lowercase();
        for banned in ["authorization", "cookie", "content-length"] {
            assert!(!lower.contains(banned), "{req}");
        }
        assert!(lower.contains("connection: close"), "{req}");
    }
    assert!(ollama.seen.lock().unwrap()[0].starts_with("GET /api/tags HTTP/1.1"));
    assert!(llama.seen.lock().unwrap()[0].starts_with("GET /v1/models HTTP/1.1"));
    // JSON output: one line, schema, no hostile id.
    let o = run(&[
        "models",
        "discover",
        "--json",
        "--target",
        &format!("ollama=127.0.0.1:{}", ollama.port),
    ]);
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(doc["schema"], "endora-discovery-v1");
}

#[test]
fn discover_refuses_redirects_auth_oversize_and_bad_json_with_fixed_codes() {
    let elsewhere = mock(http("{}", ""));
    let redirect = mock(
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/v1/models\r\nContent-Length: 0\r\n\r\n",
            elsewhere.port
        )
        .into_bytes(),
    );
    let auth = mock(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_vec());
    let big = mock(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n".to_vec());
    let bad = mock(http("{not json", ""));
    let shape = mock(http(r#"{"data":"nope"}"#, ""));
    for (m, want) in [
        (&redirect, "REDIRECT_REFUSED"),
        (&auth, "AUTH_REQUIRED"),
        (&big, "BODY_TOO_LARGE"),
        (&bad, "JSON_INVALID"),
        (&shape, "SHAPE_INVALID"),
    ] {
        let o = run(&[
            "models",
            "discover",
            "--target",
            &format!("openai-compat=127.0.0.1:{}", m.port),
        ]);
        assert_eq!(o.status.code(), Some(1), "{want}: {}", text(&o));
        assert!(
            String::from_utf8_lossy(&o.stdout).contains(want),
            "{want}: {}",
            text(&o)
        );
    }
    assert_eq!(hits(&elsewhere), 0, "a redirect was followed");
}

#[test]
fn discover_refuses_every_target_that_is_not_exactly_127_0_0_1_before_any_socket() {
    let m = mock(http(r#"{"data":[]}"#, ""));
    let p = m.port;
    for target in [
        format!("0.0.0.0:{p}"),
        format!("localhost:{p}"),
        format!("[::1]:{p}"),
        format!("::1:{p}"),
        format!("127.0.0.2:{p}"),
        format!("127.1:{p}"),
        format!("192.0.2.10:{p}"),
        format!("[::ffff:127.0.0.1]:{p}"),
        format!("user@127.0.0.1:{p}"),
        format!("127.0.0.1:{p}/x"),
        "127.0.0.1:0".to_owned(),
        format!("127.0.0.1:0{p}"),
        format!("127.0.0.1:+{p}"),
        "127.0.0.1:65536".to_owned(),
        "127.0.0.1".to_owned(),
        format!("example.com:{p}"),
    ] {
        let o = run(&[
            "models",
            "discover",
            "--target",
            &format!("openai-compat={target}"),
        ]);
        assert_eq!(o.status.code(), Some(1), "{target}: {}", text(&o));
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(out.contains("refused TARGET_REFUSED"), "{target}: {out}");
        assert!(!out.contains(&target), "the target was echoed: {out}");
    }
    assert_eq!(hits(&m), 0, "a refused target was contacted");
}

#[test]
fn models_add_needs_yes_rechecks_the_server_and_writes_exactly_one_validated_line() {
    let lab = Lab::new("add");
    lab.onboard();
    let m = mock(http(
        r#"{"data":[{"id":"small-model"},{"id":"other"}]}"#,
        "",
    ));
    let target = format!("openai-compat=127.0.0.1:{}", m.port);
    let conf = lab.p("desk/desk.conf");
    let before = std::fs::read(&conf).unwrap();
    let o = run(&[
        "models",
        "add",
        "--home",
        lab.h(),
        "--target",
        &target,
        "--model-id",
        "small-model",
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("APPROVAL_REQUIRED"));
    assert_eq!(hits(&m), 0, "no network call without --yes");
    assert_eq!(std::fs::read(&conf).unwrap(), before);
    let o = run(&[
        "models",
        "add",
        "--home",
        lab.h(),
        "--target",
        &target,
        "--model-id",
        "not-served",
        "--yes",
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("MODEL_NOT_SERVED"));
    assert_eq!(std::fs::read(&conf).unwrap(), before);
    let o = run(&[
        "models",
        "add",
        "--home",
        lab.h(),
        "--target",
        &target,
        "--model-id",
        "x;rm",
        "--yes",
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&o.stderr).contains("x;rm"));
    let o = run(&[
        "models",
        "add",
        "--home",
        lab.h(),
        "--target",
        &target,
        "--model-id",
        "small-model",
        "--option",
        "no-thinking",
        "--yes",
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let after = std::fs::read_to_string(&conf).unwrap();
    let line = format!(
        "model openai-compat-1 127.0.0.1:{} small-model no-thinking",
        m.port
    );
    assert_eq!(
        after,
        format!("{}{line}\n", String::from_utf8(before).unwrap())
    );
    assert_eq!(mode(&conf), 0o600);
    let cfg = endora_desk::config::parse_config(&after).unwrap();
    assert_eq!(cfg.models.len(), 1);
    assert!(cfg.models[0].no_thinking);
    // A second add numbers the label on.
    let o = run(&[
        "models",
        "add",
        "--home",
        lab.h(),
        "--target",
        &target,
        "--model-id",
        "other",
        "--yes",
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(
        std::fs::read_to_string(&conf)
            .unwrap()
            .contains("model openai-compat-2 ")
    );
}

#[test]
fn models_add_refuses_a_symlinked_or_loose_chain_before_reading_or_any_network_call() {
    let m = mock(http(r#"{"data":[{"id":"small-model"}]}"#, ""));
    let target = format!("openai-compat=127.0.0.1:{}", m.port);
    // desk/ is a symlink to a victim directory outside the home.
    let lab = Lab::new("add-symlink");
    lab.onboard();
    let victim = lab.parent.join("victim");
    std::fs::create_dir(&victim).unwrap();
    chmod(&victim, 0o700);
    std::fs::write(victim.join("desk.conf"), "snapshot /a\ndb /b\n").unwrap();
    chmod(&victim.join("desk.conf"), 0o600);
    std::fs::remove_dir_all(lab.p("desk")).unwrap();
    std::os::unix::fs::symlink(&victim, lab.p("desk")).unwrap();
    let o = run(&[
        "models",
        "add",
        "--home",
        lab.h(),
        "--target",
        &target,
        "--model-id",
        "small-model",
        "--yes",
    ]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("PATH_SYMLINK"),
        "{}",
        text(&o)
    );
    assert_eq!(
        std::fs::read_to_string(victim.join("desk.conf")).unwrap(),
        "snapshot /a\ndb /b\n"
    );
    // desk/ open to everyone.
    let lab2 = Lab::new("add-loose");
    lab2.onboard();
    chmod(&lab2.p("desk"), 0o777);
    let o = run(&[
        "models",
        "add",
        "--home",
        lab2.h(),
        "--target",
        &target,
        "--model-id",
        "small-model",
        "--yes",
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("DIR_MODE"));
    // desk.conf itself loose.
    chmod(&lab2.p("desk"), 0o700);
    chmod(&lab2.p("desk/desk.conf"), 0o644);
    let o = run(&[
        "models",
        "add",
        "--home",
        lab2.h(),
        "--target",
        &target,
        "--model-id",
        "small-model",
        "--yes",
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("CONF_MODE"));
    assert_eq!(
        hits(&m),
        0,
        "the server was asked before the chain was checked"
    );
    // A desk.conf that is not UTF-8 ends with a fixed code (no panic), after the chain checks.
    chmod(&lab2.p("desk/desk.conf"), 0o600);
    std::fs::write(lab2.p("desk/desk.conf"), b"snapshot /a\ndb /\xff\n").unwrap();
    let o = run(&[
        "models",
        "add",
        "--home",
        lab2.h(),
        "--target",
        &target,
        "--model-id",
        "small-model",
        "--yes",
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("CONF_ENCODING"),
        "{}",
        text(&o)
    );
}

#[test]
fn doctor_check_models_probes_only_127_0_0_1_model_lines() {
    let lab = Lab::new("live");
    lab.onboard();
    let up = mock(http(r#"{"data":[{"id":"small-model"}]}"#, ""));
    let conf = lab.p("desk/desk.conf");
    let mut t = std::fs::read_to_string(&conf).unwrap();
    t.push_str(&format!(
        "model a 127.0.0.1:{} small-model\nmodel b localhost:1 x\n",
        up.port
    ));
    std::fs::write(&conf, t).unwrap();
    let (_, doc, out) = lab.doctor(&[]);
    assert_eq!(status(&doc, "models.live"), "skipped", "{out}");
    assert_eq!(hits(&up), 0);
    let (_, doc, out) = lab.doctor(&["--check-models"]);
    let c = codes(&doc, "models.live");
    assert!(c.contains(&"MODEL_ENDPOINT_UP".to_owned()), "{out}");
    assert!(c.contains(&"LIVENESS_127_ONLY".to_owned()), "{out}");
    assert_eq!(hits(&up), 1);
    assert!(
        !out.contains("small-model"),
        "a model id was printed: {out}"
    );
}

/// A complete Slice 6 owner block (`owner-submit on` with every piece the Desk needs).
const OWNER_ON: &str = "allow-login owner@example.com\nowner-submit on\nowner-login owner@example.com\n\
owner-origin https://desk.example.com:10002\nowner-profile sandbox-roster/py-unittest\n\
owner-inbox /srv/desk/inbox\nowner-spool /srv/tasks/spool\nowner-receipts /srv/tasks/receipts\n";

/// Without an installed Desk, doctor stands in a structural reader for the Desk's grammar. It must
/// refuse every vector the real Desk parser refuses, and accept every one it accepts, so the stand-in
/// can never pass a file the Desk itself would refuse.
#[test]
fn doctor_without_a_desk_agrees_with_the_real_desk_parser_on_every_vector() {
    let lab = Lab::new("parity");
    lab.onboard();
    let h = lab.h().to_owned();
    let base = format!("snapshot {h}/snapshot/snapshot.json\ndb {h}/desk/desk.db\n");
    let with_deny = format!("{OWNER_ON}owner-deny internal-host\n");
    let with_second_login = format!("{OWNER_ON}owner-login second@example.com\n");
    let with_second_inbox = format!("{OWNER_ON}owner-inbox /other\n");
    let no_allow = OWNER_ON.replace("allow-login owner@example.com\n", "");
    let no_origin = OWNER_ON.replace("owner-origin https://desk.example.com:10002\n", "");
    let no_spool = OWNER_ON.replace("owner-spool /srv/tasks/spool\n", "");
    let submit_off = OWNER_ON.replace("owner-submit on\n", "owner-submit off\n");
    let extra: Vec<&str> = vec![
        "",
        "listen 127.0.0.1:10002\n",
        "advisor visible\n",
        "advisor loud\n",
        "advisor shadow\nadvisor shadow\n",
        "snapshot /again\n",
        "model a 127.0.0.1:1 m\n",
        "model a [::1]:1 m reasoning-none no-thinking\n",
        "model a localhost:1 m\n",
        "model a 127.0.0.1:1 m\nmodel a 127.0.0.1:2 m\n",
        "model a 192.0.2.10:1 m\n",
        "model a 127.0.0.1:99999 m\n",
        "model a 127.0.0.1/x:1 m\n",
        "model a 127.0.0.1:1 m loud\n",
        "model a 127.0.0.1:1 m no-thinking no-thinking\n",
        "model a 127.0.0.1:1\n",
        "model a 127.0.0.1:1 m\nvalidated a\n",
        "validated ghost\n",
        "allow-login jane\n",
        "stale-seconds 600\n",
        "stale-seconds 0\n",
        "stale-seconds 99999999999999999999\n",
        "poll-seconds 30\n",
        "poll-seconds -1\n",
        "envelope-dir /srv/env\n",
        "envelope-dir rel\n",
        "envelope-dir /a\nenvelope-dir /b\n",
        "snapshot-file /x\n",
        "owner-submit on\n",
        // Slice 6 (on `origin/main` since #37): the nine `owner-*` words are Desk grammar.
        "owner-submit off\n",
        "owner-submit maybe\n",
        "owner-submit on\nowner-submit off\n",
        "owner-inbox /srv/desk/inbox\n",
        "owner-inbox rel\n",
        "owner-inbox /a\nowner-inbox /b\n",
        "owner-spool rel\n",
        "owner-receipts rel\n",
        "owner-origin https://a.example.com\n",
        "owner-origin https://a.example.com\nowner-origin https://b.example.com\n",
        "owner-login a@example.com\nowner-login a@example.com\n",
        "owner-profile x/y\nowner-profile x/y\n",
        "owner-step-up-sha256 abc\nowner-step-up-sha256 abc\n",
        "owner-deny internal-host\nowner-deny another-host\n",
        "owner-foo bar\n",
        "owner-submit\n",
        "owner-login\n",
        OWNER_ON,
        &with_deny,
        &with_second_login,
        &with_second_inbox,
        &no_allow,
        &no_origin,
        &no_spool,
        &submit_off,
        "unknown words here\n",
        "# only a comment\n",
    ];
    let conf = lab.p("desk/desk.conf");
    for e in extra {
        let text = format!("{base}{e}");
        std::fs::write(&conf, &text).unwrap();
        chmod(&conf, 0o600);
        let real_ok = endora_desk::config::parse_config(&text).is_ok();
        let (_, doc, out) = lab.doctor(&[]);
        let refused = codes(&doc, "desk.config")
            .iter()
            .any(|c| c.starts_with("CONF_"));
        assert_eq!(
            !refused, real_ok,
            "{e:?}: real parser ok={real_ok}, doctor: {out}"
        );
        // The stand-in speaks the real Desk's fixed codes for every `owner-*` vector, so the same
        // file reads the same with or without an installed Desk.
        if !real_ok && e.contains("owner-") {
            let (line, _) = endora_desk::check_config::check_config_bytes(text.as_bytes());
            let want: serde_json::Value = serde_json::from_str(&line).unwrap();
            let got: Vec<String> = codes(&doc, "desk.config")
                .into_iter()
                .filter(|c| c.starts_with("CONF_"))
                .collect();
            assert_eq!(
                got,
                vec![want["code"].as_str().unwrap().to_owned()],
                "{e:?}: {out}"
            );
        }
    }
    // A missing `db` line: both refuse.
    std::fs::write(&conf, format!("snapshot {h}/snapshot/snapshot.json\n")).unwrap();
    let (_, doc, _) = lab.doctor(&[]);
    assert!(codes(&doc, "desk.config").contains(&"CONF_REQUIRED_MISSING".to_owned()));
}

/// Slice 6 (`owner-*` lines, on `origin/main` since #37) must not break the Slice 9a verbs: a valid
/// Slice 6 `desk.conf` that also holds `model` lines is read by `doctor` (with or without an installed
/// Desk), `doctor --check-models` probes the configured loopback model and `models add --yes` appends
/// to it (work #311, B2).
#[test]
fn slice_6_owner_lines_work_in_doctor_check_models_and_models_add() {
    let lab = Lab::new("owner6");
    lab.onboard();
    let up = mock(http(r#"{"data":[{"id":"small-model"}]}"#, ""));
    let conf = lab.p("desk/desk.conf");
    let h = lab.h().to_owned();
    let original = format!(
        "snapshot {h}/snapshot/snapshot.json\ndb {h}/desk/desk.db\n{OWNER_ON}model a 127.0.0.1:{} small-model\n",
        up.port
    );
    assert!(
        endora_desk::config::parse_config(&original).is_ok(),
        "the fixture is valid Slice 6"
    );
    std::fs::write(&conf, &original).unwrap();
    chmod(&conf, 0o600);

    // Phase 1: no Desk installed, so the stand-in reader judges the file.
    let (_, doc, out) = lab.doctor(&[]);
    let c = codes(&doc, "desk.config");
    assert!(!c.iter().any(|c| c.starts_with("CONF_")), "{out}");
    assert!(
        codes(&doc, "cross.paths").contains(&"DESK_OWNER_LINES_PRESENT".to_owned()),
        "{out}"
    );
    let (_, doc, out) = lab.doctor(&["--check-models"]);
    let c = codes(&doc, "models.live");
    assert!(c.contains(&"MODEL_ENDPOINT_UP".to_owned()), "{out}");
    assert!(!c.contains(&"NO_MODELS_CONFIGURED".to_owned()), "{out}");

    // Phase 2: the real Desk judges the file and the stand-in only supplies the model lines.
    let real = Path::new(BIN).with_file_name("endora-desk");
    assert!(
        real.exists(),
        "the endora-desk binary was not built beside endora-foundation"
    );
    std::fs::copy(&real, lab.p("bin/endora-desk")).unwrap();
    chmod(&lab.p("bin/endora-desk"), 0o700);
    let (_, doc, out) = lab.doctor(&[]);
    assert!(
        !codes(&doc, "desk.config")
            .iter()
            .any(|c| c.starts_with("CONF_")),
        "{out}"
    );
    assert!(
        codes(&doc, "cross.paths").contains(&"DESK_OWNER_LINES_PRESENT".to_owned()),
        "{out}"
    );
    let (_, doc, out) = lab.doctor(&["--check-models"]);
    let c = codes(&doc, "models.live");
    assert!(c.contains(&"MODEL_ENDPOINT_UP".to_owned()), "{out}");
    assert!(!c.contains(&"NO_MODELS_CONFIGURED".to_owned()), "{out}");

    // `models add --yes` appends one line and keeps every owner line byte for byte.
    let target = format!("openai-compat=127.0.0.1:{}", up.port);
    let o = run(&[
        "models",
        "add",
        "--home",
        lab.h(),
        "--target",
        &target,
        "--model-id",
        "small-model",
        "--yes",
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let after = std::fs::read_to_string(&conf).unwrap();
    assert!(
        after.starts_with(&original),
        "an owner line or the model line changed"
    );
    let cfg = endora_desk::config::parse_config(&after).unwrap();
    assert_eq!(cfg.models.len(), 2);
    assert!(cfg.owner.is_some_and(|o| o.enabled));
}
