//! The `ha` commands (work #328, Slice 7h, design #326 section 9): off by default. Without the
//! three `home-automation-*` config lines every `ha` command exits 2 before anything is opened;
//! a malformed or repeated line refuses the config (exit 1) before the database opens; unknown
//! and repeated options are refused; the owner token goes to a new 0600 file, never to stdout,
//! and comes back from a file, never from argv. With the lines, the commands drive the real
//! chain (preview, owner console, tiered handoff, recovery) against the loopback mock.

mod ha_support;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use endora_foundation::application::Core;
use endora_foundation::domain::responsibility::{Raw, Responsibility};
use endora_foundation::infrastructure::{ManualClock, sha256_hex};
use serde_json::json;

use ha_support::{MockHa, OWNER_TOKEN, THERMO, policy_json};

const OFF: &str = "refused: home automation is off (no home-automation-url, home-automation-token-file and home-automation-policy lines in the config); nothing was opened";
const RID: &str = "thermo-cli";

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

fn now_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn write_0600(path: &Path, data: &[u8]) {
    std::fs::write(path, data).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

struct Lab {
    dir: PathBuf,
    db: PathBuf,
}

impl Lab {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .canonicalize()
            .unwrap()
            .join(format!("ha-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("core.db");
        Self { dir, db }
    }

    fn config(&self, body: &str) -> PathBuf {
        let p = self.dir.join("endora.conf");
        std::fs::write(&p, body).unwrap();
        p
    }

    fn run(&self, cfg: Option<&Path>, args: &[&str]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_endora-foundation"));
        c.arg("--db").arg(&self.db);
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

    /// A Core with an enrolled owner and one fenced responsibility of the thermostat whose
    /// first slot opened a minute ago (window ten minutes).
    fn core(&self) {
        let start = now_ms() - 60_000;
        let clock = Arc::new(ManualClock::new(start - 1000));
        let core = Core::open(self.db.to_str().unwrap(), clock).unwrap();
        core.enroll_owner(OWNER_TOKEN).unwrap();
        let proof = core.authenticate_owner(OWNER_TOKEN).unwrap();
        core.add_responsibility(&proof, record(start)).unwrap();
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn record(first_ms: i64) -> Responsibility {
    Responsibility::validate(&Raw::map(vec![
        ("responsibility_id", Raw::text(RID)),
        ("owner_node", Raw::text("node-primary")),
        ("watchdog_node", Raw::text("node-watchdog")),
        ("first_epoch_utc", Raw::Int(first_ms / 1000)),
        ("cadence_s", Raw::Int(3600)),
        ("window_s", Raw::Int(600)),
        ("effect_class", Raw::text("fenced_consequential")),
        ("max_fault_duplicate_bound", Raw::Int(0)),
        ("takeover_allowed", Raw::Bool(false)),
        ("revoked", Raw::Bool(false)),
        (
            "slo_target",
            Raw::map(vec![
                ("coverage_permille", Raw::Int(1000)),
                ("freshness_max_s", Raw::Int(3600)),
                ("missed_run_budget", Raw::Int(0)),
            ]),
        ),
        ("params", Raw::map(vec![("target", Raw::text(THERMO))])),
    ]))
    .unwrap()
}

const PREVIEW: &[&str] = &[
    "ha",
    "preview",
    "--responsibility",
    RID,
    "--action",
    "set_setpoint",
    "--param",
    "21.5",
];

#[test]
fn t11_every_ha_command_is_off_by_default_and_opens_nothing() {
    let lab = Lab::new("off");
    let plain = lab.config("responsibilities on\n");
    for args in [
        PREVIEW.to_vec(),
        vec![
            "ha",
            "authorize",
            "--preview",
            "pv-1",
            "--ack",
            "ok",
            "--token-out",
            "t",
        ],
        vec![
            "ha",
            "handoff",
            "--responsibility",
            RID,
            "--incident",
            "i-1",
            "--preview",
            "pv-1",
            "--owner-token-file",
            "t",
            "--facts-age-ms",
            "1000",
        ],
        vec!["ha", "recover", "--responsibility", RID],
    ] {
        for cfg in [None, Some(plain.as_path())] {
            let o = lab.run(cfg, &args);
            assert_eq!(code(&o), 2, "{args:?}: {}", text(&o));
            assert!(text(&o).contains(OFF), "{}", text(&o));
            assert!(!lab.db.exists(), "nothing was opened");
        }
    }
}

#[test]
fn t11_a_bad_or_repeated_or_partial_config_line_is_refused_before_the_database() {
    let lab = Lab::new("config");
    let token = lab.dir.join("bearer");
    write_0600(&token, b"Tsynthetic\n");
    let policy = lab.dir.join("policy.json");
    std::fs::write(&policy, policy_json("http://127.0.0.1:8123").to_string()).unwrap();
    let t = token.display();
    let p = policy.display();
    for body in [
        // Not loopback over cleartext.
        format!(
            "home-automation-url http://ha.example.com:8123\nhome-automation-token-file {t}\nhome-automation-policy {p}\n"
        ),
        // Given twice.
        format!(
            "home-automation-url http://127.0.0.1:8123\nhome-automation-url http://127.0.0.1:8123\nhome-automation-token-file {t}\nhome-automation-policy {p}\n"
        ),
        // A partial set.
        format!("home-automation-url http://127.0.0.1:8123\nhome-automation-token-file {t}\n"),
        // The policy names another base URL.
        format!(
            "home-automation-url http://127.0.0.1:9999\nhome-automation-token-file {t}\nhome-automation-policy {p}\n"
        ),
        // The policy file is not a policy.
        format!(
            "home-automation-url http://127.0.0.1:8123\nhome-automation-token-file {t}\nhome-automation-policy {t}\n"
        ),
    ] {
        let cfg = lab.config(&body);
        let o = lab.run(Some(&cfg), &["ha", "recover", "--responsibility", RID]);
        assert_eq!(code(&o), 1, "{body}: {}", text(&o));
        assert!(!lab.db.exists(), "{body}: the database was opened");
        assert!(!text(&o).contains("Tsynthetic"));
    }
}

#[test]
fn t11_unknown_and_repeated_options_and_argv_tokens_are_refused() {
    let lab = Lab::new("words");
    for args in [
        vec![
            "ha",
            "recover",
            "--responsibility",
            RID,
            "--responsibility",
            RID,
        ],
        vec!["ha", "recover", "--responsibility", RID, "--token", "x"],
        vec!["ha", "recover"],
        vec![
            "ha",
            "preview",
            "--responsibility",
            RID,
            "--action",
            "a",
            "--action",
            "b",
        ],
        vec![
            "ha",
            "handoff",
            "--responsibility",
            RID,
            "--incident",
            "i",
            "--preview",
            "p",
            "--owner-token",
            "x",
            "--facts-age-ms",
            "1",
        ],
        vec!["ha", "authorize", "--preview", "p", "--ack", "ok"],
        vec!["ha", "launch"],
    ] {
        let o = lab.run(None, &args);
        assert_eq!(code(&o), 1, "{args:?}: {}", text(&o));
        assert!(!lab.db.exists());
    }
}

struct Live {
    lab: Lab,
    mock: MockHa,
    /// The mock's clock, the source of every `last_updated` stamp it writes. It starts at the
    /// time the mock started and stands still until a test moves it.
    mock_clock: Arc<ManualClock>,
    cfg: PathBuf,
    owner: PathBuf,
}

fn live(name: &str) -> Live {
    live_with(name, |_| {})
}

/// [`live`] with `edit` applied to the owner policy before it is written.
fn live_with(name: &str, edit: impl FnOnce(&mut serde_json::Value)) -> Live {
    let lab = Lab::new(name);
    lab.core();
    let bearer = format!(
        "T{}",
        &sha256_hex(format!("cli-bearer|{name}").as_bytes())[..48]
    );
    let token = lab.dir.join("bearer");
    write_0600(&token, format!("{bearer}\n").as_bytes());
    let mock_clock = Arc::new(ManualClock::new(now_ms()));
    let mock = MockHa::start(Some(bearer), mock_clock.clone());
    let url = format!("http://127.0.0.1:{}", mock.port);
    let policy = lab.dir.join("policy.json");
    let mut doc = policy_json(&url);
    edit(&mut doc);
    std::fs::write(&policy, doc.to_string()).unwrap();
    let cfg = lab.config(&format!(
        "home-automation-url {url}\nhome-automation-token-file {}\nhome-automation-policy {}\n",
        token.display(),
        policy.display()
    ));
    let owner = lab.dir.join("owner.token");
    write_0600(&owner, OWNER_TOKEN.as_bytes());
    Live {
        lab,
        mock,
        mock_clock,
        cfg,
        owner,
    }
}

impl Live {
    fn run(&self, args: &[&str]) -> Output {
        self.lab.run(Some(&self.cfg), args)
    }

    fn preview(&self) -> String {
        let o = self.run(PREVIEW);
        assert_eq!(code(&o), 0, "{}", text(&o));
        let out = String::from_utf8_lossy(&o.stdout).into_owned();
        out.lines()
            .find_map(|l| l.strip_prefix("preview "))
            .unwrap_or_else(|| panic!("no preview line: {out}"))
            .trim()
            .to_owned()
    }

    fn authorize(&self, pv: &str, out: &Path) -> Output {
        self.run(&[
            "--token-file",
            self.owner.to_str().unwrap(),
            "ha",
            "authorize",
            "--preview",
            pv,
            "--ack",
            "owner approves",
            "--token-out",
            out.to_str().unwrap(),
        ])
    }

    fn handoff(&self, pv: &str, token: &Path, incident: &str) -> Output {
        self.run(&[
            "ha",
            "handoff",
            "--responsibility",
            RID,
            "--incident",
            incident,
            "--preview",
            pv,
            "--owner-token-file",
            token.to_str().unwrap(),
            "--facts-age-ms",
            "1000",
        ])
    }
}

#[test]
fn t11_the_live_chain_previews_authorizes_hands_off_once_and_recovers_without_sending() {
    let l = live("chain");
    let pv = l.preview();
    assert_eq!(l.mock.posts(), 0, "a preview reads only");
    let token_path = l.lab.dir.join("owner-token");
    // Authorizing is the owner's act: without the owner credential it is refused, nothing written.
    let o = l.run(&[
        "ha",
        "authorize",
        "--preview",
        &pv,
        "--ack",
        "owner approves",
        "--token-out",
        token_path.to_str().unwrap(),
    ]);
    assert_eq!(code(&o), 2, "{}", text(&o));
    assert!(!token_path.exists());
    let o = l.authorize(&pv, &token_path);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let meta = std::fs::metadata(&token_path).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
    let token = std::fs::read_to_string(&token_path).unwrap();
    let token = token.trim();
    assert_eq!(token.len(), 64);
    assert!(
        !text(&o).contains(token),
        "the token never reaches stdout or stderr"
    );
    // A second authorization never overwrites a file.
    let again = l.authorize(&pv, &token_path);
    assert_ne!(code(&again), 0);
    assert_eq!(std::fs::read_to_string(&token_path).unwrap().trim(), token);
    let o = l.handoff(&pv, &token_path, "i-cli-1");
    assert_eq!(code(&o), 0, "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(out.contains("handed_off confirmed"), "{out}");
    assert!(!text(&o).contains(token));
    assert_eq!(l.mock.posts(), 1);
    assert_eq!(l.mock.attribute(THERMO, "temperature"), json!(21.5));
    // The token is spent: a replay is refused and sends nothing.
    let o = l.handoff(&pv, &token_path, "i-cli-2");
    assert_ne!(code(&o), 0, "{}", text(&o));
    assert_eq!(l.mock.posts(), 1);
    // Recovery lists the closed job and sends nothing.
    let o = l.run(&["ha", "recover", "--responsibility", RID]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!(l.mock.posts(), 1);
}

#[test]
fn t11_an_owner_token_file_that_is_not_private_is_refused_and_spends_nothing() {
    let l = live("loose");
    let pv = l.preview();
    let token_path = l.lab.dir.join("owner-token");
    let o = l.authorize(&pv, &token_path);
    assert_eq!(code(&o), 0, "{}", text(&o));
    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let o = l.handoff(&pv, &token_path, "i-cli-1");
    assert_eq!(code(&o), 2, "{}", text(&o));
    assert!(text(&o).contains("TOKEN_MODE_REFUSED"), "{}", text(&o));
    assert_eq!(l.mock.posts(), 0);
    // Made private again, the same token still works: nothing was spent.
    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let o = l.handoff(&pv, &token_path, "i-cli-1");
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!(l.mock.posts(), 1);
}

// ------------------------------------------------------------ rev 2 (work #328, review N1 and N3)

/// N3: `ha authorize --token-out` walks its parent with `Beneath` and does it BEFORE the owner
/// console commits: a parent that is a link, or missing, refuses the command and writes nothing,
/// and the one authorization of the preview is still unspent for a good path.
#[test]
fn n3_authorize_refuses_a_link_or_missing_parent_before_it_commits_and_writes_nothing() {
    use std::os::unix::fs::symlink;
    let l = live("n3-out");
    let pv = l.preview();
    let real = l.lab.dir.join("real-out");
    std::fs::create_dir(&real).unwrap();
    let link = l.lab.dir.join("link-out");
    symlink(&real, &link).unwrap();
    // A parent directory that is a link: refused, the directory behind it stays empty.
    let o = l.authorize(&pv, &link.join("tok"));
    assert_ne!(code(&o), 0, "{}", text(&o));
    assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
    // A parent that does not exist.
    let o = l.authorize(&pv, &l.lab.dir.join("nope").join("tok"));
    assert_ne!(code(&o), 0, "{}", text(&o));
    // A leaf that is a link (live, then dangling): never followed, the victim keeps its bytes.
    let victim = l.lab.dir.join("victim");
    std::fs::write(&victim, b"keep").unwrap();
    let leaf = l.lab.dir.join("leaf-link");
    symlink(&victim, &leaf).unwrap();
    let o = l.authorize(&pv, &leaf);
    assert_ne!(code(&o), 0, "{}", text(&o));
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    let dangling = l.lab.dir.join("dangling-link");
    symlink(l.lab.dir.join("not-there"), &dangling).unwrap();
    let o = l.authorize(&pv, &dangling);
    assert_ne!(code(&o), 0, "{}", text(&o));
    assert!(!l.lab.dir.join("not-there").exists());
    // None of that committed anything: the same preview still authorizes to a good path.
    let good = l.lab.dir.join("good-token");
    let o = l.authorize(&pv, &good);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!(std::fs::metadata(&good).unwrap().mode() & 0o777, 0o600);
}

/// N3: the payload store never reads through a link. A link in the way means the payload is not
/// found: nothing is sent and the handoff closes `unapplied` (one job is claimed once, so each
/// shape of link gets its own preview; the plain path is the chain test above).
fn payload_link_is_never_read(name: &str, link: impl FnOnce(&Path, &Path)) {
    let l = live(name);
    let pv = l.preview();
    let token_path = l.lab.dir.join("owner-token");
    let o = l.authorize(&pv, &token_path);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let dir = PathBuf::from(format!("{}.ha-payloads", l.lab.db.display()));
    assert!(dir.is_dir());
    let moved = l.lab.dir.join("moved-payloads");
    std::fs::rename(&dir, &moved).unwrap();
    link(&moved, &dir);
    let o = l.handoff(&pv, &token_path, "i-n3");
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(out.contains("unapplied"), "{}", text(&o));
    assert!(!out.contains("confirmed"), "{}", text(&o));
    assert_eq!(l.mock.posts(), 0);
}

#[test]
fn n3_a_payload_directory_that_is_a_link_is_never_read() {
    payload_link_is_never_read("n3-dirlink", |moved, dir| {
        std::os::unix::fs::symlink(moved, dir).unwrap();
    });
}

#[test]
fn n3_a_payload_file_that_is_a_link_is_never_read() {
    payload_link_is_never_read("n3-filelink", |moved, dir| {
        std::fs::create_dir(dir).unwrap();
        for entry in std::fs::read_dir(moved).unwrap() {
            let name = entry.unwrap().file_name();
            std::os::unix::fs::symlink(moved.join(&name), dir.join(&name)).unwrap();
        }
    });
}

/// Leaves one handoff open the way a crash does: the owner's token is spent through the arm in
/// this process, which halts right after the send (the mock applied the POST), and the tiered
/// claim row is written beside it. Returns the claim's job id.
fn crash_after_send(l: &Live, pv: &str, token_path: &Path, incident: &str) -> String {
    use endora_foundation::application::fenced::{
        CrashPoint, FencedError, Halt, TransitionPorts, TransitionRuntime,
    };
    use endora_foundation::application::tiered::tier_job_id;
    use endora_foundation::domain::responsibility::NodeId;
    use endora_foundation::infrastructure::SystemClock;
    use endora_foundation_observe::ha::{
        EntityFactProbe, EntityServiceTarget, HaClient, HaPolicy, TokenFile,
    };

    struct DirPayloads(PathBuf);
    impl endora_foundation::application::ports::PayloadStore for DirPayloads {
        fn get(&self, sha256: &str) -> Option<Vec<u8>> {
            std::fs::read(self.0.join(sha256)).ok()
        }
        fn put(&self, _: &str, _: &[u8]) {}
    }

    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(l.lab.dir.join("policy.json")).unwrap())
            .unwrap();
    let policy = Arc::new(HaPolicy::from_json(&doc).unwrap());
    let bearer = l.lab.dir.join("bearer");
    let uid = std::fs::metadata(&bearer).unwrap().uid();
    let client = Arc::new(HaClient::new(
        policy.base_url().clone(),
        TokenFile::new(&bearer, uid),
    ));
    let target = EntityServiceTarget::for_action(client.clone(), &policy, "set_setpoint").unwrap();
    let probe = EntityFactProbe::new(client, policy);
    let payloads = DirPayloads(PathBuf::from(format!("{}.ha-payloads", l.lab.db.display())));
    let core = Core::open(l.lab.db.to_str().unwrap(), Arc::new(SystemClock)).unwrap();
    let preview = core.store().fenced_preview_by_id(pv).unwrap().unwrap();
    let hook = |p: CrashPoint| match p {
        // The arm stamps the intent with the real clock, floored to a whole second, and a read
        // counts as the send's own only when its `last_updated` is not before that stamp. The
        // mock's clock is frozen where the test began, so a whole second turning anywhere
        // between that start and the intent (a slow runner, or plain bad luck) left the stamp
        // after the mock's and recovery closed `started_unconfirmed`. Once the intent is
        // written, move the mock to now: the POST that follows is stamped at or after the
        // intent whatever the speed of the machine, and no sleep or margin is involved.
        CrashPoint::AfterIntent => {
            l.mock_clock.set(now_ms());
            Ok(())
        }
        CrashPoint::AfterSend => Err(Halt),
        _ => Ok(()),
    };
    let rt = TransitionRuntime::new(
        core.store(),
        &SystemClock,
        TransitionPorts {
            target: &target,
            probe: &probe,
            payloads: &payloads,
        },
        RID,
        NodeId::Primary,
    )
    .unwrap()
    .with_hook(&hook);
    let token = std::fs::read_to_string(token_path).unwrap();
    let res = rt.submit(pv, token.trim());
    assert!(matches!(res, Err(FencedError::Halted(_))), "{res:?}");
    let job = tier_job_id(&preview.job_identity).unwrap();
    rusqlite::Connection::open(&l.lab.db)
        .unwrap()
        .execute(
            "INSERT INTO tier_fenced_jobs (job_id, responsibility_id, incident_id, intent_ms) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![job, RID, incident, now_ms()],
        )
        .unwrap();
    job
}

/// N1: `ha recover` reads back each open preview through its OWN action, not the first action
/// bound to the entity. Two actions share the thermostat; the first by name reads the state, the
/// previewed one reads the `temperature` attribute. The POST applied and the process died before
/// it learned so; recovery must see the attribute and confirm, and never send.
#[test]
fn n1_recover_observes_the_attribute_of_the_previews_own_action() {
    let l = live_with("n1", |p| {
        p["actions"]["a_mode_only"] = json!({
            "entity_id": THERMO, "domain": "climate", "service": "set_temperature",
            "param": null, "min": null, "max": null, "expect_value": "heat",
            "observe_attribute": null, "requires": []
        });
    });
    let pv = l.preview();
    let token_path = l.lab.dir.join("owner-token");
    let o = l.authorize(&pv, &token_path);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let job = crash_after_send(&l, &pv, &token_path, "i-n1");
    assert_eq!(l.mock.posts(), 1);
    assert_eq!(l.mock.attribute(THERMO, "temperature"), json!(21.5));
    let o = l.run(&["ha", "recover", "--responsibility", RID]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(out.contains("recovered 1 open handoff(s)"), "{out}");
    assert!(out.contains(&format!("job {job} confirmed")), "{out}");
    assert_eq!(l.mock.posts(), 1, "recovery never sends");
}
