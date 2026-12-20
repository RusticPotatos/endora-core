//! `endora-foundation`: the foundation's command line. Plain text in and out over ONE SQLite file
//! (`--db <path>` or `ENDORA_FOUNDATION_DB`). Capabilities come from a small config file
//! (`--config <path>` or `ENDORA_FOUNDATION_CONFIG`) that is not kept in the repository.
//! Exit codes: 0 ok, 1 error (a usage mistake, an unknown command, option or id, a failed run),
//! 2 refused by authority (the reason is printed). `--help` and `--version` print to stdout, exit 0
//! and open no database. Every command line is checked against [`SPECS`] before a database is
//! opened: an unknown command, option or extra word is refused (exit 1) naming itself.

mod actions;
mod adapters;
// Owner-reserved (ADR 0152): compiled in, wired by no command until the owner authorises a host.
#[allow(dead_code)]
mod delivery_http;
mod diagnosis;
mod doctor;
mod home;
mod models;
mod onboard;
mod pairing_http;
mod probes;
mod units;

/// Set when a write to stdout failed (a closed pipe, a full disk): the exit code then says so.
static OUT_FAILED: AtomicBool = AtomicBool::new(false);

// `println!` and `print!` panic when stdout is closed (`endora-foundation status | head -0`).
// These versions never panic: a failed write is remembered and ends the run with exit 1 (nothing
// more to say on a stream that is gone). `eprint!`/`eprintln!` ignore a failed write.
macro_rules! println {
    () => { println!("") };
    ($($a:tt)*) => {{
        use std::io::Write as _;
        if writeln!(std::io::stdout(), $($a)*).is_err() {
            OUT_FAILED.store(true, Ordering::Relaxed);
        }
    }};
}
macro_rules! print {
    ($($a:tt)*) => {{
        use std::io::Write as _;
        if write!(std::io::stdout(), $($a)*).is_err() {
            OUT_FAILED.store(true, Ordering::Relaxed);
        }
    }};
}
macro_rules! eprintln {
    ($($a:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($a)*);
    }};
}

mod home_automation;
mod pairing_commands;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use signal_hook::consts::{SIGINT, SIGTERM};

use endora_foundation::application::core::ITEM_TAKEN;
use endora_foundation::application::ports::DeliveryOutcome;
use endora_foundation::application::{
    Acceptance, Core, ItemListing, MAX_EVERY_S, NewGoal, NewItem, Outcome, OwnerProof,
    PAIRING_NOT_LIVE, ResponsibilityAudit, SourceConfig, TickCaps, TickParams, TickReport, TickRun,
    TickState, WatchEnd,
};
use endora_foundation::domain::pairing::endpoint::{self, TlsRequirement};
use endora_foundation::domain::pairing::{
    EffectClass as GrantClass, GrantEvent, Label, PairingRules, PeerId,
    ResponsibilityId as GrantResponsibility,
};
use endora_foundation::domain::responsibility::{NodeId, ResponsibilityId};
use endora_foundation::domain::{
    AcceptancePolicy, Actor, Check, Criterion, DEFAULT_MAX_FAILURES, GoalId, ItemId, ItemState,
    PolicyRow, RoutineId,
};
use endora_foundation::infrastructure::{
    ConfiguredSlot, FileSink, OutboxSink, RingPairingCrypto, SnapshotFileSource, SystemClock,
    pairing_wire, write_snapshot_file,
};
use endora_foundation_git::{
    AgentExecutor, ClaudeCode, ClaudeLimits, Config as GitConfig, Confinement, GitChange, Options,
    canonical_deny_paths, mac_profile_can_read,
};
use endora_foundation_observe::pages::{DEFAULT_MAX_AGE_SECS, FilePages};
use endora_foundation_observe::pin::{MOST_IMAGES, RegistryPin, image_repository};
use endora_foundation_observe::registry::{ALLOWED_HOSTS, HubSource, RegistryTags, TagSource};
use endora_foundation_observe::task::{MOST_PROFILES, TaskReceipt};
use endora_kernel::{AppError, Clock, RepositoryError, Reversibility, Tier};

use actions::{Action, Actions};
use probes::{Kind, Probe, Probes};

/// A command that failed: `Refused` for authority (exit 2), `Error` for anything else (exit 1).
enum Fail {
    Refused(String),
    Error(String),
}
type Out = Result<(), Fail>;

fn err<E: std::fmt::Display>(e: E) -> Fail {
    Fail::Error(e.to_string())
}

/// What the config file asks for.
#[derive(Default)]
struct Settings {
    probes: Vec<Probe>,
    /// Variables a command probe may inherit (`probe-env NAME...`); every other one is cleared.
    probe_env: Vec<String>,
    /// `adapter <family> <probe> <tree-sha256> observe fact=<name>:<type>...`: a pinned parser
    /// the owner classified (ADR 0154). Observe band only; the facts it may return are the ones
    /// on the line (`int`, `int:lo..hi`, `bool`, `word:a|b`), and a line whose facts allow more
    /// than 2^64 different answers is refused when the config is read.
    adapters: Vec<adapters::AdapterLine>,
    /// `adapter-image <image>`: the local image Docker runs adapters in where `bwrap` cannot
    /// (it must hold `python3`; never pulled).
    adapter_image: Option<String>,
    /// The repair actions the owner declared (`action NAME reversible COMMAND...`).
    actions: Vec<Action>,
    /// `registry-host <host>`: enables the read-only `registry.tags` call for that host; only an
    /// allow-listed host (`endora_foundation_observe::registry::ALLOWED_HOSTS`) is accepted.
    registry_host: Option<String>,
    /// `registry-image <name>` (repeatable, at most 64): the images `registry.pin` may read tags
    /// for. None: every `registry.pin` call abstains `not_allowlisted` and reads nothing.
    registry_images: Vec<String>,
    /// `registry-pages <dir>`: tag pages the host wrote, read by `registry.pin` instead of the
    /// network (Core keeps no network). Needs `registry-host`; `registry.tags` is unchanged.
    registry_pages: Option<PathBuf>,
    /// `registry-pages-max-age <seconds>`: how old a page may be (default 172800, 48 hours); an
    /// older one fails the call closed.
    registry_pages_max_age: Option<u64>,
    /// `task-receipts <dir>`: the directory a host task runner writes `<label>/<verifier>/latest.json`
    /// receipts under; read by `task.receipt` (observe band, `Beneath`, no network).
    task_receipts: Option<PathBuf>,
    /// `task-receipts-max-age <seconds>`: an optional bound on how old `latest.json` may be (default:
    /// none, a receipt is a past event). An older one fails the call closed.
    task_receipts_max_age: Option<u64>,
    /// `task-profile <label> <verifier>` (repeatable, at most 16): the profiles `task.receipt` may read.
    task_profiles: Vec<(String, String)>,
    git: Option<GitConfig>,
    /// `claude-code <binary> <model> <max-micro-usd> <max-turns> [max-seconds]` (amounts in micro-USD: 1 USD = 1,000,000): the real executor for `git.change`.
    claude: Option<(ClaudeCode, ClaudeLimits, Option<Duration>)>,
    /// `claude-credential <file>`: where the CLI's access token is read from at call time.
    credential: Option<PathBuf>,
    /// `claude-arg <word>` (repeatable): extra command-line words for the CLI.
    claude_args: Vec<String>,
    /// `notice-file <path>`: the append-only LOCAL file owner notices are written to (ADR 0152).
    /// There is no network sink: a future one is a new `NoticeSink` the owner has authorised.
    notice_file: Option<PathBuf>,
    /// `snapshot-file <path>`: the file the `desk-v1` JSON snapshot is replaced in, atomically,
    /// after each tick (work #233). A read-only viewer in another process reads it; it holds no
    /// token or secret. Absent: nothing is written.
    snapshot_file: Option<PathBuf>,
    /// `diagnosis-model ollama HOST:PORT MODEL`: the LOCAL model that writes advisory diagnoses of
    /// failed watches (ADR 0153). Absent by default, and then nothing is ever asked; the host must
    /// be a loopback address. Not a capability: its reply is checked and kept as advice only.
    diagnosis_model: Option<diagnosis::Ollama>,
    /// `responsibilities on`: enables the responsibility commands and the runtime tick of `run-due`
    /// and `serve` (ADR 0158). Absent: off, and nothing responsibility-related is read or run.
    responsibilities: bool,
    /// `pairing on`: enables `pair start` and `join` (ADR 0159). Absent: off.
    pairing: bool,
    /// `pairing-listen ADDR`: with `pairing on`, `serve` listens there for paired machines (an
    /// in-scope IP literal, optional `:PORT`, default 8443; ADR 0159 Slice 8c). Absent: no listener.
    pairing_listen: Option<std::net::SocketAddr>,
    /// `responsibility-node node-primary|node-watchdog`: the slot this machine acts as. Absent:
    /// unbound, and the runtime fetches, writes and sends nothing.
    responsibility_node: Option<NodeId>,
    /// `responsibility-source NAME SCHEMA MAX_AGE_SECONDS` (repeatable, at most 8): a source the
    /// runtime may read, from the local file `DB.sources/NAME.json` (never the network).
    responsibility_sources: BTreeMap<String, SourceConfig>,
    /// `home-automation-url URL`, `home-automation-token-file PATH` and
    /// `home-automation-policy PATH` (each once, all three or none): enable the `ha` commands
    /// (Slice 7h, owner-reserved). Absent: off, and every `ha` command is refused.
    home_automation: home_automation::Lines,
    /// The loaded home-automation configuration (set after the config is read).
    home_automation_cfg: Option<home_automation::Config>,
    /// The database path (set after the config is read): the runtime's spool and sources sit
    /// beside it.
    db_path: String,
    /// The runtime state a `serve` loop keeps between ticks (`None`: a fresh process).
    tick_state: RefCell<Option<TickState>>,
    /// The tick period: `serve --every`, or 60 s for a one-shot `run-due`.
    tick_every: Cell<i64>,
}

/// The most `responsibility-source` lines (the per-tick fetch cap).
const MOST_SOURCES: usize = 8;
/// The tick period of a one-shot `run-due` or `responsibility tick --once`.
const ONE_SHOT_EVERY_S: i64 = 60;

/// Reads the line-based config: `probe <name> <tcp|http|command> <target...> <interval-seconds>`
/// `probe-env <NAME>...` (variables a command probe may inherit),
/// `adapter <family> <probe> <tree-sha256> observe fact=<name>:<type>...` (a pinned parser of a
/// command probe's text; observe band only; a type is `int`, `int:lo..hi`, `bool` or `word:a|b`)
/// and `adapter-image <image>`,
/// `action <name> reversible <command...>` (a repair; any other declaration is refused),
/// `registry-host <host>` (the read-only `registry.tags` call; an allow-listed host only),
/// `registry-image <name>` (an image `registry.pin` may read; repeatable), `registry-pages <dir>`
/// and `registry-pages-max-age <seconds>` (host-written tag pages for `registry.pin`),
/// `task-receipts <dir>`, `task-receipts-max-age <seconds>` and `task-profile <label> <verifier>`
/// (host-written bounded-task receipts for `task.receipt`) and
/// `git <scratch-root> <template> -- <agent command line...>`. `#` starts a comment.
fn read_config(path: &Path) -> Result<Settings, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("config {}: {e}", path.display()))?;
    let mut s = Settings::default();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        let t: Vec<&str> = line.split_whitespace().collect();
        let at = |m: &str| format!("config line {}: {m}", n + 1);
        match t.first().copied() {
            None => {}
            Some("probe") if t.len() >= 5 => {
                let kind = match t[2] {
                    "tcp" => Kind::Tcp,
                    "http" => Kind::Http,
                    "command" => Kind::Command,
                    other => return Err(at(&format!("unknown probe kind `{other}`"))),
                };
                let interval_secs = t[t.len() - 1]
                    .parse()
                    .map_err(|_| at("the interval must be seconds"))?;
                s.probes.push(Probe {
                    name: t[1].into(),
                    kind,
                    target: t[3..t.len() - 1].join(" "),
                    interval_secs,
                });
            }
            Some("action") if t.len() >= 4 => {
                actions::declared_band(t[2]).map_err(|m| at(&m))?;
                s.actions.push(Action {
                    name: t[1].into(),
                    command: t[3..].join(" "),
                });
            }
            Some("registry-host") if t.len() == 2 => {
                if !ALLOWED_HOSTS.contains(&t[1]) {
                    return Err(at(&format!(
                        "registry host `{}` is not allowed (allowed: {})",
                        t[1],
                        ALLOWED_HOSTS.join(", ")
                    )));
                }
                s.registry_host = Some(t[1].into());
            }
            Some("registry-image") if t.len() == 2 => {
                if s.registry_images.len() >= MOST_IMAGES {
                    return Err(at(&format!("at most {MOST_IMAGES} registry-image lines")));
                }
                image_repository(t[1]).map_err(|m| at(&m))?;
                s.registry_images.push(t[1].into());
            }
            Some("registry-pages") if t.len() == 2 => {
                if s.registry_pages.is_some() {
                    return Err(at("registry-pages is given twice"));
                }
                s.registry_pages = Some(t[1].into());
            }
            Some("registry-pages-max-age") if t.len() == 2 => {
                if s.registry_pages_max_age.is_some() {
                    return Err(at("registry-pages-max-age is given twice"));
                }
                let secs = t[1]
                    .parse()
                    .map_err(|_| at("registry-pages-max-age must be seconds"))?;
                s.registry_pages_max_age = Some(secs);
            }
            Some("task-receipts") if t.len() == 2 => {
                if s.task_receipts.is_some() {
                    return Err(at("task-receipts is given twice"));
                }
                s.task_receipts = Some(t[1].into());
            }
            Some("task-receipts-max-age") if t.len() == 2 => {
                if s.task_receipts_max_age.is_some() {
                    return Err(at("task-receipts-max-age is given twice"));
                }
                let secs = t[1]
                    .parse()
                    .map_err(|_| at("task-receipts-max-age must be seconds"))?;
                s.task_receipts_max_age = Some(secs);
            }
            Some("task-profile") if t.len() == 3 => {
                if s.task_profiles.len() >= MOST_PROFILES {
                    return Err(at(&format!("at most {MOST_PROFILES} task-profile lines")));
                }
                let pair = (t[1].to_owned(), t[2].to_owned());
                if s.task_profiles.contains(&pair) {
                    return Err(at(&format!(
                        "task-profile {} {} is given twice",
                        t[1], t[2]
                    )));
                }
                s.task_profiles.push(pair);
            }
            Some("adapter") => s
                .adapters
                .push(adapters::parse_line(&t).map_err(|m| at(&m))?),
            Some("adapter-image") if t.len() == 2 && !t[1].starts_with('-') => {
                s.adapter_image = Some(t[1].into());
            }
            Some("probe-env") if t.len() >= 2 => {
                s.probe_env.extend(t[1..].iter().map(|n| (*n).to_owned()));
            }
            Some("git") if t.len() >= 5 && t[3] == "--" => {
                s.git = Some(GitConfig {
                    scratch_root: t[1].into(),
                    template: t[2].into(),
                    agent_command: t[4..].iter().map(|w| (*w).to_owned()).collect(),
                    test_command: vec!["sh".into(), "test.sh".into()],
                    protected: vec!["test.sh".into()],
                    agent_limit: Duration::from_secs(600),
                    test_limit: Duration::from_secs(60),
                    confinement: Confinement::Auto,
                });
            }
            Some("claude-code") if t.len() == 5 || t.len() == 6 => {
                let micros = t[3].parse().map_err(|_| {
                    at("max-micro-usd must be a number (micro-USD: 1 USD = 1,000,000)")
                })?;
                let turns = t[4].parse().map_err(|_| at("max-turns must be a number"))?;
                s.claude = Some((
                    ClaudeCode {
                        binary: t[1].into(),
                        model: t[2].into(),
                        extra_args: Vec::new(),
                    },
                    ClaudeLimits {
                        max_micros: micros,
                        max_turns: turns,
                    },
                    t.get(5)
                        .map(|v| {
                            let n: u64 = v.parse().map_err(|_| at("max-seconds must be a number"))?;
                            // The same bound as `--every`: the Docker backend adds a second to it.
                            if (1..=MOST_SECONDS as u64).contains(&n) {
                                Ok(n)
                            } else {
                                Err(at(&format!(
                                    "max-seconds must be between 1 and {MOST_SECONDS} seconds (366 days), not {n}"
                                )))
                            }
                        })
                        .transpose()?
                        .map(Duration::from_secs),
                ));
            }
            Some("claude-credential") if t.len() == 2 => s.credential = Some(t[1].into()),
            Some("claude-arg") if t.len() == 2 => s.claude_args.push(t[1].to_owned()),
            Some("notice-file") if t.len() == 2 => s.notice_file = Some(t[1].into()),
            Some("snapshot-file") if t.len() == 2 => s.snapshot_file = Some(t[1].into()),
            Some("diagnosis-model") if t.len() == 4 && t[1] == "ollama" => {
                s.diagnosis_model = Some(diagnosis::Ollama::new(t[2], t[3]).map_err(|m| at(&m))?);
            }
            Some("responsibilities") if t.len() == 2 => {
                if s.responsibilities {
                    return Err(at("responsibilities is given twice"));
                }
                if t[1] != "on" {
                    return Err(at(
                        "responsibilities takes only `on` (leave the line out for off)",
                    ));
                }
                s.responsibilities = true;
            }
            Some("pairing") if t.len() == 2 => {
                if s.pairing {
                    return Err(at("pairing is given twice"));
                }
                if t[1] != "on" {
                    return Err(at("pairing takes only `on` (leave the line out for off)"));
                }
                s.pairing = true;
            }
            Some("pairing-listen") => {
                if t.len() != 2 {
                    return Err(at("pairing-listen takes one ADDR"));
                }
                if s.pairing_listen.is_some() {
                    return Err(at("pairing-listen is given twice"));
                }
                s.pairing_listen = Some(pairing_commands::parse_listen(t[1]).ok_or_else(|| {
                    at(&format!(
                        "pairing-listen {}",
                        pairing_commands::LISTEN_WORDS
                    ))
                })?);
            }
            Some("responsibility-node") if t.len() == 2 => {
                if s.responsibility_node.is_some() {
                    return Err(at("responsibility-node is given twice"));
                }
                s.responsibility_node = Some(NodeId::from_name(t[1]).ok_or_else(|| {
                    at("responsibility-node takes node-primary or node-watchdog")
                })?);
            }
            Some("responsibility-source") if t.len() == 4 => {
                let name_ok = t[1].len() <= 40
                    && t[1].bytes().next().is_some_and(|b| b.is_ascii_lowercase())
                    && t[1]
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
                if !name_ok {
                    return Err(at(
                        "a source name is a lowercase letter, then lowercase letters, digits or -, at most 40",
                    ));
                }
                if t[2].len() > 64 || !t[2].bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(at("a source schema is 1 to 64 printable characters"));
                }
                let max_age_s = t[3]
                    .parse::<i64>()
                    .ok()
                    .filter(|n| (1..=MOST_SECONDS).contains(n))
                    .ok_or_else(|| at("a source's max age is 1 to 31622400 seconds"))?;
                if s.responsibility_sources.contains_key(t[1]) {
                    return Err(at("this responsibility-source is given twice"));
                }
                if s.responsibility_sources.len() >= MOST_SOURCES {
                    return Err(at("at most 8 responsibility-source lines"));
                }
                s.responsibility_sources.insert(
                    t[1].to_owned(),
                    SourceConfig {
                        schema: t[2].to_owned(),
                        max_age_s,
                    },
                );
            }
            Some("home-automation-url") if t.len() == 2 => {
                s.home_automation.set(t[0], t[1]).map_err(|m| at(&m))?;
            }
            Some("home-automation-token-file") if t.len() == 2 => {
                s.home_automation.set(t[0], t[1]).map_err(|m| at(&m))?;
            }
            Some("home-automation-policy") if t.len() == 2 => {
                s.home_automation.set(t[0], t[1]).map_err(|m| at(&m))?;
            }
            Some(other) => return Err(at(&format!("cannot read `{other}`"))),
        }
    }
    // The home-automation lines are judged here, before any database is opened.
    s.home_automation_cfg = s.home_automation.load()?;
    if s.pairing_listen.is_some() && !s.pairing {
        return Err("pairing-listen needs pairing on".into());
    }
    // The pages source is checked once, here, so a bad directory or bound refuses the config
    // before any database is opened (it is made again when the capability is registered).
    registry_pages_source(&s)?;
    task_receipt_capability(&s)?;
    Ok(s)
}

/// The `task.receipt` capability when `task-receipts` is configured. Checked once when the config
/// loads, so a bad directory, bound or profile refuses the config before any database is opened
/// (and made again when the capability is registered).
fn task_receipt_capability(s: &Settings) -> Result<Option<TaskReceipt>, String> {
    let Some(dir) = &s.task_receipts else {
        if s.task_receipts_max_age.is_some() || !s.task_profiles.is_empty() {
            return Err(
                "config: task-receipts-max-age and task-profile need a task-receipts line".into(),
            );
        }
        return Ok(None);
    };
    TaskReceipt::new(dir, &s.task_profiles, s.task_receipts_max_age)
        .map(Some)
        .map_err(|m| format!("config: {m}"))
}

/// The tag source for `registry.pin`: the host-written pages when `registry-pages` is configured,
/// else the registry itself. `Ok(None)` when no `registry-host` is set.
fn registry_pages_source(s: &Settings) -> Result<Option<Box<dyn TagSource>>, String> {
    let Some(host) = &s.registry_host else {
        if s.registry_pages.is_some() || s.registry_pages_max_age.is_some() {
            return Err(
                "config: registry-pages and registry-pages-max-age need a registry-host line"
                    .into(),
            );
        }
        return Ok(None);
    };
    let Some(dir) = &s.registry_pages else {
        if s.registry_pages_max_age.is_some() {
            return Err("config: registry-pages-max-age needs a registry-pages line".into());
        }
        return Ok(Some(Box::new(HubSource)));
    };
    let max_age = s.registry_pages_max_age.unwrap_or(DEFAULT_MAX_AGE_SECS);
    let pages = FilePages::new(dir, host, max_age).map_err(|m| format!("config: {m}"))?;
    Ok(Some(Box::new(pages)))
}

/// The command words after the global flags, and the flags' values.
struct Args {
    words: Vec<String>,
    db: Option<PathBuf>,
    config: Option<PathBuf>,
    token_file: Option<PathBuf>,
    token_out: Option<PathBuf>,
    /// The first thing wrong with the arguments themselves (a global option without its value or
    /// given twice, an argument that is not UTF-8). Reported after help and version: `--help`
    /// (`-h`) is honoured even with such a problem on the line (see `wants_help`), `--version`
    /// only as the sole word.
    problem: Option<String>,
}

/// Reads the arguments as `OsString` (never panics on bytes that are not UTF-8): a word that is
/// not UTF-8 is kept lossily, so it can never equal a command or an option, and is reported.
fn parse_args() -> Args {
    let mut a = Args {
        words: Vec::new(),
        db: None,
        config: None,
        token_file: None,
        token_out: None,
        problem: None,
    };
    let note = |a: &mut Args, m: String| {
        a.problem.get_or_insert(m);
    };
    let mut it = std::env::args_os().skip(1).enumerate();
    let text = |a: &mut Args, n: usize, raw: std::ffi::OsString| -> String {
        raw.into_string().unwrap_or_else(|raw| {
            let shown = raw.to_string_lossy().into_owned();
            a.problem.get_or_insert(format!(
                "argument {} is not valid UTF-8 (shown as {shown:?}): every argument must be UTF-8 text",
                n + 1
            ));
            shown
        })
    };
    while let Some((n, raw)) = it.next() {
        let w = text(&mut a, n, raw);
        let name = w.as_str();
        if !matches!(name, "--db" | "--config" | "--token-file" | "--token-out") {
            a.words.push(w);
            continue;
        }
        let Some((m, value)) = it.next() else {
            note(&mut a, format!("{name} needs a value (a path)"));
            continue;
        };
        let value = PathBuf::from(text(&mut a, m, value));
        let slot = match name {
            "--db" => &mut a.db,
            "--config" => &mut a.config,
            "--token-file" => &mut a.token_file,
            _ => &mut a.token_out,
        };
        if slot.is_some() {
            note(&mut a, format!("{name} given twice"));
        } else {
            *slot = Some(value);
        }
    }
    a
}

/// One command's accepted words: its name (one or two words), each option with the number of
/// values it takes, and how many plain words (ids, amounts) may follow. The global options
/// (`--db`, `--config`, `--token-file`, `--token-out`) are taken out before this.
struct Spec {
    name: &'static str,
    options: &'static [(&'static str, usize)],
    /// The options that must be there.
    required: &'static [&'static str],
    /// The plain words (ids, amounts) the command takes, all required, in order.
    plain: &'static [&'static str],
    /// The options that may be given more than once.
    repeat: &'static [&'static str],
    /// Whether the last plain word may be given more than once (`CLASS...`).
    variadic: bool,
}

const fn spec(
    name: &'static str,
    options: &'static [(&'static str, usize)],
    required: &'static [&'static str],
    plain: &'static [&'static str],
) -> Spec {
    Spec {
        name,
        options,
        required,
        plain,
        repeat: &[],
        variadic: false,
    }
}

const SPECS: &[Spec] = &[
    Spec {
        repeat: &["--criteria", "--check", "--probe"],
        ..spec(
            "goal add",
            &[
                ("--title", 1),
                ("--why", 1),
                ("--criteria", 1),
                ("--check", 4),
                ("--probe", 1),
                ("--scope", 1),
                ("--tier", 1),
                ("--cap", 1),
                ("--acceptance", 1),
            ],
            &["--title"],
            &[],
        )
    },
    spec(
        "routine add",
        &[
            ("--goal", 1),
            ("--every", 1),
            ("--probe", 1),
            ("--title", 1),
            ("--max-failures", 1),
            ("--auto-accept", 0),
        ],
        &["--goal"],
        &[],
    ),
    spec("routine resume", &[], &[], &["ROUTINE"]),
    spec("routine pause", &[], &[], &["ROUTINE"]),
    spec("routine retire", &[], &[], &["ROUTINE"]),
    spec(
        "repair add",
        &[("--goal", 1), ("--action", 1)],
        &["--goal", "--action"],
        &[],
    ),
    spec(
        "git-task",
        &[
            ("--goal", 1),
            ("--repo", 1),
            ("--instruction", 1),
            ("--test-cmd", 1),
            ("--cap", 1),
        ],
        &["--instruction", "--test-cmd"],
        &[],
    ),
    spec("publish", &[], &[], &["ITEM"]),
    spec("notices ack", &[], &[], &["ID"]),
    spec("notices", &[("--all", 0)], &[], &[]),
    spec("diagnoses", &[], &[], &[]),
    spec("run-due", &[], &[], &[]),
    spec("serve", &[("--every", 1)], &["--every"], &[]),
    spec(
        "status",
        &[("--short", 0), ("--all", 0), ("--recent", 1)],
        &[],
        &[],
    ),
    spec("init", &[], &[], &[]),
    spec("accept", &[], &[], &["ITEM"]),
    spec("decline", &[], &[], &["ITEM"]),
    spec("confirm-criterion", &[], &[], &["ITEM", "N"]),
    spec("confirm", &[], &[], &["ITEM", "N"]),
    spec("stop", &[], &[], &[]),
    spec("resume", &[], &[], &[]),
    spec("overall-cap", &[], &[], &["MICRO_USD"]),
    spec("resume-goal", &[], &[], &["GOAL"]),
    spec("verify-evidence", &[], &[], &[]),
    spec("evidence", &[("--item", 1)], &["--item"], &[]),
    spec("backup", &[("--to", 1)], &["--to"], &[]),
    spec("capabilities", &[], &[], &[]),
    spec("responsibilities", &[], &[], &[]),
    spec("responsibility show", &[], &[], &["ID"]),
    spec("responsibility tick", &[("--once", 0)], &["--once"], &[]),
    spec(
        "responsibility audit",
        &[("--reconcile-plan", 0)],
        &[],
        &["ID"],
    ),
    spec(
        "pair start",
        &[("--role", 1), ("--ttl", 1), ("--label", 1), ("--bind", 1)],
        &["--role"],
        &[],
    ),
    spec("pair list", &[], &[], &[]),
    spec("pair revoke", &[], &[], &["PEER_ID"]),
    Spec {
        variadic: true,
        ..spec(
            "pair grant",
            &[("--until", 1)],
            &["--until"],
            &["PEER_ID", "RESPONSIBILITY_ID", "CLASS"],
        )
    },
    spec("pair bind-slot", &[], &[], &["SLOT", "TARGET"]),
    spec("join", &[("--label", 1)], &[], &["ENDPOINT"]),
    // Slice 9a (work #311): answered before any database is opened; they take --home, never --db.
    spec("onboard", &[("--home", 1)], &[], &[]),
    spec(
        "doctor",
        &[
            ("--home", 1),
            ("--json", 0),
            ("--check-models", 0),
            ("--strict", 0),
        ],
        &[],
        &[],
    ),
    Spec {
        repeat: &["--target"],
        ..spec(
            "models discover",
            &[("--target", 1), ("--json", 0)],
            &[],
            &[],
        )
    },
    Spec {
        repeat: &["--option"],
        ..spec(
            "models add",
            &[
                ("--home", 1),
                ("--target", 1),
                ("--model-id", 1),
                ("--label", 1),
                ("--option", 1),
                ("--yes", 0),
            ],
            &["--target", "--model-id"],
            &[],
        )
    },
    // Slice 7h (work #328): owner-reserved, off without the three home-automation lines.
    spec(
        "ha preview",
        &[("--responsibility", 1), ("--action", 1), ("--param", 1)],
        &["--responsibility", "--action"],
        &[],
    ),
    spec(
        "ha authorize",
        &[("--preview", 1), ("--ack", 1)],
        &["--preview", "--ack"],
        &[],
    ),
    spec(
        "ha handoff",
        &[
            ("--responsibility", 1),
            ("--incident", 1),
            ("--preview", 1),
            ("--owner-token-file", 1),
            ("--facts-age-ms", 1),
        ],
        &[
            "--responsibility",
            "--incident",
            "--preview",
            "--owner-token-file",
            "--facts-age-ms",
        ],
        &[],
    ),
    spec(
        "ha recover",
        &[("--responsibility", 1)],
        &["--responsibility"],
        &[],
    ),
];

/// The one-line usage an unknown command is answered with.
const USAGE_LINE: &str = "usage: endora-foundation [--db F] [--config F] [--token-file F] goal add|routine add|routine pause|routine resume|routine retire|repair add|notices|notices ack|git-task|publish|run-due|serve|status|init|accept|decline|confirm-criterion|stop|resume|resume-goal|overall-cap|evidence|verify-evidence|backup|capabilities|responsibilities|responsibility show|responsibility tick|responsibility audit|pair start|pair list|pair revoke|pair grant|pair bind-slot|join|onboard|doctor|models discover|models add|ha preview|ha authorize|ha handoff|ha recover (amounts are micro-USD: 1 USD = 1,000,000; --cap and overall-cap take them; see --help)";

/// What `--help`, `-h` and `help` print (to stdout, exit 0, no database opened).
const HELP: &str = "endora-foundation: the foundation's command line (plain text over one SQLite file)

usage: endora-foundation [--db FILE] [--config FILE] [--token-file FILE] <command> [options]
       endora-foundation --help | -h | help       this text
       endora-foundation --version | -V           the version and the database schema it writes

global options (take a value; may stand anywhere on the line):
  --db FILE           the database (or ENDORA_FOUNDATION_DB)
  --config FILE       the capabilities config (or ENDORA_FOUNDATION_CONFIG)
  --token-file FILE   the owner token file (or ENDORA_OWNER_TOKEN_FILE): a PATH, never the token
  --token-out FILE    init and ha authorize only: where the new token is written (mode 600, never
                      overwritten)

commands (OWNER = needs the owner token file; without it, or with a wrong one: exit 2):
  goal add --title T --criteria TEXT [--check CALL INPUT FIELD EXPECT] [--criteria TEXT ...]
           [--why W] [--probe NAME] [--scope a,b] [--tier public|internal|confidential|restricted]
           [--cap MICRO_USD] [--acceptance owner|auto-observe]            OWNER
                      a --check belongs to the --criteria before it
  routine add --goal ID (--every SECONDS | --probe NAME) [--title T] [--max-failures N]
           [--auto-accept]                                                OWNER
  routine pause ID    stop a routine firing until it is resumed                OWNER
  routine resume ID   lift a pause (the owner's, or after repeated failures)  OWNER
  routine retire ID   stop a routine for good: it cannot be resumed          OWNER
  repair add --goal ID --action NAME   a failed watch may run the configured `action`
                      once per failure episode (a `reversible` config line), then re-check; OWNER
  notices [--all]     the owner notices (a watch failing or recovered): the ones not yet
                      acknowledged, or every one with --all; routine name, state and time only
  notices ack ID      acknowledge a notice (it leaves the list)                OWNER
  git-task --instruction T --test-cmd CMD [--goal ID] [--repo PATH] [--cap MICRO_USD]   OWNER
                      prepare, change (the configured agent), verify; waits for the owner
  run-due             fire due routines, start new items, run their checks
  serve --every SECONDS   run-due in a loop; SIGTERM ends it cleanly (SECONDS: 1 to 31622400, as for routine add)
  status [--short [--recent N | --all]]   goals, items, evidence tail, open decisions
                      --short: no evidence tail; per goal the totals and the N newest items
                      (N is 10 unless --recent says otherwise); --all lists every item
  init --token-out FILE   once: make the owner credential
  accept ITEM         the owner accepts an item whose criteria are all met        OWNER
  decline ITEM        the owner declines an item                                 OWNER
  confirm-criterion ITEM N   the owner confirms criterion N (numbered from 1)    OWNER
                      (`confirm` is a deprecated alias that warns)
  stop                stop switch on (anyone may)
  resume              stop switch off                                            OWNER
  resume-goal GOAL    lift the stop a cost violation put on a goal               OWNER
  overall-cap MICRO_USD   the most all goals may spend together (starts at 0)    OWNER
  publish ITEM        refused (exit 2): nothing here publishes; a missing or non-numeric ITEM
                      is a usage error (exit 1)
  evidence --item ID  every record about an item, in full
  verify-evidence     recompute the evidence hash chain; exit 1 naming the first broken row
  backup --to FILE    consistent copy (mode 600; an existing FILE is never overwritten)
                      (pairing keys are not included)
  capabilities        every registered call with its band, tier and maximum cost
  responsibilities    the recorded responsibilities, one line each (needs the config line
                      `responsibilities on`; without it: exit 2 and nothing is opened)
  responsibility show ID   one responsibility: its record, SLO report and newest occurrences
                      (same config line)
  responsibility tick --once   one runtime tick, and what it did (same config line)
  responsibility audit ID [--reconcile-plan]   persisted evidence of one responsibility
                      (counts by kind and closure state; what no store can know is named
                      not_observable); --reconcile-plan prints the watchdog's plan, writing nothing
  pair start --role watch [--ttl SECONDS] [--label NAME]   OWNER: open a pairing offer (needs the
                      config line `pairing on`; without it: exit 2 and nothing is opened)
  join ENDPOINT [--label NAME]   OWNER: answer an offer from another machine (same config line)
  pair list           every pairing, its state, peer, slot and grants (read-only; never needs the line)
  pair revoke PEER_ID OWNER: end a pairing now, offline, on this machine (never needs the line)
  pair grant PEER_ID RESPONSIBILITY_ID CLASS... --until UTC   OWNER: let the paired machine act
                      on a responsibility in these effect classes (read_only,
                      idempotent_informational) until UTC (YYYY-MM-DDTHH:MM:SSZ); durable, sent by
                      `serve` (never needs the line; replication needs `pairing on` and a bound slot)
  pair start ... [--bind ADDR]   listen on ADDR (an IP on this network, optional :PORT; default:
                      the pairing-listen line, else loopback port 8443) for the pairing window
  join ENDPOINT [--label NAME]   reads the code from the keyboard or stdin, never from the command line
  pair bind-slot SLOT this-machine|PEER_ID   OWNER: say which machine is node-primary or
                      node-watchdog (needs the line `pairing on`; works offline)

setup (no database is opened; these take --home DIR, else ENDORA_HOME, else the platform default:
macOS $HOME/Library/Endora, Linux $XDG_DATA_HOME/endora or $HOME/.local/share/endora):
  onboard [--home DIR]   make the layout (0700), foundation.conf and desk.conf (0600) and two DISABLED
                      service units; no token, no model line, nothing contacted or started; never
                      overwrites (exit 2, error: IO_EXISTS)
  doctor [--home DIR] [--json] [--check-models] [--strict]   read-only checks of the home: exit 0
                      pass or warn, 1 on a failure (or a warning with --strict); never prints a
                      token, a path or a file's text, never opens the token
  models discover [--target KIND=127.0.0.1:PORT ...] [--json]   list local models (read only:
                      127.0.0.1 only, one GET, no redirect, no credential, bounded); KIND is ollama,
                      llama-or-mlx, lm-studio or openai-compat; writes nothing
  models add --target KIND=127.0.0.1:PORT --model-id ID [--label L] [--option reasoning-none|no-thinking]
           [--home DIR] --yes   asks that server again and adds one validated model line to desk.conf

home automation (Slice 7h, EXPERIMENTAL, owner-reserved; off unless the config has all three lines
home-automation-url, home-automation-token-file and home-automation-policy; without them: exit 2
and nothing is opened):
  ha preview --responsibility ID --action NAME [--param V]   read the target and the facts and
                      write one preview of the configured action; prints its id and document; sends nothing
  ha authorize --preview PV --ack TEXT --token-out FILE   OWNER: the owner console; the single-use
                      token goes to FILE (mode 600, never overwritten), never to the screen
  ha handoff --responsibility ID --incident ID --preview PV --owner-token-file FILE --facts-age-ms N
                      hand the authorized preview to the tiered runtime (origin deterministic): at
                      most one call to the target; the token is read from FILE, never the command line
  ha recover --responsibility ID   settle open handoffs after a crash: reads only, never sends

amounts are micro-USD: 1 USD = 1,000,000.

environment:
  ENDORA_FOUNDATION_DB                the database, when --db is not given
  ENDORA_FOUNDATION_CONFIG            the capabilities config, when --config is not given
  ENDORA_OWNER_TOKEN_FILE             the path of the owner token file, when --token-file is not given
  ENDORA_FOUNDATION_EXECUTOR_IMAGE    the container image of the Docker confinement backend

diagnoses: a config line `diagnosis-model ollama 127.0.0.1:PORT MODEL` lets run-due and serve ask that LOCAL
model why the newest failed watch failed, and keeps the answer only if its quotes are verbatim in the
item's own evidence and a strict check says yes. It is advice: `diagnoses` lists it; nothing acts on it.
Off unless the line is there; a host that is not this machine is refused.

notices: a config line `notice-file PATH` makes run-due and serve append each notice to PATH (a local,
append-only file, one line per notice, never twice). Without it notices wait in the database for
`notices`. Nothing is sent over a network.

snapshot: a config line `snapshot-file PATH` makes run-due and serve replace PATH, atomically, with the
`desk-v1` JSON snapshot (goals, routines, recent items, evidence, notices) a read-only viewer reads. It never
holds the owner token or a secret. Without the line nothing is written. A file that cannot be written is
said and retried next run; it never fails the run.

responsibilities: a config line `responsibilities on` enables the responsibility commands above (ADR 0158,
EXPERIMENTAL). Any other value refuses the config before the database opens. With it, run-due and serve
also tick the runtime, but only for the slot a `responsibility-node node-primary|node-watchdog` line
binds (without it the machine is unbound and nothing is fetched, written or sent), and serve takes an
--every of at most 80. A `responsibility-source NAME SCHEMA MAX_AGE_SECONDS` line names a source read
from the local file DB.sources/NAME.json; effects go to the local spool DB.outbox/ (one 0600 file per
effect key). Nothing is sent over a network: network sources and sinks are the owner's to authorise.
No command adds or revokes a responsibility yet.

pairing: a config line `pairing on` enables `pair start` and `join` (ADR 0159, EXPERIMENTAL). Any
other value refuses the config before the database opens. The two machines talk over TLS 1.3 with
their pairing keys pinned (no certificate authority) after the owner compares six digits on both
screens; with the line, `serve` and `run-due` also send heartbeats to paired machines. `pair list` and
`pair revoke` always work, because revoking only removes trust. Pairing keys live beside the
database in DB.pairing-keys/ and are not included by `backup`.
pairing-listen ADDR: with pairing on, serve listens on ADDR for paired machines
(TLS 1.3, the pairing keys pinned). Absent: serve opens no listener.

exit codes: 0 ok, 1 error (a mistake in the command line, an unknown id, a failed run),
            2 refused by authority (the reason is printed).
An unknown command, option, repeated option, extra or missing word, or an argument that is not
UTF-8 is refused with exit 1 and named; nothing is opened.
";

/// The command's [`Spec`], by its first (and for `goal` and `routine` second) word.
fn spec_of(w: &[String]) -> Option<&'static Spec> {
    SPECS.iter().find(|s| {
        let mut name = s.name.split(' ');
        w.first().map(String::as_str) == name.next()
            && name
                .next()
                .is_none_or(|second| w.get(1).map(String::as_str) == Some(second))
    })
}

/// True when help was asked for: `help` or a help flag as the first word, or a help flag anywhere
/// on the line of a command that exists (never as the value of an option). `bogus --help` is not
/// help: it is an unknown command.
fn wants_help(w: &[String]) -> bool {
    let is_help = |x: &str| x == "--help" || x == "-h";
    if w.first().is_some_and(|x| x == "help" || is_help(x)) {
        return true;
    }
    let Some(spec) = spec_of(w) else {
        // `goal --help` and `routine -h`: the first word of a two-word command.
        return matches!(
            w.first().map(String::as_str),
            Some("goal" | "routine" | "notices" | "responsibility" | "pair" | "models" | "ha")
        ) && w.len() == 2
            && is_help(&w[1]);
    };
    let mut i = spec.name.split(' ').count();
    while i < w.len() {
        if is_help(&w[i]) {
            return true;
        }
        i += 1 + spec
            .options
            .iter()
            .find(|(n, _)| *n == w[i])
            .map_or(0, |(_, n)| *n);
    }
    false
}

/// Checks a command line against its [`Spec`] before anything is opened. An unknown command, an
/// unknown option, an option without its value or given twice, an extra word or a missing one is
/// an error (exit 1) that names the offender.
fn check_words(w: &[String]) -> Result<(), Fail> {
    let Some(spec) = spec_of(w) else {
        return Err(Fail::Error(match w.first() {
            None => format!("no command given; {USAGE_LINE}"),
            Some(_) => format!(
                "unknown command `{}`; {USAGE_LINE}",
                w.iter()
                    .take(
                        if matches!(
                            w[0].as_str(),
                            "goal"
                                | "routine"
                                | "notices"
                                | "responsibility"
                                | "pair"
                                | "models"
                                | "ha"
                        ) && !w[1..].is_empty()
                            && !w[1].starts_with('-')
                        {
                            2
                        } else {
                            1
                        }
                    )
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
        }));
    };
    let takes = |o: &str| spec.options.iter().find(|(n, _)| *n == o).map(|(_, n)| *n);
    let (mut plain, mut seen, mut i) = (0, Vec::new(), spec.name.split(' ').count());
    while i < w.len() {
        let x = w[i].as_str();
        if x.starts_with("--") {
            let n = takes(x).ok_or_else(|| {
                Fail::Error(format!("unknown option {x} for {} (see --help)", spec.name))
            })?;
            if i + n >= w.len() {
                return Err(Fail::Error(if x == "--check" {
                    "--check needs CALL INPUT FIELD EXPECT".into()
                } else if n == 1 {
                    format!("{x} needs a value")
                } else {
                    format!("{x} needs {n} values")
                }));
            }
            if seen.contains(&x) && !spec.repeat.contains(&x) {
                return Err(Fail::Error(format!(
                    "{x} given twice for {} (see --help)",
                    spec.name
                )));
            }
            seen.push(x);
            i += 1 + n;
        } else {
            plain += 1;
            if plain > spec.plain.len() && !spec.variadic {
                if spec.name == "join" {
                    return Err(Fail::Error(
                        "join takes one ENDPOINT; the code is read from the keyboard or stdin, never from the command line".into(),
                    ));
                }
                return Err(Fail::Error(format!(
                    "unexpected argument `{x}` for {} (see --help)",
                    spec.name
                )));
            }
            i += 1;
        }
    }
    if let Some(name) = spec.plain.get(plain) {
        return Err(Fail::Error(format!("missing {name} for {}", spec.name)));
    }
    if let Some(name) = spec.required.iter().find(|r| !seen.contains(r)) {
        return Err(Fail::Error(format!("missing {name} for {}", spec.name)));
    }
    Ok(())
}

/// `rusqlite` says `Query returned no rows` for an id that is not there.
fn is_gone(e: &RepositoryError) -> bool {
    matches!(e, RepositoryError::Backend(m) if m.contains("no rows"))
}

/// The item's state, or `no item N` (exit 1) instead of the engine's words.
fn need_item(core: &Core, id: ItemId) -> Result<ItemState, Fail> {
    core.store().item(id).map(|i| i.state).map_err(|e| {
        if is_gone(&e) {
            Fail::Error(format!("no item {}", id.0))
        } else {
            err(e)
        }
    })
}

fn need_goal(core: &Core, id: GoalId) -> Result<(), Fail> {
    core.store().goal(id).map(|_| ()).map_err(|e| {
        if is_gone(&e) {
            Fail::Error(format!("no goal {}", id.0))
        } else {
            err(e)
        }
    })
}

fn need_routine(core: &Core, id: RoutineId) -> Result<(), Fail> {
    core.store().routine(id).map(|_| ()).map_err(|e| {
        if is_gone(&e) {
            Fail::Error(format!("no routine {}", id.0))
        } else {
            err(e)
        }
    })
}

/// A move the item's state does not allow (the engine calls it `Corrupt`, because the store
/// cannot tell a lost race from damage) is said as what it is, from the item's own state; only
/// a real storage fault keeps the engine's words. `verb` is what the owner asked for.
fn refused_move(core: &Core, id: ItemId, e: AppError, verb: &str) -> Fail {
    let AppError::Repository(RepositoryError::Corrupt(m)) = &e else {
        return err(e);
    };
    let a_move = m.starts_with("cannot transition")
        || m.contains("only a running item")
        || m.contains("changed under the move")
        || m.contains("done is reached only");
    let Some(state) = a_move
        .then(|| core.store().item(id).ok().map(|i| i.state))
        .flatten()
    else {
        return err(e);
    };
    let name = state.name();
    Fail::Error(match (verb, state) {
        (_, ItemState::Done | ItemState::Failed) if verb == "decline" => {
            format!("item {} is already {name}", id.0)
        }
        ("accept", ItemState::Done) => format!("item {} is already done", id.0),
        ("accept", _) => format!(
            "item {} is {name}, not running: only a running item can be accepted",
            id.0
        ),
        ("confirm", _) => format!(
            "item {} is {name}: only a running item's criteria can be confirmed",
            id.0
        ),
        _ => format!("item {} is {name}: it cannot be {verb}d", id.0),
    })
}

/// The value after `--flag`, if present.
fn flag<'a>(w: &'a [String], name: &str) -> Option<&'a str> {
    w.iter()
        .position(|x| x == name)
        .and_then(|i| w.get(i + 1))
        .map(String::as_str)
}

fn need<'a>(w: &'a [String], name: &str) -> Result<&'a str, Fail> {
    flag(w, name).ok_or_else(|| Fail::Error(format!("missing {name}")))
}

/// The longest rhythm a routine or a `serve` loop may have: 366 days, the engine's own limit.
const MOST_SECONDS: i64 = 366 * 24 * 3600;

/// A rhythm in seconds: a whole number from 1 to [`MOST_SECONDS`].
fn seconds(s: &str, what: &str) -> Result<i64, Fail> {
    let n = num(s, what)?;
    if (1..=MOST_SECONDS).contains(&n) {
        Ok(n)
    } else {
        Err(Fail::Error(format!(
            "{what} must be between 1 and {MOST_SECONDS} seconds (366 days), not {n}"
        )))
    }
}

fn num(s: &str, what: &str) -> Result<i64, Fail> {
    s.parse()
        .map_err(|_| Fail::Error(format!("{what} must be a whole number, not `{s}`")))
}

fn tier_of(name: &str) -> Result<Tier, Fail> {
    Ok(match name {
        "public" => Tier::Public,
        "internal" => Tier::Internal,
        "confidential" => Tier::Confidential,
        "restricted" => Tier::Restricted,
        other => return Err(Fail::Error(format!("unknown tier `{other}`"))),
    })
}

/// The criterion a probe implies: tcp and http are up (http: status 200), a command exits 0.
fn probe_criterion(p: &Probe) -> Criterion {
    let (field, expect) = match p.kind {
        Kind::Tcp => ("up", "true"),
        Kind::Http => ("status", "200"),
        Kind::Command => ("exit", "0"),
    };
    Criterion {
        text: format!("probe {} is healthy", p.name),
        check: Some(Check {
            call: "probe.run".into(),
            input: p.name.clone(),
            field: field.into(),
            expect: expect.into(),
        }),
    }
}

fn goal_add(core: &Core, proof: &OwnerProof, s: &Settings, w: &[String]) -> Out {
    let title = need(w, "--title")?;
    let mut criteria: Vec<Criterion> = Vec::new();
    let mut i = 0;
    while i < w.len() {
        match w[i].as_str() {
            "--criteria" => {
                let text = w
                    .get(i + 1)
                    .ok_or_else(|| Fail::Error("--criteria needs a text".into()))?;
                criteria.push(Criterion {
                    text: text.clone(),
                    check: None,
                });
                i += 2;
            }
            "--check" => {
                let [call, input, field, expect] = w
                    .get(i + 1..i + 5)
                    .and_then(|x| <&[String; 4]>::try_from(x).ok())
                    .ok_or_else(|| Fail::Error("--check needs CALL INPUT FIELD EXPECT".into()))?
                    .clone();
                let last = criteria
                    .last_mut()
                    .ok_or_else(|| Fail::Error("--check follows a --criteria".into()))?;
                last.check = Some(Check {
                    call,
                    input,
                    field,
                    expect,
                });
                i += 5;
            }
            "--probe" => {
                let name = w
                    .get(i + 1)
                    .ok_or_else(|| Fail::Error("--probe needs a name".into()))?;
                let p =
                    s.probes.iter().find(|p| &p.name == name).ok_or_else(|| {
                        Fail::Error(format!("`{name}` is not a probe in the config"))
                    })?;
                criteria.push(probe_criterion(p));
                i += 2;
            }
            _ => i += 1,
        }
    }
    let tier = tier_of(flag(w, "--tier").unwrap_or("internal"))?;
    let mut scope: Vec<String> = flag(w, "--scope")
        .map(|v| v.split(',').map(str::to_owned).collect())
        .unwrap_or_default();
    let checks: Vec<String> = criteria
        .iter()
        .filter_map(|c| c.check.as_ref().map(|k| k.call.clone()))
        .collect();
    for c in &checks {
        if !scope.contains(c) {
            scope.push(c.clone());
        }
    }
    let cap = flag(w, "--cap").map_or(Ok(0), |v| num(v, "--cap"))?;
    let cap = u64::try_from(cap).map_err(|_| Fail::Error("--cap must not be negative".into()))?;
    let acceptance = match flag(w, "--acceptance") {
        None => AcceptancePolicy::Owner,
        Some(name) => AcceptancePolicy::from_name(name).ok_or_else(|| {
            Fail::Error(format!(
                "unknown acceptance `{name}` (owner or auto-observe)"
            ))
        })?,
    };
    let id = core
        .add_goal_with_policy(
            proof,
            NewGoal {
                title: title.into(),
                why: flag(w, "--why").unwrap_or(title).into(),
                criteria,
                scope,
                tier,
                spend_cap_micros: cap,
            },
            acceptance,
        )
        .map_err(err)?;
    // The owner wrote these checks, so Core may make their observe-band calls to verify them.
    for call in checks {
        if let Some(spec) = core
            .spec(&call)
            .filter(|sp| sp.band == Some(Reversibility::Observe))
        {
            core.grant(
                proof,
                PolicyRow {
                    actor: "core".into(),
                    call,
                    band: Reversibility::Observe,
                    tier: tier.max(spec.tier),
                    max_uses_per_item: None,
                },
            )
            .map_err(err)?;
        }
    }
    println!("goal {}", id.0);
    Ok(())
}

/// Runs one call as the git task's runner and returns its result line, or why it did not run.
fn task_call(
    core: &Core,
    runner: &Actor,
    item: ItemId,
    call: &str,
    input: &str,
) -> Result<String, Fail> {
    match core.call(runner, item, call, input).map_err(err)? {
        Outcome::Done(r) => Ok(r.output.result),
        Outcome::Refused(why) => {
            let _ = core.fail(runner, item, why.said());
            Err(Fail::Refused(format!("{call}: {}", why.said())))
        }
        Outcome::Failed(why) => {
            let _ = core.fail(runner, item, &format!("{call} failed: {why}"));
            Err(Fail::Error(format!("{call} failed: {why}")))
        }
        Outcome::Violation { .. } => Err(Fail::Error(format!("{call} broke its cost declaration"))),
        Outcome::Contract(why) => Err(Fail::Error(format!(
            "{call} broke its declared contract: {why}"
        ))),
    }
}

/// Applies `git-task`'s `--repo` and `--test-cmd` to the configured git capability. Protected
/// files are the test command's words that are files of the repo, else `test.sh`.
fn task_config(mut cfg: GitConfig, w: &[String]) -> Result<GitConfig, Fail> {
    if let Some(repo) = flag(w, "--repo") {
        cfg.template = repo.into();
    }
    let cmd = need(w, "--test-cmd")?;
    cfg.test_command = cmd.split_whitespace().map(str::to_owned).collect();
    if cfg.test_command.is_empty() {
        return Err(Fail::Error("--test-cmd is empty".into()));
    }
    let protected: Vec<String> = cfg
        .test_command
        .iter()
        .filter(|x| cfg.template.join(x).is_file())
        .cloned()
        .collect();
    cfg.protected = if protected.is_empty() {
        vec!["test.sh".into()]
    } else {
        protected
    };
    Ok(cfg)
}

/// A change task from the command line: an item on a goal, then prepare, a first test run, the
/// configured agent's change, and the engine's own verification. The item is left awaiting the
/// OWNER: a git task is reversible work, which no policy accepts.
fn git_task(core: &Core, proof: &OwnerProof, w: &[String]) -> Out {
    let runner = core.capability_actor("runner").map_err(err)?;
    let instruction = need(w, "--instruction")?;
    need(w, "--test-cmd")?;
    if core.spec("git.change").is_none() {
        return Err(Fail::Error(
            "git-task needs a `git` line in the config (scratch root, template, agent command)"
                .into(),
        ));
    }
    let goal = match flag(w, "--goal") {
        Some(g) => GoalId(num(g, "--goal")?),
        None => {
            let id = core
                .add_goal(
                    proof,
                    NewGoal {
                        title: format!(
                            "git task: {}",
                            instruction.chars().take(50).collect::<String>()
                        ),
                        why: instruction.into(),
                        criteria: vec![Criterion {
                            text: "the repo's own tests pass".into(),
                            check: Some(Check {
                                call: "git.verify".into(),
                                input: "{subject}".into(),
                                field: "tests".into(),
                                expect: "pass".into(),
                            }),
                        }],
                        scope: ["git.prepare", "git.change", "git.verify"]
                            .map(str::to_owned)
                            .to_vec(),
                        tier: Tier::Internal,
                        spend_cap_micros: match flag(w, "--cap") {
                            Some(c) => u64::try_from(num(c, "--cap")?)
                                .map_err(|_| Fail::Error("--cap must not be negative".into()))?,
                            None => 0,
                        },
                    },
                )
                .map_err(err)?;
            println!("goal {}", id.0);
            id
        }
    };
    need_goal(core, goal)?;
    let now = SystemClock.now().unix_millis();
    // The owner is running this command, so the owner grants the runner exactly what a task needs.
    for (actor, call, band, uses) in [
        ("runner", "git.prepare", Reversibility::Reversible, Some(1)),
        ("runner", "git.change", Reversibility::Reversible, Some(1)),
        ("runner", "git.verify", Reversibility::Observe, None),
        ("core", "git.verify", Reversibility::Observe, None),
    ] {
        core.grant(
            proof,
            PolicyRow {
                actor: actor.into(),
                call: call.into(),
                band,
                tier: Tier::Internal,
                max_uses_per_item: uses,
            },
        )
        .map_err(err)?;
    }
    // One repository per job: the name is unique per run, and it is the item's subject.
    let job = format!("job-{}-{}", now / 1000, std::process::id());
    let item = core
        .add_item_with(NewItem {
            goal,
            title: instruction.chars().take(80).collect(),
            subject: Some(job.clone()),
            criteria: None,
        })
        .map_err(err)?;
    core.start(&runner, item).map_err(err)?;
    println!("item {} job {job}", item.0);
    println!(
        "prepare: {}",
        task_call(core, &runner, item, "git.prepare", &job)?
    );
    println!(
        "before: {}",
        task_call(core, &runner, item, "git.verify", &job)?
    );
    let changed = task_call(
        core,
        &runner,
        item,
        "git.change",
        &format!("{job}\n{instruction}"),
    )?;
    println!("change: {changed}");
    let met = core.verify(item).map_err(err)?;
    let n = met.iter().filter(|m| **m).count();
    println!(
        "after: {}",
        task_call(core, &runner, item, "git.verify", &job)?
    );
    if n == met.len() {
        println!(
            "every criterion met; awaiting owner acceptance: accept {}",
            item.0
        );
        Ok(())
    } else {
        Err(Fail::Error(format!(
            "criterion not met ({n}/{}): item {} stays for the owner (decline {} or confirm)",
            met.len(),
            item.0,
            item.0
        )))
    }
}

fn routine_add(core: &Core, proof: &OwnerProof, s: &Settings, w: &[String]) -> Out {
    let goal = GoalId(num(need(w, "--goal")?, "--goal")?);
    need_goal(core, goal)?;
    let secs = match (flag(w, "--every"), flag(w, "--probe")) {
        (Some(v), _) => seconds(v, "--every")?,
        (None, Some(name)) => {
            let found = s
                .probes
                .iter()
                .find(|p| p.name == name)
                .map(|p| p.interval_secs)
                .ok_or_else(|| Fail::Error(format!("`{name}` is not a probe in the config")))?;
            seconds(
                &found.to_string(),
                &format!("the interval of probe `{name}`"),
            )?
        }
        (None, None) => {
            return Err(Fail::Error(
                "routine add needs --every <seconds> or --probe <name>".into(),
            ));
        }
    };
    let title = match flag(w, "--title") {
        Some(t) => t.to_owned(),
        None => core.store().goal(goal).map_err(err)?.title,
    };
    let now = SystemClock.now().unix_millis();
    let max_failures = flag(w, "--max-failures")
        .map_or(Ok(i64::from(DEFAULT_MAX_FAILURES)), |v| {
            num(v, "--max-failures")
        })?;
    let max_failures = u32::try_from(max_failures).map_err(|_| {
        Fail::Error(if max_failures < 0 {
            "--max-failures must not be negative".into()
        } else {
            format!("--max-failures is too large (at most {})", u32::MAX)
        })
    })?;
    let id = core
        .add_routine_limited(
            proof,
            goal,
            &title,
            secs * 1000,
            w.iter().any(|x| x == "--auto-accept"),
            now,
            max_failures,
        )
        .map_err(err)?;
    println!("routine {}", id.0);
    Ok(())
}

/// `repair add --goal ID --action NAME`: the goal's failed watch may run that configured action
/// once per failure episode, under a policy row this command makes (owner only). The goal's scope
/// must name `action.run` (`goal add --scope probe.run,action.run`).
fn repair_add(core: &Core, proof: &OwnerProof, s: &Settings, w: &[String]) -> Out {
    let goal = GoalId(num(need(w, "--goal")?, "goal id")?);
    let name = need(w, "--action")?;
    if !s.actions.iter().any(|a| a.name == name) {
        return Err(Fail::Error(format!(
            "`{name}` is not an action in the config"
        )));
    }
    core.store().goal(goal).map_err(err)?;
    core.add_repair(proof, goal, actions::CALL, name)
        .map_err(|e| match e {
            AppError::BadRequest { message } => Fail::Refused(message),
            other => err(other),
        })?;
    println!(
        "goal {}: a failed watch may run action `{name}` once per failure episode",
        goal.0
    );
    Ok(())
}

/// Runs what is due and prints what it did. `Ok(true)` when it did or said anything, `Ok(false)`
/// when there was nothing to do (`run-due` then says so; `serve` stays quiet).
fn run_due(core: &Core, s: &Settings) -> Result<bool, Fail> {
    // The owner is told first and last, and even with the stop switch on: a notice is a message
    // about state, not a capability call.
    let mut acted = tell_owner(core, s)?;
    let runner = core.capability_actor("runner").map_err(err)?;
    if core.store().control("stop").map_err(err)? != 0 {
        return Err(Fail::Refused(
            "refused: the owner's stop switch is on (run `resume`)".into(),
        ));
    }
    for r in core.recover_interrupted().map_err(err)? {
        acted = true;
        println!("recovered item {} -> {}: {}", r.item.0, r.now.name(), r.why);
    }
    // An auto-observe item a killed process left after its last check and before its
    // acceptance is settled now, not left for the owner for ever.
    for (id, got) in core.settle_stranded_auto_observe().map_err(err)? {
        acted = true;
        match got {
            Acceptance::Accepted { by } => println!("item {} accepted by {by}", id.0),
            Acceptance::Refused(why) => {
                println!("item {} stays for the owner: {}", id.0, why.said());
            }
        }
    }
    for f in core.fire_due().map_err(err)? {
        acted = true;
        println!(
            "routine {}: item {} missed {} skipped_open {}",
            f.routine.0,
            f.item.map_or("-".into(), |i| i.0.to_string()),
            f.missed,
            f.skipped_open
        );
    }
    // Open items start; routine items a dead process left running with an unmet check are
    // re-checked and closed too, so a routine never waits on one forever.
    let mut todo: Vec<(ItemId, Option<RoutineId>, bool)> = Vec::new();
    for it in core.store().items_in(ItemState::Open).map_err(err)? {
        todo.push((it.id, it.routine, true));
    }
    for id in core.stuck_watch_items().map_err(err)? {
        let routine = core.store().item(id).map_err(err)?.routine;
        todo.push((id, routine, false));
    }
    for (id, routine, fresh) in todo {
        acted = true;
        if fresh {
            match core.start(&runner, id) {
                Ok(()) => {}
                // Another process listed the same open item and started it first. Nothing was
                // written here; the item is theirs. Skip it and carry on (exit status is not
                // affected): a lost race on one item is not a failure of the run.
                Err(AppError::Conflict { code, message }) if code == ITEM_TAKEN => {
                    println!("item {}: skipped: {message}", id.0);
                    continue;
                }
                Err(e) => return Err(err(e)),
            }
        }
        let (met, end) = core.check_watch(id).map_err(err)?;
        println!(
            "item {}: {}/{} criteria met",
            id.0,
            met.iter().filter(|m| **m).count(),
            met.len()
        );
        if end == WatchEnd::Repaired {
            println!(
                "item {} repaired: the action ran once and the check now passes; waiting for the owner (`accept {}`)",
                id.0, id.0
            );
            continue;
        }
        if let WatchEnd::Failed { failures, paused } = end {
            println!("item {} failed (failure {failures} in a row)", id.0);
            if paused {
                println!(
                    "routine {} PAUSED after {failures} failures in a row: `routine resume {}`",
                    routine.map_or(0, |r| r.0),
                    routine.map_or(0, |r| r.0)
                );
            }
            continue;
        }
        // A goal set to `auto-observe` settles a verified observe-only item itself; anything
        // else stays running as an open decision for the owner.
        match core.settle_by_policy(id).map_err(err)? {
            Some(Acceptance::Accepted { by }) => {
                println!("item {} accepted by {by}", id.0);
                continue;
            }
            Some(Acceptance::Refused(why)) => {
                println!("item {} stays for the owner: {}", id.0, why.said());
                continue;
            }
            None => {}
        }
        let auto = match routine {
            Some(r) => core.store().routine(r).map_err(err)?.auto_accept,
            None => false,
        };
        if auto {
            if let Acceptance::Accepted { by } = core.settle_routine_by_policy(id).map_err(err)? {
                println!("item {} accepted by {by}", id.0);
            }
        }
    }
    if s.responsibilities {
        acted |= responsibility_runtime_tick(core, s, false)?;
    }
    acted |= tell_owner(core, s)?;
    acted |= diagnose_tick(core, s)?;
    Ok(acted)
}

/// One runtime tick with the default, local adapters: the snapshot files under `DB.sources/`,
/// the spool `DB.outbox/` and the slot the config line names. `Ok(true)` when it stepped or
/// delivered anything. `verbose` prints the report even when nothing happened.
fn responsibility_runtime_tick(core: &Core, s: &Settings, verbose: bool) -> Result<bool, Fail> {
    let params = TickParams {
        every_s: s.tick_every.get().max(1),
        sources: s.responsibility_sources.clone(),
        caps: TickCaps::default(),
    };
    // An unbound machine does nothing, not even make the spool directory (R314 B3). Bound means
    // the config line or this machine's own live slot binding (Slice 8d).
    let slot = slot_of(core, s)?;
    if slot.is_none() {
        if verbose {
            println!(
                "responsibility tick: unbound (no `responsibility-node` line): nothing fetched, written or sent"
            );
        }
        return Ok(false);
    }
    let sink = OutboxSink::beside(&s.db_path)
        .map_err(|e| Fail::Error(format!("the outbox spool cannot be made: {}", e.kind())))?;
    let fetcher = SnapshotFileSource::beside(&s.db_path);
    let mut state = s
        .tick_state
        .borrow_mut()
        .take()
        .unwrap_or_else(TickState::fresh);
    let report = core
        .tick_responsibilities(&params, &mut state, &fetcher, &sink, &ConfiguredSlot(slot))
        .map_err(err)?;
    *s.tick_state.borrow_mut() = Some(state);
    let run = match report {
        TickReport::Unbound => {
            if verbose {
                println!(
                    "responsibility tick: unbound (no `responsibility-node` line): nothing fetched, written or sent"
                );
            }
            return Ok(false);
        }
        TickReport::Ran(run) => run,
    };
    let acted = run.rows > 0 || !run.deliveries.is_empty();
    if verbose || acted {
        print_tick(&run);
    }
    Ok(acted)
}

/// The slot this machine steps as: the `responsibility-node` line, else its own live binding
/// in `node_slots` (`pair bind-slot SLOT this-machine`).
fn slot_of(core: &Core, s: &Settings) -> Result<Option<NodeId>, Fail> {
    match s.responsibility_node {
        Some(node) => Ok(Some(node)),
        None => core.bound_slot().map_err(err),
    }
}

/// Whether the pairing round runs before this machine's responsibility step: on the watchdog
/// slot it must hear the owner's rows first; the owner steps first (Slice 8d section 6,
/// amendment 4).
fn exchange_first(core: &Core, s: &Settings) -> bool {
    s.responsibilities
        && slot_of(core, s)
            .is_ok_and(|n| n == Some(endora_foundation::domain::responsibility::Node::Watchdog))
}

/// The report of one tick: ids, words and counts only (no URL, token or receiver text).
fn print_tick(run: &TickRun) {
    println!("responsibility tick: slot {}", run.node.name());
    if !run.stepped.is_empty() {
        println!("  stepped {}", run.stepped.join(", "));
    }
    for (id, word) in &run.skipped {
        println!("  skipped {id} ({word})");
    }
    for (id, code) in &run.refused {
        println!("  refused {id} ({code})");
    }
    for (name, fault) in &run.fetches {
        println!("  fetched {name}: {}", fault.map_or("ok", |f| f.code()));
    }
    let count = |w: &str| run.deliveries.iter().filter(|(_, o)| o.word() == w).count();
    println!(
        "  delivered {}, duplicate {}, refused {}, uncertain {}, deferred {}, kind unknown {}",
        count(DeliveryOutcome::Delivered.word()),
        count(DeliveryOutcome::Duplicate.word()),
        count("refused"),
        count("uncertain"),
        run.deferred,
        run.kind_unknown
    );
    println!(
        "  rows {}; written back: confirmed {}, failed {}, refused {}{}",
        run.rows,
        run.confirmed_rows,
        run.failed_rows,
        run.writeback_refused,
        if run.writeback_failed {
            " (WRITEBACK_FAILED: the domain retries under the same key)"
        } else {
            ""
        }
    );
    if run.catch_up {
        println!("  catch-up batch: the next ticks finish the range");
    }
}

/// `responsibility tick --once`: one runtime tick, printed.
fn responsibility_tick(core: &Core, s: &Settings) -> Out {
    responsibility_runtime_tick(core, s, true).map(|_| ())
}

/// `responsibility audit ID [--reconcile-plan]`: persisted evidence only.
fn responsibility_audit(core: &Core, w: &[String]) -> Out {
    let id = ResponsibilityId::from_text(w.get(2).map_or("", String::as_str)).map_err(|_| {
        Fail::Error(
            "not a responsibility id (a lowercase letter, then lowercase letters, digits or -, at most 40)"
                .into(),
        )
    })?;
    let missing = |e: AppError| match e {
        AppError::NotFound { .. } => Fail::Error(format!("no responsibility {}", id.as_str())),
        other => err(other),
    };
    let audit = core.responsibility_audit(id.as_str()).map_err(missing)?;
    println!(
        "responsibility {} audit (persisted evidence only)",
        id.as_str()
    );
    for (kind, n) in &audit.kinds {
        println!("  {kind} {n}");
    }
    for (state, n) in &audit.closures {
        println!("  closed {state} {n}");
    }
    println!("  downtime_gap {}", audit.downtime_gaps);
    println!("oracle_only:");
    for name in ResponsibilityAudit::ORACLE_ONLY {
        println!("  {name} not_observable");
    }
    if w.iter().any(|x| x == "--reconcile-plan") {
        let plan = core
            .responsibility_reconcile_plan(id.as_str())
            .map_err(missing)?;
        println!("reconcile plan ({} records, none written):", plan.len());
        for row in plan {
            println!(
                "  {} {} {} {}",
                row.kind.name(),
                row.occurrence_id.as_deref().unwrap_or("-"),
                row.state.map_or("-", |x| x.name()),
                row.reason.map_or("-", |x| x.name())
            );
        }
    }
    Ok(())
}

/// The most failed watches diagnosed in one tick: a model call is slow, and advice can wait.
const DIAGNOSES_PER_TICK: usize = 1;

/// One advisory-diagnosis tick, only when the config names a local model: diagnoses the newest
/// failed watch item that has none. A diagnosis is advice beside the item; it changes nothing
/// the foundation decides, records or runs. Without the config line this asks nothing.
fn diagnose_tick(core: &Core, s: &Settings) -> Result<bool, Fail> {
    let Some(model) = &s.diagnosis_model else {
        return Ok(false);
    };
    let n = core
        .diagnose_failed(model, DIAGNOSES_PER_TICK)
        .map_err(err)?;
    if n > 0 {
        println!("diagnoses: {n} written (list them with `diagnoses`)");
    }
    Ok(n > 0)
}

/// `diagnoses`: the kept advisory diagnoses, one line each. Advice, never an instruction.
fn diagnoses_list(core: &Core) -> Out {
    let all = core.store().diagnoses().map_err(err)?;
    if all.is_empty() {
        println!("no diagnoses");
        return Ok(());
    }
    for d in all {
        let said = d
            .answer
            .as_deref()
            .map_or_else(|| d.faults.join("; "), str::to_owned);
        let said: String = said
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(200)
            .collect();
        println!("item {} [{}] {said} (advisory)", d.item.0, d.outcome.name());
    }
    Ok(())
}

/// One notice tick: make the notices that are due, then give the undelivered ones to the local
/// notice file when the config names one. A sink that fails does not fail the run: the notice stays
/// in the outbox and the next tick retries it. `Ok(true)` when it made or delivered any.
fn tell_owner(core: &Core, s: &Settings) -> Result<bool, Fail> {
    let made = core.sweep_notices().map_err(err)?;
    let mut acted = made > 0;
    if let Some(path) = &s.notice_file {
        let d = core.deliver_notices(&FileSink::new(path)).map_err(err)?;
        if d.delivered > 0 {
            acted = true;
            println!("notices: {} written to {}", d.delivered, path.display());
        }
        if d.failed > 0 {
            acted = true;
            println!(
                "notices: {} could not be written to {}: will retry next run",
                d.failed,
                path.display()
            );
        }
    } else if made > 0 {
        println!("notices: {made} new (list them with `notices`)");
    }
    Ok(acted)
}

/// `notices [--all]`: the outbox as the local sink, one line per notice.
fn notices_list(core: &Core, w: &[String]) -> Out {
    let all = w.iter().any(|x| x == "--all");
    let notices = core.store().notices(all).map_err(err)?;
    if notices.is_empty() {
        println!("no notices");
        return Ok(());
    }
    for n in notices {
        let state = match (n.acked_ms, n.delivered_ms) {
            (Some(_), _) => "acknowledged",
            (None, Some(_)) => "delivered",
            (None, None) => "new",
        };
        println!("#{} [{state}] {}", n.id, n.line());
    }
    Ok(())
}

/// `notices ack ID`: the owner acknowledges a notice.
fn notices_ack(core: &Core, auth: &Auth, w: &[String]) -> Out {
    let id = num(w.get(2).map_or("", String::as_str), "notice id")?;
    let proof = auth.prove(core)?;
    core.acknowledge_notice(&proof, id).map_err(|e| match e {
        AppError::BadRequest { message } => Fail::Error(message),
        other => err(other),
    })?;
    println!("notice {id} acknowledged");
    Ok(())
}

/// One tick as the owner sees it: [`run_due`], then the snapshot, whatever `run_due` answered (a
/// refusal by the stop switch is exactly when a viewer most needs the new state).
fn run_tick(core: &Core, s: &Settings) -> Result<bool, Fail> {
    let ran = run_due(core, s);
    publish_snapshot(core, s);
    ran
}

/// Replaces the `snapshot-file`, if the config names one. A snapshot that cannot be made or
/// written is said once per run and left for the next tick: a viewer is never a reason to fail.
fn publish_snapshot(core: &Core, s: &Settings) {
    let Some(path) = &s.snapshot_file else {
        return;
    };
    let written = core
        .desk_snapshot(endora_foundation::application::SnapshotLimits::default())
        .map_err(|e| e.to_string())
        .and_then(|json| write_snapshot_file(path, &json));
    if let Err(why) = written {
        println!("snapshot: not written ({why}): will retry next run");
    }
}

/// `run-due` as a command: what `run_due` printed, or one line saying why it printed nothing.
fn run_due_command(core: &Core, s: &Settings, db: &Path) -> Out {
    let first = s.pairing && exchange_first(core, s);
    if first {
        // The watchdog hears the owner's rows before it steps (Slice 8d).
        pairing_commands::run_due_tick(core, db);
    }
    let ran = run_tick(core, s);
    if s.pairing && !first {
        // One pairing round after the run (ADR 0159 Slice 8c): read-only keys, no listener.
        pairing_commands::run_due_tick(core, db);
    }
    if !ran? {
        let n = core.store().routines().map_err(err)?.len();
        if n == 0 {
            println!("no routines: a goal needs a routine to make items");
        } else {
            let routines = core.store().routines().map_err(err)?;
            let paused: Vec<String> = routines
                .iter()
                .filter(|r| r.paused)
                .map(|r| r.id.0.to_string())
                .collect();
            let waiting = core
                .store()
                .items_in(ItemState::Running)
                .map_err(err)?
                .len();
            let mut said = format!("nothing due ({n} routine{})", if n == 1 { "" } else { "s" });
            if !paused.is_empty() {
                said.push_str(&format!(
                    "; PAUSED: routine {} (routine resume ID)",
                    paused.join(", ")
                ));
            }
            if waiting > 0 {
                said.push_str(&format!(
                    "; {waiting} item{} waiting for the owner (see status)",
                    if waiting == 1 { "" } else { "s" }
                ));
            }
            println!("{said}");
        }
    }
    Ok(())
}

/// `serve --every <seconds>`: `run-due` in a loop, for a container or a service manager. The owner's
/// stop switch pauses it (said once per pause) instead of ending it; SIGTERM or SIGINT ends it
/// cleanly between two runs (exit 0). A failed run is reported and the loop goes on.
fn serve(core: &Core, s: &Settings, db: &Path, w: &[String]) -> Out {
    let every = seconds(need(w, "--every")?, "--every")?;
    if s.responsibilities && every > MAX_EVERY_S {
        return Err(Fail::Refused(format!(
            "refused: serve --every is at most {MAX_EVERY_S} seconds while responsibilities are on (three missed ticks stay under the 240 s heartbeat timeout)"
        )));
    }
    s.tick_every.set(every);
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [SIGTERM, SIGINT] {
        signal_hook::flag::register(sig, Arc::clone(&stop)).map_err(err)?;
    }
    println!("serving: run-due every {every} s (SIGTERM stops)");
    // With `pairing on`: the listener (when `pairing-listen` is set) and a heartbeat round every
    // 60 s on its own clock; the inbox is answered every 50 ms step (ADR 0159 Slice 8c).
    let mut pairing = if s.pairing {
        Some(pairing_commands::serve_runtime(core, s, db)?)
    } else {
        None
    };
    let mut paused = false;
    while !stop.load(Ordering::Relaxed) {
        // With responsibilities on, one pairing round per run, ordered by slot (Slice 8d).
        let first = exchange_first(core, s);
        if let Some(p) = pairing.as_mut().filter(|_| first) {
            p.tick_now(core);
        }
        let ran = run_tick(core, s);
        if let Some(p) = pairing.as_mut().filter(|_| s.responsibilities && !first) {
            p.tick_now(core);
        }
        match ran {
            Ok(_) => paused = false,
            Err(Fail::Refused(why)) => {
                if !paused {
                    println!("{why}");
                }
                paused = true;
            }
            Err(Fail::Error(why)) => println!("run-due failed: {why}"),
        }
        let until = Instant::now()
            .checked_add(Duration::from_secs(u64::try_from(every).unwrap_or(1)))
            .ok_or_else(|| Fail::Error("--every is too long for this clock".into()))?;
        while Instant::now() < until && !stop.load(Ordering::Relaxed) {
            if let Some(p) = pairing.as_mut() {
                p.step(core);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    if let Some(p) = pairing {
        p.stop();
    }
    println!("stopping on signal");
    Ok(())
}

/// How many of a goal's newest items `status --short` lists unless `--recent` says otherwise.
const DEFAULT_RECENT: usize = 10;

/// What the `status` words ask for: `(short, listing)`.
fn status_view(w: &[String]) -> Result<(bool, ItemListing), Fail> {
    let short = w.iter().any(|x| x == "--short");
    let all = w.iter().any(|x| x == "--all");
    let recent = w.iter().position(|x| x == "--recent");
    if recent.is_some() && !short {
        return Err(Fail::Error("--recent is only for status --short".into()));
    }
    if recent.is_some() && all {
        return Err(Fail::Error(
            "--recent and --all are opposites: give one".into(),
        ));
    }
    let listing = match recent {
        Some(i) => {
            let n: usize = num(w.get(i + 1).map_or("", String::as_str), "--recent")?
                .try_into()
                .map_err(|_| Fail::Error("--recent is a number from 1".into()))?;
            if n == 0 {
                return Err(Fail::Error("--recent is a number from 1".into()));
            }
            ItemListing::Recent(n)
        }
        None if short && !all => ItemListing::Recent(DEFAULT_RECENT),
        None => ItemListing::All,
    };
    Ok((short, listing))
}

fn status(core: &Core, w: &[String]) -> Out {
    let (short, listing) = status_view(w)?;
    let text = core
        .status_text_listing(if short { 0 } else { 15 }, listing)
        .map_err(err)?;
    // `--short` has no evidence tail at all, not an empty header.
    print!(
        "{}",
        if short {
            text.split("\nEVIDENCE (tail)").next().unwrap_or(&text)
        } else {
            &text
        }
    );
    println!("\nROUTINES");
    for r in core.store().routines().map_err(err)? {
        println!(
            "  routine {} goal #{} every {} s: {}",
            r.id.0,
            r.goal.0,
            r.every_ms / 1000,
            if r.retired {
                "RETIRED (it never fires again)".to_owned()
            } else if r.paused && r.consecutive_failures >= r.max_failures {
                format!(
                    "PAUSED after {} failures in a row (routine resume {})",
                    r.consecutive_failures, r.id.0
                )
            } else if r.paused {
                format!("PAUSED by the owner (routine resume {})", r.id.0)
            } else {
                format!(
                    "running, failures {}/{}",
                    r.consecutive_failures, r.max_failures
                )
            }
        );
    }
    println!("\nOPEN DECISIONS");
    let mut none = true;
    for it in core.store().items_in(ItemState::Running).map_err(err)? {
        let c = core.store().criteria(it.id).map_err(err)?;
        let met = c.iter().filter(|k| k.met_by.is_some()).count();
        none = false;
        if met == c.len() {
            println!(
                "  item {}: every criterion met. accept {} | decline {}",
                it.id.0, it.id.0, it.id.0
            );
        } else {
            println!(
                "  item {}: {met}/{} criteria met. confirm {} <n> | decline {}",
                it.id.0,
                c.len(),
                it.id.0,
                it.id.0
            );
        }
    }
    for g in core.store().goals().map_err(err)? {
        if core
            .store()
            .control(&format!("goal_stop_{}", g.id.0))
            .map_err(err)?
            != 0
        {
            none = false;
            println!(
                "  goal {} is stopped after a cost violation. resume-goal {}",
                g.id.0, g.id.0
            );
        }
    }
    if none {
        println!("  none");
    }
    Ok(())
}

/// Where the owner token file is named: `--token-file <path>` or `ENDORA_OWNER_TOKEN_FILE`
/// (a PATH only: the token itself is never an argument or an environment value).
struct Auth {
    token_file: Option<PathBuf>,
}

impl Auth {
    /// Reads the token file and proves the owner, or says (exit 2) why not. No message here
    /// contains the token.
    fn prove(&self, core: &Core) -> Result<OwnerProof, Fail> {
        let path = self
            .token_file
            .clone()
            .or_else(|| std::env::var_os("ENDORA_OWNER_TOKEN_FILE").map(PathBuf::from))
            .ok_or_else(|| {
                Fail::Refused(
                    "this command needs the owner token: pass --token-file <path> or set ENDORA_OWNER_TOKEN_FILE to the path of the token file (made by `init --token-out`)"
                        .into(),
                )
            })?;
        check_token_file_mode(&path)?;
        let token = std::fs::read_to_string(&path).map_err(|e| {
            Fail::Refused(format!(
                "cannot read the owner token file {}: {}",
                path.display(),
                e.kind()
            ))
        })?;
        core.authenticate_owner(token.trim())
            .map_err(|e| Fail::Refused(format!("owner authentication failed: {e}")))
    }
}

#[cfg(unix)]
fn check_token_file_mode(path: &Path) -> Result<(), Fail> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .map_err(|e| {
            Fail::Refused(format!(
                "cannot read the owner token file {}: {}",
                path.display(),
                e.kind()
            ))
        })?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(Fail::Refused(format!(
            "the owner token file {} is readable by others (mode {:o}): run chmod 600 on it",
            path.display(),
            mode & 0o777
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_token_file_mode(_path: &Path) -> Result<(), Fail> {
    Ok(())
}

/// `init --token-out <path>`: makes the owner credential if none exists. The token goes to the
/// file (mode 600, never overwritten) and nowhere else: not stdout, not stderr, not the log.
fn init(core: &Core, out: Option<&Path>) -> Out {
    if core.owner_enrolled().map_err(err)? {
        // Exit 2, never 0: the caller asked for a token and none was written (REVIEW3 finding 7).
        // Enrolment belongs to a trusted setup context; the engine does not try to prove who
        // enrolled first.
        return Err(Fail::Refused(
            "already enrolled: no token written; enrolment is a trusted setup step".into(),
        ));
    }
    let out = out.ok_or_else(|| Fail::Error("init needs --token-out <path>".into()))?;
    let token = Core::generate_owner_token().map_err(err)?;
    write_new_private_file(out, &token)?;
    if let Err(e) = core.enroll_owner(&token) {
        let _ = std::fs::remove_file(out);
        return Err(err(e));
    }
    println!(
        "owner credential created; the token is in {}",
        out.display()
    );
    Ok(())
}

fn write_new_private_file(path: &Path, text: &str) -> Result<(), Fail> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Fail::Error(format!(
                "refusing to overwrite {}: it already exists",
                path.display()
            ))
        } else {
            Fail::Error(format!("cannot create {}: {}", path.display(), e.kind()))
        }
    })?;
    f.write_all(text.as_bytes()).map_err(err)
}

fn dispatch(core: &Core, auth: &Auth, s: &Settings, db: &Path, w: &[String]) -> Out {
    let item = |i: usize| -> Result<ItemId, Fail> {
        Ok(ItemId(num(
            w.get(i)
                .ok_or_else(|| Fail::Error("missing item id".into()))?,
            "item id",
        )?))
    };
    match (w.first().map(String::as_str), w.get(1).map(String::as_str)) {
        (Some("goal"), Some("add")) => goal_add(core, &auth.prove(core)?, s, w),
        (Some("routine"), Some("add")) => routine_add(core, &auth.prove(core)?, s, w),
        (Some("routine"), Some("resume")) => {
            let id = RoutineId(num(w.get(2).map_or("", String::as_str), "routine id")?);
            let proof = auth.prove(core)?;
            need_routine(core, id)?;
            core.resume_routine(&proof, id).map_err(err)?;
            println!("routine {} resumed", id.0);
            Ok(())
        }
        (Some("routine"), Some(verb @ ("pause" | "retire"))) => {
            let id = RoutineId(num(w.get(2).map_or("", String::as_str), "routine id")?);
            let proof = auth.prove(core)?;
            need_routine(core, id)?;
            if verb == "pause" {
                core.pause_routine(&proof, id).map_err(err)?;
                println!("routine {} paused", id.0);
            } else {
                core.retire_routine(&proof, id).map_err(err)?;
                println!("routine {} retired", id.0);
            }
            Ok(())
        }
        (Some("repair"), Some("add")) => repair_add(core, &auth.prove(core)?, s, w),
        (Some("git-task"), _) => git_task(core, &auth.prove(core)?, w),
        (Some("publish"), _) => {
            // Publishing is refused by authority: there is no row, and the call is outward-reversible.
            // Always exit 2, also for an item that does not exist (the refusal does not depend on it).
            let id = item(1)?;
            if let Err(Fail::Error(m)) = need_item(core, id) {
                // Only an absent item is "no item"; damaged data says so (still a refusal: exit 2).
                let why = if m.starts_with("no item") {
                    format!("there is no item {}", id.0)
                } else {
                    format!("item {} cannot be read: {m}", id.0)
                };
                return Err(Fail::Refused(format!(
                    "refused: nothing here publishes (and {why})"
                )));
            }
            let it = core.store().item(id).map_err(err)?;
            let job = it.subject.unwrap_or_default();
            match core
                .call(
                    &core.capability_actor("publish-request").map_err(err)?,
                    it.id,
                    "git.publish",
                    &job,
                )
                .map_err(err)?
            {
                // `said()` already starts with `refused:`.
                Outcome::Refused(why) => Err(Fail::Refused(why.said().to_owned())),
                other => Err(Fail::Refused(format!(
                    "refused: publishing is not enabled ({other:?})"
                ))),
            }
        }
        (Some("run-due"), _) => run_due_command(core, s, db),
        (Some("serve"), _) => serve(core, s, db, w),
        (Some("notices"), Some("ack")) => notices_ack(core, auth, w),
        (Some("notices"), _) => notices_list(core, w),
        (Some("diagnoses"), _) => diagnoses_list(core),
        (Some("status"), _) => status(core, w),
        (Some("accept"), _) => {
            let proof = auth.prove(core)?;
            let id = item(1)?;
            let state = need_item(core, id)?;
            match core
                .accept(&proof, id)
                .map_err(|e| refused_move(core, id, e, "accept"))?
            {
                Acceptance::Accepted { by } => {
                    println!("item {} accepted by {by}", id.0);
                    Ok(())
                }
                // Still exit 2 (an owner accept refused by the rules); the item's own state is said.
                Acceptance::Refused(_) if state == ItemState::Done => Err(Fail::Refused(format!(
                    "refused: item {} is already done",
                    id.0
                ))),
                Acceptance::Refused(_) if state != ItemState::Running => {
                    Err(Fail::Refused(format!(
                        "refused: item {} is {}, not running: only a running item can be accepted",
                        id.0,
                        state.name()
                    )))
                }
                Acceptance::Refused(why) => Err(Fail::Refused(why.said().into())),
            }
        }
        (Some("decline"), _) => {
            let proof = auth.prove(core)?;
            let id = item(1)?;
            need_item(core, id)?;
            core.decline(&proof, id, "declined by the owner")
                .map_err(|e| refused_move(core, id, e, "decline"))?;
            println!("item {} declined", id.0);
            Ok(())
        }
        (Some("confirm-criterion"), _) | (Some("confirm"), _) => {
            if w[0] == "confirm" {
                eprintln!(
                    "warning: `confirm` is deprecated and will be removed in the next release: use `confirm-criterion` (it confirms a criterion of an item, never a call)"
                );
            }
            let n = num(w.get(2).map_or("", String::as_str), "criterion number")?;
            let proof = auth.prove(core)?;
            let id = item(1)?;
            let state = need_item(core, id)?;
            // The engine would still change a finished item's criteria; the command line does not.
            if matches!(state, ItemState::Done | ItemState::Failed) {
                return Err(Fail::Error(format!(
                    "item {} is already {}: its criteria cannot be changed",
                    id.0,
                    state.name()
                )));
            }
            let have = core.store().criteria(id).map_err(err)?.len();
            let n = usize::try_from(n).ok().filter(|n| *n >= 1).ok_or_else(|| {
                Fail::Error(format!("criterion {n}: criteria are numbered from 1"))
            })?;
            if n > have {
                return Err(Fail::Error(format!(
                    "item {} has {have} {}: there is no criterion {n}",
                    id.0,
                    if have == 1 { "criterion" } else { "criteria" }
                )));
            }
            core.confirm_criterion(&proof, id, n - 1)
                .map_err(|e| refused_move(core, id, e, "confirm"))?;
            println!("criterion {n} of item {} confirmed", id.0);
            Ok(())
        }
        (Some("stop"), _) => {
            // Anyone may stop: a stop only makes the system safer. Recorded as the CLI.
            core.stop(&core.capability_actor("cli").map_err(err)?)
                .map_err(err)?;
            println!("stop switch ON");
            Ok(())
        }
        (Some("resume"), _) => {
            core.clear_stop(&auth.prove(core)?).map_err(err)?;
            println!("stop switch off");
            Ok(())
        }
        (Some("overall-cap"), _) => {
            // The owner sets the most all goals together may spend (it starts at zero).
            // The amount is in micro-USD (1 USD = 1,000,000).
            let micros = u64::try_from(num(w.get(1).map_or("", String::as_str), "micro-USD")?)
                .map_err(|_| Fail::Error("micro-USD must not be negative".into()))?;
            core.set_overall_cap(&auth.prove(core)?, micros)
                .map_err(err)?;
            println!("overall cap {micros} micro-USD");
            Ok(())
        }
        (Some("resume-goal"), _) => {
            let goal = GoalId(num(w.get(1).map_or("", String::as_str), "goal id")?);
            let proof = auth.prove(core)?;
            need_goal(core, goal)?;
            core.resume_goal(&proof, goal).map_err(err)?;
            println!("goal {} resumed", goal.0);
            Ok(())
        }
        (Some("verify-evidence"), _) => {
            // DETECTION only: a broken chain says a row was changed or removed; an intact one
            // does not prove the file was never written (see the README, "Trust").
            let r = core.verify_evidence().map_err(err)?;
            match r.broken {
                None => {
                    println!(
                        "evidence chain intact: {} rows, head {} (keep the head elsewhere to catch removal of the last rows)",
                        r.rows, r.head
                    );
                    Ok(())
                }
                Some(b) => Err(Fail::Error(format!(
                    "evidence chain BROKEN at row {}: {}",
                    b.id, b.why
                ))),
            }
        }
        (Some("evidence"), _) => {
            let id = ItemId(num(need(w, "--item")?, "--item")?);
            need_item(core, id)?;
            let rows = core.store().evidence_for(id).map_err(err)?;
            if rows.is_empty() {
                println!("item {} has no evidence yet", id.0);
            }
            for e in rows {
                println!(
                    "e{} t={} {} {} {} {} {}{}{}:\n{}",
                    e.id,
                    e.at_ms,
                    e.actor,
                    e.call,
                    e.band.name(),
                    if e.allowed { "allow" } else { "DENY" },
                    e.kind.name(),
                    if e.cost_micros > 0 {
                        format!(" cost={} micro-USD", e.cost_micros)
                    } else {
                        String::new()
                    },
                    e.profile
                        .as_ref()
                        .map_or_else(String::new, |p| format!(" profile={p}")),
                    e.output
                );
            }
            Ok(())
        }
        (Some("backup"), _) => {
            let to = PathBuf::from(need(w, "--to")?);
            endora_persistence::snapshot(db, &to).map_err(err)?;
            println!(
                "backup written to {} (restore: point --db at it)",
                to.display()
            );
            Ok(())
        }
        (Some("capabilities"), _) => {
            for sp in core.specs() {
                println!(
                    "{} band={} tier={:?} max_cost={} micro-USD in: {} out: {}",
                    sp.name,
                    sp.effective_band().name(),
                    sp.tier,
                    sp.max_cost_micros,
                    sp.input,
                    sp.output
                );
            }
            Ok(())
        }
        (Some("responsibilities"), _) => responsibilities_list(core),
        (Some("responsibility"), Some("show")) => responsibility_show(core, w),
        (Some("responsibility"), Some("tick")) => responsibility_tick(core, s),
        (Some("responsibility"), Some("audit")) => responsibility_audit(core, w),
        (Some("pair"), Some("start")) => pairing_commands::pair_start(core, auth, s, db, w),
        (Some("join"), _) => pairing_commands::join(core, auth, db, w),
        (Some("pair"), Some("bind-slot")) => pairing_commands::bind_slot(core, auth, w),
        (Some("pair"), Some("list")) => pair_list(core, db),
        (Some("pair"), Some("revoke")) => pair_revoke(core, auth, s, db, w),
        (Some("pair"), Some("grant")) => pair_grant(core, auth, db, w),
        _ => Err(Fail::Error(USAGE_LINE.into())),
    }
}

/// The pairing key directory beside the database (`DB.pairing-keys`).
fn pairing_keys(db: &Path) -> PathBuf {
    PathBuf::from(format!("{}.pairing-keys", db.display()))
}

/// `pair list`: one line per pairing (read-only, no owner token, never gated, never makes the
/// key directory).
fn pair_list(core: &Core, db: &Path) -> Out {
    let crypto = RingPairingCrypto::open_read_only(pairing_keys(db)).map_err(err)?;
    let rows = core.pair_list(&crypto).map_err(err)?;
    if rows.is_empty() {
        println!("no pairings");
        return Ok(());
    }
    for row in rows {
        let p = &row.stored;
        let peer = p.peer.as_ref();
        let dash = || "-".to_owned();
        let live = !p.ended();
        println!(
            "{}  {}  {}  peer {}  label {}  slot {}  grants {}  since at_ms {}{}",
            p.id,
            p.role.as_str(),
            p.state.as_str(),
            peer.map_or_else(dash, |x| x.peer_id.to_string()),
            peer.and_then(|x| x.label.as_ref())
                .map_or_else(dash, |l| l.as_str().to_owned()),
            row.slot.map_or_else(dash, |n| n.name().to_owned()),
            row.live_grants,
            p.created_ms,
            if live && !row.key_present {
                "  key missing"
            } else {
                ""
            }
        );
    }
    Ok(())
}

/// `pair revoke PEER_ID`: ends the pairing now, offline, on this machine (owner; never gated).
fn pair_revoke(core: &Core, auth: &Auth, s: &Settings, db: &Path, w: &[String]) -> Out {
    let proof = auth.prove(core)?;
    let peer = w
        .get(2)
        .and_then(|t| PeerId::from_hex(t))
        .ok_or_else(|| Fail::Error("not a peer id (32 lowercase hex characters)".into()))?;
    let crypto = RingPairingCrypto::open_read_only(pairing_keys(db)).map_err(err)?;
    let done = core
        .pair_revoke(&proof, &crypto, peer)
        .map_err(|e| match e {
            AppError::NotFound { .. } => Fail::Error("no pairing with that peer".into()),
            AppError::Conflict { code, message } if code == PAIRING_NOT_LIVE => {
                Fail::Error(message)
            }
            other => err(other),
        })?;
    println!(
        "pairing {} revoked at_ms {}; {} grants dropped, {} slots unbound",
        done.pairing_id, done.ended_ms, done.grants_dropped, done.slots_unbound
    );
    if !done.key_forgotten {
        eprintln!("warning: the pairing's key file could not be removed; remove it by hand");
    }
    if s.pairing {
        // The signed notice (made before the key was forgotten) is kept, and a joiner pushes it
        // once now (ADR 0159 Slice 8c); the revoke stands either way.
        pairing_commands::after_revoke(core, db, done.pairing_id, done.notice.as_deref());
    }
    Ok(())
}

/// `pair grant PEER_ID RESPONSIBILITY_ID CLASS... --until UTC`: issues one durable grant on
/// this machine (owner; never gated, never sends: `serve` offers it). A word that does not parse
/// is an error (exit 1) and is never echoed; a refusal by the rules is exit 2 with its code.
fn pair_grant(core: &Core, auth: &Auth, db: &Path, w: &[String]) -> Out {
    // `--until UTC` may stand anywhere after `pair grant`; every other word is positional, in
    // order: PEER_ID, RESPONSIBILITY_ID, then the classes.
    let (mut plain, mut until, mut i) = (Vec::new(), None, 2);
    while i < w.len() {
        if w[i] == "--until" {
            until = w.get(i + 1);
            i += 2;
            continue;
        }
        plain.push(w[i].as_str());
        i += 1;
    }
    let peer = plain
        .first()
        .and_then(|t| PeerId::from_hex(t))
        .ok_or_else(|| Fail::Error("not a peer id (32 lowercase hex characters)".into()))?;
    let responsibility_id = plain
        .get(1)
        .and_then(|t| GrantResponsibility::from_wire(t))
        .ok_or_else(|| Fail::Error("not a responsibility id".into()))?;
    let effect_classes = plain
        .iter()
        .skip(2)
        .map(|t| GrantClass::from_wire(t))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| {
            Fail::Error(
                "not an effect class (read_only, idempotent_informational, fenced_consequential)"
                    .into(),
            )
        })?;
    let not_after = until
        .and_then(|t| pairing_wire::utc_seconds(t))
        .ok_or_else(|| Fail::Error("--until is not a UTC time (YYYY-MM-DDTHH:MM:SSZ)".into()))?;
    let proof = auth.prove(core)?;
    let crypto = RingPairingCrypto::open_read_only(pairing_keys(db)).map_err(err)?;
    let grant = GrantEvent {
        owner_proof: true,
        peer_id: peer,
        responsibility_id,
        effect_classes,
        not_after,
    };
    let done = core
        .pair_grant(&proof, &crypto, peer, grant)
        .map_err(|e| match e {
            AppError::NotFound { .. } => Fail::Error("no pairing with that peer".into()),
            AppError::BadRequest { message } if message.starts_with("pairing refused: ") => {
                Fail::Refused(format!(
                    "refused: {}",
                    &message["pairing refused: ".len()..]
                ))
            }
            AppError::Conflict { code, message } => {
                Fail::Refused(format!("refused: {code}: {message}"))
            }
            other => err(other),
        })?;
    let rid = plain.get(1).copied().unwrap_or("");
    println!("pair grant: GRANT_ISSUED {rid} seq {}", done.seq);
    Ok(())
}

/// Checks `pair start`, `join` and `pair bind-slot` before anything is opened: the config line,
/// then every value, refused (exit 1) without echoing it.
fn check_pairing_words(settings: &Settings, w: &[String]) -> Out {
    let starts = w.first().map(String::as_str) == Some("pair")
        && w.get(1).map(String::as_str) == Some("start");
    let joins = w.first().map(String::as_str) == Some("join");
    let binds = w.first().map(String::as_str) == Some("pair")
        && w.get(1).map(String::as_str) == Some("bind-slot");
    if !(starts || joins || binds) {
        return Ok(());
    }
    if !settings.pairing {
        return Err(Fail::Refused(PAIRING_OFF.into()));
    }
    if binds {
        let slot = w.get(2).map_or("", String::as_str);
        if endora_foundation::domain::responsibility::Node::from_name(slot).is_none() {
            return Err(Fail::Error(pairing_commands::SLOT_WORDS.into()));
        }
        let target = w.get(3).map_or("", String::as_str);
        if target != "this-machine" && PeerId::from_hex(target).is_none() {
            return Err(Fail::Error(pairing_commands::TARGET_WORDS.into()));
        }
        return Ok(());
    }
    if let Some(label) = flag(w, "--label") {
        if Label::from_wire(label).is_none() {
            return Err(Fail::Error(
                "--label is 1 to 32 of a to z, 0 to 9 and -".into(),
            ));
        }
    }
    if starts {
        if flag(w, "--role") != Some("watch") {
            return Err(Fail::Error(
                "--role takes only `watch` in this build".into(),
            ));
        }
        let rules = PairingRules::V1;
        if let Some(ttl) = flag(w, "--ttl") {
            let ok = ttl
                .parse::<i64>()
                .is_ok_and(|n| (rules.ttl_min_s..=rules.ttl_max_s).contains(&n));
            if !ok {
                return Err(Fail::Error(format!(
                    "--ttl is a whole number of seconds from {} to {}",
                    rules.ttl_min_s, rules.ttl_max_s
                )));
            }
        }
        if flag(w, "--bind").is_some_and(|b| pairing_commands::parse_listen(b).is_none()) {
            return Err(Fail::Error(format!(
                "--bind {}",
                pairing_commands::LISTEN_WORDS
            )));
        }
        return Ok(());
    }
    // The one plain word of `join` (its only option, `--label`, takes one value).
    let mut i = 1;
    while w.get(i).is_some_and(|x| x == "--label") {
        i += 2;
    }
    let text = w.get(i).map_or("", String::as_str);
    endpoint::parse(text, TlsRequirement::Required)
        .map(|_| ())
        .map_err(|r| Fail::Error(format!("the endpoint is refused: {}", r.code())))
}

/// `responsibilities`: one line per recorded responsibility (read-only, no owner token).
fn responsibilities_list(core: &Core) -> Out {
    let all = core.responsibilities().map_err(err)?;
    if all.is_empty() {
        println!("no responsibilities");
        return Ok(());
    }
    for stored in all {
        let report = core.responsibility_report(&stored.record.id).map_err(err)?;
        let r = &stored.record;
        let state = stored
            .revoked_ms
            .map_or_else(|| "active".to_owned(), |ms| format!("revoked at_ms {ms}"));
        println!(
            "{}  {}  every {} s, window {} s  owner {} watchdog {}  {state}  coverage {} permille, pending {}, missed {}, unclosed {}",
            r.id.as_str(),
            r.effect_class.name(),
            r.cadence_s,
            r.window_s,
            r.owner.name(),
            r.watchdog.name(),
            report.slo.coverage_permille,
            report.slo.pending_or_unknown,
            report.slo.missed_and_reported,
            report.unclosed
        );
    }
    Ok(())
}

/// `responsibility show ID`: the record, its full SLO report and its newest occurrences.
fn responsibility_show(core: &Core, w: &[String]) -> Out {
    let id = ResponsibilityId::from_text(&w[2]).map_err(|_| {
        Fail::Error(
            "not a responsibility id (a lowercase letter, then lowercase letters, digits or -, at most 40)"
                .into(),
        )
    })?;
    let report = core.responsibility_report(&id).map_err(|e| match e {
        AppError::NotFound { .. } => Fail::Error(format!("no responsibility {}", id.as_str())),
        other => err(other),
    })?;
    let stored = &report.responsibility;
    let r = &stored.record;
    let p = &r.params;
    let mut params = serde_json::Map::new();
    for (k, v) in [
        ("channel", &p.channel),
        ("city", &p.city),
        ("fallback_channel", &p.fallback_channel),
        ("source", &p.source),
        ("target", &p.target),
        ("venue", &p.venue),
    ] {
        if let Some(v) = v {
            params.insert(k.to_owned(), serde_json::Value::from(v.as_str()));
        }
    }
    if let Some(n) = p.lookahead_s {
        params.insert("lookahead_s".to_owned(), serde_json::Value::from(n));
    }
    println!("id {}", r.id.as_str());
    println!("owner {}", r.owner.name());
    println!("watchdog {}", r.watchdog.name());
    println!("first_epoch_ms {}", r.first_epoch_utc.saturating_mul(1000));
    println!("cadence_ms {}", r.cadence_s.saturating_mul(1000));
    println!("window_ms {}", r.window_s.saturating_mul(1000));
    println!("effect_class {}", r.effect_class.name());
    println!("max_fault_duplicate_bound {}", r.max_fault_duplicate_bound);
    println!("takeover_allowed {}", r.takeover_allowed);
    println!(
        "slo coverage_permille {} freshness_max_ms {} missed_run_budget {}",
        r.slo.coverage_permille,
        r.slo.freshness_max_s.saturating_mul(1000),
        r.slo.missed_run_budget
    );
    println!("params {}", serde_json::Value::Object(params));
    println!("created_ms {}", stored.created_ms);
    match stored.revoked_ms {
        Some(ms) => println!("state revoked at_ms {ms}"),
        None => println!("state active"),
    }
    let s = &report.slo;
    println!("expected {}", s.expected);
    println!("done {}", s.done);
    println!("skipped {}", s.skipped);
    println!("missed_and_reported {}", s.missed_and_reported);
    println!("pending_or_unknown {}", s.pending_or_unknown);
    println!("unclosed {}", report.unclosed);
    println!("coverage_permille {}", s.coverage_permille);
    match s.freshness_age_s {
        Some(age) => println!("freshness_age_ms {}", age.saturating_mul(1000)),
        None => println!("freshness_age_ms none"),
    }
    println!(
        "missed_run_budget_remaining {}",
        s.missed_run_budget_remaining
    );
    println!(
        "recovery_latency_s {}",
        s.recovery_latency_s
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    );
    println!("confirmed_deliveries {}", s.confirmed_deliveries);
    println!("duplicates {}", s.duplicates);
    println!("unknown_escalations {}", s.unknown_escalations);
    let met = |b: bool| if b { "met" } else { "missed" };
    println!(
        "targets_met coverage {} freshness {} missed_run_budget {}",
        met(s.targets_met.coverage),
        met(s.targets_met.freshness),
        met(s.targets_met.missed_run_budget)
    );
    println!("occurrences (newest first, at most 20):");
    for o in report.occurrences.iter().take(20) {
        let closed = match (o.closed_by, o.closed_ms) {
            (Some(node), Some(ms)) => format!("  by {} at_ms {ms}", node.name()),
            _ => String::new(),
        };
        println!(
            "{}  {}  {}{closed}{}",
            o.occurrence_id,
            o.state.map_or("open", |x| x.name()),
            o.reason.map_or("-", |x| x.name()),
            if o.escalated { "  escalated" } else { "" }
        );
    }
    Ok(())
}

/// What `pair start`, `join` and `pair bind-slot` answer when the config has no `pairing on` line.
const PAIRING_OFF: &str =
    "refused: pairing is off (no `pairing on` line in the config); nothing was opened";

/// What the responsibility commands answer when the config has no `responsibilities on` line.
const RESPONSIBILITIES_OFF: &str = "refused: responsibilities are off (no `responsibilities on` line in the config); nothing was opened";

fn run() -> Out {
    let a = parse_args();
    if matches!(
        a.words.first().map(String::as_str),
        Some("--version" | "-V")
    ) && a.words.len() == 1
    {
        println!(
            "endora-foundation {} (schema {})",
            env!("CARGO_PKG_VERSION"),
            endora_foundation::infrastructure::SCHEMA_VERSION
        );
        return Ok(());
    }
    if wants_help(&a.words) {
        print!("{HELP}");
        return Ok(());
    }
    // Slice 9a (work #311): the setup verbs are answered here, before the database option is
    // required and before `Core::open` (which would create the file and its `.holders`).
    if onboard::is_setup_verb(&a.words) {
        if let Some(problem) = a.problem {
            return Err(Fail::Error(problem));
        }
        check_words(&a.words)?;
        let global =
            a.db.is_some() || a.config.is_some() || a.token_file.is_some() || a.token_out.is_some();
        let (out, result) = onboard::run_setup(&a.words, global);
        print!("{out}");
        return result;
    }
    if let Some(problem) = a.problem {
        return Err(Fail::Error(problem));
    }
    check_words(&a.words)?;
    let ha_authorize = a.words.first().map(String::as_str) == Some("ha")
        && a.words.get(1).map(String::as_str) == Some("authorize");
    if a.token_out.is_some() && a.words.first().map(String::as_str) != Some("init") && !ha_authorize
    {
        return Err(Fail::Error(
            "--token-out is only for init (see --help)".into(),
        ));
    }
    if ha_authorize && a.token_out.is_none() {
        return Err(Fail::Error(
            "ha authorize needs --token-out <path> (see --help)".into(),
        ));
    }
    let db =
        a.db.or_else(|| std::env::var_os("ENDORA_FOUNDATION_DB").map(PathBuf::from))
            .ok_or_else(|| {
                Fail::Error("no database: pass --db <path> or set ENDORA_FOUNDATION_DB".into())
            })?;
    let mut settings = match a
        .config
        .or_else(|| std::env::var_os("ENDORA_FOUNDATION_CONFIG").map(PathBuf::from))
    {
        Some(p) => read_config(&p).map_err(Fail::Error)?,
        None => Settings::default(),
    };
    settings.db_path = db.to_string_lossy().into_owned();
    settings.tick_every.set(ONE_SHOT_EVERY_S);
    if matches!(
        a.words.first().map(String::as_str),
        Some("responsibilities" | "responsibility")
    ) && !settings.responsibilities
    {
        return Err(Fail::Refused(RESPONSIBILITIES_OFF.into()));
    }
    let wants_ha = a.words.first().map(String::as_str) == Some("ha");
    if wants_ha && settings.home_automation_cfg.is_none() {
        return Err(Fail::Refused(home_automation::HOME_AUTOMATION_OFF.into()));
    }
    check_pairing_words(&settings, &a.words)?;
    let mut core = Core::open(
        db.to_str()
            .ok_or_else(|| Fail::Error("the path is not UTF-8".into()))?,
        Arc::new(SystemClock),
    )
    .map_err(err)?;
    if let (true, Some(cfg)) = (wants_ha, &settings.home_automation_cfg) {
        let auth = Auth {
            token_file: a.token_file.clone(),
        };
        return home_automation::run(
            &core,
            cfg,
            settings.responsibility_node,
            &db,
            &a.words,
            || auth.prove(&core),
            a.token_out.as_deref(),
        );
    }
    core.register(Arc::new(Probes(
        settings.probes.clone(),
        settings.probe_env.clone(),
    )))
    .map_err(err)?;
    if !settings.adapters.is_empty() {
        let root = db
            .parent()
            .map_or_else(|| PathBuf::from("adapters"), |p| p.join("adapters"));
        let records = root.join(".containers");
        let _ = endora_foundation_git::reap_containers(&records);
        let commands: Vec<(String, String)> = settings
            .probes
            .iter()
            .filter(|p| p.kind == Kind::Command)
            .map(|p| (p.name.clone(), p.target.clone()))
            .collect();
        let image = settings
            .adapter_image
            .as_deref()
            .unwrap_or(adapters::DEFAULT_IMAGE);
        let loaded = adapters::Adapters::load(
            &settings.adapters,
            &commands,
            &root,
            settings.probe_env.clone(),
            Box::new(adapters::Sandbox::new(image, records)),
        )
        .map_err(Fail::Error)?;
        for why in loaded.held() {
            eprintln!("endora-foundation: {why}");
        }
        core.register(Arc::new(loaded)).map_err(err)?;
    }
    core.register(Arc::new(Actions(settings.actions.clone())))
        .map_err(err)?;
    if let Some(host) = &settings.registry_host {
        core.register(Arc::new(
            RegistryTags::new(host, Box::new(HubSource)).map_err(Fail::Error)?,
        ))
        .map_err(err)?;
        // `registry.pin` reads the host-written pages when `registry-pages` is set (Core has no
        // network), the registry itself otherwise; `registry.tags` above is the same either way.
        let source = registry_pages_source(&settings)
            .map_err(Fail::Error)?
            .unwrap_or_else(|| Box::new(HubSource));
        core.register(Arc::new(
            RegistryPin::new(host, source, &settings.registry_images).map_err(Fail::Error)?,
        ))
        .map_err(err)?;
    }
    // `task.receipt` reads the receipts a host task runner wrote; Core makes no task happen.
    if let Some(cap) = task_receipt_capability(&settings).map_err(Fail::Error)? {
        core.register(Arc::new(cap)).map_err(err)?;
    }
    if let Some(mut cfg) = settings.git.clone() {
        if a.words.first().map(String::as_str) == Some("git-task") {
            cfg = task_config(cfg, &a.words)?;
        }
        let mut options = Options::default();
        if let Some((mut cc, limits, wall)) = settings.claude.clone() {
            cc.extra_args.clone_from(&settings.claude_args);
            if let Some(w) = wall {
                cfg.agent_limit = w;
            }
            options.executor = AgentExecutor::ClaudeCode(cc);
            options.claude_limits = limits;
            options.credential_file = settings.credential.clone();
        }
        // No confined agent, scripted or real, may read the owner's token file or the database,
        // by name (the profile adds the database's -journal, -wal and -shm files).
        // The sandbox matches canonical paths: make each one absolute and canonical (symlinks
        // resolved; a file that does not exist yet gets its parent resolved), and keep the other
        // spellings too. The note uses the canonical path.
        let typed: Vec<PathBuf> = [a.token_file.clone(), Some(db.clone())]
            .into_iter()
            .flatten()
            .chain(std::env::var_os("ENDORA_OWNER_TOKEN_FILE").map(PathBuf::from))
            .collect();
        for t in &typed {
            let spellings = canonical_deny_paths(std::slice::from_ref(t));
            if let Some(prefix) = spellings.first().and_then(|c| mac_profile_can_read(c)) {
                eprintln!(
                    "note: {} lies under {prefix}, which the macOS sandbox profile can read; it is \
                     denied by name for confined agents, but a copy kept under that prefix would be readable",
                    spellings[0].display()
                );
            }
        }
        options.deny_paths = canonical_deny_paths(&typed);
        core.register(Arc::new(GitChange::with_options(cfg, options)))
            .map_err(err)?;
    }
    if a.words.first().map(String::as_str) == Some("init") {
        return init(&core, a.token_out.as_deref());
    }
    let auth = Auth {
        token_file: a.token_file,
    };
    dispatch(&core, &auth, &settings, &db, &a.words)
}

fn main() {
    let result = run();
    // Flush now: a buffered line that cannot be written is a failed run, not a panic at exit.
    let flushed = std::io::Write::flush(&mut std::io::stdout()).is_ok();
    if !flushed || OUT_FAILED.load(Ordering::Relaxed) {
        if let Err(Fail::Refused(_)) = result {
            // The refusal is still the answer (exit 2): authority comes before the output.
        } else {
            // The change, if there was one, is already committed: say so (stderr may be closed too).
            eprintln!("output closed: the change may have been applied");
            exit(1);
        }
    }
    match result {
        Ok(()) => {}
        Err(Fail::Refused(why)) => {
            eprintln!("{why}");
            exit(2);
        }
        Err(Fail::Error(why)) => {
            eprintln!("endora-foundation: {why}");
            exit(1);
        }
    }
}
