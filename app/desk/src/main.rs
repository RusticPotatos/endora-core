//! `endora-desk --config FILE`: the read-only Desk. It listens on a loopback address only (the
//! owner reaches it through a proxy on this host), reads Core's snapshot file, and runs the
//! advisor beside the server when the config names a model.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use endora_desk::advisor::Advisor;
use endora_desk::check_config;
use endora_desk::config::{Config, parse_config, resolve_listen};
use endora_desk::desk::{Desk, Settings, SystemClock};
use endora_desk::entropy_urandom::{Urandom, fresh_key};
use endora_desk::http::{ServerLimits, serve};
use endora_desk::owner_submit::OwnerSubmit;
use endora_desk::reader_envelope::FileEnvelopeReader;
use endora_desk::reader_file::FileSnapshotReader;
use endora_desk::reader_receipt::{FsReceiptReader, FsSpoolLocator};
use endora_desk::spool_inbox::FsInbox;
use endora_desk::store::DeskStore;

const HELP: &str = "\
endora-desk: a read-only window on Core's desk-v1 snapshot

usage: endora-desk --config FILE [--listen HOST:PORT]
       endora-desk --check-config FILE --json

  --config FILE   the Desk's config (snapshot, db, listen, model, advisor, ...)
  --listen ADDR   overrides the config's listen address; it must be loopback
  --check-config FILE --json
                  check the config with the Desk's own parser and print one JSON line
                  (schema desk-config-v1: ok, or a CONF_ code and a line number); binds nothing,
                  opens no database, exit 0 ok or 1 refused
  --version, --help

By default it answers GET and HEAD only, listens on loopback only, starts no process and writes only
its own desk.db. The advisor runs only when the config names a model. An `envelope-dir PATH` line
shows host health from the envelope check's two exported files, read-only (/envelopes).

With `owner-submit on` (off by default) an allowed owner may also preview, then confirm, one bounded
repair task for an allowlisted profile (/owner); the Desk writes it only into its own `owner-inbox`
directory, and a host promoter judges it again before the runner sees it.
";

struct Args {
    config: PathBuf,
    listen: Option<String>,
}

fn parse_args() -> Result<Option<Args>, String> {
    let mut config = None;
    let mut listen = None;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--help" | "-h" => {
                print!("{HELP}");
                return Ok(None);
            }
            "--version" => {
                println!("endora-desk {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--config" => config = Some(PathBuf::from(it.next().ok_or("--config needs a file")?)),
            "--listen" => listen = Some(it.next().ok_or("--listen needs HOST:PORT")?),
            other => return Err(format!("unknown argument `{other}` (try --help)")),
        }
    }
    Ok(Some(Args {
        config: config.ok_or("--config FILE is required")?,
        listen,
    }))
}

fn build(cfg: &Config, listen: &str) -> Result<(Arc<Desk>, TcpListener), String> {
    // The addresses checked are the addresses bound: no second resolution of the string.
    let addrs = resolve_listen(listen)?;
    let store = DeskStore::open(&cfg.db)?;
    let arms = cfg.arms()?;
    let desk = Desk::new(
        Box::new(FileSnapshotReader::new(&cfg.snapshot)),
        store,
        Advisor::new(arms),
        Box::new(SystemClock),
        Settings {
            stale_ms: cfg.stale_seconds.saturating_mul(1000),
            mode: cfg.mode,
            validated: cfg.validated.clone(),
            allow_logins: cfg.allow_logins.clone(),
            models: cfg.models.iter().map(|m| m.label.clone()).collect(),
        },
    );
    let desk = match &cfg.envelope_dir {
        Some(dir) => desk.with_envelopes(Box::new(FileEnvelopeReader::new(dir))),
        None => desk,
    };
    let desk = match owner_submit(cfg)? {
        Some(owner) => desk.with_owner_submit(owner),
        None => desk,
    };
    let listener = TcpListener::bind(&addrs[..])
        .map_err(|e| format!("cannot listen on {listen}: {}", e.kind()))?;
    Ok((Arc::new(desk), listener))
}

/// Owner requests (work #267), only for `owner-submit on` (the config has validated every piece).
fn owner_submit(cfg: &Config) -> Result<Option<OwnerSubmit>, String> {
    let Some(o) = cfg.owner.as_ref().filter(|o| o.enabled) else {
        return Ok(None);
    };
    let (Some(inbox), Some(spool), Some(receipts)) = (&o.inbox, &o.spool, &o.receipts) else {
        return Err(
            "config: `owner-submit on` needs owner-inbox, owner-spool and owner-receipts"
                .to_owned(),
        );
    };
    let policy = o.policy();
    policy
        .validate()
        .map_err(|field| format!("config: the owner settings are not valid ({field})"))?;
    let rng = Arc::new(Urandom);
    let key = fresh_key(rng.as_ref())?;
    let writer = FsInbox::new(
        inbox,
        Some(&spool.join("pending")),
        policy.max_pending,
        rng.clone(),
    );
    Ok(Some(OwnerSubmit::new(
        policy,
        key,
        Box::new(SystemClock),
        rng,
        Box::new(writer),
        Box::new(FsSpoolLocator::new(inbox, spool, None)),
        Box::new(FsReceiptReader::new(receipts)),
    )))
}

fn run() -> Result<(), String> {
    let Some(args) = parse_args()? else {
        return Ok(());
    };
    let text = std::fs::read_to_string(&args.config)
        .map_err(|e| format!("config {}: {}", args.config.display(), e.kind()))?;
    let cfg = parse_config(&text)?;
    let listen = args.listen.clone().unwrap_or_else(|| cfg.listen.clone());
    let (desk, listener) = build(&cfg, &listen)?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    if desk.owner_requests_on() {
        println!(
            "endora-desk listening on {addr} (owner requests on: preview then confirm, queue only)"
        );
    } else {
        println!("endora-desk listening on {addr} (read-only: GET and HEAD)");
    }
    if cfg.models.is_empty() {
        println!("advisor: off (no model in the config)");
    } else {
        println!(
            "advisor: {:?}, arms {}",
            cfg.mode,
            cfg.models
                .iter()
                .map(|m| m.label.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        let (d, poll) = (Arc::clone(&desk), Duration::from_secs(cfg.poll_seconds));
        std::thread::spawn(move || {
            loop {
                if let Err(why) = d.advise_tick() {
                    eprintln!("endora-desk: advisor tick: {why}");
                }
                std::thread::sleep(poll);
            }
        });
    }
    let stop = Arc::new(AtomicBool::new(false));
    serve(&listener, &desk, &stop, ServerLimits::default());
    Ok(())
}

/// `--check-config FILE --json`, and nothing else on the line: the Desk checks its own config and
/// prints one JSON line (`check_config`). It never shows the path or the file's text.
fn check_config_mode(args: &[String]) -> ExitCode {
    use std::io::Read as _;
    if args.len() != 3 || args[0] != "--check-config" || args[2] != "--json" {
        eprintln!("endora-desk: --check-config takes exactly FILE --json (try --help)");
        return ExitCode::from(1);
    }
    let mut bytes = Vec::new();
    let read = std::fs::File::open(&args[1])
        .and_then(|f| f.take(MAX_CHECKED_CONFIG + 1).read_to_end(&mut bytes));
    let (line, code) = match read {
        Ok(n) if n as u64 <= MAX_CHECKED_CONFIG => check_config::check_config_bytes(&bytes),
        _ => check_config::unreadable(),
    };
    println!("{line}");
    ExitCode::from(code)
}

/// The largest config `--check-config` reads (a real one is a few hundred bytes).
const MAX_CHECKED_CONFIG: u64 = 1 << 20;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--check-config") {
        return check_config_mode(&args);
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("endora-desk: {why}");
            ExitCode::from(1)
        }
    }
}
