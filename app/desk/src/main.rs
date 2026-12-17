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
use endora_desk::config::{Config, parse_config, resolve_listen};
use endora_desk::desk::{Desk, Settings, SystemClock};
use endora_desk::http::{ServerLimits, serve};
use endora_desk::reader_envelope::FileEnvelopeReader;
use endora_desk::reader_file::FileSnapshotReader;
use endora_desk::store::DeskStore;

const HELP: &str = "\
endora-desk: a read-only window on Core's desk-v1 snapshot

usage: endora-desk --config FILE [--listen HOST:PORT]

  --config FILE   the Desk's config (snapshot, db, listen, model, advisor, ...)
  --listen ADDR   overrides the config's listen address; it must be loopback
  --version, --help

It answers GET and HEAD only, listens on loopback only, starts no process and writes only its own
desk.db. The advisor runs only when the config names a model. An `envelope-dir PATH` line shows host
health from the envelope check's two exported files, read-only (/envelopes).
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
    let listener = TcpListener::bind(&addrs[..])
        .map_err(|e| format!("cannot listen on {listen}: {}", e.kind()))?;
    Ok((Arc::new(desk), listener))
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
    println!("endora-desk listening on {addr} (read-only: GET and HEAD)");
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

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("endora-desk: {why}");
            ExitCode::from(1)
        }
    }
}
