//! The real `endora-desk` binary: it starts, serves a real Core snapshot read-only, and refuses
//! what it must.

mod common;
use common::world;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, ChildStderr, ChildStdout, Command, Stdio};

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("desk-bin-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The child plus its stdout and stderr pipes. The read ends stay open for the child's whole life:
/// closing stdout early makes the child's next `println!` hit a broken pipe and panic.
struct Running {
    child: Child,
    _stdout: BufReader<ChildStdout>,
    _stderr: ChildStderr,
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(cfg: &std::path::Path, extra: &[&str]) -> (Running, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_endora-desk"))
        .arg("--config")
        .arg(cfg)
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let stderr = child.stderr.take().unwrap();
    let mut first = String::new();
    stdout.read_line(&mut first).unwrap();
    // Startup prints a second line (`advisor: ...`) before it serves; wait for it so startup
    // output is complete before any connection is made.
    let mut second = String::new();
    stdout.read_line(&mut second).unwrap();
    assert!(second.starts_with("advisor:"), "{second}");
    let addr = first.split_whitespace().nth(3).unwrap_or("").to_owned();
    let run = Running {
        child,
        _stdout: stdout,
        _stderr: stderr,
    };
    (run, addr)
}

fn get(addr: &str, method: &str, path: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

fn config(d: &std::path::Path, extra: &str) -> PathBuf {
    let w = world(&[(
        "web",
        "service web exited with status 137 (out of memory)",
        false,
    )]);
    w.fail_for_a_while();
    std::fs::write(d.join("snapshot.json"), w.snapshot()).unwrap();
    let cfg = d.join("desk.conf");
    std::fs::write(
        &cfg,
        format!(
            "snapshot {}\ndb {}\nlisten 127.0.0.1:0\n{extra}",
            d.join("snapshot.json").display(),
            d.join("desk.db").display()
        ),
    )
    .unwrap();
    cfg
}

#[test]
fn it_serves_a_real_core_snapshot_read_only() {
    let d = dir("serve");
    let cfg = config(&d, "stale-seconds 99999999\n");
    let before = std::fs::read(d.join("snapshot.json")).unwrap();
    let (_run, addr) = start(&cfg, &[]);
    assert!(addr.starts_with("127.0.0.1:"), "{addr}");
    let home = get(&addr, "GET", "/");
    assert!(home.starts_with("HTTP/1.1 200"), "{home}");
    assert!(home.contains("watch web") && home.contains("failing"));
    assert!(get(&addr, "POST", "/api/v1/stop").starts_with("HTTP/1.1 405"));
    assert!(get(&addr, "DELETE", "/").starts_with("HTTP/1.1 405"));
    assert!(get(&addr, "GET", "/api/v1/health").contains("\"schema\":\"desk-v1\""));
    // It left Core's file alone and made only its own database, private.
    assert_eq!(std::fs::read(d.join("snapshot.json")).unwrap(), before);
    assert!(d.join("desk.db").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(d.join("desk.db"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn a_missing_snapshot_is_a_503_page_not_a_crash() {
    let d = dir("missing");
    let cfg = config(&d, "");
    std::fs::remove_file(d.join("snapshot.json")).unwrap();
    let (_run, addr) = start(&cfg, &[]);
    let r = get(&addr, "GET", "/");
    assert!(r.starts_with("HTTP/1.1 503"), "{r}");
    assert!(r.contains("Core's snapshot is not available"));
    let h = get(&addr, "GET", "/api/v1/health");
    assert!(h.starts_with("HTTP/1.1 503"), "{h}");
    assert!(
        h.contains("\"ok\":false") && h.contains("\"status\":\"missing\""),
        "{h}"
    );
    // And it recovers when Core writes one.
    let w = world(&[("web", "x", true)]);
    std::fs::write(d.join("snapshot.json"), w.snapshot()).unwrap();
    assert!(get(&addr, "GET", "/api/v1/snapshot").starts_with("HTTP/1.1 200"));
    // The test snapshot is stamped long ago against the real clock: the data API serves it, the
    // pages show it with a banner, and the health endpoint says 503 stale.
    let h = get(&addr, "GET", "/api/v1/health");
    assert!(h.starts_with("HTTP/1.1 503"), "{h}");
    assert!(
        h.contains("\"status\":\"stale\"") && h.contains("\"ok\":false"),
        "{h}"
    );
}

#[test]
fn it_refuses_to_listen_off_loopback_and_refuses_a_bad_config() {
    let d = dir("refuse");
    let cfg = config(&d, "");
    for listen in ["0.0.0.0:0", "198.51.100.10:8794", "[::]:0"] {
        let o = Command::new(env!("CARGO_BIN_EXE_endora-desk"))
            .arg("--config")
            .arg(&cfg)
            .args(["--listen", listen])
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1), "{listen}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("loopback"),
            "{listen}"
        );
        assert!(
            o.stdout.is_empty(),
            "nothing was started: {}",
            String::from_utf8_lossy(&o.stdout)
        );
    }
    let bad = d.join("bad.conf");
    std::fs::write(&bad, "frobnicate\n").unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_endora-desk"))
        .arg("--config")
        .arg(&bad)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let o = Command::new(env!("CARGO_BIN_EXE_endora-desk"))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let o = Command::new(env!("CARGO_BIN_EXE_endora-desk"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("endora-desk "));
}

/// Runs the binary and waits a short while: a refusal exits at once; if it is still running, it
/// started a server (a failure for these tests), so it is killed and `None` returned.
fn run_expect_exit(args: &[&str]) -> Option<(Option<i32>, String, String)> {
    let mut c = Command::new(env!("CARGO_BIN_EXE_endora-desk"))
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if c.try_wait().unwrap().is_some() {
            break;
        }
        if std::time::Instant::now() > deadline {
            let _ = c.kill();
            let _ = c.wait();
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let o = c.wait_with_output().unwrap();
    Some((
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    ))
}

#[test]
fn the_shipped_binary_has_no_flag_that_lifts_the_loopback_rule() {
    let d = dir("nobypass");
    let cfg = config(&d, "");
    let cfg = cfg.to_str().unwrap();
    for listen in ["0.0.0.0:0", "[::]:0", "198.51.100.10:8794"] {
        // The old test switch is an unknown argument now, with or without a wildcard address.
        let (code, out, err) = run_expect_exit(&[
            "--config",
            cfg,
            "--listen",
            listen,
            "--allow-non-loopback-for-tests",
        ])
        .unwrap_or_else(|| panic!("{listen}: the bypass flag started a server"));
        assert_eq!(code, Some(1), "{listen}: {err}");
        assert!(err.contains("unknown argument"), "{listen}: {err}");
        assert!(out.is_empty(), "nothing started: {out}");
        // And the address alone is refused as non-loopback, unconditionally.
        let (code, out, err) = run_expect_exit(&["--config", cfg, "--listen", listen])
            .unwrap_or_else(|| panic!("{listen}: a non-loopback listener started"));
        assert_eq!(code, Some(1), "{listen}: {err}");
        assert!(err.contains("loopback"), "{listen}: {err}");
        assert!(out.is_empty(), "nothing started: {out}");
    }
    // The flag is not mentioned in the usage text either.
    let (code, out, _) = run_expect_exit(&["--help"]).unwrap();
    assert_eq!(code, Some(0));
    assert!(!out.contains("non-loopback-for-tests"), "{out}");
}
