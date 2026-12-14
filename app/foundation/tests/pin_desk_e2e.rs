//! Image-pin proposals end to end (work #234, Slice 2): the real `endora-foundation` binary reads
//! host-written tag pages with no network, runs `registry.pin` watches and writes its real
//! `desk-v1` snapshot; the real Desk code reads that file and shows the cards, read-only. A
//! deliberately damaged block is shown as unreadable, never guessed at. Nothing here leaves the
//! machine and no model is called.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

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

fn write_pages(dir: &Path, repo: &str, age_secs: u64, tags: &[(&str, u64)]) {
    let folder = dir.join(repo);
    std::fs::create_dir_all(&folder).unwrap();
    let results: Vec<String> = tags
        .iter()
        .map(|(n, d)| {
            format!(
                r#"{{"name":"{n}","digest":"sha256:{d:064x}","tag_last_pushed":"2026-12-01T10:00:00Z"}}"#
            )
        })
        .collect();
    let file = folder.join("page-1.json");
    std::fs::write(
        &file,
        format!(r#"{{"next":null,"results":[{}]}}"#, results.join(",")),
    )
    .unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(age_secs))
        .unwrap();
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

#[test]
fn real_core_blocks_become_desk_cards_and_a_damaged_block_is_unreadable() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("pin-desk-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pages = dir.join("pages");
    // a floating pin that resolves, a pin a major behind, and a pin whose pages are 3 days old
    write_pages(
        &pages,
        "example/alias",
        60,
        &[("latest", 7), ("3.2.0", 7), ("3.2", 7)],
    );
    write_pages(&pages, "example/held", 60, &[("2.9.9", 1), ("3.0.0", 2)]);
    write_pages(&pages, "example/stale", 3 * 86_400, &[("1.0.0", 1)]);
    let snapshot = dir.join("snapshot.json");
    let cfg = dir.join("foundation.conf");
    std::fs::write(
        &cfg,
        format!(
            "registry-host hub.docker.com\nregistry-pages {}\nregistry-image example/alias\nregistry-image example/held\nregistry-image example/stale\nsnapshot-file {}\n",
            pages.display(),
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
    for (i, (image, pin)) in [
        ("example/alias", "latest"),
        ("example/held", "2.9.9"),
        ("example/stale", "1.0.0"),
    ]
    .iter()
    .enumerate()
    {
        let input = format!("{image}\n{pin}");
        let g = lab.run(&[
            "goal",
            "add",
            "--title",
            &format!("pin {image}"),
            "--why",
            "w",
            "--criteria",
            "checked",
            "--acceptance",
            "auto-observe",
            "--check",
            "registry.pin",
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
            &format!("pin {image}"),
            "--max-failures",
            "50",
        ]);
        assert_eq!(r.status.code(), Some(0), "{}", text(&r));
    }
    let d = lab.run(&["run-due"]);
    assert_eq!(d.status.code(), Some(0), "{}", text(&d));

    let desk = desk_over(&snapshot);
    let page = body(&desk, "/proposals");
    assert!(page.contains("example/alias pin latest"), "{page}");
    assert!(page.contains("Resolves in saved listing:"), "{page}");
    assert!(
        page.contains("example/held pin 2.9.9") && page.contains("3.0.0"),
        "{page}"
    );
    assert!(
        page.contains("could not be checked") && page.contains("are stale"),
        "{page}"
    );
    // the two real decisions are on Home, in their own quiet sections; the stale one is a failure
    let home = body(&desk, "/");
    assert!(
        home.contains("Floating pins ready to freeze") && home.contains("Held back"),
        "{home}"
    );
    assert!(!home.contains("Pin updates"), "{home}");
    let json: serde_json::Value =
        serde_json::from_slice(&route(&desk, "/api/v1/proposals").body).unwrap();
    let states: Vec<String> = json["proposals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            format!(
                "{}/{}",
                p["state"].as_str().unwrap(),
                p["reason"].as_str().unwrap_or("-")
            )
        })
        .collect();
    assert!(
        states.contains(&"propose/pin_alias".to_owned()),
        "{states:?}"
    );
    assert!(
        states.contains(&"abstain/missing_migration_evidence".to_owned()),
        "{states:?}"
    );
    assert!(states.contains(&"check_failed/-".to_owned()), "{states:?}");
    assert_eq!(states.len(), 3, "{states:?}");

    // a deliberately damaged block: the reason word is not one of the seven
    let raw = std::fs::read_to_string(&snapshot).unwrap();
    assert!(raw.contains("reason=pin_alias"));
    std::fs::write(&snapshot, raw.replace("reason=pin_alias", "reason=because")).unwrap();
    let json: serde_json::Value =
        serde_json::from_slice(&route(&desk, "/api/v1/proposals").body).unwrap();
    let damaged = json["proposals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["image"] == "example/alias")
        .unwrap();
    assert_eq!(damaged["state"], "unreadable");
    // the raw text is kept (cut at 200 characters), never reinterpreted
    assert!(
        damaged["detail"]
            .as_str()
            .unwrap()
            .starts_with("example/alias pin latest: propose")
    );
}
