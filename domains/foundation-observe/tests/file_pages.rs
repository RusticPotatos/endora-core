//! `FilePages`: the file-fed tag source behind `registry-pages`. The host writes the tag pages,
//! Core (with no network) reads them. Every refusal is a failed call, never a guess: a stale page,
//! a page that is not where the strict mapping puts it, a symlink, an oversized or malformed file.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use endora_foundation::application::Capability;
use endora_foundation_observe::pages::{DEFAULT_MAX_AGE_SECS, FilePages, MAX_AGE_RANGE_SECS};
use endora_foundation_observe::pin::{CALL, RegistryPin};
use endora_foundation_observe::registry::TagSource;

const NOW_SECS: u64 = 1_800_000_000;
const H: u64 = 3_600;

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(NOW_SECS)
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("pages-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn dg(n: u64) -> String {
    format!("sha256:{n:064x}")
}

fn page_json(tags: &[(&str, u64)], next: Option<&str>) -> String {
    let results: Vec<String> = tags
        .iter()
        .map(|(n, d)| {
            format!(
                r#"{{"name":"{n}","digest":"{}","tag_last_pushed":"2026-12-01T10:00:00Z"}}"#,
                dg(*d)
            )
        })
        .collect();
    let next = next.map_or("null".to_owned(), |n| format!("\"{n}\""));
    format!(r#"{{"next":{next},"results":[{}]}}"#, results.join(","))
}

/// Writes `<dir>/<repo>/page-<n>.json`, `age_secs` old at the fixed `now`.
fn write_page(dir: &Path, repo: &str, n: u32, body: &str, age_secs: i64) -> PathBuf {
    let folder = dir.join(repo);
    fs::create_dir_all(&folder).unwrap();
    let p = folder.join(format!("page-{n}.json"));
    fs::write(&p, body).unwrap();
    let when = if age_secs >= 0 {
        now() - Duration::from_secs(age_secs.unsigned_abs())
    } else {
        now() + Duration::from_secs(age_secs.unsigned_abs())
    };
    fs::OpenOptions::new()
        .write(true)
        .open(&p)
        .unwrap()
        .set_modified(when)
        .unwrap();
    p
}

fn source(dir: &Path, max_age: u64) -> FilePages {
    FilePages::new(dir, "hub.docker.com", max_age)
        .unwrap()
        .with_clock(Arc::new(now))
}

fn url(repo: &str, page: Option<u32>) -> String {
    let base = format!("https://hub.docker.com/v2/repositories/{repo}/tags");
    match page {
        None => format!("{base}?page_size=100&ordering=last_updated"),
        Some(n) => format!("{base}?page={n}&page_size=100&ordering=last_updated"),
    }
}

#[test]
fn the_first_request_reads_page_1_and_a_next_url_reads_its_page_number_only() {
    let dir = scratch("map");
    write_page(
        &dir,
        "example/app",
        1,
        &page_json(&[("1.0.0", 1)], None),
        H as i64,
    );
    write_page(
        &dir,
        "example/app",
        2,
        &page_json(&[("2.0.0", 2)], None),
        H as i64,
    );
    let s = source(&dir, DEFAULT_MAX_AGE_SECS);
    assert!(s.get(&url("example/app", None)).unwrap().contains("1.0.0"));
    assert!(
        s.get(&url("example/app", Some(2)))
            .unwrap()
            .contains("2.0.0")
    );
    // only the page number counts: the other parameters are never a path
    assert!(
        s.get("https://hub.docker.com/v2/repositories/example/app/tags?ordering=x&page=2")
            .unwrap()
            .contains("2.0.0")
    );
}

#[test]
fn a_page_older_than_the_bound_fails_closed_and_one_inside_it_reads() {
    let dir = scratch("stale");
    write_page(
        &dir,
        "example/app",
        1,
        &page_json(&[("1.0.0", 1)], None),
        49 * H as i64,
    );
    let e = source(&dir, DEFAULT_MAX_AGE_SECS)
        .get(&url("example/app", None))
        .unwrap_err();
    assert!(e.starts_with("tag pages for example/app are stale"), "{e}");
    assert!(e.contains("page-1.json"), "{e}");
    write_page(
        &dir,
        "example/app",
        1,
        &page_json(&[("1.0.0", 1)], None),
        47 * H as i64,
    );
    assert!(
        source(&dir, DEFAULT_MAX_AGE_SECS)
            .get(&url("example/app", None))
            .is_ok()
    );
    // the bound is configurable
    let e = source(&dir, 3_600)
        .get(&url("example/app", None))
        .unwrap_err();
    assert!(e.starts_with("tag pages for example/app are stale"), "{e}");
}

#[test]
fn a_modification_time_in_the_future_is_refused_beyond_five_minutes_of_skew() {
    let dir = scratch("future");
    write_page(
        &dir,
        "example/app",
        1,
        &page_json(&[("1.0.0", 1)], None),
        -60,
    );
    assert!(
        source(&dir, DEFAULT_MAX_AGE_SECS)
            .get(&url("example/app", None))
            .is_ok()
    );
    write_page(
        &dir,
        "example/app",
        1,
        &page_json(&[("1.0.0", 1)], None),
        -3_600,
    );
    let e = source(&dir, DEFAULT_MAX_AGE_SECS)
        .get(&url("example/app", None))
        .unwrap_err();
    assert!(e.starts_with("tag pages for example/app are stale"), "{e}");
}

#[test]
fn urls_that_are_not_the_strict_shape_are_refused() {
    let dir = scratch("shape");
    write_page(&dir, "example/app", 1, &page_json(&[("1.0.0", 1)], None), 0);
    let s = source(&dir, DEFAULT_MAX_AGE_SECS);
    for bad in [
        "https://hub.docker.com/v2/repositories/../../etc/tags?page=1",
        "https://hub.docker.com/v2/repositories/example/../app/tags",
        "https://hub.docker.com/v2/repositories/example/app/extra/tags",
        "https://hub.docker.com/v2/repositories/example/tags",
        "https://hub.docker.com/v2/repositories/example/app/tags/../x",
        "https://hub.docker.com/v2/repositories//app/tags",
        "https://hub.docker.com/v2/repositories/Example/App/tags",
        "https://hub.docker.com/v2/repositories/example/app/images",
        "https://hub.docker.com/v2/repositories/%2e%2e/app/tags",
        "https://hub.docker.com/v2/other/example/app/tags",
        "https://evil.example.com/v2/repositories/example/app/tags",
        "http://hub.docker.com/v2/repositories/example/app/tags",
        "/etc/passwd",
        "file:///etc/passwd",
        "",
    ] {
        assert!(s.get(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_bad_page_number_is_refused_and_page_6_is_never_a_file() {
    let dir = scratch("pageno");
    for n in 1..=6 {
        write_page(&dir, "example/app", n, &page_json(&[("1.0.0", 1)], None), 0);
    }
    let s = source(&dir, DEFAULT_MAX_AGE_SECS);
    for q in [
        "page=0",
        "page=6",
        "page=10",
        "page=",
        "page=abc",
        "page=2x",
        "page=-1",
        "page=1&page=2",
        "page=%32",
    ] {
        let u = format!("https://hub.docker.com/v2/repositories/example/app/tags?{q}");
        assert!(s.get(&u).is_err(), "{q}");
    }
    for n in 1..=5 {
        assert!(s.get(&url("example/app", Some(n))).is_ok(), "{n}");
    }
}

#[test]
fn a_symlinked_page_or_directory_is_refused_even_when_it_points_inside() {
    let dir = scratch("links");
    let outside = scratch("links-outside");
    fs::write(
        outside.join("secret.json"),
        page_json(&[("9.9.9", 9)], None),
    )
    .unwrap();
    let s = source(&dir, DEFAULT_MAX_AGE_SECS);

    // a page that is a link to a file outside
    fs::create_dir_all(dir.join("example/app")).unwrap();
    symlink(
        outside.join("secret.json"),
        dir.join("example/app/page-1.json"),
    )
    .unwrap();
    assert!(s.get(&url("example/app", None)).is_err());

    // a page that is a link to a real page inside the directory
    let real = write_page(
        &dir,
        "example/real",
        1,
        &page_json(&[("1.0.0", 1)], None),
        0,
    );
    fs::create_dir_all(dir.join("example/alias")).unwrap();
    symlink(&real, dir.join("example/alias/page-1.json")).unwrap();
    assert!(s.get(&url("example/alias", None)).is_err());

    // a repository directory that is a link out of the tree
    write_page(&outside, "out", 1, &page_json(&[("9.9.9", 9)], None), 0);
    symlink(outside.join("out"), dir.join("example/linked")).unwrap();
    assert!(s.get(&url("example/linked", None)).is_err());

    // a namespace directory that is a link out of the tree
    symlink(&outside, dir.join("escape")).unwrap();
    write_page(&outside, "app", 1, &page_json(&[("9.9.9", 9)], None), 0);
    assert!(s.get(&url("escape/app", None)).is_err());
}

/// A symlink at ANY step of the path is refused, a link that stays inside the feed included: the
/// host writes plain directories and files, so a link is never part of the contract.
#[test]
fn a_symlink_in_any_path_component_is_refused_even_inside_the_feed() {
    let dir = scratch("inner-links");
    let s = source(&dir, DEFAULT_MAX_AGE_SECS);
    write_page(
        &dir,
        "example/real",
        1,
        &page_json(&[("1.0.0", 1)], None),
        0,
    );
    assert!(
        s.get(&url("example/real", None)).is_ok(),
        "the control reads"
    );

    // the repository directory is a link to another repository directory of the same feed
    symlink(dir.join("example/real"), dir.join("example/app")).unwrap();
    let e = s.get(&url("example/app", None)).unwrap_err();
    assert!(e.contains("page-1.json"), "{e}");

    // the namespace directory is a link to another namespace of the same feed
    symlink(dir.join("example"), dir.join("alias-ns")).unwrap();
    assert!(s.get(&url("alias-ns/real", None)).is_err());

    // a relative link, and a link whose target does not exist
    symlink("real", dir.join("example/rel")).unwrap();
    assert!(s.get(&url("example/rel", None)).is_err());
    symlink("nowhere", dir.join("example/dangling")).unwrap();
    assert!(s.get(&url("example/dangling", None)).is_err());
}

/// The feed directory is held open from the moment the source is made: swapping its path for a
/// link to somewhere else afterwards never redirects a read.
#[test]
fn a_feed_path_swapped_for_a_link_after_the_source_is_made_does_not_redirect_reads() {
    let base = scratch("swap");
    let feed = base.join("feed");
    let outside = base.join("outside");
    fs::create_dir_all(&feed).unwrap();
    write_page(
        &feed,
        "example/app",
        1,
        &page_json(&[("1.0.0", 1)], None),
        0,
    );
    write_page(
        &outside,
        "example/app",
        1,
        &page_json(&[("9.9.9", 9)], None),
        0,
    );
    let s = source(&feed, DEFAULT_MAX_AGE_SECS);
    assert!(s.get(&url("example/app", None)).unwrap().contains("1.0.0"));

    fs::rename(&feed, base.join("feed-moved")).unwrap();
    symlink(&outside, &feed).unwrap();
    let body = s.get(&url("example/app", None)).unwrap();
    assert!(body.contains("1.0.0") && !body.contains("9.9.9"), "{body}");
}

/// A named pipe where a page should be fails at once: the open never waits for a writer, so a
/// substituted special file cannot hang the call.
#[test]
fn a_named_pipe_in_place_of_a_page_fails_fast_and_never_blocks() {
    let dir = scratch("fifo");
    fs::create_dir_all(dir.join("example/app")).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(dir.join("example/app/page-1.json"))
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !made {
        eprintln!("mkfifo is not available here; the pipe case is skipped");
        return;
    }
    let s = source(&dir, DEFAULT_MAX_AGE_SECS);
    let (tx, rx) = std::sync::mpsc::channel();
    let target = url("example/app", None);
    std::thread::spawn(move || {
        let _ = tx.send(s.get(&target));
    });
    let got = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the read of a pipe must not block");
    let e = got.unwrap_err();
    assert!(e.contains("not a plain file"), "{e}");
}

/// A directory, where a page should be, is not a plain file either.
#[test]
fn a_directory_in_place_of_a_page_is_refused() {
    let dir = scratch("dir-page");
    fs::create_dir_all(dir.join("example/app/page-1.json")).unwrap();
    let e = source(&dir, DEFAULT_MAX_AGE_SECS)
        .get(&url("example/app", None))
        .unwrap_err();
    assert!(e.contains("not a plain file"), "{e}");
}

/// Size and age come from the file that was opened, not from a name looked at earlier: a page
/// replaced by a new inode between the `FilePages` calls is judged by the new file.
#[test]
fn size_and_age_are_judged_on_the_file_that_is_read() {
    let dir = scratch("fresh-inode");
    let s = source(&dir, DEFAULT_MAX_AGE_SECS);
    let p = write_page(
        &dir,
        "example/app",
        1,
        &page_json(&[("1.0.0", 1)], None),
        H as i64,
    );
    assert!(s.get(&url("example/app", None)).is_ok());
    // replace it, as the host's rename does, by a stale file and then by an oversized one
    let tmp = dir.join("example/app/page-1.json.tmp");
    fs::write(&tmp, page_json(&[("2.0.0", 2)], None)).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&tmp)
        .unwrap()
        .set_modified(now() - Duration::from_secs(49 * H))
        .unwrap();
    fs::rename(&tmp, &p).unwrap();
    let e = s.get(&url("example/app", None)).unwrap_err();
    assert!(e.contains("stale"), "{e}");
    fs::write(&tmp, "z".repeat(4 * 1024 * 1024 + 1)).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&tmp)
        .unwrap()
        .set_modified(now())
        .unwrap();
    fs::rename(&tmp, &p).unwrap();
    let e = s.get(&url("example/app", None)).unwrap_err();
    assert!(e.contains("over 4 MiB"), "{e}");
}

#[test]
fn an_oversized_page_a_missing_page_and_malformed_json_are_failures() {
    let dir = scratch("sizes");
    let big = "x".repeat(4 * 1024 * 1024 + 1);
    write_page(&dir, "example/big", 1, &big, 0);
    let s = source(&dir, DEFAULT_MAX_AGE_SECS);
    assert!(s.get(&url("example/big", None)).is_err());
    // exactly 4 MiB is the limit and is read (it is not JSON; the loop refuses that, not this)
    write_page(&dir, "example/edge", 1, &"y".repeat(4 * 1024 * 1024), 0);
    assert!(s.get(&url("example/edge", None)).is_ok());
    assert!(s.get(&url("example/none", None)).is_err());
}

#[test]
fn the_capability_over_files_names_the_configured_host_and_never_a_path() {
    let dir = scratch("e2e");
    let next = "https://hub.docker.com/v2/repositories/example/app/tags?page=2&page_size=100";
    write_page(
        &dir,
        "example/app",
        1,
        &page_json(&[("1.4.0", 1)], Some(next)),
        H as i64,
    );
    write_page(
        &dir,
        "example/app",
        2,
        &page_json(&[("1.4.1", 2), ("1.3.0", 3)], None),
        H as i64,
    );
    let cap = RegistryPin::new(
        "hub.docker.com",
        Box::new(source(&dir, DEFAULT_MAX_AGE_SECS)),
        &["example/app".to_owned()],
    )
    .unwrap();
    let out = cap.call(CALL, "example/app\n1.4.0").unwrap();
    assert!(out.result.contains("candidate: 1.4.1"), "{}", out.result);
    assert_eq!(out.evidence, "read 3 tags of example/app on hub.docker.com");
    assert!(!out.result.contains(dir.to_str().unwrap()));
    assert!(!out.evidence.contains(dir.to_str().unwrap()));
}

#[test]
fn a_hostile_next_is_never_used_as_a_path_and_a_sixth_page_is_never_read() {
    let dir = scratch("hostile");
    // page 1 names a next that tries to climb out; the loop's host check passes, the mapping refuses
    let evil = "https://hub.docker.com/v2/repositories/../../etc/tags?page=2";
    write_page(
        &dir,
        "example/app",
        1,
        &page_json(&[("1.4.0", 1)], Some(evil)),
        0,
    );
    let cap = RegistryPin::new(
        "hub.docker.com",
        Box::new(source(&dir, DEFAULT_MAX_AGE_SECS)),
        &["example/app".to_owned()],
    )
    .unwrap();
    assert!(cap.call(CALL, "example/app\n1.4.0").is_err());

    // six pages on disk: the sixth holds the only newer tag and must never be read
    let dir = scratch("six");
    for n in 1..=5_u32 {
        let next = format!(
            "https://hub.docker.com/v2/repositories/example/app/tags?page={}",
            n + 1
        );
        write_page(
            &dir,
            "example/app",
            n,
            &page_json(&[("1.4.0", 1)], Some(&next)),
            0,
        );
    }
    write_page(&dir, "example/app", 6, &page_json(&[("1.9.9", 9)], None), 0);
    let cap = RegistryPin::new(
        "hub.docker.com",
        Box::new(source(&dir, DEFAULT_MAX_AGE_SECS)),
        &["example/app".to_owned()],
    )
    .unwrap();
    let out = cap.call(CALL, "example/app\n1.4.0").unwrap();
    assert!(
        out.result.contains("up_to_date") || out.result.contains(": current"),
        "{}",
        out.result
    );
    assert!(!out.result.contains("1.9.9"));
}

#[test]
fn the_directory_and_the_bound_are_checked_when_the_source_is_made() {
    let dir = scratch("new");
    let file = dir.join("a-file");
    fs::write(&file, "x").unwrap();
    assert!(FilePages::new(&dir, "hub.docker.com", DEFAULT_MAX_AGE_SECS).is_ok());
    assert!(
        FilePages::new(
            Path::new("relative/dir"),
            "hub.docker.com",
            DEFAULT_MAX_AGE_SECS
        )
        .is_err()
    );
    assert!(FilePages::new(&dir.join("missing"), "hub.docker.com", DEFAULT_MAX_AGE_SECS).is_err());
    assert!(FilePages::new(&file, "hub.docker.com", DEFAULT_MAX_AGE_SECS).is_err());
    assert!(FilePages::new(&dir.join("x/../"), "hub.docker.com", DEFAULT_MAX_AGE_SECS).is_err());
    assert!(FilePages::new(&dir, "evil.example.com", DEFAULT_MAX_AGE_SECS).is_err());
    assert_eq!(DEFAULT_MAX_AGE_SECS, 172_800);
    let (lo, hi) = (*MAX_AGE_RANGE_SECS.start(), *MAX_AGE_RANGE_SECS.end());
    assert_eq!((lo, hi), (60, 2_592_000));
    assert!(FilePages::new(&dir, "hub.docker.com", lo - 1).is_err());
    assert!(FilePages::new(&dir, "hub.docker.com", hi + 1).is_err());
    assert!(FilePages::new(&dir, "hub.docker.com", lo).is_ok());
    assert!(FilePages::new(&dir, "hub.docker.com", hi).is_ok());
}
