//! `FilePages`: the file-fed [`TagSource`] behind `registry-pages <dir>`. Core's container has no
//! network, so a small host-side timer writes the registry's tag pages into a directory Core
//! mounts read-only, and `registry.pin` reads them here instead of fetching them. The data is
//! the registry's own JSON, so the call's rules do not change; what changes is where the bytes
//! come from, and that is guarded here:
//!
//! - **Strict mapping.** A request for `https://<host>/v2/repositories/<ns>/<name>/tags` with an
//!   optional `page=N` reads exactly `<dir>/<ns>/<name>/page-<N>.json`, N from 1 to 5. The names
//!   keep Core's own image alphabet; the JSON's `next` is never joined to a path.
//! - **No escape, no link.** No `..`, no empty or absolute part. The directory is opened once
//!   when the source is made and held; every part (`<ns>`, `<name>`, `page-<N>.json`) is then
//!   opened relative to the one before it with links refused at every step, so a link anywhere on
//!   the path, inside the feed or out of it, fails the call, and a writer who swaps a name between
//!   a check and a use has nothing to swap into: there is no separate check, the descriptor that
//!   is read is the one that was walked to.
//! - **Judged on the file that is read.** Type (plain file), size and age are taken from the
//!   opened descriptor before a byte is read, and the read is bounded again. The last part is
//!   opened without blocking, so a named pipe or device put in a page's place fails at once.
//! - **Bounded.** At most 4 MiB a page; the caller's loop reads at most 5 pages.
//! - **Fresh, or closed.** A page whose modification time is older than the bound (default 48
//!   hours) fails the call with a sentence that says so; a time more than 5 minutes in the future
//!   is a clock fault and fails too. A dead host timer therefore ends in `failed:` rows, never in
//!   an old answer served as current.
//!
//! The host's contract (not enforced here): write `page-<N>.json.tmp` in the same directory and
//! `rename` it, so a reader sees a whole old page or a whole new page; a torn file is malformed
//! JSON and fails closed.

use std::io::Read;
use std::ops::RangeInclusive;
use std::path::{Component, Path};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use endora_foundation::infrastructure::Beneath;

use crate::registry::{ALLOWED_HOSTS, MOST_PAGE_BYTES, MOST_PAGES, TagSource, name_ok};

/// How old a page may be, by default: 48 hours.
pub const DEFAULT_MAX_AGE_SECS: u64 = 172_800;
/// The range `registry-pages-max-age` may take: a minute to thirty days.
pub const MAX_AGE_RANGE_SECS: RangeInclusive<u64> = 60..=2_592_000;
/// How far in the future a modification time may be before it is a clock fault.
const MOST_SKEW: Duration = Duration::from_secs(5 * 60);

type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Tag pages read from files the host wrote.
pub struct FilePages {
    root: Beneath,
    host: String,
    max_age: Duration,
    clock: Clock,
}

impl FilePages {
    /// A source over `dir`, for pages of `host`, none older than `max_age_secs`.
    ///
    /// # Errors
    /// A sentence when `host` is not allow-listed, `max_age_secs` is outside
    /// [`MAX_AGE_RANGE_SECS`], or `dir` is not an absolute path (no `..`) of an existing directory.
    pub fn new(dir: &Path, host: &str, max_age_secs: u64) -> Result<Self, String> {
        if !ALLOWED_HOSTS.contains(&host) {
            return Err(format!("registry host `{host}` is not allowed"));
        }
        if !MAX_AGE_RANGE_SECS.contains(&max_age_secs) {
            return Err(format!(
                "registry-pages-max-age is {max_age_secs} s; it must be {} to {}",
                MAX_AGE_RANGE_SECS.start(),
                MAX_AGE_RANGE_SECS.end()
            ));
        }
        if !dir.is_absolute() || dir.components().any(|c| c == Component::ParentDir) {
            return Err("registry-pages must be an absolute path with no `..`".into());
        }
        let real = dir
            .canonicalize()
            .map_err(|e| format!("registry-pages {}: {e}", dir.display()))?;
        if !real.is_dir() {
            return Err(format!(
                "registry-pages {} is not a directory",
                dir.display()
            ));
        }
        let root =
            Beneath::open(&real).map_err(|e| format!("registry-pages {}: {e}", dir.display()))?;
        Ok(Self {
            root,
            host: host.to_owned(),
            max_age: Duration::from_secs(max_age_secs),
            clock: Arc::new(SystemTime::now),
        })
    }

    /// The same source with another clock (tests).
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }
}

/// `(namespace, name, page)` from a request URL of this host, or a sentence.
fn parse_url(host: &str, url: &str) -> Result<(String, String, u32), String> {
    // The link can be a page's own `next`: a refusal holds the owner's host and nothing of the link
    // (work #240).
    let refuse = || format!("a requested page is not a tag page of {host}");
    let rest = url
        .strip_prefix(&format!("https://{host}/v2/repositories/"))
        .ok_or_else(refuse)?;
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let parts: Vec<&str> = path.split('/').collect();
    let [ns, name, "tags"] = parts.as_slice() else {
        return Err(refuse());
    };
    if !(name_ok(ns) && name_ok(name)) {
        return Err(refuse());
    }
    let mut page = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        if let Some(v) = pair.strip_prefix("page=") {
            if page.is_some() {
                return Err(refuse());
            }
            let n = (!v.is_empty() && v.len() <= 2 && v.bytes().all(|b| b.is_ascii_digit()))
                .then(|| v.parse::<u32>().ok())
                .flatten()
                .filter(|n| (1..=u32::try_from(MOST_PAGES).unwrap_or(5)).contains(n))
                .ok_or_else(refuse)?;
            page = Some(n);
        }
    }
    Ok(((*ns).to_owned(), (*name).to_owned(), page.unwrap_or(1)))
}

/// A short span in words: `2 d 3 h`, `3 h 5 min`, `45 s`. Only the owner's own limit is shown.
fn span(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3_600, secs % 3_600 / 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{secs} s"),
        (0, 0, _) => format!("{m} min"),
        (0, _, _) => format!("{h} h {m} min"),
        _ => format!("{d} d {h} h"),
    }
}

const NOT_PLAIN: &str = "the page file is not a plain file";
const OVER: &str = "the page file is over 4 MiB";

impl TagSource for FilePages {
    fn get(&self, url: &str) -> Result<String, String> {
        let (ns, name, page) = parse_url(&self.host, url)?;
        // The repository and the page number can come from a page's own `next`, so no refusal
        // below names them, nor the file, nor its age: the caller of this source (the page walk)
        // adds the repository it asked for itself (work #240).
        let file_name = format!("page-{page}.json");
        let file = self
            .root
            .open_file(&[ns.as_str(), name.as_str(), file_name.as_str()])
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    "the page file is missing or unreadable".to_owned()
                } else {
                    NOT_PLAIN.to_owned()
                }
            })?;
        let meta = file
            .metadata()
            .map_err(|_| "the page file is unreadable".to_owned())?;
        if !meta.is_file() {
            return Err(NOT_PLAIN.to_owned());
        }
        if meta.len() > MOST_PAGE_BYTES {
            return Err(OVER.to_owned());
        }
        let written = meta
            .modified()
            .map_err(|_| "the page file has no modification time".to_owned())?;
        let now = (self.clock)();
        match now.duration_since(written) {
            Ok(age) if age > self.max_age => {
                return Err(format!(
                    "the tag pages are stale (the page file is older than the limit of {})",
                    span(self.max_age.as_secs())
                ));
            }
            Ok(_) => {}
            Err(ahead) if ahead.duration() > MOST_SKEW => {
                return Err(
                    "the tag pages are stale (the page file is dated in the future: a clock fault)"
                        .to_owned(),
                );
            }
            Err(_) => {}
        }
        let mut body = String::new();
        file.take(MOST_PAGE_BYTES + 1)
            .read_to_string(&mut body)
            .map_err(|_| "the page file cannot be read as text".to_owned())?;
        if body.len() as u64 > MOST_PAGE_BYTES {
            return Err(OVER.to_owned());
        }
        Ok(body)
    }
}
