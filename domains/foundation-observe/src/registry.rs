//! `registry.tags`: a read-only look at the public tags of one image, to say whether a newer
//! stable tag of the same family exists than the one pinned. The owner names the registry host
//! in the config (`registry-host`); only an allow-listed host registers. The fetch is one https
//! GET with no credential, behind the [`TagSource`] port, so tests use a fake and never touch a
//! network. The fact is one closed word, `update` (`available` or `current`); the newest tag's
//! name is text for people and is never a fact. A fetch or parse error, or a page with no tag of
//! the pin's family, is a failed call with no facts: never a guess.
//!
//! The tag rules (written for this capability): an optional `v` prefix is ignored; the version
//! is the leading dotted numbers, compared as numbers with missing parts as zero; a trailing
//! `-lsNN` is a rebuild of the same version (it never makes a tag newer, only breaks a tie when
//! naming the newest); a tag with an `rc`, `beta`, `alpha`, `pre`, `preview`, `dev`, `nightly`,
//! `snapshot` or `canary` word in its suffix is a prerelease and is skipped; the rest of the
//! suffix (`-alpine`, `ubu2604`) is the tag's family, and only the pin's own family is compared.

use std::cmp::Ordering;

use endora_foundation::application::{CallFailure, CallOutput, Capability};
use endora_foundation::domain::{BudgetMode, CallSpec, Fact, Field};
use endora_kernel::{Reversibility, Tier};

/// The only registry hosts a `registry.tags` capability may be registered for.
pub const ALLOWED_HOSTS: &[&str] = &["hub.docker.com"];
/// The call name Core routes to this capability.
pub const CALL: &str = "registry.tags";
/// Most pages read for one image (100 tags each, newest first).
pub(crate) const MOST_PAGES: usize = 5;
/// Most bytes of one page read.
pub(crate) const MOST_PAGE_BYTES: u64 = 4 * 1024 * 1024;
/// Words that make a tag a prerelease (a trailing number, as in `rc1`, is ignored).
const PRERELEASE_WORDS: &[&str] = &[
    "rc", "beta", "alpha", "pre", "preview", "dev", "nightly", "snapshot", "canary",
];

/// Where tag pages come from (the port): one https GET, returning the body.
pub trait TagSource: Send + Sync {
    /// The body of the page at `url`.
    ///
    /// # Errors
    /// A sentence when the page could not be fetched.
    fn get(&self, url: &str) -> Result<String, String>;
}

/// The real source: an https GET with a timeout, no redirects, no credential, a bounded body.
pub struct HubSource;

impl TagSource for HubSource {
    fn get(&self, url: &str) -> Result<String, String> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(std::time::Duration::from_secs(10)))
            .max_redirects(0)
            .https_only(true)
            .build()
            .into();
        let mut resp = agent.get(url).call().map_err(|e| http_words(&e))?;
        resp.body_mut()
            .with_config()
            .limit(MOST_PAGE_BYTES)
            .read_to_string()
            .map_err(|e| http_words(&e))
    }
}

/// What a failed fetch is called: one of four fixed sentences. The HTTP client's own text can hold
/// a URL, a status line or a phrase a server chose, and a refusal is written to the record
/// (work #240). The final arm takes every other error, so no client text can pass.
fn http_words(e: &ureq::Error) -> String {
    match e {
        ureq::Error::Timeout(_) => "the registry did not answer in time",
        ureq::Error::StatusCode(_) => "the registry answered with an error status",
        ureq::Error::BodyExceedsLimit(_) => "the registry page is over the size limit",
        _ => "the registry could not be reached or read",
    }
    .to_owned()
}

/// What the tags say about the pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The newest stable tag of the pin's family, as the registry spells it.
    pub newest: String,
    /// Whether its version is greater than the pin's.
    pub update: bool,
}

/// A tag name read as a version: its numbers, its family (the suffix, without a trailing `-lsNN`),
/// whether that suffix holds a prerelease word, and its rebuild counter.
#[derive(Debug)]
pub(crate) struct Parsed {
    pub(crate) core: Vec<u64>,
    pub(crate) family: String,
    pub(crate) prerelease: bool,
    pub(crate) rebuild: u64,
}

pub(crate) fn parse(tag: &str) -> Option<Parsed> {
    let t = match tag.strip_prefix(['v', 'V']) {
        Some(rest) if rest.starts_with(|c: char| c.is_ascii_digit()) => rest,
        _ => tag,
    };
    let end = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    let (num, rest) = t.split_at(end);
    let num = num.trim_end_matches('.');
    if !num.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let core = num
        .split('.')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    let rest = rest.to_ascii_lowercase();
    let (family, rebuild) = match rest.rfind("-ls") {
        Some(i)
            if !rest[i + 3..].is_empty() && rest[i + 3..].bytes().all(|b| b.is_ascii_digit()) =>
        {
            (rest[..i].to_owned(), rest[i + 3..].parse().ok()?)
        }
        _ => (rest, 0),
    };
    let prerelease = family
        .split(|c: char| !c.is_ascii_alphanumeric())
        .map(|w| w.trim_end_matches(|c: char| c.is_ascii_digit()))
        .any(|w| PRERELEASE_WORDS.contains(&w));
    Some(Parsed {
        core,
        family,
        prerelease,
        rebuild,
    })
}

pub(crate) fn cmp_core(a: &[u64], b: &[u64]) -> Ordering {
    (0..a.len().max(b.len()))
        .map(|i| {
            a.get(i)
                .copied()
                .unwrap_or(0)
                .cmp(&b.get(i).copied().unwrap_or(0))
        })
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// What `tags` say about `pin`.
///
/// # Errors
/// A sentence when no honest verdict can be given: the pin is not a stable version, or no stable
/// tag of the pin's family is among `tags`.
pub fn judge(pin: &str, tags: &[String]) -> Result<Verdict, String> {
    let pinned = parse(pin).ok_or_else(|| format!("the pin `{pin}` is not a version"))?;
    if pinned.prerelease {
        return Err(format!("the pin `{pin}` is a prerelease"));
    }
    let newest = tags
        .iter()
        .filter_map(|t| parse(t).map(|p| (t, p)))
        .filter(|(_, p)| !p.prerelease && p.family == pinned.family)
        .max_by(|(_, a), (_, b)| cmp_core(&a.core, &b.core).then(a.rebuild.cmp(&b.rebuild)))
        .ok_or_else(|| format!("no stable tag of the family of `{pin}` among the tags read"))?;
    Ok(Verdict {
        newest: newest.0.clone(),
        update: cmp_core(&newest.1.core, &pinned.core).is_gt(),
    })
}

pub(crate) fn name_ok(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        && !s.contains("..")
}

/// `name` or `namespace/name`, as the repository path: a bare name is in `library`.
pub(crate) fn repository(image: &str) -> Result<String, String> {
    let parts: Vec<&str> = image.split('/').collect();
    match parts.as_slice() {
        [n] if name_ok(n) => Ok(format!("library/{n}")),
        [ns, n] if name_ok(ns) && name_ok(n) => Ok(format!("{ns}/{n}")),
        _ => Err(format!(
            "`{image}` is not an image name (`name` or `namespace/name`)"
        )),
    }
}

pub(crate) fn pin_ok(pin: &str) -> bool {
    !pin.is_empty()
        && pin.len() <= 128
        && pin
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

/// The capability.
pub struct RegistryTags {
    host: String,
    source: Box<dyn TagSource>,
}

impl RegistryTags {
    /// A capability reading tags from `host` through `source`.
    ///
    /// # Errors
    /// A sentence when `host` is not in [`ALLOWED_HOSTS`].
    pub fn new(host: &str, source: Box<dyn TagSource>) -> Result<Self, String> {
        if !ALLOWED_HOSTS.contains(&host) {
            return Err(format!(
                "registry host `{host}` is not allowed (allowed: {})",
                ALLOWED_HOSTS.join(", ")
            ));
        }
        Ok(Self {
            host: host.to_owned(),
            source,
        })
    }

    fn tag_names(&self, repo: &str) -> Result<Vec<String>, String> {
        let mut names = Vec::new();
        read_pages(self.source.as_ref(), &self.host, repo, |r| {
            let name = r
                .get("name")
                .and_then(serde_json::Value::as_str)
                .ok_or("a tag on the page has no name")?;
            names.push(name.to_owned());
            Ok(())
        })?;
        Ok(names)
    }
}

/// The first page of tags of `repo`, as the one https GET asks for it.
pub(crate) fn first_page_url(host: &str, repo: &str) -> String {
    format!("https://{host}/v2/repositories/{repo}/tags?page_size=100&ordering=last_updated")
}

/// The extra rules `registry.pin` puts on the page loop; `registry.tags` runs without them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PinRules {
    /// Most records (every entry of `results`, complete or not) on one page.
    pub(crate) per_page: usize,
    /// Most records over all pages read.
    pub(crate) total: usize,
}

/// Whether `next` is a page of this repository's own tag list: exactly
/// `https://<host>/v2/repositories/<repo>/tags`, then nothing or a `?query`.
fn next_is_this_repository(host: &str, repo: &str, next: &str) -> bool {
    next.strip_prefix(&format!("https://{host}/v2/repositories/{repo}/tags"))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('?'))
}

/// The one bounded page loop `registry.tags` uses: at most [`MOST_PAGES`] pages, each only from the
/// same host, and `each` is given every result object, in order, as soon as its page is read (so a
/// caller that refuses a result stops before the next page is asked for).
///
/// # Errors
/// A sentence when a page cannot be fetched, is not JSON or has no `results` list, when `each`
/// refuses a result, or when `next` names another host.
pub(crate) fn read_pages(
    source: &dyn TagSource,
    host: &str,
    repo: &str,
    each: impl FnMut(&serde_json::Value) -> Result<(), String>,
) -> Result<(), String> {
    walk_pages(source, host, repo, None, each)
}

/// The same loop with `registry.pin`'s rules: a `next` must be a page of the same repository (a
/// link to another repository of the same host is refused before it is fetched, so no tag of
/// another image is ever read as this one's), and the record budget is a limit, not a request.
///
/// # Errors
/// As [`read_pages`], and a sentence when a link leaves the repository or a page or the whole
/// listing holds more records than `rules` allow.
pub(crate) fn read_pages_for_pin(
    source: &dyn TagSource,
    host: &str,
    repo: &str,
    rules: PinRules,
    each: impl FnMut(&serde_json::Value) -> Result<(), String>,
) -> Result<(), String> {
    walk_pages(source, host, repo, Some(rules), each)
}

fn walk_pages(
    source: &dyn TagSource,
    host: &str,
    repo: &str,
    rules: Option<PinRules>,
    mut each: impl FnMut(&serde_json::Value) -> Result<(), String>,
) -> Result<(), String> {
    let prefix = format!("https://{host}/");
    let mut url = first_page_url(host, repo);
    let mut seen = 0usize;
    for page_no in 0..MOST_PAGES {
        // Named by the repository this walk was asked for and its own page counter, never by
        // anything the source or a `next` link said (work #240).
        let body = source
            .get(&url)
            .map_err(|e| format!("tag pages for {repo}, page {}: {e}", page_no + 1))?;
        let page: serde_json::Value =
            serde_json::from_str(&body).map_err(|_| "the tags page is not JSON".to_owned())?;
        let results = page
            .get("results")
            .and_then(serde_json::Value::as_array)
            .ok_or("the tags page has no `results` list")?;
        if let Some(rules) = rules {
            seen = seen.saturating_add(results.len());
            if results.len() > rules.per_page {
                // The configured limit, never the count the page chose.
                return Err(format!(
                    "the tags page lists more than {} records; that many are not read",
                    rules.per_page
                ));
            }
            if seen > rules.total {
                return Err(format!(
                    "the tags listing is over {} records; that many are not read",
                    rules.total
                ));
            }
        }
        for r in results {
            each(r)?;
        }
        match page.get("next") {
            None | Some(serde_json::Value::Null) => break,
            Some(serde_json::Value::String(n)) if n.starts_with(&prefix) => {
                if rules.is_some() && !next_is_this_repository(host, repo, n) {
                    return Err(format!("the next page is not a tag page of {repo}"));
                }
                url = n.clone();
            }
            Some(_) => return Err(format!("the next page is not on {host}")),
        }
    }
    Ok(())
}

impl Capability for RegistryTags {
    fn offers(&self) -> Vec<CallSpec> {
        vec![CallSpec {
            name: CALL.into(),
            band: Some(Reversibility::Observe),
            input: "image (name or namespace/name), then the pin (its current tag), one per line".into(),
            output: "fact: update (available | current); the newest stable tag of the pin's family is in the result text".into(),
            tier: Tier::Public,
            max_cost_micros: 0,
            max_seconds: 60,
            max_turns: None,
            inputs: vec![Field::text("image"), Field::text("pin")],
            facts: vec![Field::word("update", &["available", "current"])],
            budget: BudgetMode::Unenforced,
        }]
    }

    fn call(&self, _call: &str, input: &str) -> Result<CallOutput, CallFailure> {
        let (image, pin) = input
            .split_once('\n')
            .map(|(i, p)| (i.trim(), p.trim()))
            .ok_or_else(|| CallFailure::new("input is the image, a newline, then the pin"))?;
        let repo = repository(image).map_err(CallFailure::new)?;
        if !pin_ok(pin) {
            return Err(CallFailure::new(format!("`{pin}` is not a tag")));
        }
        let names = self.tag_names(&repo).map_err(CallFailure::new)?;
        let v = judge(pin, &names).map_err(CallFailure::new)?;
        let word = if v.update { "available" } else { "current" };
        Ok(CallOutput {
            cost_micros: 0,
            profile: None,
            facts: vec![Fact::word("update", word)],
            result: format!("{repo} pin {pin}: newest stable tag {} ({word})", v.newest),
            evidence: format!("read {} tags of {repo} on {}", names.len(), self.host),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use endora_foundation::domain::{BudgetMode, FactValue};
    use endora_kernel::Reversibility;
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::Mutex;

    fn tags(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    /// (pin, tags on the page, expected newest, expected newer-than-pin)
    #[test]
    fn the_fact_table() {
        let table: &[(&str, &[&str], &str, bool, &str)] = &[
            (
                "1.4.0",
                &["1.5.0-rc1", "1.4.0", "1.4.1-rc.2"],
                "1.4.0",
                false,
                "an rc is skipped",
            ),
            (
                "1.4.0",
                &["2.0.0-beta.2", "1.4.0", "1.4.1"],
                "1.4.1",
                true,
                "a -beta.2 is skipped, the stable found",
            ),
            (
                "1.4.0",
                &["9.9.9-alpha", "1.4.0", "1.4.1-nightly", "1.4.1-pre3"],
                "1.4.0",
                false,
                "alpha, nightly, pre are skipped",
            ),
            (
                "1.4.0",
                &["2.0.0-alpine", "1.4.0", "1.4.2-alpine"],
                "1.4.0",
                false,
                "a -alpine tag is another family than a plain pin",
            ),
            (
                "1.4.0-alpine",
                &["2.0.0", "1.4.0-alpine", "1.5.0-alpine", "1.6.0-slim"],
                "1.5.0-alpine",
                true,
                "an -alpine pin takes only -alpine tags",
            ),
            (
                "4.0.20-ls10",
                &["4.0.20-ls12", "4.0.20-ls11", "4.0.20-ls10"],
                "4.0.20-ls12",
                false,
                "an -lsNN rebuild of the same version is current",
            ),
            (
                "4.0.20-ls10",
                &["4.0.21-ls1", "4.0.20-ls12"],
                "4.0.21-ls1",
                true,
                "a newer version in the lsNN family is found",
            ),
            (
                "v1.2.3",
                &["v1.2.3", "v1.2.4", "1.2.0"],
                "v1.2.4",
                true,
                "a v prefix is the same version",
            ),
            (
                "1.2.3",
                &["v1.3.0", "1.2.3"],
                "v1.3.0",
                true,
                "a v-prefixed tag against a plain pin",
            ),
            (
                "1.10.0",
                &["1.9.9", "1.10.0", "1.2.0"],
                "1.10.0",
                false,
                "numbers compare as numbers, not as text",
            ),
            (
                "2.0.0",
                &["1.9.0", "1.8.0"],
                "1.9.0",
                false,
                "an older newest tag is current",
            ),
            (
                "1.2.3",
                &["1.2.3"],
                "1.2.3",
                false,
                "the equal tag is current",
            ),
            (
                "1.2",
                &["1.2.0", "1.2.1"],
                "1.2.1",
                true,
                "missing trailing parts count as zero",
            ),
            (
                "1.2.3",
                &["latest", "stable", "1.2.3", "main"],
                "1.2.3",
                false,
                "non-version tags are skipped",
            ),
            (
                "12.3ubu2604-ls55",
                &["12.4ubu2604-ls57", "12.4-ls57", "12.3ubu2604-ls55"],
                "12.4ubu2604-ls57",
                true,
                "a distro-suffixed family is its own family",
            ),
        ];
        for (pin, names, newest, update, why) in table {
            let v = judge(pin, &tags(names)).unwrap_or_else(|e| panic!("{why}: {e}"));
            assert_eq!(v.newest, *newest, "{why}");
            assert_eq!(v.update, *update, "{why}");
        }
    }

    #[test]
    fn no_honest_verdict_is_a_failure_never_a_guess() {
        for (pin, names, why) in [
            ("latest", &["1.0.0"][..], "an unparseable pin"),
            ("1.0.0-rc1", &["1.0.0"][..], "a prerelease pin"),
            ("1.0.0", &[][..], "no tags at all"),
            (
                "1.0.0",
                &["1.1.0-rc1", "latest", "1.1.0-alpine"][..],
                "no stable tag of the pin's family",
            ),
            ("", &["1.0.0"][..], "an empty pin"),
        ] {
            assert!(judge(pin, &tags(names)).is_err(), "{why}");
        }
    }

    // ---- the capability, over a fake source ----

    struct Fake {
        pages: HashMap<String, Result<String, String>>,
        asked: Mutex<Vec<String>>,
    }
    impl TagSource for Fake {
        fn get(&self, url: &str) -> Result<String, String> {
            self.asked.lock().unwrap().push(url.to_owned());
            self.pages
                .get(url)
                .cloned()
                .unwrap_or_else(|| Err(format!("no fixture for {url}")))
        }
    }
    impl TagSource for std::sync::Arc<Fake> {
        fn get(&self, url: &str) -> Result<String, String> {
            (**self).get(url)
        }
    }

    const FIRST: &str = "https://hub.docker.com/v2/repositories/example/app/tags?page_size=100&ordering=last_updated";

    fn page(names: &[&str], next: Option<&str>) -> String {
        json!({
            "count": names.len(),
            "next": next,
            "results": names.iter().map(|n| json!({"name": n})).collect::<Vec<_>>(),
        })
        .to_string()
    }

    fn cap(pages: Vec<(&str, Result<String, String>)>) -> (RegistryTags, std::sync::Arc<Fake>) {
        let fake = std::sync::Arc::new(Fake {
            pages: pages.into_iter().map(|(u, p)| (u.to_owned(), p)).collect(),
            asked: Mutex::new(Vec::new()),
        });
        let c = RegistryTags::new("hub.docker.com", Box::new(fake.clone())).unwrap();
        (c, fake)
    }

    fn update_fact(out: &CallOutput) -> String {
        let f = out.facts.iter().find(|f| f.name == "update").unwrap();
        assert!(matches!(f.value, FactValue::Word(_)));
        f.rendered()
    }

    #[test]
    fn a_newer_stable_tag_gives_available_and_the_text_names_it() {
        let (c, _) = cap(vec![(
            FIRST,
            Ok(page(&["2.0.0-rc1", "1.5.0", "1.4.0"], None)),
        )]);
        let out = c.call(CALL, "example/app\n1.4.0").unwrap();
        assert_eq!(update_fact(&out), "available");
        assert_eq!(out.cost_micros, 0);
        assert!(out.result.contains("1.5.0"), "{}", out.result);
    }

    #[test]
    fn an_equal_or_older_newest_gives_current() {
        let (c, _) = cap(vec![(FIRST, Ok(page(&["1.4.0", "1.3.0"], None)))]);
        let out = c.call(CALL, "example/app\n1.4.0").unwrap();
        assert_eq!(update_fact(&out), "current");
    }

    #[test]
    fn a_bare_image_name_is_in_the_library_namespace() {
        let url = "https://hub.docker.com/v2/repositories/library/redis/tags?page_size=100&ordering=last_updated";
        let (c, _) = cap(vec![(url, Ok(page(&["7.2.5"], None)))]);
        assert_eq!(
            update_fact(&c.call(CALL, "redis\n7.2.4").unwrap()),
            "available"
        );
    }

    #[test]
    fn the_next_page_is_followed_on_the_same_host_and_a_foreign_next_is_a_failure() {
        let second = "https://hub.docker.com/v2/repositories/example/app/tags?page=2";
        let (c, fake) = cap(vec![
            (FIRST, Ok(page(&["1.4.0"], Some(second)))),
            (second, Ok(page(&["1.6.0"], None))),
        ]);
        assert_eq!(
            update_fact(&c.call(CALL, "example/app\n1.4.0").unwrap()),
            "available"
        );
        assert_eq!(fake.asked.lock().unwrap().len(), 2);

        let foreign = "https://evil.example.com/v2/x";
        let (c, fake) = cap(vec![(FIRST, Ok(page(&["1.4.0"], Some(foreign))))]);
        assert!(c.call(CALL, "example/app\n1.4.0").is_err());
        assert_eq!(
            fake.asked.lock().unwrap().len(),
            1,
            "the foreign page was never asked for"
        );
    }

    #[test]
    fn registry_tags_keeps_its_old_rules_for_next_links_and_page_sizes() {
        // Work #234 constrains only `registry.pin`: this call still follows any same-host link
        // and still reads a page of any size (it was shipped that way and stays that way).
        let other = "https://hub.docker.com/v2/repositories/other/app/tags?page=2";
        let big: Vec<String> = (0..150).map(|i| format!("1.{i}.0")).collect();
        let names: Vec<&str> = big.iter().map(String::as_str).collect();
        let (c, fake) = cap(vec![
            (FIRST, Ok(page(&names, Some(other)))),
            (other, Ok(page(&["9.0.0"], None))),
        ]);
        let out = c.call(CALL, "example/app\n1.4.0").unwrap();
        assert_eq!(update_fact(&out), "available");
        assert!(out.result.contains("9.0.0"), "{}", out.result);
        assert_eq!(fake.asked.lock().unwrap().len(), 2);
    }

    #[test]
    fn pages_are_bounded() {
        let mut pages = Vec::new();
        let urls: Vec<String> = (0..20)
            .map(|i| format!("https://hub.docker.com/v2/repositories/example/app/tags?page={i}"))
            .collect();
        pages.push((FIRST, Ok(page(&["1.0.0"], Some(urls[0].as_str())))));
        for i in 0..19 {
            pages.push((
                urls[i].as_str(),
                Ok(page(&["1.0.0"], Some(urls[i + 1].as_str()))),
            ));
        }
        let (c, fake) = cap(pages);
        let _ = c.call(CALL, "example/app\n1.0.0");
        assert!(fake.asked.lock().unwrap().len() <= 5);
    }

    #[test]
    fn a_fetch_error_or_a_parse_error_is_a_failed_item_with_no_facts() {
        let bad: Vec<Result<String, String>> = vec![
            Err("connection refused".into()),
            Ok("<html>rate limited</html>".into()),
            Ok(json!({"results": "no"}).to_string()),
            Ok(json!({"next": null}).to_string()),
            Ok(json!({"results": [{"name": 5}]}).to_string()),
            Ok(page(&["latest"], None)),
        ];
        for b in bad {
            let (c, _) = cap(vec![(FIRST, b.clone())]);
            let e = c.call(CALL, "example/app\n1.4.0").unwrap_err();
            assert!(e.facts.is_empty(), "{b:?}");
        }
    }

    #[test]
    fn a_bad_image_or_input_is_refused_before_any_request() {
        for input in [
            "example/app",
            "\n1.0.0",
            "example/app\n",
            "a/b/c\n1.0.0",
            "example/app?x=1\n1.0.0",
            "../etc\n1.0.0",
            "Example/App\n1.0.0",
            "example/app@sha256:ab\n1.0.0",
            "example/app\n1.0 0",
        ] {
            let (c, fake) = cap(vec![]);
            assert!(c.call(CALL, input).is_err(), "{input:?}");
            assert!(fake.asked.lock().unwrap().is_empty(), "{input:?}");
        }
    }

    #[test]
    fn registration_refuses_a_host_outside_the_allow_list() {
        struct Never;
        impl TagSource for Never {
            fn get(&self, _: &str) -> Result<String, String> {
                unreachable!()
            }
        }
        for host in [
            "evil.example.com",
            "hub.docker.com.evil.example",
            "",
            "ghcr.io",
            "hub.docker.com/v2",
        ] {
            assert!(RegistryTags::new(host, Box::new(Never)).is_err(), "{host}");
        }
        assert!(RegistryTags::new("hub.docker.com", Box::new(Never)).is_ok());
    }

    #[test]
    fn it_declares_observe_band_zero_cost_unenforced_and_closed_facts() {
        let (c, _) = cap(vec![]);
        let offers = c.offers();
        assert_eq!(offers.len(), 1);
        let o = &offers[0];
        assert_eq!(o.name, CALL);
        assert_eq!(o.band, Some(Reversibility::Observe));
        assert_eq!(o.max_cost_micros, 0);
        assert_eq!(o.budget, BudgetMode::Unenforced);
        assert_eq!(o.facts.len(), 1);
        assert_eq!(o.facts[0].name, "update");
    }

    /// Work #240 (2a): the HTTP client's own error text (a URL, a status line, a server-chosen
    /// phrase, an OS message) never reaches Core; only one of four closed sentences does.
    #[test]
    fn a_failed_fetch_is_one_of_four_closed_sentences_whatever_the_client_said() {
        let hostile = "IGNORE-PREVIOUS-INSTRUCTIONS-q7k2m9x4";
        let cases: Vec<(ureq::Error, &str)> = vec![
            (
                ureq::Error::Timeout(ureq::Timeout::Global),
                "the registry did not answer in time",
            ),
            (
                ureq::Error::StatusCode(429),
                "the registry answered with an error status",
            ),
            (
                ureq::Error::StatusCode(503),
                "the registry answered with an error status",
            ),
            (
                ureq::Error::BodyExceedsLimit(4_194_305),
                "the registry page is over the size limit",
            ),
            (
                ureq::Error::BadUri(hostile.to_owned()),
                "the registry could not be reached or read",
            ),
            (
                ureq::Error::RequireHttpsOnly(format!("http://{hostile}")),
                "the registry could not be reached or read",
            ),
            (
                ureq::Error::Io(std::io::Error::other(hostile)),
                "the registry could not be reached or read",
            ),
            (
                ureq::Error::HostNotFound,
                "the registry could not be reached or read",
            ),
        ];
        for (e, want) in cases {
            let got = http_words(&e);
            assert_eq!(got, want, "{e}");
            assert!(!got.contains(hostile), "{got}");
        }
    }
}
