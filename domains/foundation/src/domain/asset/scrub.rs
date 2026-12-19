//! The structured scrubber (#306 N1, #308 R2): every key and every value of a nested value is
//! judged with the kernel's structured rules, never with the free-text rule (`tokens=500` stays
//! readable there). Pure `std`, no pattern language, bounded by [`SCRUB_MAX_DEPTH`] and
//! [`SCRUB_MAX_NODES`].

use std::collections::BTreeSet;

use endora_kernel::secrets::{names_a_secret_name, structured_secret_rules};

use super::{AssetError, AssetResult, Raw, SCRUB_MAX_DEPTH, SCRUB_MAX_NODES};

/// Whether a structured key names a secret: any word of it is a secret word, or any word or the
/// whole name run together ends in a long secret word, digit suffixes included (`dbpassword2`,
/// `dbpassword2_extra`, `HTTPAuth`, `AuthToken2`). `monkey`, `bypass` and `keyboard` are not.
#[must_use]
pub fn names_a_secret_key(name: &str) -> bool {
    names_a_secret_name(name)
}

/// The rule names one text trips (a lone surrogate is judged as U+FFFD).
fn text_rules(points: &[u32]) -> Vec<&'static str> {
    let text: String = points
        .iter()
        .map(|&c| char::from_u32(c).unwrap_or('\u{fffd}'))
        .collect();
    structured_secret_rules(&text)
}

fn key_rules(key: &str) -> Vec<&'static str> {
    structured_secret_rules(key)
}

fn allowed(allow_paths: &[&[&str]], path: &[&str], key: &str) -> bool {
    allow_paths
        .iter()
        .any(|p| p.len() == path.len() + 1 && p[..path.len()] == *path && p.last() == Some(&key))
}

/// The rule names (never the matched text) found anywhere in `value`, sorted: every map key and
/// every value is scanned, to [`SCRUB_MAX_DEPTH`]; a branch too deep is the finding `too_deep` and
/// its siblings are still scanned; past [`SCRUB_MAX_NODES`] the scan stops with `too_large`. A
/// non-finite number is `non_finite_number`; a key that names a secret is `secret_key_name` unless
/// its exact path is in `allow_paths`; a key holding a credential's shape is `secret_value_in_key`.
#[must_use]
pub fn scrub_findings(value: &Raw, allow_paths: &[&[&str]]) -> Vec<&'static str> {
    let mut found: BTreeSet<&'static str> = BTreeSet::new();
    let mut nodes = 0usize;
    let mut stack: Vec<(&Raw, usize, Vec<&str>)> = vec![(value, 1, Vec::new())];
    while let Some((item, depth, path)) = stack.pop() {
        match item {
            Raw::Null | Raw::Bool(_) | Raw::Int(_) | Raw::BigInt(_) => {}
            Raw::Float(f) => {
                if !f.is_finite() {
                    found.insert("non_finite_number");
                }
            }
            Raw::Text(points) => found.extend(text_rules(points)),
            Raw::List(items) => {
                if depth > SCRUB_MAX_DEPTH {
                    found.insert("too_deep");
                    continue;
                }
                nodes += items.len();
                if nodes > SCRUB_MAX_NODES {
                    found.insert("too_large");
                    break;
                }
                stack.extend(items.iter().map(|c| (c, depth + 1, path.clone())));
            }
            Raw::Map(pairs) => {
                if depth > SCRUB_MAX_DEPTH {
                    found.insert("too_deep");
                    continue;
                }
                nodes += pairs.len() * 2;
                if nodes > SCRUB_MAX_NODES {
                    found.insert("too_large");
                    break;
                }
                for (key, child) in pairs {
                    if names_a_secret_key(key) && !allowed(allow_paths, &path, key) {
                        found.insert("secret_key_name");
                    }
                    let rules = key_rules(key);
                    if rules.contains(&"pem_header") {
                        found.insert("pem_header");
                    }
                    if rules.iter().any(|r| *r != "pem_header") {
                        found.insert("secret_value_in_key");
                    }
                    let mut next = path.clone();
                    next.push(key.as_str());
                    stack.push((child, depth + 1, next));
                }
            }
        }
    }
    found.into_iter().collect()
}

struct Redact<'a> {
    allow_paths: &'a [&'a [&'a str]],
    counter: usize,
    nodes: usize,
}

impl Redact<'_> {
    fn walk(&mut self, item: &Raw, depth: usize, path: &[&str]) -> Raw {
        if depth > SCRUB_MAX_DEPTH {
            return Raw::text("[too_deep]");
        }
        match item {
            Raw::Null | Raw::Bool(_) | Raw::Int(_) | Raw::BigInt(_) => item.clone(),
            Raw::Float(f) if f.is_finite() => item.clone(),
            Raw::Float(_) => Raw::text("[non_finite]"),
            Raw::Text(points) if text_rules(points).is_empty() => item.clone(),
            Raw::Text(_) => Raw::text("[redacted]"),
            Raw::List(items) => {
                self.nodes += items.len();
                if self.nodes > SCRUB_MAX_NODES {
                    return Raw::text("[too_large]");
                }
                Raw::List(
                    items
                        .iter()
                        .map(|c| self.walk(c, depth + 1, path))
                        .collect(),
                )
            }
            Raw::Map(pairs) => {
                self.nodes += pairs.len() * 2;
                if self.nodes > SCRUB_MAX_NODES {
                    return Raw::text("[too_large]");
                }
                let mut out = Vec::with_capacity(pairs.len());
                for (key, child) in pairs {
                    // The secret-name test runs on the ORIGINAL key, before any renaming, so a key
                    // that is both secret-named and secret-shaped has its value replaced too.
                    let secret = names_a_secret_key(key) && !allowed(self.allow_paths, path, key);
                    if secret || !key_rules(key).is_empty() {
                        self.counter += 1;
                        let name = format!("[redacted-name-{}]", self.counter);
                        let value = if secret {
                            Raw::text("[redacted]")
                        } else {
                            let mut next: Vec<&str> = path.to_vec();
                            next.push(name.as_str());
                            self.walk(child, depth + 1, &next)
                        };
                        out.push((name, value));
                    } else {
                        let mut next: Vec<&str> = path.to_vec();
                        next.push(key.as_str());
                        let value = self.walk(child, depth + 1, &next);
                        out.push((key.clone(), value));
                    }
                }
                Raw::Map(out)
            }
        }
    }
}

/// A redacted copy of `value`: a key that names a secret, or holds a credential's shape, is renamed
/// `[redacted-name-N]`, and the value under a secret-named key becomes `[redacted]`; a text with a
/// finding becomes `[redacted]`, a non-finite number `[non_finite]`, a branch too deep `[too_deep]`
/// and anything past [`SCRUB_MAX_NODES`] nodes `[too_large]`.
#[must_use]
pub fn scrub_value(value: &Raw, allow_paths: &[&[&str]]) -> Raw {
    Redact {
        allow_paths,
        counter: 0,
        nodes: 0,
    }
    .walk(value, 1, &[])
}

/// `value` unchanged when the scrubber finds nothing in it.
///
/// # Errors
/// `SCRUB_FINDING` for any finding.
pub fn check_clean(value: &Raw, allow_paths: &[&[&str]]) -> AssetResult<()> {
    if scrub_findings(value, allow_paths).is_empty() {
        Ok(())
    } else {
        Err(AssetError("SCRUB_FINDING"))
    }
}

/// The last gate before anything leaves this module: a rendered surface with any finding is refused.
///
/// # Errors
/// `SCRUB_FINDING` for any finding.
pub fn render_guard(rendered: &Raw) -> AssetResult<()> {
    check_clean(rendered, &[])
}
