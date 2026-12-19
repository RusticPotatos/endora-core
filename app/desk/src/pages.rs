//! The pages: server-rendered HTML, one inline stylesheet, no script, no external asset. Every
//! character that came from Core (evidence above all, which probes and adapters can influence) is
//! escaped, its control characters replaced and its lines cut before it is shown.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::config::AdvisorMode;
use crate::desk::{Desk, View};
use crate::episode::{Episode, EpisodeState, fan_out_line};
use crate::loops::{self, Severity};
use crate::ports::ReadError;
use crate::proposal::{self, Card, State};
use crate::store::Advisory;
use crate::task_receipt::{self, State as TaskState};
use crate::view::{EvidenceRow, Item};

/// Longest evidence line shown whole, in characters.
const MAX_LINE: usize = 2_000;

const CSS: &str = "\
:root{color-scheme:light dark}\
*{box-sizing:border-box}\
body{margin:0;font:16px/1.45 system-ui,sans-serif;background:#f6f6f4;color:#1b1b1b}\
@media(prefers-color-scheme:dark){body{background:#151515;color:#e8e8e6}a{color:#8ab4ff}.card,.ev-row,.banner{background:#202020!important;border-color:#3a3a3a!important}pre{background:#101010!important}}\
header{display:flex;flex-wrap:wrap;gap:.5rem 1rem;align-items:center;padding:.6rem 1rem;background:#24304a;color:#fff}\
header a{color:#fff;text-decoration:none;padding:.25rem .5rem;border-radius:.4rem}\
header a:hover{background:#ffffff22}\
main{max-width:70rem;margin:0 auto;padding:1rem}\
h1{font-size:1.4rem;margin:.2rem 0 .8rem}h2{font-size:1.15rem;margin:1.2rem 0 .5rem}h3{font-size:1rem;margin:.6rem 0 .3rem}\
.card,.ev-row{background:#fff;border:1px solid #d8d8d4;border-radius:.6rem;padding:.7rem .9rem;margin:.6rem 0}\
.banner{border:1px solid #d8d8d4;border-left:.4rem solid #7a7a7a;border-radius:.4rem;padding:.5rem .8rem;margin:.6rem 0;background:#fff}\
.bad{border-left-color:#c62828}.warn{border-left-color:#e08a00}.good{border-left-color:#2e7d32}\
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.3rem .5rem;border-bottom:1px solid #d8d8d4;vertical-align:top}\
.table-wrap{overflow-x:auto}\
pre{white-space:pre-wrap;word-break:break-word;background:#f0f0ec;border-radius:.4rem;padding:.5rem;margin:.3rem 0;font:13px/1.4 ui-monospace,monospace}\
.meta{font-size:.85rem;opacity:.75}\
.chip{display:inline-block;padding:.05rem .5rem;border-radius:1rem;border:1px solid #999;font-size:.8rem}\
.quiet{opacity:.9;border-style:dashed}\
.chip-verified{border-color:#2e7d32}.chip-refused{border-color:#c62828}.chip-not_found{border-color:#7a7a7a}.chip-unavailable{border-color:#e08a00}\
mark{background:#ffe58a;color:#000}\
details{margin:.4rem 0}\
.digest-line{margin:.5rem 0}\
summary{cursor:pointer}\
.card,.ev-row,.banner,code,pre,details,h3,p{overflow-wrap:anywhere;word-break:break-word;max-width:100%;box-sizing:border-box}\
header,main,.card,.ev-row,.banner,details,summary,.digest-line,td,th{min-width:0}\
@media(max-width:40rem){main{padding:.6rem}th,td{padding:.25rem .3rem}}";

/// Escapes text for HTML (`& < > " '`). Everything shown goes through this.
#[must_use]
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Text of a one-line field: control characters become spaces.
fn line(s: &str) -> String {
    escape(
        &s.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>(),
    )
}

/// Evidence text for a `<pre>`: newlines and tabs kept, other control characters replaced, each
/// line cut at [`MAX_LINE`] characters. Not escaped yet.
fn evidence_text(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect();
    cleaned
        .split('\n')
        .map(|l| {
            if l.chars().count() > MAX_LINE {
                let head: String = l.chars().take(MAX_LINE).collect();
                format!("{head} [cut for display]")
            } else {
                l.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn civil(ms: i64) -> (i64, i64, i64, i64, i64) {
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day, rem / 3_600, rem % 3_600 / 60)
}

/// The `n`th Sunday (1-based) of `month` in `year`, as a day of month.
fn nth_sunday(year: i64, month: i64, n: i64) -> i64 {
    // Weekday of the 1st: days since 1970-01-01 (a Thursday), Sunday = 0.
    let first = {
        let (y, m) = if month <= 2 {
            (year - 1, month + 9)
        } else {
            (year, month - 3)
        };
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let doy = (153 * m + 2) / 5;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    };
    let weekday = (first + 4).rem_euclid(7);
    1 + (7 - weekday).rem_euclid(7) + 7 * (n - 1)
}

/// Whether US daylight saving time is in force at this UTC instant (second Sunday of March 07:00
/// UTC to first Sunday of November 06:00 UTC).
fn dst(ms: i64) -> bool {
    let (year, ..) = civil(ms);
    let utc_of = |month: i64, day: i64, hour: i64| {
        // Days from civil, then to milliseconds.
        let (y, m) = if month <= 2 {
            (year - 1, month + 9)
        } else {
            (year, month - 3)
        };
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let doy = (153 * m + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        ((era * 146_097 + doe - 719_468) * 24 + hour) * 3_600_000
    };
    let start = utc_of(3, nth_sunday(year, 3, 2), 7);
    let end = utc_of(11, nth_sunday(year, 11, 1), 6);
    ms >= start && ms < end
}

/// `2026-12-13 17:02 ET (22:02 UTC)`: US Eastern first (the owner reads it), UTC beside it.
#[must_use]
pub fn format_time(ms: i64) -> String {
    let offset = if dst(ms) { -4 } else { -5 };
    let (y, mo, d, h, mi) = civil(ms + offset * 3_600_000);
    let (_, _, _, uh, umi) = civil(ms);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02} ET ({uh:02}:{umi:02} UTC)")
}

fn age_words(ms: i64) -> String {
    let s = ms.max(0) / 1000;
    match s {
        0..=89 => format!("{s} s ago"),
        90..=5_399 => format!("{} min ago", s / 60),
        5_400..=172_800 => format!("{} h ago", s / 3_600),
        _ => format!("{} days ago", s / 86_400),
    }
}

fn layout(title: &str, body: &str) -> String {
    let mut out = String::from(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta http-equiv=\"refresh\" content=\"30\">\
<meta name=\"referrer\" content=\"no-referrer\">",
    );
    let _ = write!(
        out,
        "<title>{} - Endora Desk</title><style>{CSS}</style></head><body>",
        line(title)
    );
    out.push_str(
        "<header><strong>Endora Desk</strong>\
<a href=\"/\">Home</a><a href=\"/goals\">Goals</a><a href=\"/routines\">Routines</a>\
<a href=\"/episodes\">Failures</a><a href=\"/envelopes\">Hosts</a><a href=\"/about\">About</a></header><main>",
    );
    let _ = write!(out, "<h1>{}</h1>{body}</main></body></html>", line(title));
    out
}

/// The page shown when Core's snapshot cannot be read (served with 503).
#[must_use]
pub fn unavailable(e: &ReadError) -> String {
    layout(
        "Core's snapshot is not available",
        &format!(
            "<div class=\"banner bad\"><strong>Core's snapshot is not available.</strong> {}<br>\
Nothing is wrong with this window; it only shows what Core writes. Core may be stopped, or not yet \
configured with a <code>snapshot-file</code> line. This page retries by itself.</div>",
            escape(&e.said())
        ),
    )
}

/// A page that is not there (served with 404).
#[must_use]
pub fn not_found() -> String {
    layout(
        "Not found",
        "<p>There is nothing at that address. <a href=\"/\">Home</a></p>",
    )
}

fn banners(v: &View, with_advisor: bool) -> String {
    let mut b = String::new();
    if v.stale {
        let _ = write!(
            b,
            "<div class=\"banner bad\"><strong>The snapshot is stale</strong> (written {}). Core may not be running; \
what follows is the last thing it said.</div>",
            age_words(v.age_ms)
        );
    }
    if v.snapshot.stop_switch {
        b.push_str("<div class=\"banner warn\"><strong>The owner's stop switch is ON.</strong> Core runs nothing until it is resumed.</div>");
    }
    if with_advisor && v.mode == AdvisorMode::Shadow && !v.models.is_empty() {
        b.push_str(
            "<div class=\"banner\">The failure advisor is in shadow: advisories are kept and checked, but shown only \
collapsed as <em>unvalidated</em> until its model has cleared the evaluation.</div>",
        );
    }
    b
}

fn goal_title(v: &View, id: i64) -> String {
    v.snapshot
        .goals
        .iter()
        .find(|g| g.id == id)
        .map_or_else(|| format!("goal {id}"), |g| g.title.clone())
}

fn item_link(i: &Item) -> String {
    format!(
        "<a href=\"/items/{}\">#{} {}</a> <span class=\"chip\">{}</span>",
        i.id,
        i.id,
        line(&i.title),
        line(&i.state)
    )
}

/// The advisory block of an episode: the panel when cleared, collapsed in shadow otherwise.
fn advisory_html(v: &View, e: &Episode, rows: &[EvidenceRow]) -> String {
    let Some(a) = v.advisory_for(e) else {
        return String::new();
    };
    let body = advisory_body(a, rows);
    if v.is_cleared(a) {
        return format!(
            "<section class=\"card\"><h3>Advisory (not a decision)</h3>\
<p><span class=\"chip chip-{}\">{}</span> <span class=\"meta\">checked with {}, {}, {} s, {} tokens in, {} out</span></p>{body}</section>",
            line(&a.outcome),
            line(&a.outcome),
            line(&a.model),
            escape(&format_time(a.at_ms)),
            a.wall_ms / 1000,
            a.prompt_tokens,
            a.completion_tokens
        );
    }
    format!(
        "<details class=\"card\"><summary>unvalidated advisory (shadow)</summary>\
<p><span class=\"chip chip-{}\">{}</span> <span class=\"meta\">arm {}, {}</span></p>{body}</details>",
        line(&a.outcome),
        line(&a.outcome),
        line(&a.model),
        escape(&format_time(a.at_ms))
    )
}

fn advisory_body(a: &Advisory, rows: &[EvidenceRow]) -> String {
    let mut s = String::new();
    match a.outcome.as_str() {
        "verified" => {
            let _ = write!(s, "<p>{}</p>", line(a.answer.as_deref().unwrap_or("")));
            for (doc, quote) in &a.citations {
                let _ = write!(
                    s,
                    "<p class=\"meta\">quote from {}: <q>{}</q></p>",
                    line(doc),
                    line(quote)
                );
            }
            let _ = rows;
            s.push_str("<p class=\"meta\">A quote proves the text says it, not that it is the root cause.</p>");
        }
        "not_found" => s.push_str("<p>The evidence does not state a cause.</p>"),
        "unavailable" => s.push_str("<p>No model could be reached. It will be tried again.</p>"),
        _ => s.push_str("<p>The model's answer was refused by the checks, and none is kept.</p>"),
    }
    for f in &a.faults {
        let _ = write!(s, "<p class=\"meta\">{}</p>", line(f));
    }
    s
}

fn episode_card(v: &View, e: &Episode) -> String {
    let mut s = format!(
        "<div class=\"card\"><h3>{} <span class=\"chip chip-{}\">{}</span></h3>\
<p class=\"meta\">key {}; began {}; Core said it {}",
        line(&e.routine_title),
        e.state.name(),
        e.state.name(),
        line(&e.key),
        escape(&format_time(e.since_ms)),
        escape(&format_time(e.notified_ms)),
    );
    if let Some(r) = e.recovered_ms {
        let _ = write!(s, "; recovered {}", escape(&format_time(r)));
    }
    let _ = write!(s, "; failures {} of {}</p>", e.failures, e.max_failures);
    if let Some(f) = fan_out_line(e) {
        let _ = write!(
            s,
            "<p><strong>{}</strong>: {} other watch(es) share it.</p>",
            escape(&f),
            e.shared_with.len()
        );
    }
    if let Some(i) = e.item {
        let _ = write!(
            s,
            "<p><a href=\"/items/{i}\">The failed item #{i} and its evidence</a></p>"
        );
    }
    let rows: &[EvidenceRow] = e
        .item
        .and_then(|i| v.snapshot.evidence.get(&i))
        .map_or(&[], Vec::as_slice);
    s.push_str(&advisory_html(v, e, rows));
    s.push_str("</div>");
    s
}

/// The loops section of `/episodes` (work #246): one line per finding, built only from the
/// owner's routine title (escaped), a fixed sentence, Core ids and the word "paused". No digest,
/// no evidence. Empty when there is no finding.
fn loops_section(v: &View) -> String {
    if v.loops.is_empty() {
        return String::new();
    }
    let mut s = String::from("<section id=\"loops\"><h2>Loops</h2>");
    for f in &v.loops {
        let _ = write!(
            s,
            "<p class=\"loop\">{}: {}{}. <a href=\"/items/{}\">item {}</a>, since item {}</p>",
            line(&f.routine_title),
            escape(&loops::summary(f)),
            if f.paused { " (paused)" } else { "" },
            f.item,
            f.item,
            f.since_item,
        );
    }
    s.push_str("</section>");
    s
}

/// The home chip: two integers and fixed words, linking to the section; empty with no finding.
fn loops_chip(v: &View) -> String {
    if v.loops.is_empty() {
        return String::new();
    }
    let stuck = v
        .loops
        .iter()
        .filter(|f| f.severity == Severity::Stuck)
        .count();
    format!(
        "<p><a class=\"chip\" href=\"/episodes#loops\">{stuck} stuck, {} repeating</a></p>",
        v.loops.len() - stuck
    )
}

/// `/`: what needs the owner, the failures, and the goals with their routines.
#[must_use]
pub fn home(v: &View) -> String {
    let s = &v.snapshot;
    let mut b = banners(v, true);
    let _ = write!(
        b,
        "<p class=\"meta\">Core {} as of {} ({}). Stop switch: <strong>{}</strong>.</p>",
        line(&s.core_version),
        escape(&format_time(s.generated_at_ms)),
        age_words(v.age_ms),
        if s.stop_switch { "ON" } else { "off" }
    );
    b.push_str(&loops_chip(v));
    b.push_str("<h2>Needs you</h2>");
    let failing: Vec<&Episode> = v
        .episodes
        .iter()
        .filter(|e| e.state == EpisodeState::Failing)
        .collect();
    if s.needs_owner.is_empty() && failing.is_empty() {
        b.push_str("<div class=\"banner good\">Nothing needs you.</div>");
    }
    for n in &s.needs_owner {
        let what = match n.kind.as_str() {
            "accept" => format!(
                "every criterion met: accept or decline item #{}",
                n.item.unwrap_or(0)
            ),
            "confirm" => format!(
                "{} of {} criteria met: item #{} waits for you",
                n.criteria_met,
                n.criteria_total,
                n.item.unwrap_or(0)
            ),
            "resume-goal" => format!(
                "goal {} is stopped after a cost violation",
                n.goal.unwrap_or(0)
            ),
            other => other.to_owned(),
        };
        let _ = write!(
            b,
            "<div class=\"banner warn\">{} {}</div>",
            line(&what),
            line(&n.title)
        );
    }
    for e in &failing {
        b.push_str(&episode_card(v, e));
    }
    b.push_str(&proposal_sections(v));
    b.push_str(&task_sections(v));
    b.push_str("<h2>Goals and routines</h2><div class=\"table-wrap\"><table><tr><th>Goal</th><th>Routine</th><th>Every</th><th>Failures</th><th>Status</th></tr>");
    for g in &s.goals {
        let mine: Vec<_> = s.routines.iter().filter(|r| r.goal == g.id).collect();
        if mine.is_empty() {
            let _ = write!(
                b,
                "<tr><td><a href=\"/goals/{}\">{}</a></td><td colspan=\"4\">no routine</td></tr>",
                g.id,
                line(&g.title)
            );
        }
        for r in mine {
            let _ = write!(
                b,
                "<tr><td><a href=\"/goals/{}\">{}</a></td><td>{}</td><td>{} s</td><td>{} of {}</td><td>{}</td></tr>",
                g.id,
                line(&g.title),
                line(&r.title),
                r.every_ms / 1000,
                r.consecutive_failures,
                r.max_failures,
                line(&r.status)
            );
        }
    }
    b.push_str("</table></div>");
    layout("Home", &b)
}

/// The short form of a digest shown on a card: `sha256:` and its first 12 hex characters.
/// Anything that is not a long `sha256:` hex digest comes back as it was.
fn short_digest(d: &str) -> String {
    match d.strip_prefix("sha256:") {
        Some(hex) if hex.len() > 12 && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
            format!("sha256:{}...", &hex[..12])
        }
        _ => d.to_owned(),
    }
}

fn digest_html(label: &str, s: &proposal::Shown) -> String {
    match &s.digest {
        Some(d) => {
            let short = short_digest(d);
            // Nothing was cut (not a long sha256 digest): show it as it is, no disclosure.
            let full = if short == *d {
                String::new()
            } else {
                format!(
                    "<details class=\"digest-details\"><summary>Full digest</summary><code>{}</code></details>",
                    line(d)
                )
            };
            format!(
                "{label} <code>{}</code> <code>{}</code>{full}",
                line(&s.tag),
                line(&short)
            )
        }
        None => format!(
            "{label} <code>{}</code> (not among the tags read)",
            line(&s.tag)
        ),
    }
}

/// One image-pin card. Everything shown was checked by `proposal.rs` or is escaped text.
fn card_html(c: &Card, quiet: bool) -> String {
    let class = if quiet { "card quiet" } else { "card" };
    let title = match (&c.image, &c.pin) {
        (Some(i), Some(p)) => format!("{} pin {}", line(i), line(p)),
        _ => format!("item #{}", c.item),
    };
    let chip = c.reason.as_deref().unwrap_or(c.state.word());
    let mut s = format!(
        "<div class=\"{class}\"><h3>{title} <span class=\"chip\">{}</span></h3>",
        line(chip)
    );
    match c.state {
        State::CheckFailed => {
            let _ = write!(
                s,
                "<p><strong>This pin could not be checked.</strong> Core said: {}</p>",
                line(c.detail.as_deref().unwrap_or(""))
            );
        }
        State::Unreadable => {
            let _ = write!(
                s,
                "<p><strong>This row could not be read</strong> as a pin decision; it is shown as it was written.</p><pre>{}</pre>",
                escape(&evidence_text(c.detail.as_deref().unwrap_or("")))
            );
        }
        _ => {
            if let Some(cur) = &c.current {
                let _ = write!(
                    s,
                    "<div class=\"digest-line\">{}</div>",
                    digest_html("Registry-listed pin:", cur)
                );
            }
            if let Some(eff) = &c.effective {
                let _ = write!(
                    s,
                    "<div class=\"digest-line\">{}</div>",
                    digest_html("Resolves in saved listing:", eff)
                );
            }
            if c.state == State::Propose {
                if let Some(cand) = &c.candidate {
                    let _ = write!(
                        s,
                        "<div class=\"digest-line\"><strong>Proposed pin</strong> {}</div>",
                        digest_html("", cand)
                    );
                }
            } else {
                let _ = write!(
                    s,
                    "<p><strong>Not proposed.</strong> {}</p>",
                    line(proposal::reason_sentence(c.reason.as_deref().unwrap_or("")))
                );
                if let Some(cand) = &c.candidate {
                    let _ = write!(
                        s,
                        "<div class=\"digest-line\">{}</div>",
                        digest_html("Newest seen:", cand)
                    );
                }
                if let Some(n) = &c.note {
                    let _ = write!(s, "<p class=\"meta\">Core's note: {}</p>", line(n));
                }
            }
            let _ = write!(
                s,
                "<p class=\"meta\">{} incomplete tags ignored; {} tags read{}</p>",
                c.ignored.unwrap_or(0),
                c.tags_read.unwrap_or(0),
                c.host
                    .as_deref()
                    .map_or(String::new(), |h| format!(" from {}", line(h)))
            );
        }
    }
    let _ = write!(
        s,
        "<p class=\"meta\">{}; <a href=\"/items/{}#evidence-{}\">evidence {}</a>. \
Computed by Core's registry.pin from the registry's tag list. No model. \
Applying a pin is your edit in your own config; this page changes nothing.</p></div>",
        escape(&format_time(c.at_ms)),
        c.item,
        c.evidence_id,
        c.evidence_id
    );
    s
}

/// The Home sections for pin cards: updates, held back, and (quietest) floating pins ready to
/// freeze, then a link to every decision. Empty when Core wrote no pin row.
fn proposal_sections(v: &View) -> String {
    let cards = proposal::cards(&v.snapshot);
    if cards.is_empty() {
        return String::new();
    }
    let of = |reason: &str| -> Vec<&Card> {
        cards
            .iter()
            .filter(|c| c.reason.as_deref() == Some(reason))
            .collect()
    };
    let mut b = String::new();
    for (heading, reason, quiet) in [
        ("Pin updates", "newer_stable", false),
        ("Held back", "missing_migration_evidence", true),
        ("Floating pins ready to freeze", "pin_alias", true),
    ] {
        let list = of(reason);
        if list.is_empty() {
            continue;
        }
        let _ = write!(b, "<h2>{heading}</h2>");
        for c in list {
            b.push_str(&card_html(c, quiet));
        }
    }
    let unreadable = cards
        .iter()
        .filter(|c| c.state == State::Unreadable)
        .count();
    let _ = write!(
        b,
        "<p class=\"meta\"><a href=\"/proposals\">All pin decisions ({})</a>{}</p>",
        cards.len(),
        if unreadable == 0 {
            String::new()
        } else {
            format!("; {unreadable} could not be read")
        }
    );
    b
}

/// `/proposals`: every pin card, newest first.
#[must_use]
pub fn proposals(v: &View) -> String {
    let mut b = banners(v, false);
    let cards = proposal::cards(&v.snapshot);
    if cards.is_empty() {
        b.push_str("<div class=\"banner\">Core has written no pin decision yet. A watch on <code>registry.pin</code> writes one each time it runs.</div>");
    }
    for c in &cards {
        b.push_str(&card_html(c, false));
    }
    layout("Pin decisions", &b)
}

/// The Home section for bounded tasks: the latest card per profile, at most eight, quiet, then a
/// link to every card. Empty when Core wrote no `task.receipt` row.
fn task_sections(v: &View) -> String {
    let cards = task_receipt::cards(&v.snapshot);
    if cards.is_empty() {
        return String::new();
    }
    let mut b = String::from("<h2>Bounded tasks</h2>");
    for c in cards.iter().take(8) {
        b.push_str(&task_card_html(c, true));
    }
    let unreadable = cards
        .iter()
        .filter(|c| c.state == TaskState::Unreadable)
        .count();
    let _ = write!(
        b,
        "<p class=\"meta\"><a href=\"/tasks\">All tasks ({})</a>{}</p>",
        cards.len(),
        if unreadable == 0 {
            String::new()
        } else {
            format!("; {unreadable} could not be read")
        }
    );
    b
}

/// `/tasks`: every bounded-task card, newest first.
#[must_use]
pub fn tasks(v: &View) -> String {
    let mut b = banners(v, false);
    let cards = task_receipt::cards(&v.snapshot);
    if cards.is_empty() {
        b.push_str("<div class=\"banner\">Core has written no task receipt yet. A watch on <code>task.receipt</code> writes one each time it runs.</div>");
    }
    for c in &cards {
        b.push_str(&task_card_html(c, false));
    }
    layout("Bounded tasks", &b)
}

/// One bounded-task card. Every word outside a quoted excerpt is fixed here; every value is escaped.
fn task_card_html(c: &task_receipt::Card, quiet: bool) -> String {
    let class = if quiet { "card quiet" } else { "card" };
    let title = match (&c.workdir_label, &c.verifier_id) {
        (Some(l), Some(vf)) => format!("{}/{}", line(l), line(vf)),
        _ => format!("item #{}", c.item),
    };
    let mut s = format!(
        "<div class=\"{class}\"><h3>{title} <span class=\"chip\">{}</span></h3>",
        c.state.word()
    );
    let stop = c
        .stop_reason
        .as_deref()
        .map_or("", task_receipt::stop_sentence);
    match c.state {
        TaskState::CheckFailed => {
            let _ = write!(
                s,
                "<p><strong>This task receipt could not be checked.</strong> Core said: {}</p>",
                line(c.detail.as_deref().unwrap_or(""))
            );
        }
        TaskState::Unreadable => {
            let _ = write!(
                s,
                "<p><strong>This row could not be read</strong> as a task receipt; it is shown as it was written.</p><pre>{}</pre>",
                escape(&evidence_text(c.detail.as_deref().unwrap_or("")))
            );
        }
        state => {
            let verdict = match state {
                TaskState::Verified => {
                    "<strong>Verified.</strong> Verified means the named check passed. It does not mean the change is right: read the diff before you use it."
                }
                TaskState::Failed => {
                    "<strong>The check did not pass.</strong> The model's loop ended without a change the named check accepts."
                }
                TaskState::GuardStop => {
                    "<strong>No verdict.</strong> The host's memory guard stopped the run before the check could decide; this says nothing about the task."
                }
                _ => {
                    "<strong>No verdict.</strong> Infrastructure failed before the check could decide; this says nothing about the task."
                }
            };
            let _ = write!(s, "<p>{verdict}</p>");
            let _ = write!(
                s,
                "<p>Run ended: {}. Patch recheck: {}.</p>",
                line(stop),
                line(
                    c.recheck
                        .as_deref()
                        .map_or("", task_receipt::recheck_sentence)
                )
            );
            if c.diff_bytes == Some(0) {
                // Only a verified card may say the check passed; an empty patch on any other
                // outcome says no more than that nothing was produced (Sol review B3).
                s.push_str(if c.state == TaskState::Verified {
                    "<p>The model made no change: the check already passed; nothing was changed.</p>"
                } else {
                    "<p>No patch was produced.</p>"
                });
            } else if let (Some(bytes), Some(sha)) = (c.diff_bytes, &c.diff_sha256) {
                let _ = write!(
                    s,
                    "<p>Patch: {bytes} bytes, <code>{}</code>; the patch itself stays on the host.</p>",
                    line(sha)
                );
            }
            if !c.output_lines.is_empty() {
                let _ = write!(
                    s,
                    "<p class=\"meta\">Verifier output, last {} of {} lines{}:</p><pre>{}</pre>",
                    c.out_shown.unwrap_or(0),
                    c.out_total.unwrap_or(0),
                    match c.withheld {
                        Some(n) if n > 0 =>
                            format!("; {n} withheld because they read as instructions"),
                        _ => String::new(),
                    },
                    escape(&c.output_lines.join("\n"))
                );
            }
            let _ = write!(
                s,
                "<p class=\"meta\">Task {}; model {}; submitted {}; finished {}; {} ms; {} edits; guard {}.<br>Tool <code>{}</code><br>Receipt <code>{}</code></p>",
                line(c.task_id.as_deref().unwrap_or("")),
                line(c.model.as_deref().unwrap_or("")),
                line(c.submitted_at.as_deref().unwrap_or("")),
                line(c.finished_at.as_deref().unwrap_or("")),
                c.elapsed_ms.unwrap_or(0),
                c.edits.unwrap_or(0),
                if c.guard_ok == Some(true) {
                    "quiet"
                } else {
                    "tripped"
                },
                line(c.tool_sha256.as_deref().unwrap_or("")),
                line(c.receipt_sha256.as_deref().unwrap_or(""))
            );
        }
    }
    let _ = write!(
        s,
        "<p class=\"meta\">{}; <a href=\"/items/{}#evidence-{}\">evidence {}</a>. \
Computed by the host task runner and read by Core's task.receipt. This page changes nothing; applying a patch is your action.</p></div>",
        escape(&format_time(c.at_ms)),
        c.item,
        c.evidence_id,
        c.evidence_id
    );
    s
}

/// `/goals`.
#[must_use]
pub fn goals(v: &View) -> String {
    let mut b = banners(v, false);
    for g in &v.snapshot.goals {
        let _ = write!(
            b,
            "<div class=\"card\"><h3><a href=\"/goals/{}\">{}</a></h3><p class=\"meta\">{} items; acceptance {}; tier {}{}</p><p>{}</p></div>",
            g.id,
            line(&g.title),
            g.items_total,
            line(&g.acceptance),
            line(&g.tier),
            if g.stopped { "; STOPPED" } else { "" },
            line(&g.why)
        );
    }
    layout("Goals", &b)
}

/// `/goals/{id}`; `None` for an unknown goal.
#[must_use]
pub fn goal(v: &View, id: i64) -> Option<String> {
    let g = v.snapshot.goals.iter().find(|g| g.id == id)?;
    let mut b = banners(v, false);
    let _ = write!(b, "<p>{}</p><h2>What done means</h2><ul>", line(&g.why));
    for c in &g.criteria {
        let _ = write!(b, "<li>{}</li>", line(c));
    }
    let _ = write!(
        b,
        "</ul><p class=\"meta\">Scope: {}. Tier {}. Acceptance {}. {} items ({}).</p><h2>Routines</h2>",
        line(&g.scope.join(", ")),
        line(&g.tier),
        line(&g.acceptance),
        g.items_total,
        line(
            &g.items_by_state
                .iter()
                .map(|(k, n)| format!("{n} {k}"))
                .collect::<Vec<_>>()
                .join(", ")
        )
    );
    for r in v.snapshot.routines.iter().filter(|r| r.goal == id) {
        let _ = write!(
            b,
            "<p>{}: every {} s, failures {} of {}, {}</p>",
            line(&r.title),
            r.every_ms / 1000,
            r.consecutive_failures,
            r.max_failures,
            line(&r.status)
        );
    }
    b.push_str("<h2>Newest items</h2><ul>");
    for i in v.snapshot.items.iter().filter(|i| i.goal == id) {
        let _ = write!(b, "<li>{}</li>", item_link(i));
    }
    b.push_str("</ul>");
    Some(layout(&g.title, &b))
}

/// `/routines`.
#[must_use]
pub fn routines(v: &View) -> String {
    let mut b = banners(v, false);
    b.push_str("<div class=\"table-wrap\"><table><tr><th>Routine</th><th>Goal</th><th>Every</th><th>Next</th><th>Failures</th><th>Status</th></tr>");
    for r in &v.snapshot.routines {
        let _ = write!(
            b,
            "<tr><td>{}</td><td><a href=\"/goals/{}\">{}</a></td><td>{} s</td><td>{}</td><td>{} of {}</td><td>{}</td></tr>",
            line(&r.title),
            r.goal,
            line(&goal_title(v, r.goal)),
            r.every_ms / 1000,
            escape(&format_time(r.next_due_ms)),
            r.consecutive_failures,
            r.max_failures,
            line(&r.status)
        );
    }
    b.push_str("</table></div>");
    layout("Routines", &b)
}

/// `/episodes`: failures grouped by Core's own notice keys, with the fan-out line.
#[must_use]
pub fn episodes(v: &View) -> String {
    let mut b = banners(v, true);
    b.push_str(&loops_section(v));
    if v.episodes.is_empty() {
        b.push_str(
            "<div class=\"banner good\">No watch has failed long enough for Core to say so.</div>",
        );
    }
    for e in &v.episodes {
        b.push_str(&episode_card(v, e));
    }
    layout("Failures", &b)
}

fn evidence_html(rows: &[EvidenceRow], marks: &BTreeMap<i64, Vec<String>>) -> String {
    let mut b = String::new();
    for r in rows {
        let text = evidence_text(&r.output);
        let shown = match marks
            .get(&r.id)
            .and_then(|qs| qs.iter().find(|q| text.contains(q.as_str())))
        {
            Some(q) => {
                let at = text.find(q.as_str()).unwrap_or(0);
                format!(
                    "{}<mark>{}</mark>{}",
                    escape(&text[..at]),
                    escape(q),
                    escape(&text[at + q.len()..])
                )
            }
            None => escape(&text),
        };
        let _ = write!(
            b,
            "<div class=\"ev-row\" id=\"evidence-{}\"><div class=\"meta\">evidence {}; {}; {}; {}; {}{}</div><pre>{shown}</pre></div>",
            r.id,
            r.id,
            line(&r.call),
            line(&r.actor),
            line(&r.kind),
            escape(&format_time(r.at_ms)),
            if r.allowed { "" } else { "; DENIED" }
        );
    }
    b
}

/// `/items/{id}`; `None` for an item the snapshot does not list.
#[must_use]
pub fn item(v: &View, id: i64) -> Option<String> {
    let i = v.snapshot.items.iter().find(|i| i.id == id)?;
    let mut b = banners(v, false);
    let _ = write!(
        b,
        "<p>{} in goal <a href=\"/goals/{}\">{}</a>. Attempts {}.{}{}</p>",
        item_link(i),
        i.goal,
        line(&goal_title(v, i.goal)),
        i.attempts,
        i.reason
            .as_ref()
            .map_or(String::new(), |r| format!(" Reason: {}.", line(r))),
        i.accepted_by
            .as_ref()
            .map_or(String::new(), |r| format!(" Accepted by {}.", line(r)))
    );
    let rows: &[EvidenceRow] = v.snapshot.evidence.get(&id).map_or(&[], Vec::as_slice);
    let mut marks: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    for e in v.episodes.iter().filter(|e| e.item == Some(id)) {
        b.push_str(&advisory_html(v, e, rows));
        if let Some(a) = v
            .advisory_for(e)
            .filter(|a| v.is_cleared(a) && a.outcome == "verified")
        {
            for (doc, quote) in &a.citations {
                if let Some(n) = doc
                    .strip_prefix("evidence-")
                    .and_then(|n| n.parse::<i64>().ok())
                {
                    marks.entry(n).or_default().push(quote.clone());
                }
            }
        }
    }
    let mine: Vec<Card> = proposal::cards(&v.snapshot)
        .into_iter()
        .filter(|c| c.item == id)
        .collect();
    if !mine.is_empty() {
        b.push_str("<h2>Pin decision</h2>");
        for c in &mine {
            b.push_str(&card_html(c, false));
        }
    }
    // This item's own rows only: a historical page keeps its own card after a newer item took the
    // profile over (the supersession belongs to the current-state lists on Home and `/tasks`).
    let own: BTreeMap<i64, Vec<EvidenceRow>> = BTreeMap::from([(id, rows.to_vec())]);
    let tasks = task_receipt::cards_from(std::slice::from_ref(i), &own);
    if !tasks.is_empty() {
        b.push_str("<h2>Bounded task</h2>");
        for c in &tasks {
            b.push_str(&task_card_html(c, false));
        }
    }
    b.push_str("<h2>Evidence, verbatim</h2>");
    if rows.is_empty() {
        b.push_str("<p>The snapshot holds no evidence for this item (it keeps the newest and the failed ones).</p>");
    }
    b.push_str(&evidence_html(rows, &marks));
    Some(layout(&format!("Item #{id}"), &b))
}

/// `/about`: the Desk itself; it needs no snapshot.
#[must_use]
pub fn about(desk: &Desk, core: Result<&View, &ReadError>) -> String {
    let s = desk.settings();
    let mut b = String::from(if desk.owner_requests_on() {
        "<p>Endora Desk is a window on Core. Owner requests: on, preview then confirm, queue only (one bounded repair task \
for an allowlisted profile, written into the Desk's own inbox for a host promoter to judge again); everything else answers GET and HEAD only. \
It starts no process, holds no access to Core's database or to the container runtime, and never writes to Core. Its advisor stores its words in its own \
file and nothing reads them back into an action.</p>"
    } else {
        "<p>Endora Desk is a read-only window on Core. It answers GET and HEAD only, starts no process, holds no access to Core's \
database or to the container runtime, and never writes to Core. Its advisor stores its words in its own file and nothing reads them back into an action.</p>"
    });
    let _ = write!(
        b,
        "<p class=\"meta\">Desk {}; schema desk-v1; advisor mode {}; arms: {}; validated: {}.</p>",
        env!("CARGO_PKG_VERSION"),
        match s.mode {
            AdvisorMode::Shadow => "shadow",
            AdvisorMode::Visible => "visible",
        },
        line(&s.models.join(", ")),
        line(&s.validated.join(", "))
    );
    match core {
        Ok(v) => {
            let _ = write!(
                b,
                "<p class=\"meta\">Core {}, store schema {}, snapshot written {} ({}).</p>",
                line(&v.snapshot.core_version),
                v.snapshot.store_schema,
                escape(&format_time(v.snapshot.generated_at_ms)),
                age_words(v.age_ms)
            );
            let (mut calls, mut secs, mut tin, mut tout) = (0, 0, 0, 0);
            let mut by: BTreeMap<&str, u32> = BTreeMap::new();
            for a in &v.advisories {
                calls += 1;
                secs += a.wall_ms / 1000;
                tin += a.prompt_tokens;
                tout += a.completion_tokens;
                *by.entry(a.outcome.as_str()).or_default() += 1;
            }
            let _ = write!(
                b,
                "<p class=\"meta\">Advisories kept: {calls} ({}); {secs} s of model time; {tin} tokens in, {tout} out; no cost (local models).</p>",
                line(
                    &by.iter()
                        .map(|(k, n)| format!("{n} {k}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            );
        }
        Err(e) => {
            let _ = write!(b, "<div class=\"banner bad\">{}</div>", escape(&e.said()));
        }
    }
    layout("About", &b)
}

/// A rounded value with a fixed number of decimals, or a dash.
fn decimals(v: Option<f64>, dp: usize) -> String {
    v.map_or_else(|| "-".to_owned(), |x| format!("{x:.dp$}"))
}

/// The words for a rule's status.
fn rule_words(r: &crate::envelopes::Rule) -> &'static str {
    match r.status {
        crate::envelopes::RuleStatus::Ok => "ok",
        crate::envelopes::RuleStatus::Warn => "warn",
        crate::envelopes::RuleStatus::Alert => "alert",
        crate::envelopes::RuleStatus::Warmup => r.reason.map_or("warming up", |w| w.words()),
    }
}

/// `/envelopes` (work #247): host health from the envelope check's two recorded files. Every
/// sentence is a fixed one from `envelopes`; every other string is a closed word, a public volume id
/// or a re-formatted number or stamp, and still goes through `escape` or `line`.
#[must_use]
pub fn envelopes(r: &crate::envelopes::Report) -> String {
    use crate::envelopes::{self as env, RuleId, RuleStatus};
    let mut b = String::new();
    let _ = write!(
        b,
        "<div class=\"banner {}\">{}</div>",
        env::banner_class(r.status),
        escape(&env::banner_text(r.status))
    );
    match (r.latest_collected_at_utc(), r.age_hours) {
        (Some(stamp), Some(age)) => {
            let _ = write!(
                b,
                "<p>{}</p>",
                line(&env::sample_sentence(&stamp, age, r.sample_count))
            );
        }
        _ => {
            let _ = write!(b, "<p>{}</p>", line(env::NO_SAMPLE_SENTENCE));
        }
    }
    if r.warming_up {
        let _ = write!(b, "<p>{}</p>", line(env::WARMING_SENTENCE));
    }
    let _ = write!(
        b,
        "<p>{}</p><p class=\"meta\">{}</p><p class=\"meta\">{}</p>",
        line(env::freshness_text(r.freshness)),
        line(env::COVERAGE_SENTENCE),
        line(env::FLOORS_SENTENCE)
    );
    b.push_str("<h2>Volumes</h2>");
    let volumes: Vec<&env::Rule> = r.rules.iter().filter(|x| x.id == RuleId::R1).collect();
    if volumes.is_empty() {
        b.push_str("<p>No volume in the last recorded sample.</p>");
    } else {
        b.push_str("<div class=\"table-wrap\"><table><tr><th>Volume</th><th>Size GiB</th><th>Available GiB</th><th>Free percent</th><th>R1 free space</th><th>R2 24 h change</th></tr>");
        for r1 in volumes {
            let r2 = r
                .rules
                .iter()
                .find(|x| x.id == RuleId::R2 && x.volume == r1.volume);
            let change = r2.map_or_else(
                || "-".to_owned(),
                |x| {
                    if x.status == RuleStatus::Warmup {
                        return rule_words(x).to_owned();
                    }
                    format!(
                        "{}: {} GiB in 24 h (floor {} GiB)",
                        rule_words(x),
                        x.value
                            .map_or_else(|| "-".to_owned(), |v| format!("{v:+.2}")),
                        decimals(x.floor_gib, 0)
                    )
                },
            );
            let _ = write!(
                b,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                line(r1.volume.as_deref().unwrap_or("-")),
                decimals(r1.size_gib, 1),
                decimals(r1.value, 2),
                decimals(r1.free_pct, 1),
                rule_words(r1),
                line(&change)
            );
        }
        b.push_str("</table></div>");
    }
    let _ = write!(b, "<p class=\"meta\">{}</p>", line(env::LABELS_SENTENCE));
    b.push_str("<h2>Memory</h2>");
    let memory: Vec<&env::Rule> = r
        .rules
        .iter()
        .filter(|x| matches!(x.id, RuleId::R7a | RuleId::R7b | RuleId::R7c))
        .collect();
    if memory.is_empty() {
        b.push_str("<p>No memory reading in the last recorded sample.</p>");
    } else {
        b.push_str(
            "<div class=\"table-wrap\"><table><tr><th>Check</th><th>Value</th><th>Status</th></tr>",
        );
        for x in memory {
            let (what, value) = match x.id {
                RuleId::R7a => (
                    "Swap-out rate (R7a)",
                    x.value.map(|v| format!("{v:.0} MiB per day")),
                ),
                RuleId::R7b => (
                    "Memory pressure, PSI full avg300 (R7b)",
                    x.value.map(|v| format!("{v:.2}")),
                ),
                _ => (
                    "Memory available (R7c)",
                    x.value.map(|v| format!("{v:.2} GiB")),
                ),
            };
            let _ = write!(
                b,
                "<tr><td>{what}</td><td>{}</td><td>{}</td></tr>",
                line(value.as_deref().unwrap_or("-")),
                rule_words(x)
            );
        }
        b.push_str("</table></div>");
    }
    b.push_str("<h2>Problems</h2>");
    if r.issues.is_empty() {
        b.push_str("<p>None.</p>");
    } else {
        b.push_str("<ul>");
        for (code, count) in &r.issues {
            let _ = write!(
                b,
                "<li>{} Count: {count}.</li>",
                line(env::issue_sentence(code))
            );
        }
        if !r.failed_sources.is_empty() {
            let _ = write!(
                b,
                "<li>Failed sources: {}.</li>",
                line(&r.failed_sources.join(", "))
            );
        }
        if !r.stale_sources.is_empty() {
            let _ = write!(
                b,
                "<li>Stale sources: {}.</li>",
                line(&r.stale_sources.join(", "))
            );
        }
        b.push_str("</ul>");
    }
    b.push_str("<p><a href=\"/\">Back to Home</a></p>");
    layout("Host health", &b)
}

/// The home chip for host health: `None` when unconfigured.
#[must_use]
pub fn envelope_chip(r: &crate::envelopes::Report) -> Option<String> {
    crate::envelopes::chip_text(r).map(|c| {
        format!(
            "<p><a class=\"chip\" href=\"/envelopes\">{}</a></p>",
            escape(&c)
        )
    })
}

/// The home page with the host health chip just before the first "Needs you" heading.
#[must_use]
pub fn home_with_envelope_chip(v: &View, r: &crate::envelopes::Report) -> String {
    let page = home(v);
    let Some(chip) = envelope_chip(r) else {
        return page;
    };
    page.replacen(
        "<h2>Needs you</h2>",
        &format!("{chip}<h2>Needs you</h2>"),
        1,
    )
}

/// `/responsibilities`: the snapshot's responsibilities section (ADR 0158), read-only. Every
/// value goes through [`escape`].
#[must_use]
pub fn responsibilities(v: &View) -> String {
    use crate::responsibilities::{Section, param_rows};
    let mut b = banners(v, false);
    match &v.snapshot.responsibilities {
        Section::Unconfigured => b.push_str(
            "<div class=\"banner\">No responsibility is recorded (the feature is off, or none was added).</div>",
        ),
        Section::Unreadable => b.push_str(
            "<div class=\"banner bad\">The responsibilities section of the snapshot could not be read.</div>",
        ),
        Section::Ok(list) => {
            for r in list {
                let state = r
                    .revoked_ms
                    .map_or_else(|| "active".to_owned(), |ms| format!("revoked {}", format_time(ms)));
                let _ = write!(
                    b,
                    "<h2>{}</h2><p>{}, every {} s, window {} s; owner {}, watchdog {}; {}</p>",
                    line(&r.id),
                    line(&r.effect_class),
                    r.cadence_ms / 1000,
                    r.window_ms / 1000,
                    line(&r.owner),
                    line(&r.watchdog),
                    escape(&state)
                );
                let params: Vec<String> = param_rows(r)
                    .iter()
                    .map(|(k, val)| format!("{} {}", line(k), line(val)))
                    .collect();
                let _ = write!(b, "<p>Parameters: {}</p>", params.join(", "));
                let t = &r.report;
                let met = |x: bool| if x { "met" } else { "missed" };
                let _ = write!(
                    b,
                    "<p>Expected {}, done {}, skipped {}, missed {}, pending {}, unclosed {}; coverage {} permille (target {}, {}); freshness {} (target {} s, {}); miss budget left {} ({}).</p>",
                    t.expected,
                    t.done,
                    t.skipped,
                    t.missed_and_reported,
                    t.pending_or_unknown,
                    t.unclosed,
                    t.coverage_permille,
                    r.slo.coverage_permille,
                    met(t.targets_met.coverage),
                    t.freshness_age_ms
                        .map_or_else(|| "none".to_owned(), |ms| format!("{} s", ms / 1000)),
                    r.slo.freshness_max_ms / 1000,
                    met(t.targets_met.freshness),
                    t.missed_run_budget_remaining,
                    met(t.targets_met.missed_run_budget)
                );
                b.push_str("<div class=\"table-wrap\"><table><tr><th>Occurrence</th><th>Slot</th><th>State</th><th>Reason</th><th>Closed by</th><th>Closed</th><th>Escalated</th></tr>");
                for o in &r.occurrences {
                    let _ = write!(
                        b,
                        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        line(&o.occurrence_id),
                        escape(&format_time(o.scheduled_ms)),
                        line(o.state.as_deref().unwrap_or("open")),
                        line(o.reason.as_deref().unwrap_or("")),
                        line(o.closed_by.as_deref().unwrap_or("")),
                        escape(&o.closed_ms.map(format_time).unwrap_or_default()),
                        if o.escalated { "yes" } else { "no" }
                    );
                }
                b.push_str("</table></div>");
            }
        }
    }
    layout("Responsibilities", &b)
}

#[cfg(test)]
mod digest_tests {
    use super::short_digest;

    const FULL: &str = "sha256:36b320c039100123456789abcdef0123456789abcdef0123456789abcdef0123";

    #[test]
    fn a_full_sha256_digest_is_cut_to_its_first_twelve_hex_characters() {
        assert_eq!(short_digest(FULL), "sha256:36b320c03910...");
    }

    #[test]
    fn anything_that_is_not_a_long_sha256_hex_digest_is_left_alone() {
        for s in [
            "",
            "-",
            "latest",
            "sha256:",
            "sha256:abc",
            "sha256:36b320c03910",
            "sha512:36b320c039100123456789abcdef",
            "sha256:zzzzzzzzzzzzzzzzzzzz",
            "sha256:36b320c03910\u{e9}\u{e9}\u{e9}",
        ] {
            assert_eq!(short_digest(s), s, "{s:?}");
        }
    }
}
