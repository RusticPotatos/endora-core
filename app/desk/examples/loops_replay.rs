//! Private replay of the repeat-failure rule over a Core database (work #246): a read-only
//! tool for a checksummed, immutable copy of a sealed backup, never for a live database.
//!
//! ```text
//! loops_replay <db> <per-item-out.tsv> [--expect <per-item.tsv>] [--emit-fixture <out.txt>]
//! ```
//!
//! Part A walks every completed routine item of the database with all its evidence rows and
//! writes the verdict at each position (one line per flagged position: routine, item, class,
//! severity, count). Part B rebuilds Core's clipped `desk-v1` snapshot at sampled cutoffs
//! (Core's real limits, `tests/loops_sim`), runs `loops::findings` on the parsed document and
//! compares each routine's verdict with Part A's at the same cutoff. The exit status is non-zero
//! when `--expect` differs, a flag lands on a worked item, or a snapshot verdict is stronger
//! than the raw one.

#[path = "../tests/loops_sim/mod.rs"]
mod loops_sim;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use endora_desk::episode::signature;
use endora_desk::loops::{self, Class, Severity, Step};
use endora_desk::view::EvidenceRow;
use loops_sim::{Limits, SimItem, SimRoutine, SimRow};
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest as _, Sha256};

/// What the database holds that the replay reads.
struct Data {
    items: Vec<SimItem>,
    evidence: BTreeMap<i64, Vec<SimRow>>,
    goals: Vec<i64>,
    routines: Vec<SimRoutine>,
}

/// A position's verdict: class, severity, count and the item the window reaches back to.
type At = Option<(Class, Severity, u32, i64)>;

struct Report {
    /// The per-item list (the comparison unit).
    per_item: String,
    /// Printable summary lines.
    lines: Vec<String>,
    /// Whether every check held.
    ok: bool,
    /// The scrubbed sequences, for `--emit-fixture`.
    fixture: String,
}

fn load(conn: &Connection) -> Result<Data, rusqlite::Error> {
    let mut items = Vec::new();
    let mut q = conn.prepare("select id, goal_id, routine_id, state from items order by id")?;
    for r in q.query_map([], |r| {
        Ok(SimItem {
            id: r.get(0)?,
            goal: r.get(1)?,
            routine: r.get(2)?,
            state: r.get(3)?,
            title: "item".into(),
            reason: None,
        })
    })? {
        items.push(r?);
    }
    let mut evidence: BTreeMap<i64, Vec<SimRow>> = BTreeMap::new();
    let mut q = conn.prepare("select id, item_id, call, kind, output from evidence order by id")?;
    for r in q.query_map([], |r| {
        Ok((
            r.get::<_, Option<i64>>(1)?,
            SimRow {
                id: r.get(0)?,
                call: r.get(2)?,
                kind: r.get(3)?,
                output: r.get(4)?,
            },
        ))
    })? {
        let (item, row) = r?;
        if let Some(i) = item {
            evidence.entry(i).or_default().push(row);
        }
    }
    let goals = conn
        .prepare("select id from goals order by id")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<Vec<i64>, _>>()?;
    let routines = conn
        .prepare("select id, goal_id, retired from routines order by id")?
        .query_map([], |r| {
            let id: i64 = r.get(0)?;
            let retired: i64 = r.get(2)?;
            Ok(SimRoutine {
                id,
                goal: r.get(1)?,
                title: format!("r{id}"),
                status: if retired != 0 { "retired" } else { "running" }.into(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Data {
        items,
        evidence,
        goals,
        routines,
    })
}

fn rows_of(rows: &[SimRow]) -> Vec<EvidenceRow> {
    rows.iter()
        .map(|r| EvidenceRow {
            id: r.id,
            call: r.call.clone(),
            actor: "core".into(),
            output: r.output.clone(),
            at_ms: 0,
            kind: r.kind.clone(),
            band: "observe".into(),
            allowed: true,
        })
        .collect()
}

fn replay(d: &Data, expect: Option<&str>) -> Report {
    let mut lines = Vec::new();
    let mut ok = true;
    // ---- Part A: raw rows ----------------------------------------------------------------
    let mut by_routine: BTreeMap<i64, Vec<&SimItem>> = BTreeMap::new();
    for it in &d.items {
        if let Some(r) = it
            .routine
            .filter(|_| matches!(it.state.as_str(), "done" | "failed"))
        {
            by_routine.entry(r).or_default().push(it);
        }
    }
    let empty = Vec::new();
    let mut verdict: BTreeMap<(i64, i64), At> = BTreeMap::new();
    let mut flagged: Vec<(i64, i64, &'static str, &'static str, u32)> = Vec::new();
    let (mut done, mut failed, mut unknown_failed) = (0_u32, 0_u32, 0_u32);
    let (mut on_worked, mut naive_on_done) = (0_u32, 0_u32);
    let mut sig_of: BTreeMap<i64, Option<String>> = BTreeMap::new();
    for (rt, seq) in &by_routine {
        let mut steps: Vec<Step> = Vec::new();
        let mut done_sigs: Vec<(bool, Option<String>)> = Vec::new();
        let mut ids: Vec<i64> = Vec::new();
        for it in seq {
            let is_failed = it.state == "failed";
            let sig = signature(&rows_of(d.evidence.get(&it.id).unwrap_or(&empty)));
            sig_of.insert(it.id, sig.clone());
            if is_failed {
                failed += 1;
                unknown_failed += u32::from(sig.is_none());
            } else {
                done += 1;
            }
            steps.push(Step {
                failed: is_failed,
                signature: if is_failed { sig.clone() } else { None },
            });
            done_sigs.push((is_failed, sig));
            ids.push(it.id);
            let from = steps.len().saturating_sub(loops::WINDOW);
            let v = loops::classify_tail(&steps[from..]);
            let at: At = v.map(|v| (v.class, v.severity, v.count, ids[from + v.since_offset]));
            verdict.insert((*rt, it.id), at);
            if let Some((c, s, n, _)) = at {
                flagged.push((*rt, it.id, c.word(), s.word(), n));
                on_worked += u32::from(!is_failed);
            }
            if !is_failed {
                // The rejected success-repeat rule: why it is not part of the detector.
                let tail = &done_sigs[done_sigs.len().saturating_sub(loops::WINDOW)..];
                let newest = &tail[tail.len() - 1].1;
                naive_on_done +=
                    u32::from(tail.iter().filter(|(f, s)| !f && s == newest).count() >= 3);
            }
        }
    }
    flagged.sort();
    let mut per_item = String::new();
    for (r, i, c, s, n) in &flagged {
        let _ = writeln!(per_item, "{r}\t{i}\t{c}\t{s}\t{n}");
    }
    let sha = format!("{:x}", Sha256::digest(per_item.as_bytes()));
    lines.push(format!(
        "PART A raw rows ({} evidence rows read): completed routine items {} (done {done}, failed {failed}); failed items with unknown (None) signature: {unknown_failed}",
        d.evidence.values().map(Vec::len).sum::<usize>(),
        done + failed
    ));
    lines.push(format!(
        "flagged positions {}; flagged on a step whose newest item worked: {on_worked}",
        flagged.len()
    ));
    lines.push(format!(
        "naive success-repeat rule firing on done items (why it is NOT transferred): {naive_on_done} of {done}"
    ));
    let mut by_class: BTreeMap<(i64, &str, &str), u32> = BTreeMap::new();
    for (r, _, c, s, _) in &flagged {
        *by_class.entry((*r, c, s)).or_default() += 1;
    }
    for ((r, c, s), n) in &by_class {
        lines.push(format!("   ({r}, '{c}', '{s}') {n}"));
    }
    let count = |c: &str| flagged.iter().filter(|f| f.2 == c).count();
    lines.push(format!(
        "repeat_cause {}, flapping_cause {}, changing_cause {}",
        count("repeat_cause"),
        count("flapping_cause"),
        count("changing_cause")
    ));
    // Failed items in runs of 1 or 2: none of their positions may flag.
    let (mut short_failed, mut short_flagged) = (0_u32, 0_u32);
    for (rt, seq) in &by_routine {
        let mut runs: Vec<Vec<i64>> = Vec::new();
        let mut cur: Vec<i64> = Vec::new();
        for it in seq {
            if it.state == "failed" {
                cur.push(it.id);
            } else if !cur.is_empty() {
                runs.push(std::mem::take(&mut cur));
            }
        }
        if !cur.is_empty() {
            runs.push(cur);
        }
        let in_long: BTreeSet<i64> = runs
            .iter()
            .filter(|r| r.len() >= 3)
            .flatten()
            .copied()
            .collect();
        short_failed += u32::try_from(
            runs.iter()
                .filter(|r| r.len() < 3)
                .map(Vec::len)
                .sum::<usize>(),
        )
        .unwrap_or(u32::MAX);
        short_flagged += u32::try_from(
            flagged
                .iter()
                .filter(|f| f.0 == *rt && !in_long.contains(&f.1))
                .count(),
        )
        .unwrap_or(u32::MAX);
    }
    lines.push(format!(
        "failed items in runs of 1 or 2 consecutive failures: {short_failed}; flagged positions on them: {short_flagged}"
    ));
    lines.push(format!(
        "per-item list: {} lines, sha256 {sha}",
        flagged.len()
    ));
    ok &= on_worked == 0 && short_flagged == 0;
    if let Some(want) = expect {
        let same = want == per_item;
        lines.push(format!("per-item list equals the expected list: {same}"));
        ok &= same;
    }

    // ---- Part B: Core's clipped snapshot at sampled cutoffs --------------------------------
    let goal_items: BTreeMap<i64, Vec<&SimItem>> = d
        .goals
        .iter()
        .map(|g| (*g, d.items.iter().filter(|i| i.goal == *g).collect()))
        .collect();
    let all_ids: Vec<i64> = d.items.iter().map(|i| i.id).collect();
    let mut cuts: BTreeSet<i64> = BTreeSet::new();
    for (pos, it) in d.items.iter().enumerate() {
        if it.state == "failed" {
            cuts.insert(it.id);
            cuts.insert(all_ids[(pos + 1).min(all_ids.len() - 1)]);
        }
    }
    cuts.extend(all_ids.iter().step_by(101).copied());
    if let Some(last) = all_ids.last() {
        cuts.insert(*last);
    }
    let (mut compared, mut equal, mut over, mut under, mut weaker) =
        (0_u32, 0_u32, 0_u32, 0_u32, 0_u32);
    let mut max_rows = 0_usize;
    for cut in &cuts {
        let mut sub: Vec<SimItem> = Vec::new();
        for g in &d.goals {
            let mine = &goal_items[g];
            let k = mine.partition_point(|i| i.id <= *cut);
            sub.extend(mine[k.saturating_sub(40)..k].iter().map(|i| (*i).clone()));
        }
        sub.sort_by_key(|i| i.id);
        let doc = loops_sim::build_json(
            &d.goals,
            &d.routines,
            &sub,
            &d.evidence,
            *cut,
            Limits::default(),
        );
        let snap = loops_sim::parse(&doc);
        max_rows = max_rows.max(snap.evidence.values().map(Vec::len).sum());
        let got: BTreeMap<i64, (Class, Severity, u32)> = loops::findings(&snap)
            .iter()
            .map(|f| (f.routine, (f.class, f.severity, f.count)))
            .collect();
        for (rt, seq) in &by_routine {
            let k = seq.partition_point(|i| i.id <= *cut);
            if k == 0 {
                continue;
            }
            let want = verdict[&(*rt, seq[k - 1].id)].map(|(c, s, n, _)| (c, s, n));
            let g = got.get(rt).copied();
            compared += 1;
            match (g, want) {
                (a, b) if a == b => equal += 1,
                (Some(_), None) => over += 1,
                (None, Some(_)) => under += 1,
                (Some(a), Some(b)) => {
                    if rank(a.1) < rank(b.1)
                        || a.2 > b.2
                        || (a.0 == Class::RepeatCause && b.0 != Class::RepeatCause)
                    {
                        over += 1;
                    } else {
                        weaker += 1;
                    }
                }
                (None, None) => {}
            }
        }
    }
    lines.push(format!(
        "PART B snapshot-clipped: {} sampled cutoffs, max evidence rows in one snapshot {max_rows} of {}",
        cuts.len(),
        Limits::default().evidence_rows_total
    ));
    lines.push(format!(
        "   positions compared {compared}; equal {equal}; over-report {over}; under-report {under}; weaker than raw {weaker}"
    ));
    ok &= over == 0;

    // ---- the scrubbed sequences ------------------------------------------------------------
    let mut fixture = String::from(
        "# real-sequences-v1: the completed items of the routines that ever failed in a sealed backup of a\n\
# live Core, scrubbed to numbers. `ok N` is N done items in a row. `F <item> <cause>` is one failed\n\
# item and its cause label: equal labels mean equal `episode::signature`, `-` means no signature.\n\
# No text of any kind is kept. Routines that never failed are left out (they never flag).\n",
    );
    let mut labels: BTreeMap<String, String> = BTreeMap::new();
    for (rt, seq) in &by_routine {
        if !seq.iter().any(|i| i.state == "failed") {
            continue;
        }
        let _ = writeln!(fixture, "routine {rt}");
        let mut run = 0_u32;
        for it in seq {
            if it.state == "done" {
                run += 1;
                continue;
            }
            if run > 0 {
                let _ = writeln!(fixture, "ok {run}");
                run = 0;
            }
            let label = match sig_of.get(&it.id).cloned().flatten() {
                None => "-".to_owned(),
                Some(s) => {
                    let n = labels.len();
                    labels.entry(s).or_insert_with(|| format!("c{n}")).clone()
                }
            };
            let _ = writeln!(fixture, "F {} {label}", it.id);
        }
        if run > 0 {
            let _ = writeln!(fixture, "ok {run}");
        }
    }
    Report {
        per_item,
        lines,
        ok,
        fixture,
    }
}

const fn rank(s: Severity) -> u8 {
    match s {
        Severity::Stuck => 0,
        Severity::Repeating => 1,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(db), Some(out)) = (args.first(), args.get(1)) else {
        eprintln!(
            "usage: loops_replay <db> <per-item-out.tsv> [--expect <tsv>] [--emit-fixture <txt>]"
        );
        std::process::exit(2);
    };
    let flag = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
    };
    let conn = Connection::open_with_flags(
        format!("file:{db}?mode=ro&immutable=1"),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .expect("open the database read-only");
    let data = load(&conn).expect("read the database");
    let expect =
        flag("--expect").map(|p| std::fs::read_to_string(p).expect("read the expected list"));
    let report = replay(&data, expect.as_deref());
    std::fs::write(out, &report.per_item).expect("write the per-item list");
    if let Some(p) = flag("--emit-fixture") {
        std::fs::write(p, &report.fixture).expect("write the fixture");
    }
    for l in &report.lines {
        println!("{l}");
    }
    std::process::exit(i32::from(!report.ok));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny Core database: one routine, four healthy items, then three failures of one cause.
    fn tiny() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "create table goals(id integer primary key);
             create table routines(id integer primary key, goal_id integer, retired integer);
             create table items(id integer primary key, goal_id integer, routine_id integer, state text);
             create table evidence(id integer primary key, item_id integer, call text, kind text, output text);
             insert into goals values (1);
             insert into routines values (1, 1, 0);",
        )
        .unwrap();
        for i in 1..=7 {
            let state = if i <= 4 { "done" } else { "failed" };
            c.execute("insert into items values (?1, 1, 1, ?2)", (i, state))
                .unwrap();
            let (out, kind) = if i <= 4 {
                ("ok", "result")
            } else {
                ("failed: boom", "result")
            };
            c.execute(
                "insert into evidence values (?1, ?2, 'probe.run', ?3, ?4)",
                (i * 10, i, kind, out),
            )
            .unwrap();
        }
        c
    }

    #[test]
    fn the_replay_flags_the_third_failure_and_never_a_worked_item() {
        let data = load(&tiny()).unwrap();
        let r = replay(&data, None);
        assert_eq!(r.per_item, "1\t7\trepeat_cause\trepeating\t3\n");
        assert!(r.ok, "{:?}", r.lines);
        assert!(
            r.lines
                .iter()
                .any(|l| l.contains("flagged on a step whose newest item worked: 0"))
        );
        assert!(r.lines.iter().any(|l| l.contains("over-report 0")));
    }

    #[test]
    fn a_different_expected_list_fails_the_replay() {
        let data = load(&tiny()).unwrap();
        assert!(!replay(&data, Some("")).ok);
        assert!(replay(&data, Some("1\t7\trepeat_cause\trepeating\t3\n")).ok);
    }

    #[test]
    fn the_scrubbed_sequences_hold_numbers_and_labels_only() {
        let r = replay(&load(&tiny()).unwrap(), None);
        assert!(
            r.fixture
                .contains("routine 1\nok 4\nF 5 c0\nF 6 c0\nF 7 c0\n"),
            "{}",
            r.fixture
        );
        assert!(!r.fixture.contains("boom"));
    }
}
