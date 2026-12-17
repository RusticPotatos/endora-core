//! Host health (work #247), the pure part: every golden vector without a file-system setup, the
//! mutation self-test, the stricter rules, the helpers, random byte mutation, the 2,000-row bound
//! and the `envelope-dir` config line.

mod envelope_support;

use std::collections::BTreeSet;

use endora_desk::config::parse_config;
use endora_desk::envelopes::{self as env, Input, Mutant, Report};
use envelope_support as sup;
use serde_json::Value;

fn input_of(v: &Value) -> Input {
    Input::Files {
        history: Ok(sup::history_bytes(v)),
        meta: Ok(sup::meta_bytes(v)),
    }
}

fn api_text(r: &Report) -> String {
    endora_desk::api::envelopes(r).to_string()
}

/// Why a report does not match its vector (empty when it matches).
fn mismatch(v: &Value, r: &Report) -> Vec<String> {
    let mut why = Vec::new();
    let text = api_text(r);
    if !sup::same_json(&text, &v["expect"]["api"]) {
        why.push(format!("api: got {text}"));
    }
    let keys: BTreeSet<String> = serde_json::from_str::<Value>(&text)
        .ok()
        .and_then(|d| d.as_object().map(|o| o.keys().cloned().collect()))
        .unwrap_or_default();
    let want: BTreeSet<String> = sup::fixture()["fixed"]["api_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap().to_owned())
        .collect();
    if keys != want {
        why.push(format!("api keys {keys:?}"));
    }
    let h = &v["expect"]["html"];
    if h["banner_class"] != env::banner_class(r.status) {
        why.push(format!("banner class {}", env::banner_class(r.status)));
    }
    if h["banner_text"] != env::banner_text(r.status).as_str() {
        why.push(format!("banner text {}", env::banner_text(r.status)));
    }
    let chip = env::chip_text(r);
    if h["chip_text"] != chip.as_deref().map_or(Value::Null, Value::from) {
        why.push(format!("chip {chip:?}"));
    }
    if h["freshness_text"] != env::freshness_text(r.freshness) {
        why.push(format!("freshness {}", env::freshness_text(r.freshness)));
    }
    why
}

fn pure_vectors() -> Vec<&'static Value> {
    sup::vectors()
        .iter()
        .filter(|v| sup::fs(v).is_none())
        .collect()
}

// ---- the fixture ---------------------------------------------------------------------------------

#[test]
fn the_fixture_is_the_frozen_copy_with_199_vectors() {
    let all = sup::vectors();
    assert_eq!(sup::fixture()["schema"], "slice5-golden-v2");
    assert_eq!(all.len(), 199);
    let count = |p: &str| all.iter().filter(|v| v["parity"] == p).count();
    assert_eq!(
        (
            count("python_exact"),
            count("desk_stricter"),
            count("desk_only")
        ),
        (142, 19, 38)
    );
    assert_eq!(all.iter().filter(|v| sup::fs(v).is_some()).count(), 23);
    assert_eq!(pure_vectors().len(), 176);
    let ids: BTreeSet<&str> = all.iter().map(sup::id).collect();
    assert_eq!(ids.len(), 199, "vector ids are unique");
}

// ---- golden vectors ------------------------------------------------------------------------------

#[test]
fn every_vector_without_a_file_system_setup_matches_its_document_and_sentences() {
    let mut failed = Vec::new();
    let mut passed = 0;
    for v in pure_vectors() {
        let r = env::evaluate(&input_of(v), sup::now_s(v));
        let why = mismatch(v, &r);
        if why.is_empty() {
            passed += 1;
        } else {
            failed.push(format!("{}: {}", sup::id(v), why.join(" | ")));
        }
    }
    println!(
        "pure golden vectors: {passed} passed, {} failed",
        failed.len()
    );
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    assert_eq!(passed, 176);
}

#[test]
fn every_parity_class_is_covered_by_the_pure_runner() {
    let pure = pure_vectors();
    let count = |p: &str| pure.iter().filter(|v| v["parity"] == p).count();
    assert_eq!(count("python_exact"), 142);
    assert_eq!(count("desk_stricter"), 19);
    assert_eq!(count("desk_only"), 15);
}

#[test]
fn the_rendered_page_and_chip_carry_the_pinned_sentences() {
    for v in pure_vectors() {
        let r = env::evaluate(&input_of(v), sup::now_s(v));
        let page = endora_desk::pages::envelopes(&r);
        let h = &v["expect"]["html"];
        let class = h["banner_class"].as_str().unwrap();
        let text = endora_desk::pages::escape(h["banner_text"].as_str().unwrap());
        assert!(
            page.contains(&format!("<div class=\"banner {class}\">{text}</div>")),
            "{}: banner",
            sup::id(v)
        );
        let fresh = endora_desk::pages::escape(h["freshness_text"].as_str().unwrap());
        assert!(page.contains(&fresh), "{}: freshness", sup::id(v));
        match h["chip_text"].as_str() {
            Some(c) => assert_eq!(
                endora_desk::pages::envelope_chip(&r),
                Some(format!(
                    "<p><a class=\"chip\" href=\"/envelopes\">{}</a></p>",
                    endora_desk::pages::escape(c)
                )),
                "{}",
                sup::id(v)
            ),
            None => assert_eq!(endora_desk::pages::envelope_chip(&r), None),
        }
    }
}

// ---- mutation self-test: a checker that cannot fail is not a check ------------------------------

#[test]
fn every_mutant_of_the_evaluator_fails_at_least_one_vector() {
    let pure = pure_vectors();
    let fails = |m: Mutant| {
        pure.iter()
            .filter(|v| {
                let r = env::evaluate_mutant(&input_of(v), sup::now_s(v), m);
                !mismatch(v, &r).is_empty()
            })
            .count()
    };
    assert_eq!(fails(Mutant::None), 0, "the unmutated evaluator passes");
    let mutants = [
        Mutant::R1WarnDivisor4,
        Mutant::R2GreaterOrEqual,
        Mutant::R7MinElapsed3601,
        Mutant::SourceStaleGreaterOrEqual,
        Mutant::R2LastMin,
        Mutant::SampleAgeGreaterOrEqual,
        Mutant::NoMixedHostCheck,
        Mutant::NoD10Check,
        Mutant::IdentityLabels,
        Mutant::HalfUpRounding,
    ];
    let mut killed = 0;
    for m in mutants {
        let n = fails(m);
        println!("mutant {m:?}: {n} vectors fail");
        assert!(n > 0, "mutant {m:?} survived every vector");
        killed += 1;
    }
    assert_eq!(killed, 10);
}

// ---- the 19 stricter vectors --------------------------------------------------------------------

#[test]
fn every_stricter_vector_rejects_by_its_rule_and_still_evaluates_the_rest() {
    let mut n = 0;
    for v in sup::vectors()
        .iter()
        .filter(|v| v["parity"] == "desk_stricter")
    {
        let r = env::evaluate(&input_of(v), sup::now_s(v));
        assert_eq!(r.status, env::Status::Error, "{}", sup::id(v));
        let codes: Vec<&str> = r.issues.iter().map(|(c, _)| *c).collect();
        assert!(
            codes == ["history_corrupt_line"] || codes == ["meta_source_label_rejected"],
            "{}: {codes:?}",
            sup::id(v)
        );
        assert!(!r.rules.is_empty(), "{}: the rest is evaluated", sup::id(v));
        assert!(r.latest_s.is_some(), "{}", sup::id(v));
        n += 1;
    }
    assert_eq!(n, 19);
}

// ---- helpers -------------------------------------------------------------------------------------

#[test]
fn round_dp_rounds_the_exact_binary_value_half_to_even_and_never_shows_negative_zero() {
    for (x, dp, want) in [
        (0.125, 2, 0.12),
        (0.375, 2, 0.38),
        (400.5, 0, 400.0),
        (401.5, 0, 402.0),
        (0.25, 1, 0.2),
        (0.35, 1, 0.3), // 0.35 is a little under in binary
        (2.5, 0, 2.0),
        (3.5, 0, 4.0),
        (1.005, 2, 1.0), // a little under in binary
        (19.999_999, 1, 20.0),
        (36.000_277_777, 1, 36.0),
    ] {
        assert_eq!(env::round_dp(x, dp), want, "{x} to {dp}");
    }
    for x in [-0.0, -0.001, -0.004_999] {
        let r = env::round_dp(x, 2);
        assert_eq!(r, 0.0);
        assert!(r.is_sign_positive(), "{x} must not show as -0");
    }
    assert_eq!(env::round_dp(-0.006, 2), -0.01);
}

#[test]
fn days_from_civil_matches_known_instants_and_leap_days() {
    for (y, m, d, want) in [
        (1970, 1, 1, 0),
        (1970, 1, 2, 1),
        (1969, 12, 31, -1),
        (2000, 2, 29, 11_016),
        (2000, 3, 1, 11_017),
        (1900, 3, 1, -25_508),
        (2024, 2, 29, 19_782),
        (2026, 12, 16, 20_803),
        (2026, 1, 1, 20_454),
        (2100, 3, 1, 47_541),
        (1, 1, 1, -719_162),
        (9999, 12, 31, 2_932_896),
        (2038, 1, 19, 24_855),
        (1999, 12, 31, 10_956),
        (2016, 2, 29, 16_860),
        (2019, 2, 28, 17_955),
        (2019, 3, 1, 17_956),
        (1600, 2, 29, -135_081),
        (2400, 2, 29, 157_113),
        (2026, 2, 28, 20_512),
    ] {
        assert_eq!(env::days_from_civil(y, m, d), want, "{y}-{m}-{d}");
    }
}

#[test]
fn the_stamp_reader_accepts_one_shape_and_refuses_the_rest() {
    assert_eq!(
        env::parse_stamp("2026-12-16T12:00:00Z"),
        Some(1_797_422_400)
    );
    assert_eq!(
        env::parse_stamp("2024-02-29T23:59:59Z"),
        Some(1_709_251_199)
    );
    assert_eq!(
        env::format_stamp(1_797_422_400),
        "2026-12-16T12:00:00Z".to_owned()
    );
    let arabic: String = [0x662, 0x660, 0x662, 0x666]
        .iter()
        .map(|c| char::from_u32(*c).unwrap())
        .collect();
    for bad in [
        "2026-12-16T12:00:00".to_owned(),
        "2026-12-16 12:00:00Z".to_owned(),
        "2026-12-16T12:00:60Z".to_owned(),
        "2026-12-16T24:00:00Z".to_owned(),
        "2026-12-16T12:60:00Z".to_owned(),
        "2026-02-30T00:00:00Z".to_owned(),
        "2026-13-01T00:00:00Z".to_owned(),
        "2026-00-01T00:00:00Z".to_owned(),
        "0000-01-01T00:00:00Z".to_owned(),
        "2026-12-16T12:00:00Z\n".to_owned(),
        "26-12-16T12:00:00Z".to_owned(),
        format!("{arabic}-12-16T12:00:00Z"),
    ] {
        assert_eq!(env::parse_stamp(&bad), None, "{bad:?}");
    }
    assert_eq!(
        env::parse_stamp("2025-02-29T00:00:00Z"),
        None,
        "not a leap year"
    );
}

#[test]
fn the_integer_reader_takes_plain_non_negative_integers_up_to_2_pow_53_only() {
    let p = |t: &str| serde_json::from_str::<Value>(t).unwrap();
    assert_eq!(env::strict_int(&p("0")), Some(0));
    assert_eq!(env::strict_int(&p("9007199254740992")), Some(1 << 53));
    for bad in [
        "9007199254740993",
        "true",
        "1.0",
        "1.5",
        "-0",
        "-1",
        "\"7\"",
        "null",
        "18446744073709551616",
    ] {
        assert_eq!(env::strict_int(&p(bad)), None, "{bad}");
    }
}

#[test]
fn labels_have_one_shape_and_unknown_ones_are_shown_only_by_rank() {
    for ok in ["root", "a", "mac_data", "v0", "abcdefghijklmnopqrstuvwx"] {
        assert!(env::is_label(ok), "{ok}");
    }
    for bad in [
        "",
        "Root",
        "big-vol",
        "0v",
        "_x",
        "abcdefghijklmnopqrstuvwxy",
        "a b",
        "a\u{0}",
        "x<y",
    ] {
        assert!(!env::is_label(bad), "{bad:?}");
    }
    let set: BTreeSet<String> = [
        "root", "zeta", "mem", "bulk", "mac_data", "scratch", "alpha",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let m = env::public_ids(&set);
    for k in ["root", "mem", "mac_data", "scratch"] {
        assert_eq!(m[k], k);
    }
    assert_eq!(m["alpha"], "other_1");
    assert_eq!(m["bulk"], "other_2");
    assert_eq!(m["zeta"], "other_3");
}

#[test]
fn the_limits_and_constants_are_the_specified_ones() {
    assert_eq!(env::HISTORY_FILE, "envelope.jsonl");
    assert_eq!(env::META_FILE, "envelope-meta.json");
    assert_eq!(env::HISTORY_CAP, 2_097_152);
    assert_eq!(env::META_CAP, 65_536);
    assert_eq!(env::LINE_MAX, 16_384);
    assert_eq!(env::LINES_MAX, 2_000);
    assert_eq!(env::MOUNTS_MAX, 8);
    assert_eq!(env::COUNTER_MAX, 1 << 53);
    assert_eq!(env::PAGE_SIZE_MAX, 1 << 20);
    assert_eq!(env::TEXT_MAX, 128);
    assert_eq!(env::META_KEYS_MAX, 16);
    assert_eq!(env::STALE_SECONDS, 129_600);
    assert_eq!(env::OTHER_MAX, 24);
    assert_eq!(
        env::R11_NOT_OBSERVABLE,
        [
            "deadline",
            "lock",
            "quarantine_write",
            "report_write",
            "state_write",
            "unrecorded_attempts"
        ]
    );
}

#[test]
fn every_fixed_sentence_is_the_specified_text() {
    use env::Status as S;
    let r9 = "Class budgets (R9) are not checked here, so this is not the full envelope check.";
    assert_eq!(env::R9_SENTENCE, r9);
    for (s, class, first) in [
        (S::Ok, "good", "The recorded checks shown here passed."),
        (
            S::Warn,
            "warn",
            "At least one recorded check needs attention.",
        ),
        (S::Alert, "bad", "A volume is critically low on free space."),
        (S::Stale, "bad", "The recorded data is too old to trust."),
        (
            S::Error,
            "bad",
            "The recorded data could not be fully read, or a source failed.",
        ),
        (S::Unconfigured, "warn", "Host health is not configured."),
    ] {
        assert_eq!(env::banner_class(s), class);
        assert_eq!(env::banner_text(s), format!("{first} {r9}"));
    }
    assert_eq!(
        env::COVERAGE_SENTENCE,
        "Checked here: R1, R2, R7 and the R11 conditions visible in the two recorded files. Not visible here: collection attempts that were not recorded, deadline, lock, state, report and quarantine write failures."
    );
    assert_eq!(
        env::FLOORS_SENTENCE,
        "R2 floors are the built-in defaults (root 5, scratch 5, mac_data 40, other volumes 10 GiB); per-volume overrides are not recorded and not shown."
    );
    assert_eq!(
        env::LABELS_SENTENCE,
        "Volume names other than root, scratch and mac_data are shown as other_1, other_2 and so on; the numbers hold within this page only."
    );
    assert_eq!(env::NO_SAMPLE_SENTENCE, "No usable recorded sample.");
    assert_eq!(
        env::WARMING_SENTENCE,
        "Warming up: baselines for some rules are still building."
    );
    assert_eq!(
        env::sample_sentence("2026-12-16T12:00:00Z", 0.5, 2),
        "Last recorded sample: 2026-12-16T12:00:00Z UTC, 0.5 h before this page was made, from 2 samples. This is the last recorded sample, not the latest collection attempt."
    );
    let sentences = [
        (
            "dir_missing",
            "The configured envelope directory does not exist.",
        ),
        (
            "dir_not_a_directory",
            "The configured envelope path is not a directory.",
        ),
        (
            "dir_symlink",
            "The configured envelope path is a symbolic link, which is refused.",
        ),
        (
            "dir_unreadable",
            "The configured envelope directory cannot be read.",
        ),
        ("history_missing", "The history file is missing."),
        (
            "history_symlink",
            "The history file is a symbolic link, which is refused.",
        ),
        (
            "history_not_regular",
            "The history file is not a regular file.",
        ),
        (
            "history_too_large",
            "The history file is larger than 2 MiB and was not read.",
        ),
        ("history_unreadable", "The history file cannot be read."),
        (
            "history_changed",
            "The history file changed while it was being opened.",
        ),
        (
            "history_too_many_lines",
            "The history file has more than 2000 lines and was not used.",
        ),
        (
            "history_corrupt_line",
            "Lines of the history are damaged and were not used.",
        ),
        (
            "history_mixed_hosts",
            "The history holds samples from more than one host, which is not supported.",
        ),
        ("no_valid_rows", "The history holds no usable sample."),
        (
            "meta_symlink",
            "The freshness file is a symbolic link, which is refused.",
        ),
        (
            "meta_not_regular",
            "The freshness file is not a regular file.",
        ),
        (
            "meta_too_large",
            "The freshness file is larger than 64 KiB and was not read.",
        ),
        ("meta_unreadable", "The freshness file cannot be read."),
        (
            "meta_changed",
            "The freshness file changed while it was being opened.",
        ),
        ("meta_invalid", "The freshness file is damaged."),
        (
            "meta_source_label_rejected",
            "The freshness file names a source this view cannot show safely, or too many sources.",
        ),
        (
            "source_unavailable",
            "Sources failed in the last recorded sample.",
        ),
        (
            "source_stale",
            "Sources have not succeeded for more than 36 hours.",
        ),
        (
            "sample_stale",
            "The last recorded sample is more than 36 hours old.",
        ),
        (
            "reader_busy",
            "Another host health read was in progress; reload in a moment.",
        ),
    ];
    assert_eq!(sentences.len(), 25);
    for (code, s) in sentences {
        assert_eq!(env::issue_sentence(code), s, "{code}");
    }
    let mut all: Vec<&str> = env::ERROR_CODES
        .iter()
        .chain(env::STALE_CODES.iter())
        .copied()
        .collect();
    all.sort_unstable();
    let mut listed: Vec<&str> = sentences.iter().map(|(c, _)| *c).collect();
    listed.sort_unstable();
    assert_eq!(all, listed, "every issue code has exactly one sentence");
}

#[test]
fn http_status_is_503_for_error_and_stale_only() {
    use env::Status as S;
    for (s, code) in [
        (S::Ok, 200),
        (S::Warn, 200),
        (S::Alert, 200),
        (S::Unconfigured, 200),
        (S::Error, 503),
        (S::Stale, 503),
    ] {
        assert_eq!(env::http_status(s), code, "{s:?}");
    }
}

#[test]
fn the_unconfigured_and_busy_inputs_read_nothing_and_say_so() {
    let r = env::evaluate(&Input::Unconfigured, 1_797_424_200);
    assert!(!r.configured);
    assert_eq!(r.status, env::Status::Unconfigured);
    assert_eq!(env::chip_text(&r), None);
    assert!(same(&r, &sup::vector("io_unconfigured")["expect"]["api"]));
    let r = env::evaluate(&Input::Busy, 1_797_424_200);
    assert!(same(&r, &sup::vector("io_reader_busy")["expect"]["api"]));
}

fn same(r: &Report, want: &Value) -> bool {
    sup::same_json(&api_text(r), want)
}

// ---- adversarial input ---------------------------------------------------------------------------

/// A small deterministic generator (xorshift64), so a failure names a reproducible seed.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n.max(1) as u64)).unwrap_or(0)
    }
}

fn assert_closed(r: &Report, what: &str) {
    let doc: Value = serde_json::from_str(&api_text(r)).unwrap();
    let mut stack = vec![&doc];
    while let Some(v) = stack.pop() {
        match v {
            Value::String(s) => assert!(
                env::is_public_word(s) || env::parse_stamp(s).is_some(),
                "{what}: `{s}` is not in the closed vocabulary"
            ),
            Value::Array(a) => stack.extend(a.iter()),
            Value::Object(o) => stack.extend(o.values()),
            _ => {}
        }
    }
    assert!(r.failed_sources.len() <= 9, "{what}");
    assert!(r.stale_sources.len() <= 16, "{what}");
}

#[test]
fn random_byte_mutations_of_every_vector_never_panic_and_stay_in_the_vocabulary() {
    let mut rng = Rng(0x5eed_0247_0000_0001);
    let mut runs = 0;
    for v in pure_vectors() {
        let now = sup::now_s(v);
        let (hist, meta) = (sup::history_bytes(v), sup::meta_bytes(v));
        for _ in 0..6 {
            let mut h = hist.clone();
            let mut m = meta.clone();
            for _ in 0..1 + rng.below(4) {
                if !h.is_empty() {
                    let i = rng.below(h.len());
                    h[i] = (rng.next() & 0xff) as u8;
                }
                if let Some(mb) = m.as_mut().filter(|b| !b.is_empty()) {
                    let i = rng.below(mb.len());
                    mb[i] = (rng.next() & 0xff) as u8;
                }
            }
            let r = env::evaluate(
                &Input::Files {
                    history: Ok(h),
                    meta: Ok(m),
                },
                now,
            );
            assert_closed(&r, sup::id(v));
            runs += 1;
        }
    }
    println!("random mutation runs: {runs}");
    assert_eq!(runs, 176 * 6);
}

#[test]
fn the_golden_outputs_stay_in_the_closed_vocabulary() {
    for v in pure_vectors() {
        let r = env::evaluate(&input_of(v), sup::now_s(v));
        assert_closed(&r, sup::id(v));
    }
}

/// 2,000 rows with every field at its bound: eight mounts with 24-byte labels, 128-byte host and boot
/// id, counters at 2^53 where the row stays valid. The evaluation completes.
#[test]
fn two_thousand_maximal_rows_are_evaluated() {
    let host = "h".repeat(128);
    let boot = "b".repeat(128);
    let labels: Vec<String> = (0..8).map(|i| format!("{}{i}", "v".repeat(23))).collect();
    let latest = sup::stamp_s("2026-12-16T12:00:00Z");
    let mut text = String::new();
    for k in (0..2000_i64).rev() {
        let t = latest - k * 86_400;
        let stamp = env::format_stamp(t);
        let mut mounts = serde_json::Map::new();
        let mut sources = serde_json::Map::new();
        for (i, l) in labels.iter().enumerate() {
            mounts.insert(
                l.clone(),
                serde_json::json!({"size_bytes": 1_u64 << 53, "avail_bytes": (1_u64 << 52) + k as u64, "dev": i}),
            );
            sources.insert(l.clone(), serde_json::json!({"ok": true, "error": null}));
        }
        sources.insert("mem".into(), serde_json::json!({"ok": true, "error": null}));
        let row = serde_json::json!({
            "schema_version": 1, "collected_at_utc": stamp, "utc_date": &stamp[..10],
            "host": host, "boot_id": boot, "page_size": 1_u64 << 20,
            "mounts": mounts, "sources": sources,
            "mem": {"mem_available_bytes": 1_u64 << 53, "swap_total_bytes": 1_u64 << 53,
                    "swap_free_bytes": 0, "pswpout_pages": (1_u64 << 52) - k as u64 * 1000, "psi_full_avg300": 0.5},
        });
        text.push_str(&row.to_string());
        text.push('\n');
    }
    let started = std::time::Instant::now();
    let r = env::evaluate(
        &Input::Files {
            history: Ok(text.into_bytes()),
            meta: Ok(None),
        },
        latest + 60,
    );
    println!("2,000 maximal rows evaluated in {:?}", started.elapsed());
    assert_eq!(r.sample_count, 2000);
    assert!(r.issues.is_empty(), "{:?}", r.issues);
    assert_eq!(r.rules.len(), 8 * 2 + 3);
    let r = env::evaluate(
        &Input::Files {
            history: Ok(b"{\n".repeat(2001)),
            meta: Ok(None),
        },
        latest,
    );
    assert_eq!(r.issues, vec![("history_too_many_lines", 1)]);
}

// ---- the `envelope-dir` config line --------------------------------------------------------------

const BASE: &str = "snapshot /a/s.json\ndb /a/d.db\n";

#[test]
fn envelope_dir_is_an_optional_absolute_path_given_at_most_once() {
    let c = parse_config(&format!("{BASE}envelope-dir /envelope\n")).unwrap();
    assert_eq!(
        c.envelope_dir.as_deref(),
        Some(std::path::Path::new("/envelope"))
    );
    let c = parse_config(BASE).unwrap();
    assert_eq!(c.envelope_dir, None, "absent is unconfigured");
    let c = parse_config(&format!("{BASE}envelope-dir /x/y # the export\n")).unwrap();
    assert_eq!(
        c.envelope_dir.as_deref(),
        Some(std::path::Path::new("/x/y")),
        "`#` starts a comment, so a path cannot hold one"
    );
}

#[test]
fn a_bad_envelope_dir_line_names_its_line_and_never_the_path() {
    let secret = ["sec", "retdir"].concat();
    for (text, needle) in [
        (
            format!("{BASE}envelope-dir /{secret}\nenvelope-dir /{secret}2\n"),
            "line 4",
        ),
        (format!("{BASE}envelope-dir {secret}/rel\n"), "line 3"),
        (format!("{BASE}envelope-dir /{secret}\u{0}x\n"), "line 3"),
        (format!("{BASE}envelope-dir\n"), "line 3"),
        (
            format!("{BASE}envelope-dir /{secret} /{secret}2\n"),
            "line 3",
        ),
        (format!("{BASE}envelope-directory /{secret}\n"), "line 3"),
    ] {
        let e = parse_config(&text).unwrap_err();
        assert!(e.contains(needle), "{text:?}: {e}");
        assert!(!e.contains(&secret), "the error names the path: {e}");
    }
    let e = parse_config(&format!("{BASE}envelope-dir rel\n")).unwrap_err();
    assert!(e.contains("envelope-dir must be an absolute path"), "{e}");
    let e = parse_config(&format!("{BASE}envelope-dir /a\nenvelope-dir /b\n")).unwrap_err();
    assert!(e.contains("given twice"), "{e}");
}
