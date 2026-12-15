//! Slice 2b (work #240): the `int:lo..hi` grammar, the exact `N <= 2^64` admission rule and where
//! it runs. The arithmetic is checked against an independent oracle file (Python big integers),
//! never against itself.

use std::path::Path;

use endora_foundation::domain::Fact;

use super::budget::{
    IntRange, Overflow, RangeError, canonical, in_range, parse_range, validate_line, view_states,
};
use super::tests::{HASH_A, line};
use super::{AdapterLine, Adapters, FactDecl, FactKind, Parser, Ran, parse_line};

const LIMIT: u128 = 1 << 64;
/// `(2^64 + 4) / 5`: the largest `P` that is admitted.
const P_MAX: u128 = 3_689_348_814_741_910_324;

fn decl(name: &str, kind: FactKind) -> FactDecl {
    FactDecl {
        name: name.into(),
        kind,
    }
}

fn int_decl(name: &str, lo: i64, hi: i64) -> FactDecl {
    decl(name, FactKind::Int(IntRange { lo, hi }))
}

fn prog_line(facts: Vec<FactDecl>) -> AdapterLine {
    AdapterLine {
        family: "demo".into(),
        probe: "c".into(),
        hash: HASH_A.into(),
        facts,
    }
}

fn spec_line(facts: &str) -> Result<AdapterLine, String> {
    line(&format!("adapter demo c {HASH_A} observe {facts}"))
}

/// A parser that must never run: a refusal at load happens before any adapter exists.
struct NoParser;
impl Parser for NoParser {
    fn profile(&self) -> String {
        "none".into()
    }
    fn parse(&self, _dir: &Path, _input: &[u8]) -> Ran {
        panic!("no adapter may run");
    }
}

/// What `Adapters::load` says about a line built by hand, with no `parse_line` in the path.
fn load_err(l: AdapterLine) -> String {
    Adapters::load(
        &[l],
        &[],
        Path::new("/nonexistent"),
        Vec::new(),
        Box::new(NoParser),
    )
    .err()
    .expect("the loader refuses this line")
}

// ---- grammar -------------------------------------------------------------------------------

#[test]
fn a_range_reads_inclusive_signed_64_bit_endpoints() {
    let ok = [
        ("0..100", 0, 100),
        ("-5..5", -5, 5),
        ("7..7", 7, 7),
        ("0..0", 0, 0),
        ("-1..-1", -1, -1),
        (
            "-9223372036854775808..9223372036854775807",
            i64::MIN,
            i64::MAX,
        ),
        (
            "-9223372036854775808..-9223372036854775808",
            i64::MIN,
            i64::MIN,
        ),
        (
            "9223372036854775807..9223372036854775807",
            i64::MAX,
            i64::MAX,
        ),
        (
            "-9223372036854775808..-9223372036854775807",
            i64::MIN,
            i64::MIN + 1,
        ),
        (
            "9223372036854775806..9223372036854775807",
            i64::MAX - 1,
            i64::MAX,
        ),
    ];
    for (spec, lo, hi) in ok {
        assert_eq!(parse_range(spec), Ok(IntRange { lo, hi }), "{spec}");
    }
}

#[test]
fn a_range_that_is_not_two_whole_numbers_is_refused() {
    let bad = [
        "",
        "..",
        "1..",
        "..5",
        "1..2..3",
        "1...5",
        "1.5..2",
        "a..b",
        "0..1:2",
        "+1..2",
        "01..2",
        "-0..1",
        "0x1..2",
        "1_0..2",
        "1,2..3",
        " 1..2",
        "1..2 ",
        "1 ..2",
        "--1..2",
        "-..1",
        "1..-",
        "0..00",
        "1e3..5",
        "١..٥",
        // The shape is judged before the size: a bad token never reads as "outside".
        "a..9223372036854775808",
    ];
    for spec in bad {
        assert_eq!(parse_range(spec), Err(RangeError::Shape), "{spec:?}");
    }
}

#[test]
fn a_reversed_range_is_empty_and_an_out_of_64_bit_endpoint_is_outside() {
    for spec in [
        "5..4",
        "1..-1",
        "0..-1",
        "9223372036854775807..-9223372036854775808",
    ] {
        assert_eq!(parse_range(spec), Err(RangeError::Empty), "{spec}");
    }
    for spec in [
        "9223372036854775808..9223372036854775809",
        "-9223372036854775809..0",
        "0..9223372036854775808",
        "0..123456789012345678901234567890",
        "-123456789012345678901234567890..0",
    ] {
        assert_eq!(parse_range(spec), Err(RangeError::Outside), "{spec}");
    }
}

#[test]
fn the_config_line_gives_each_range_error_its_owner_sentence() {
    let at = |ty: &str| {
        parse_line(&[
            "adapter",
            "demo",
            "c",
            HASH_A,
            "observe",
            &format!("fact=n:{ty}"),
        ])
        .unwrap_err()
    };
    for ty in [
        "int:",
        "int:..",
        "int:1..",
        "int:0..1:2",
        "int:+1..2",
        "int:1 ..2",
    ] {
        assert_eq!(
            at(ty),
            "adapter demo: fact n range must be <lo>..<hi>, two whole numbers",
            "{ty}"
        );
    }
    assert_eq!(
        at("int:5..4"),
        "adapter demo: fact n range is empty: lo is above hi"
    );
    assert_eq!(
        at("int:-9223372036854775809..0"),
        "adapter demo: fact n range is outside signed 64-bit whole numbers"
    );
    for ty in ["bool:0..1", "intx:0..1", "text:0..1"] {
        assert!(at(ty).contains("unknown type"), "{ty}: {}", at(ty));
    }
    assert!(at("word:a|b:0..1").contains("closed list"));
}

#[test]
fn a_ranged_int_keeps_its_declared_range_and_is_an_int_for_the_pinned_manifest() {
    let l = spec_line("fact=n:int:-5..5 fact=m:int:7..7 fact=b:bool").unwrap();
    assert_eq!(l.facts[0].kind, FactKind::Int(IntRange { lo: -5, hi: 5 }));
    assert_eq!(l.facts[1].kind, FactKind::Int(IntRange { lo: 7, hi: 7 }));
    assert_eq!(l.facts[0].kind_name(), "int");
    assert_eq!(l.facts[1].kind_name(), "int");
    assert_eq!(decl("n", FactKind::Int(IntRange::FULL)).kind_name(), "int");
    assert_eq!(
        l.facts[0].field(),
        endora_foundation::domain::Field::int("n")
    );
    assert_eq!(
        l.call_name(),
        "adapter.demo.f029466c",
        "the call name is the pin's"
    );
}

#[test]
fn the_full_range_holds_both_i64_endpoints_and_is_two_to_the_64_wide() {
    assert!(IntRange::FULL.contains(i64::MIN));
    assert!(IntRange::FULL.contains(i64::MAX));
    assert!(IntRange::FULL.contains(0));
    assert_eq!(IntRange::FULL.width(), 1 << 64);
    let r = IntRange { lo: -3, hi: 3 };
    assert_eq!(r.width(), 7);
    assert!(r.contains(-3) && r.contains(3) && r.contains(0));
    assert!(!r.contains(-4) && !r.contains(4));
    let one = IntRange {
        lo: i64::MIN,
        hi: i64::MIN,
    };
    assert_eq!(one.width(), 1);
    assert!(one.contains(i64::MIN) && !one.contains(i64::MIN + 1));
    let top = IntRange {
        lo: i64::MAX,
        hi: i64::MAX,
    };
    assert!(top.contains(i64::MAX) && !top.contains(i64::MAX - 1));
}

// ---- the arithmetic ------------------------------------------------------------------------

#[test]
fn small_declarations_have_the_exact_view_count() {
    let b = |n: &str| decl(n, FactKind::Bool);
    let w = |n: &str, k: usize| decl(n, FactKind::Word((0..k).map(|i| format!("w{i}")).collect()));
    // N = 5P - 4, P = prod(w + 1)
    assert_eq!(view_states(&[b("a")]), Ok(11));
    assert_eq!(view_states(&[b("a"), b("b"), b("c")]), Ok(131));
    assert_eq!(
        view_states(&[int_decl("a", 0, 4), int_decl("b", 0, 4), b("c")]),
        Ok(536)
    );
    assert_eq!(view_states(&[int_decl("a", 7, 7)]), Ok(5 * 2 - 4));
    assert_eq!(view_states(&[w("a", 2)]), Ok(11));
    assert_eq!(view_states(&[w("a", 3), b("b")]), Ok(5 * 4 * 3 - 4));
    // The product is as written: a repeated entry counts, so N is an upper bound.
    let dup = decl("a", FactKind::Word(vec!["a".into(); 128]));
    assert_eq!(view_states(&[dup]), Ok(5 * 129 - 4));
}

#[test]
fn the_boundary_is_exactly_two_to_the_64_not_a_floor_of_the_log() {
    // A lone int of width w has P = w + 1 and N = 5(w + 1) - 4.
    let lone = |hi: i64| prog_line(vec![int_decl("n", 0, hi)]);
    let at = lone(3_689_348_814_741_910_322);
    assert_eq!(view_states(&at.facts), Ok(LIMIT));
    assert_eq!(validate_line(&at), Ok(LIMIT));
    let over = lone(3_689_348_814_741_910_323);
    assert_eq!(view_states(&over.facts), Ok(LIMIT + 5));
    let e = validate_line(&over).unwrap_err();
    assert!(
        e.contains("about 2^65") && e.contains("more than 2^64"),
        "{e}"
    );
    // The same two through the text parser.
    assert!(spec_line("fact=n:int:0..3689348814741910322").is_ok());
    let e = spec_line("fact=n:int:0..3689348814741910323").unwrap_err();
    assert!(e.contains("different answers"), "{e}");
    // The floor rule `floor(log2 N) <= 64` would have admitted the second (N < 2^65).
    assert!((LIMIT + 5).ilog2() <= 64);
}

#[test]
fn the_exact_equivalent_is_p_at_most_three_point_seven_quintillion() {
    for d in -6_i128..=6 {
        let p = (P_MAX as i128 + d) as u128;
        let hi = i64::try_from(p - 2).unwrap(); // w = p - 1, hi = w - 1
        let n = view_states(&[int_decl("n", 0, hi)]).unwrap();
        assert_eq!(n, 5 * p - 4, "d {d}");
        assert_eq!(n <= LIMIT, p <= P_MAX, "d {d}");
        assert_eq!(
            validate_line(&prog_line(vec![int_decl("n", 0, hi)])).is_ok(),
            d <= 0,
            "d {d}"
        );
    }
    assert_eq!(5 * P_MAX - 4, LIMIT);
}

#[test]
fn a_lone_bare_int_parses_as_the_full_range_and_fails_admission() {
    // `5 * (2^64 + 1) - 4 = 5 * 2^64 + 1`.
    assert_eq!(
        view_states(&[decl("n", FactKind::Int(IntRange::FULL))]),
        Ok(5 * LIMIT + 1)
    );
    let e = spec_line("fact=n:int").unwrap_err();
    assert!(
        e.starts_with("adapter demo: its facts allow about 2^67 different answers"),
        "{e}"
    );
    assert!(
        e.contains("(more than 2^64)") && e.contains("fact=<name>:int:<lo>..<hi>"),
        "{e}"
    );
}

#[test]
fn an_overflow_is_a_refusal_and_never_a_wrap() {
    let bare = |n: &str| decl(n, FactKind::Int(IntRange::FULL));
    let bools = |k: usize| -> Vec<FactDecl> {
        (0..k)
            .map(|i| decl(&format!("f{i:03}"), FactKind::Bool))
            .collect()
    };
    assert_eq!(view_states(&[bare("a"), bare("b")]), Err(Overflow));
    assert_eq!(view_states(&bools(82)), Err(Overflow));
    assert_eq!(view_states(&bools(129)), Err(Overflow));
    // 3^80 fits u128 but 5 * 3^80 does not: only the last multiplication overflows.
    assert_eq!(view_states(&bools(80)), Err(Overflow));
    // 3^40 fits and so does N, which is above 2^64: a count, not an overflow.
    assert!(view_states(&bools(40)).unwrap() > LIMIT);
    for l in [vec![bare("a"), bare("b")], bools(82), bools(129), bools(80)] {
        let e = validate_line(&prog_line(l)).unwrap_err();
        assert!(e.contains("more than 2^128 different answers"), "{e}");
    }
    let e = validate_line(&prog_line(bools(40))).unwrap_err();
    assert!(e.contains("about 2^66 different answers"), "{e}");
    // Two factors of exactly 2^64 wrap P to 0; 5 * 0 - 4 must still not read as admitted.
    let two_pow_64 = [
        int_decl("a", i64::MIN, i64::MAX - 1),
        int_decl("b", i64::MIN, i64::MAX - 1),
    ];
    assert_eq!(view_states(&two_pow_64), Err(Overflow));
}

/// The product of the factors `w + 1`, wrapping, as a wrapping implementation would see it.
fn wrapped_n(widths: &[u128]) -> u128 {
    let p = widths.iter().fold(1_u128, |p, w| p.wrapping_mul(w + 1));
    p.wrapping_mul(5).wrapping_sub(4)
}

#[test]
fn wrap_witness_1_the_product_wraps_to_one_and_a_wrapping_rule_admits_it() {
    let two64 = 1_u128 << 64;
    // Witness 1: the product wraps to 1. Two bare ints and two int:MIN..MAX-2.
    let w1 = [
        decl("a", FactKind::Int(IntRange::FULL)),
        decl("b", FactKind::Int(IntRange::FULL)),
        int_decl("c", i64::MIN, i64::MAX - 2),
        int_decl("d", i64::MIN, i64::MAX - 2),
    ];
    let widths: Vec<u128> = w1
        .iter()
        .map(|d| match d.kind {
            FactKind::Int(r) => r.width(),
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(widths, [two64, two64, two64 - 2, two64 - 2]);
    assert!(
        wrapped_n(&widths) <= LIMIT,
        "a wrapping rule admits it: N wraps to {}",
        wrapped_n(&widths)
    );
    assert_eq!(view_states(&w1), Err(Overflow));
    let e = validate_line(&prog_line(w1.to_vec())).unwrap_err();
    assert!(e.contains("more than 2^128"), "{e}");
    assert!(spec_line("fact=a:int fact=b:int fact=c:int:-9223372036854775808..9223372036854775805 fact=d:int:-9223372036854775808..9223372036854775805").is_err());
}

#[test]
fn wrap_witness_2_only_the_last_multiplication_overflows_and_a_wrapping_rule_admits_it() {
    let two64 = 1_u128 << 64;
    // Witness 2: only the final 5P overflows; the wrapped N is 2^64 - 16.
    let w2 = [
        int_decl("a", i64::MIN, 9_223_372_036_854_775_803),
        int_decl("b", 0, 3_689_348_814_741_910_322),
    ];
    let widths = [two64 - 4, 3_689_348_814_741_910_323];
    assert_eq!(
        w2[0].kind,
        FactKind::Int(IntRange {
            lo: i64::MIN,
            hi: i64::MAX - 4
        })
    );
    assert_eq!(wrapped_n(&widths), LIMIT - 16);
    let p = (widths[0] + 1) * (widths[1] + 1);
    assert_eq!(p, 68_056_473_384_187_692_696_364_270_301_095_552_612);
    assert!(p.checked_mul(5).is_none(), "5P overflows u128");
    assert_eq!(view_states(&w2), Err(Overflow));
    let e = validate_line(&prog_line(w2.to_vec())).unwrap_err();
    assert!(e.contains("more than 2^128"), "{e}");
    // Refused by the text parser too, with `parse_line` and no loader.
    assert!(
        spec_line(
            "fact=a:int:-9223372036854775808..9223372036854775803 fact=b:int:0..3689348814741910322"
        )
        .is_err()
    );
}

#[test]
fn the_count_never_falls_when_a_range_widens_or_a_fact_is_added() {
    let mut prev = 0;
    for hi in [
        0_i64,
        1,
        2,
        9,
        10,
        1000,
        1 << 40,
        i64::MAX / 2,
        i64::MAX - 1,
    ] {
        let n = view_states(&[int_decl("a", 0, hi), decl("b", FactKind::Bool)]).unwrap();
        assert!(n > prev, "hi {hi}");
        prev = n;
    }
    let mut facts = vec![decl("f00", FactKind::Bool)];
    let mut prev = view_states(&facts).unwrap();
    for i in 1..30 {
        facts.push(decl(&format!("f{i:02}"), FactKind::Bool));
        let n = view_states(&facts).unwrap();
        assert!(n > prev, "{i}");
        prev = n;
    }
    // Deterministic.
    assert_eq!(view_states(&facts), view_states(&facts));
}

fn bits(n: u128) -> f64 {
    (n as f64).log2()
}

#[test]
fn the_five_migrated_families_are_admitted_with_the_published_figures() {
    let want = [
        (
            "fact=a:int:0..131072 fact=b:int:0..131072 fact=c:bool fact=d:int:0..65535",
            53.907,
        ),
        (
            "fact=a:int:0..65535 fact=b:int:0..65535 fact=c:int:0..8191 fact=d:int:0..8191 fact=e:bool",
            61.907,
        ),
        (
            "fact=a:int:0..131072 fact=b:int:0..131072 fact=c:int:0..255 fact=d:bool fact=e:int:0..131072",
            62.913,
        ),
        (
            "fact=a:int:0..4096 fact=b:word:a|b|c|d|e|f fact=c:int:0..65535 fact=d:bool fact=e:bool",
            36.300,
        ),
        (
            "fact=a:int:0..32767 fact=b:int:0..32767 fact=c:int:0..32767 fact=d:int:0..32767",
            62.322,
        ),
    ];
    for (spec, b) in want {
        let l = spec_line(spec).unwrap_or_else(|e| panic!("{spec}: {e}"));
        let n = validate_line(&l).unwrap();
        assert!((bits(n) - b).abs() < 0.001, "{spec}: {} bits", bits(n));
    }
}

#[test]
fn the_research_ranges_that_overflow_the_budget_are_refused_and_pkg_updates_is_the_floor_rule_case()
{
    let refused = [
        "fact=a:int:0..131072 fact=b:int:0..131072 fact=c:int:0..1024 fact=d:bool fact=e:int:0..131072",
        "fact=a:int:0..4194304 fact=b:int:0..4194304 fact=c:int:0..4194304 fact=d:int:0..4194304 fact=e:bool",
        "fact=a:int:0..131072 fact=b:int:0..131072 fact=c:int:0..131072 fact=d:int:0..131072",
    ];
    for spec in refused {
        assert!(spec_line(spec).is_err(), "{spec}");
    }
    // `pkg_updates` (64.910 bits) is the one the floor rule would let through.
    let pkg = view_states(&spec_line_facts_unchecked(&[
        (0, 131_072),
        (0, 131_072),
        (0, 1024),
        (0, 0),
        (0, 131_072),
    ]))
    .unwrap();
    assert!(pkg > LIMIT && pkg.ilog2() == 64, "{pkg}");
}

/// Five ints with the fourth read as a bool (a helper for the figure above): built by hand so the
/// refusal at parse time does not hide the count.
fn spec_line_facts_unchecked(r: &[(i64, i64)]) -> Vec<FactDecl> {
    r.iter()
        .enumerate()
        .map(|(i, (lo, hi))| {
            if i == 3 {
                decl("d", FactKind::Bool)
            } else {
                int_decl(&format!("f{i}"), *lo, *hi)
            }
        })
        .collect()
}

// ---- precedence: the earlier errors keep their words --------------------------------------

#[test]
fn an_earlier_error_is_reported_before_the_budget() {
    let h = HASH_A;
    let cases = [
        (
            format!("adapter Demo c {h} observe fact=n:int fact=m:int"),
            "family",
        ),
        (
            format!("adapter demo c {} observe fact=n:int fact=m:int", &h[..40]),
            "SHA-256",
        ),
        (
            format!("adapter demo c {h} act fact=n:int fact=m:int"),
            "observe",
        ),
        (format!("adapter demo c {h} observe"), "at least one fact"),
        (
            format!("adapter demo c {h} observe fact=n:int fact=n:int"),
            "repeated",
        ),
        (
            format!("adapter demo c {h} observe fact=n:int fact=m"),
            "needs a type",
        ),
        (
            format!("adapter demo c {h} observe fact=n:int fact=m:text"),
            "unknown type",
        ),
        (
            format!("adapter demo c {h} observe fact=n:int fact=m:word:"),
            "closed list",
        ),
        (
            format!("adapter demo c {h} observe fact=n:int fact=m:int:5..4"),
            "range is empty",
        ),
        (
            format!("adapter demo c {h} observe n:int fact=m:int"),
            "cannot read",
        ),
    ];
    for (t, needle) in cases {
        let e = line(&t).unwrap_err();
        assert!(e.contains(needle), "{t}: {e}");
        assert!(!e.contains("different answers"), "{t}: {e}");
    }
}

// ---- programmatic lines: `Adapters::load` has its own gate ---------------------------------

#[test]
fn a_line_built_by_hand_cannot_bypass_the_budget_at_load() {
    let bare = |n: &str| decl(n, FactKind::Int(IntRange::FULL));
    let e = load_err(prog_line(vec![bare("n")]));
    assert!(e.contains("about 2^67 different answers"), "{e}");
    let e = load_err(prog_line(vec![bare("a"), bare("b")]));
    assert!(e.contains("more than 2^128"), "{e}");
    let e = load_err(prog_line(vec![int_decl("n", 0, 3_689_348_814_741_910_323)]));
    assert!(e.contains("about 2^65 different answers"), "{e}");
    let e = load_err(prog_line(
        (0..82)
            .map(|i| decl(&format!("f{i:03}"), FactKind::Bool))
            .collect(),
    ));
    assert!(e.contains("more than 2^128"), "{e}");
    let e = load_err(prog_line(
        (0..129)
            .map(|i| decl(&format!("f{i:03}"), FactKind::Bool))
            .collect(),
    ));
    assert!(e.contains("more than 2^128"), "{e}");
}

#[test]
fn a_line_built_by_hand_is_checked_for_its_shape_at_load() {
    let want = |facts: Vec<FactDecl>, needle: &str| {
        let e = load_err(prog_line(facts));
        assert!(e.contains(needle), "{needle}: {e}");
        assert!(
            !e.contains("probe ... command"),
            "refused before the probe lookup: {e}"
        );
    };
    want(vec![int_decl("n", 5, 4)], "range is empty");
    want(Vec::new(), "at least one fact");
    want(
        vec![decl("n", FactKind::Bool), decl("n", FactKind::Bool)],
        "repeated",
    );
    want(vec![decl("Bad Name", FactKind::Bool)], "not a plain name");
    want(vec![decl("n", FactKind::Word(Vec::new()))], "closed list");
    want(
        vec![decl("n", FactKind::Word(vec!["UP".into()]))],
        "closed list",
    );
    want(
        vec![decl("n", FactKind::Word(vec![String::new()]))],
        "closed list",
    );
    want(
        vec![decl("n", FactKind::Word(vec!["x".repeat(33)]))],
        "closed list",
    );
    want(
        vec![decl("n", FactKind::Word(vec!["a b".into()]))],
        "closed list",
    );
}

#[test]
fn a_repeated_list_entry_stays_legal_and_is_counted_as_written() {
    let l = spec_line(&format!("fact=a:word:{}", vec!["a"; 128].join("|"))).unwrap();
    assert_eq!(validate_line(&l), Ok(5 * 129 - 4));
    // Not rejected, not de-duplicated, at load either: the loader gets as far as the directory.
    let e = load_err_after_shape(l);
    assert!(e.contains("not a `probe ... command` line"), "{e}");
}

fn load_err_after_shape(l: AdapterLine) -> String {
    load_err(l)
}

// ---- the two pure helpers ------------------------------------------------------------------

#[test]
fn facts_are_put_in_declaration_order_with_undeclared_last() {
    let d = vec![
        decl("a", FactKind::Bool),
        decl("b", FactKind::Bool),
        decl("c", FactKind::Bool),
    ];
    let f = |n: &str| Fact::bool(n, true);
    let got: Vec<String> = canonical(&d, vec![f("z"), f("c"), f("y"), f("a"), f("b")])
        .into_iter()
        .map(|x| x.name)
        .collect();
    assert_eq!(got, ["a", "b", "c", "z", "y"]);
    assert!(canonical(&d, Vec::new()).is_empty());
}

#[test]
fn only_ints_with_a_declared_range_are_range_checked() {
    let d = vec![
        int_decl("a", 0, 10),
        decl("b", FactKind::Bool),
        int_decl("c", -5, -1),
    ];
    assert!(in_range(
        &d,
        &[
            Fact::int("a", 0),
            Fact::int("a2", 99),
            Fact::bool("b", true)
        ]
    ));
    assert!(in_range(
        &d,
        &[Fact::int("a", 10), Fact::int("c", -5), Fact::int("c", -1)]
    ));
    assert!(!in_range(&d, &[Fact::int("a", 11)]));
    assert!(!in_range(&d, &[Fact::int("a", -1)]));
    assert!(!in_range(&d, &[Fact::int("c", 0)]));
    // A wrong-typed or undeclared fact is Core's closed violation, not this check's.
    assert!(in_range(
        &d,
        &[
            Fact::bool("a", true),
            Fact::word("c", "x"),
            Fact::int("zz", 1 << 60)
        ]
    ));
}

// ---- the oracle ----------------------------------------------------------------------------

const ORACLE: &str = include_str!("testdata/budget-oracle.txt");

/// `I` a bare int, `i<lo>..<hi>` a ranged int, `b` a bool, `w<n>` a list of n distinct words,
/// `r<n>` a list that repeats one word n times.
fn facts_of(spec: &str) -> Vec<FactDecl> {
    spec.split(' ')
        .enumerate()
        .map(|(i, t)| {
            let name = format!("f{i:03}");
            let kind = match t.as_bytes()[0] {
                b'I' => FactKind::Int(IntRange::FULL),
                b'b' => FactKind::Bool,
                b'w' => FactKind::Word(
                    (0..t[1..].parse::<usize>().unwrap())
                        .map(|j| format!("w{j}"))
                        .collect(),
                ),
                b'r' => FactKind::Word(vec!["a".into(); t[1..].parse().unwrap()]),
                b'i' => {
                    let (lo, hi) = t[1..].split_once("..").unwrap();
                    FactKind::Int(IntRange {
                        lo: lo.parse().unwrap(),
                        hi: hi.parse().unwrap(),
                    })
                }
                _ => panic!("{t}"),
            };
            decl(&name, kind)
        })
        .collect()
}

#[test]
fn the_loader_agrees_with_the_big_integer_oracle_on_every_declaration() {
    let (mut n, mut admitted, mut over, mut refused) = (0, 0, 0, 0);
    for row in ORACLE.lines() {
        let v: serde_json::Value = serde_json::from_str(row).unwrap();
        let (spec, want) = (v["d"].as_str().unwrap(), v["n"].as_str().unwrap());
        let facts = facts_of(spec);
        let got = view_states(&facts);
        let verdict = validate_line(&prog_line(facts));
        n += 1;
        if want == "over" {
            assert_eq!(got, Err(Overflow), "{spec}");
            assert!(verdict.is_err(), "{spec}");
            over += 1;
            continue;
        }
        let want: u128 = want.replace('_', "").parse().unwrap();
        assert_eq!(got, Ok(want), "{spec}");
        if want <= LIMIT {
            assert_eq!(verdict, Ok(want), "{spec}");
            admitted += 1;
        } else {
            assert!(verdict.is_err(), "{spec}");
            refused += 1;
        }
    }
    assert!(n >= 10_000, "{n} declarations");
    assert!(
        admitted > 1000 && refused > 1000 && over > 100,
        "{admitted} {refused} {over}"
    );
}
