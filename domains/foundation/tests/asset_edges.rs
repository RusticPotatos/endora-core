//! Slice 7g (work #322): the edges the #308 re-check asked the Rust port to pin (`R2`, `R3`, `R4`),
//! the shared spare pool and the canonical spec hash, and the asset-book file adapter on `Beneath`.
//! Credential-shaped test strings are built at run time.

mod asset_support;

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, symlink};
use std::path::PathBuf;

use asset_support::{DAY, StaticProbe, T0, golden, known};
use endora_foundation::domain::asset::{
    self, AssetSource, CompiledWatch, DOC_SCHEMA, Install, Poll, SOURCE_NAME,
};
use endora_foundation::domain::responsibility::Raw;
use endora_foundation::infrastructure::{
    Beneath, Sha256AssetHasher, Sha256Versioner, load_book_bytes, read_book_file,
    write_file_noclobber,
};

fn sk() -> String {
    format!("{}{}", "sk-", "Zq7Lm2Xv9Bn4Tr8Wy3Kd".repeat(2))
}

fn text_of(raw: &Raw) -> String {
    String::from_utf8(asset::canonical(raw).unwrap()).unwrap()
}

fn strs(items: &[&str]) -> Raw {
    Raw::List(items.iter().map(|s| Raw::text(s)).collect())
}

fn findings(value: &Raw) -> Vec<&'static str> {
    asset::scrub_findings(value, &[])
}

fn now_poll(now: &Raw) -> Poll<'_> {
    Poll {
        now_ms: now,
        policy: None,
        revoked_ms: &Raw::Null,
        registry_reachable: &Raw::Bool(true),
    }
}

fn req_min(attr: &str, value: i64) -> Raw {
    Raw::map(vec![
        ("attr", Raw::text(attr)),
        ("op", Raw::text("min")),
        ("value", Raw::Int(value)),
    ])
}

fn due_asset(id: &str, kind: &str, requirements: Raw, metrics: &[&str]) -> Raw {
    Raw::map(vec![
        ("asset_id", Raw::text(id)),
        ("label", Raw::text(&id.replace('-', " "))),
        ("consumable_kind", Raw::text(kind)),
        ("installed_quantity", Raw::Int(1)),
        ("requirements", requirements),
        ("service_life_ms", Raw::Int(100 * DAY)),
        ("aging_warning_ms", Raw::Int(10 * DAY)),
        ("low_threshold_pct", Raw::Int(20)),
        ("telemetry_max_age_ms", Raw::Int(24 * 3_600_000)),
        ("metrics", strs(metrics)),
        ("initial_installed_ms", Raw::Int(T0 - 200 * DAY)),
    ])
}

fn spare(part: &str, kind: &str, attrs: Raw, count: i64) -> Raw {
    Raw::map(vec![
        ("part_id", Raw::text(part)),
        ("kind", Raw::text(kind)),
        ("spec_status", Raw::text("verified")),
        ("recall_status", Raw::text("clear")),
        ("attrs", attrs),
        ("count", Raw::Int(count)),
    ])
}

fn book(assets: Vec<Raw>, spares: Vec<Raw>) -> Raw {
    Raw::map(vec![
        ("schema", Raw::text(asset::BOOK_SCHEMA)),
        ("assets", Raw::List(assets)),
        ("spares", Raw::List(spares)),
        ("replacements", Raw::List(vec![])),
        ("chain_head", Raw::text(asset::GENESIS)),
    ])
}

fn lines(eval: &Raw) -> Vec<Raw> {
    eval.get("cards")
        .and_then(Raw::as_list)
        .unwrap()
        .iter()
        .flat_map(|c| c.get("lines").and_then(Raw::as_list).unwrap().to_vec())
        .collect()
}

fn int_at(raw: &Raw, key: &str) -> i64 {
    raw.get(key).and_then(Raw::as_int).unwrap()
}

fn totals(lines: &[Raw]) -> [i64; 3] {
    ["needed", "spares_verified", "net_quantity"].map(|k| lines.iter().map(|l| int_at(l, k)).sum())
}

fn evaluate(book: &Raw, facts: &Raw) -> Raw {
    let now = Raw::Int(T0);
    asset::evaluate(
        book,
        &Raw::List(vec![]),
        &StaticProbe::of(facts),
        &now_poll(&now),
        &Sha256AssetHasher,
    )
    .unwrap()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("asset-edges-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

// ------------------------------------------------------------------------------- R2

#[test]
fn r2_a_compound_secret_key_has_its_value_replaced_not_walked() {
    let plain = format!("{}{}", "plaintext-", "hunter2-pw");
    for key in [
        "dbpassword2_extra".to_owned(),
        format!("dbpassword2:{}", sk()),
        "my-clientsecret3-note".to_owned(),
    ] {
        let out = asset::scrub_value(
            &Raw::map(vec![(key.as_str(), Raw::text(&plain)), ("ok", Raw::Int(1))]),
            &[],
        );
        let text = text_of(&out);
        assert!(!text.contains(&plain), "{key}: {text}");
        assert!(!text.contains("Zq7Lm2"), "{key}");
        assert!(findings(&out).is_empty(), "{key}");
        assert_eq!(out.get("[redacted-name-1]"), Some(&Raw::text("[redacted]")));
        assert_eq!(out.get("ok"), Some(&Raw::Int(1)));
    }
}

#[test]
fn r2_a_bearer_glued_to_its_name_by_equals_is_a_finding() {
    let cred = format!("{}{}", "abc+def/ghi", "jklmnop12==");
    let doc = Raw::map(vec![("h", Raw::text(&format!("token=Bearer {cred}")))]);
    assert_eq!(findings(&doc), ["bearer_token"]);
    let doc = Raw::map(vec![("h", Raw::text("token=Bearer short"))]);
    assert!(findings(&doc).is_empty());
}

// ------------------------------------------------------------------------------- R3

fn wire_event(id: &str, start: i64, title: &str) -> Raw {
    Raw::map(vec![
        ("event_id", Raw::text(id)),
        ("title", Raw::text(title)),
        ("venue", Raw::text("asset-prep")),
        ("city", Raw::text("local")),
        ("start_epoch", Raw::Int(start)),
        ("status", Raw::text("scheduled")),
    ])
}

fn wire_doc(events: Vec<Raw>, generated_at: i64) -> Raw {
    Raw::map(vec![
        ("schema", Raw::text(DOC_SCHEMA)),
        ("generated_at", Raw::Int(generated_at)),
        ("events", Raw::List(events)),
    ])
}

fn tick(doc: &Raw, now_s: i64) -> Raw {
    CompiledWatch::new(259_200)
        .tick(doc, now_s, &Raw::Null, &Sha256Versioner)
        .unwrap()
}

fn result(r: &Raw) -> String {
    r.get("result").and_then(Raw::as_text).unwrap()
}

#[test]
fn r3_the_source_cap_the_text_cap_and_a_future_stamp_are_never_a_clear() {
    let now = T0 / 1000;
    let many = |n: usize| {
        wire_doc(
            (0..n)
                .map(|i| wire_event(&format!("e{i}"), now + 60, "t"))
                .collect(),
            now,
        )
    };
    let r = tick(&many(1000), now);
    assert_eq!(result(&r), "notify");
    assert_eq!(int_at(&r, "n_window"), 1000);
    assert_eq!(result(&tick(&many(1001), now)), "schema_drift");
    let long = |n: usize| wire_doc(vec![wire_event("e", now + 60, &"x".repeat(n))], now);
    assert_eq!(result(&tick(&long(200), now)), "notify");
    assert_eq!(result(&tick(&long(201), now)), "schema_drift");
    let at = |stamp: i64| wire_doc(vec![wire_event("e", now + 60, "t")], stamp);
    assert_eq!(result(&tick(&at(now + 1), now)), "stale");
    assert_eq!(result(&tick(&at(now - 3601), now)), "stale");
    assert_eq!(result(&tick(&at(now - 3600), now)), "notify");
    assert_eq!(result(&tick(&Raw::Null, now)), "unreachable");
}

#[test]
fn r3_link_credentials_after_a_clean_link_are_found() {
    let creds = format!("https://user:{}@host.example.invalid/p", "hunter2synthetic");
    let clean = "https://host.example.invalid/path?a=1";
    let doc = Raw::map(vec![("n", Raw::text(&format!("{clean} then {creds}")))]);
    assert_eq!(findings(&doc), ["url_credentials"]);
    let doc = Raw::map(vec![("n", Raw::text(&format!("{clean} {clean}")))]);
    assert!(findings(&doc).is_empty());
}

// ------------------------------------------------------------------------------- R4

fn domain_b_doc() -> Raw {
    let g = golden();
    let src = AssetSource::new(
        g.fixtures["book_b"].clone(),
        g.fixtures["catalog_all"].clone(),
        None,
    )
    .unwrap();
    let now = Raw::Int(T0);
    let got = src
        .fetch(
            &Raw::text(SOURCE_NAME),
            &now_poll(&now),
            &StaticProbe::of(&g.fixtures["facts_b"]),
            &Sha256AssetHasher,
        )
        .unwrap();
    let parts = got.as_list().unwrap();
    assert!(parts[0].eq_text("ok"));
    parts[1].clone()
}

#[test]
fn r4_the_venue_and_city_filter_matches_read_source() {
    let doc = domain_b_doc();
    let n = doc.get("events").and_then(Raw::as_list).unwrap().len();
    assert_eq!(n, 3);
    let now = T0 / 1000;
    let mut kept = CompiledWatch::new(259_200).filtered(Some("asset-prep"), Some("local"));
    let r = kept.tick(&doc, now, &Raw::Null, &Sha256Versioner).unwrap();
    assert_eq!((result(&r).as_str(), int_at(&r, "n_window")), ("notify", 3));
    let mut open = CompiledWatch::new(259_200).filtered(None, None);
    assert_eq!(
        int_at(
            &open.tick(&doc, now, &Raw::Null, &Sha256Versioner).unwrap(),
            "n_window"
        ),
        3
    );
    for (venue, city) in [(Some("elsewhere"), None), (None, Some("remote"))] {
        let mut other = CompiledWatch::new(259_200).filtered(venue, city);
        let r = other.tick(&doc, now, &Raw::Null, &Sha256Versioner).unwrap();
        assert_eq!(result(&r), "no_events");
        assert_eq!((int_at(&r, "n_window"), int_at(&r, "n_dropped")), (0, 3));
    }
}

#[test]
fn r4_one_of_values_are_canonical_in_the_spec_hash() {
    let one_of = |values: &[&str]| {
        Raw::List(vec![Raw::map(vec![
            ("attr", Raw::text("interface")),
            ("op", Raw::text("one_of")),
            ("values", strs(values)),
        ])])
    };
    let h = Sha256AssetHasher;
    let kind = Raw::text("ssd_m2");
    let a = asset::spec_id(&kind, &one_of(&["NVMe", "SATA"]), &h).unwrap();
    let b = asset::spec_id(&kind, &one_of(&["SATA", "NVMe"]), &h).unwrap();
    assert_eq!(a, b);
    assert!(a.starts_with("sp-") && a.len() == 15);
    let c = asset::spec_id(&kind, &one_of(&["NVMe"]), &h).unwrap();
    assert_ne!(a, c);
    let bk = book(
        vec![
            due_asset("drive-0", "ssd_m2", one_of(&["NVMe", "SATA"]), &[]),
            due_asset("drive-1", "ssd_m2", one_of(&["SATA", "NVMe"]), &[]),
        ],
        vec![spare(
            "SSD-S",
            "ssd_m2",
            Raw::map(vec![("interface", Raw::text("SATA"))]),
            1,
        )],
    );
    let ls = lines(&evaluate(&bk, &Raw::Map(vec![])));
    assert_eq!(ls.len(), 1, "one spec, one line");
    assert_eq!(totals(&ls), [2, 1, 1]);
}

#[test]
fn r4_revocation_is_judged_on_compiled_epoch_seconds() {
    let now = T0 / 1000;
    assert_eq!(
        CompiledWatch::revocation_epoch(&Raw::Int(now * 1000)),
        Ok(now)
    );
    assert_eq!(
        CompiledWatch::revocation_epoch(&Raw::Int(now * 1000 + 1)),
        Ok(now + 1)
    );
    assert_eq!(
        CompiledWatch::revocation_epoch(&Raw::Int(now * 1000 + 999)),
        Ok(now + 1)
    );
    assert!(CompiledWatch::revocation_epoch(&Raw::Bool(true)).is_err());
    let doc = wire_doc(vec![wire_event("e", now + 120, "t")], now);
    let at = |rev: i64, when: i64| {
        let r = CompiledWatch::new(259_200)
            .tick(&doc, when, &Raw::Int(rev), &Sha256Versioner)
            .unwrap();
        result(&r)
    };
    assert_eq!(at(now * 1000, now), "revoked");
    assert_eq!(at(now * 1000 + 1, now), "notify");
    assert_eq!(at(now * 1000 + 1, now + 1), "revoked");
}

#[test]
fn r4_an_install_anywhere_inside_the_skew_stays_in_the_compiled_window() {
    let mut bad = Vec::new();
    for (renotify, lookahead) in [(60, 180), (61, 186), (86_400, 89_520)] {
        for skew in [1000, 59_999, 300_000] {
            let policy = Raw::map(vec![
                ("renotify_s", Raw::Int(renotify)),
                ("lookahead_s", Raw::Int(lookahead)),
                ("skew_ms", Raw::Int(skew)),
                ("wear_due_pct", Raw::Int(80)),
                ("wear_urgent_pct", Raw::Int(90)),
                ("max_fallbacks", Raw::Int(3)),
            ]);
            for offset in [0, skew / 2, skew] {
                let install = T0 + offset;
                let mut a = due_asset(
                    "sensor-x",
                    "cell_cr123a",
                    Raw::List(vec![req_min("voltage_mv", 1)]),
                    &["battery_pct"],
                );
                if let Raw::Map(pairs) = &mut a {
                    pairs.retain(|(k, _)| k != "initial_installed_ms" && k != "service_life_ms");
                    pairs.push(("initial_installed_ms".into(), Raw::Int(install)));
                    pairs.push(("service_life_ms".into(), Raw::Int(1000 * DAY)));
                }
                let probe = StaticProbe::of(&Raw::Map(vec![(
                    "sensor-x/battery_pct".into(),
                    known(5, install),
                )]));
                let src = AssetSource::new(book(vec![a], vec![]), Raw::List(vec![]), Some(&policy))
                    .unwrap();
                let now = Raw::Int(T0);
                let got = src
                    .fetch(
                        &Raw::text(SOURCE_NAME),
                        &now_poll(&now),
                        &probe,
                        &Sha256AssetHasher,
                    )
                    .unwrap();
                let doc = &got.as_list().unwrap()[1];
                let n = doc.get("events").and_then(Raw::as_list).unwrap().len();
                let r = CompiledWatch::new(lookahead)
                    .tick(doc, T0 / 1000, &Raw::Null, &Sha256Versioner)
                    .unwrap();
                if n == 0
                    || int_at(&r, "n_dropped") != 0
                    || int_at(&r, "n_window") != i64::try_from(n).unwrap()
                {
                    bad.push((renotify, skew, offset));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

// ------------------------------------------------------------------------------- spares and specs

#[test]
fn one_physical_spare_is_never_counted_for_two_lines() {
    let cap = |n: i64| Raw::map(vec![("capacity_gb", Raw::Int(n))]);
    let bk = book(
        vec![
            due_asset(
                "drive-0",
                "ssd_m2",
                Raw::List(vec![req_min("capacity_gb", 1000)]),
                &[],
            ),
            due_asset(
                "drive-1",
                "ssd_m2",
                Raw::List(vec![req_min("capacity_gb", 2000)]),
                &[],
            ),
        ],
        vec![spare("SSD-A", "ssd_m2", cap(2000), 1)],
    );
    let ls = lines(&evaluate(&bk, &Raw::Map(vec![])));
    assert_eq!(ls.len(), 2);
    assert_eq!(totals(&ls), [2, 1, 1]);
    // A flexible spare is left for the line with no other choice.
    let bk = book(
        vec![
            due_asset(
                "line-low",
                "ssd_m2",
                Raw::List(vec![req_min("capacity_gb", 1000)]),
                &[],
            ),
            due_asset(
                "line-high",
                "ssd_m2",
                Raw::List(vec![req_min("capacity_gb", 2000)]),
                &[],
            ),
        ],
        vec![
            spare("SSD-A-FLEX", "ssd_m2", cap(2500), 1),
            spare("SSD-B-ONLY", "ssd_m2", cap(1050), 1),
        ],
    );
    assert_eq!(totals(&lines(&evaluate(&bk, &Raw::Map(vec![])))), [2, 2, 0]);
}

#[test]
fn the_spec_hash_ignores_requirement_order_and_sorts_by_attr_then_op() {
    let g = golden();
    let reqs = g.fixtures["book_b"]
        .get("assets")
        .and_then(Raw::as_list)
        .unwrap()[0]
        .get("requirements")
        .unwrap()
        .clone();
    let mut reversed = reqs.as_list().unwrap().to_vec();
    reversed.reverse();
    let h = Sha256AssetHasher;
    let kind = Raw::text("cell_cr123a");
    assert_eq!(
        asset::spec_id(&kind, &reqs, &h).unwrap(),
        asset::spec_id(&kind, &Raw::List(reversed), &h).unwrap()
    );
}

// ------------------------------------------------------------------------------- the book on disk

#[test]
fn a_book_written_without_clobbering_reads_back_through_beneath() {
    let g = golden();
    let h = Sha256AssetHasher;
    let install = Install {
        asset_id: &Raw::text("entry-back-sensor"),
        installed_ms: &Raw::Int(T0 - 3_600_000),
        now_ms: &Raw::Int(T0),
        owner_ack: &Raw::text("owner-ack-1"),
        part_id: &Raw::text("CELL-123-A"),
        quantity: &Raw::Null,
        from_spares: &Raw::Bool(true),
    };
    let next = asset::record_install(&g.fixtures["book_b"], &install, &h).unwrap();
    let bytes = asset::dump_book(&next, &h).unwrap();
    let dir = scratch("roundtrip");
    let root = Beneath::open(&dir).unwrap();
    write_file_noclobber(&root, &["book.json"], &bytes, 0o600).unwrap();
    let back = read_book_file(&root, &["book.json"], &h).unwrap();
    assert_eq!(asset::digest_of(&back, &h), asset::digest_of(&next, &h));
    assert_eq!(
        load_book_bytes(&bytes, &h).map(|b| asset::digest_of(&b, &h)),
        Ok(asset::digest_of(&next, &h))
    );
    assert_eq!(
        write_file_noclobber(&root, &["book.json"], b"{}", 0o600).map_err(|e| e.code()),
        Err("IO_EXISTS")
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_symlinked_parent_directory_is_refused_on_read_and_write() {
    let g = golden();
    let h = Sha256AssetHasher;
    let bytes = asset::dump_book(&g.fixtures["book_b"], &h).unwrap();
    let dir = scratch("parent");
    fs::create_dir(dir.join("real")).unwrap();
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("real/book.json"))
        .unwrap();
    f.write_all(&bytes).unwrap();
    symlink(dir.join("real"), dir.join("link")).unwrap();
    let root = Beneath::open(&dir).unwrap();
    assert!(read_book_file(&root, &["real", "book.json"], &h).is_ok());
    assert_eq!(
        read_book_file(&root, &["link", "book.json"], &h)
            .map(|_| ())
            .map_err(|e| e.code()),
        Err("IO_REFUSED")
    );
    assert!(write_file_noclobber(&root, &["link", "new.json"], b"{}", 0o600).is_err());
    assert!(!dir.join("real/new.json").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_secret_in_any_book_section_is_never_dumped() {
    let g = golden();
    let h = Sha256AssetHasher;
    let mut bk = g.fixtures["book_b"].clone();
    if let Raw::Map(pairs) = &mut bk {
        for (k, v) in pairs.iter_mut() {
            if k == "spares" {
                if let Raw::List(items) = v {
                    if let Raw::Map(sp) = &mut items[0] {
                        sp.push(("description".into(), Raw::text(&format!("see {}", sk()))));
                    }
                }
            }
        }
    }
    assert_eq!(
        asset::dump_book(&bk, &h).map_err(|e| e.code()),
        Err("SCRUB_FINDING")
    );
    assert_eq!(
        asset::verify_book(&bk, &h).map_err(|e| e.code()),
        Err("SCRUB_FINDING")
    );
}
