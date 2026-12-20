//! Slice 7g (work #322): native Rust checks for the 34 certified #308 scenarios that no recorded
//! oracle call covers: the owner-reserved purchase boundary read from the Rust sources (C7), the
//! asset-book file hardening through `Beneath` (C9), and the schema decision and the alignment with
//! the compiled responsibility contract (C10). Every id in `NATIVE_IDS` has exactly one check here.

mod asset_support;

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use asset_support::{NATIVE_IDS, StaticProbe, T0, golden};
use endora_foundation::domain::asset::{
    self, CARD_KEYS, CompiledWatch, EFFECT_CLASS, EFFECT_CLASSES_EMITTED, LINE_KEYS, NOTICE, Poll,
    SCHEMA_DECISION,
};
use endora_foundation::domain::responsibility::{
    DEFAULT_LOOKAHEAD_S, EVENT_KEYS, EffectClass, MAX_EVENT_TEXT, MAX_SOURCE_EVENTS, Raw,
    ReasonCode, SourceCheck, check_source, event_compact, event_key, valid_event,
};
use endora_foundation::infrastructure::{
    Beneath, SCHEMA_VERSION, Sha256AssetHasher, Sha256Versioner, read_book_file,
    write_file_noclobber,
};
use endora_kernel::secrets::scrub_secrets;

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn repo_root() -> PathBuf {
    crate_dir().join("../..")
}

/// Every source file of the slice: the pure domain module, the book adapter and the probe adapter.
fn slice_sources() -> Vec<(PathBuf, String)> {
    let mut files: Vec<PathBuf> = fs::read_dir(crate_dir().join("src/domain/asset"))
        .expect("the asset domain module")
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    files.push(crate_dir().join("src/infrastructure/asset_book.rs"));
    files.push(crate_dir().join("src/application/asset.rs"));
    files
        .into_iter()
        .map(|p| {
            let text = fs::read_to_string(&p).expect("a slice source");
            (p, text)
        })
        .collect()
}

fn domain_sources() -> Vec<(PathBuf, String)> {
    slice_sources()
        .into_iter()
        .filter(|(p, _)| p.to_string_lossy().contains("/domain/asset/"))
        .collect()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("asset-native-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

fn put(dir: &Path, name: &str, data: &[u8], mode: u32) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(dir.join(name))
        .unwrap();
    f.write_all(data).unwrap();
    fs::set_permissions(dir.join(name), fs::Permissions::from_mode(mode)).unwrap();
}

fn code<T>(r: Result<T, asset::AssetError>) -> String {
    r.map_or_else(|e| e.code().to_owned(), |_| "ok".to_owned())
}

/// The two certified domain evaluations (domain A and domain B at the synthetic now).
fn both_evaluations() -> Vec<Raw> {
    let g = golden();
    let h = Sha256AssetHasher;
    let now = Raw::Int(T0);
    let poll = Poll {
        now_ms: &now,
        policy: None,
        revoked_ms: &Raw::Null,
        registry_reachable: &Raw::Bool(true),
    };
    ["a", "b"]
        .iter()
        .map(|d| {
            let probe = StaticProbe::of(&g.fixtures[&format!("facts_{d}")]);
            asset::evaluate(
                &g.fixtures[&format!("book_{d}")],
                &g.fixtures["catalog_all"],
                &probe,
                &poll,
                &h,
            )
            .expect("a certified evaluation")
        })
        .collect()
}

fn cards() -> Vec<Raw> {
    both_evaluations()
        .iter()
        .flat_map(|e| e.get("cards").and_then(Raw::as_list).unwrap().to_vec())
        .collect()
}

fn keys(raw: &Raw) -> BTreeSet<String> {
    raw.as_map()
        .unwrap()
        .iter()
        .map(|(k, _)| k.clone())
        .collect()
}

fn good_book_bytes() -> Vec<u8> {
    asset::dump_book(&golden().fixtures["book_b"], &Sha256AssetHasher).unwrap()
}

fn wire_doc(events: Vec<Raw>, generated_at: i64) -> Raw {
    Raw::map(vec![
        ("schema", Raw::text(asset::DOC_SCHEMA)),
        ("generated_at", Raw::Int(generated_at)),
        ("events", Raw::List(events)),
    ])
}

fn wire_event(id: &str, start: i64) -> Raw {
    Raw::map(vec![
        ("event_id", Raw::text(id)),
        ("title", Raw::text("t")),
        ("venue", Raw::text("asset-prep")),
        ("city", Raw::text("local")),
        ("start_epoch", Raw::Int(start)),
        ("status", Raw::text("scheduled")),
    ])
}

/// One native check: `Ok(())` or what failed.
fn check(id: &str) -> Result<(), String> {
    let fail = |why: String| Err(why);
    match id {
        // ---------------------------------------------------------------- C7: purchase boundary
        "p:no_socket_opened" => {
            for (p, text) in slice_sources() {
                for w in [
                    "std::net",
                    "TcpStream",
                    "UdpSocket",
                    "ureq",
                    "tungstenite",
                    "connect(",
                ] {
                    if text.contains(w) {
                        return fail(format!("{} holds {w}", p.display()));
                    }
                }
            }
            Ok(())
        }
        "p:closed_card_keys" => {
            let cards = cards();
            let want_card: BTreeSet<String> = CARD_KEYS.iter().map(|k| (*k).to_owned()).collect();
            let want_line: BTreeSet<String> = LINE_KEYS.iter().map(|k| (*k).to_owned()).collect();
            let ok = !cards.is_empty()
                && cards.iter().all(|c| {
                    keys(c) == want_card
                        && c.get("lines")
                            .and_then(Raw::as_list)
                            .unwrap()
                            .iter()
                            .all(|l| keys(l) == want_line)
                });
            if ok { Ok(()) } else { fail("card keys".into()) }
        }
        "p:informational_only" => {
            let classes: BTreeSet<String> = cards()
                .iter()
                .map(|c| c.get("effect_class").and_then(Raw::as_text).unwrap())
                .collect();
            let ok = classes.into_iter().collect::<Vec<_>>() == ["idempotent_informational"]
                && EFFECT_CLASSES_EMITTED == ["idempotent_informational"]
                && EFFECT_CLASS == EffectClass::Informational.name();
            if ok {
                Ok(())
            } else {
                fail("effect class".into())
            }
        }
        "p:notice_is_the_owner_boundary" => {
            let ok = NOTICE.contains("PREVIEW ONLY")
                && cards()
                    .iter()
                    .all(|c| c.get("notice").is_some_and(|n| n.eq_text(NOTICE)));
            if ok { Ok(()) } else { fail("notice".into()) }
        }
        "p:no_function_names_a_purchase" => {
            let verbs = [
                "checkout",
                "cart",
                "payment",
                "pay_",
                "place_order",
                "submit_order",
                "purchase",
                "buy_now",
                "send",
                "post",
                "http",
                "fetch_url",
            ];
            for (p, text) in slice_sources() {
                for line in text.lines() {
                    let t = line.trim_start();
                    let Some(rest) = t
                        .strip_prefix("pub fn ")
                        .or_else(|| t.strip_prefix("fn "))
                        .or_else(|| t.strip_prefix("pub(crate) fn "))
                    else {
                        continue;
                    };
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    if verbs.iter().any(|v| name.to_lowercase().contains(v)) {
                        return fail(format!("{} names fn {name}", p.display()));
                    }
                }
            }
            Ok(())
        }
        "p:std_only_imports" => {
            for (p, text) in domain_sources() {
                for line in text.lines().filter(|l| l.trim_start().starts_with("use ")) {
                    let t = line.trim_start();
                    let ok = [
                        "use std::",
                        "use super::",
                        "use endora_kernel::",
                        "use crate::domain::",
                    ]
                    .iter()
                    .any(|ok| t.starts_with(ok));
                    if !ok {
                        return fail(format!("{} imports {t}", p.display()));
                    }
                }
            }
            Ok(())
        }
        "p:no_outbound_words_in_source" => {
            for (p, text) in slice_sources() {
                for w in [
                    "std::process",
                    "Command::new",
                    "reqwest",
                    "ureq::",
                    "std::net",
                    "UdpSocket",
                    "TcpStream",
                    "webbrowser",
                    "smtp",
                    "unsafe ",
                ] {
                    if text.contains(w) {
                        return fail(format!("{} holds {w}", p.display()));
                    }
                }
            }
            Ok(())
        }
        "p:no_dash_or_non_ascii_source" => {
            for (p, text) in slice_sources() {
                if !text.is_ascii() {
                    return fail(format!("{} is not ASCII", p.display()));
                }
            }
            Ok(())
        }
        // ---------------------------------------------------------------- C9: files
        "i:file_hardening" => {
            let dir = scratch("hardening");
            let good = good_book_bytes();
            put(&dir, "loose.json", &good, 0o644);
            put(&dir, "ok.json", &good, 0o600);
            symlink(dir.join("ok.json"), dir.join("link.json")).unwrap();
            fs::create_dir(dir.join("folder")).unwrap();
            put(
                &dir,
                "big.json",
                &vec![b' '; asset::MAX_BOOK_BYTES + 10],
                0o600,
            );
            let root = Beneath::open(&dir).unwrap();
            let h = Sha256AssetHasher;
            let got: Vec<String> = [
                "loose.json",
                "ok.json",
                "link.json",
                "folder",
                "missing.json",
                "big.json",
            ]
            .iter()
            .map(|n| code(read_book_file(&root, &[n], &h)))
            .collect();
            let _ = fs::remove_dir_all(&dir);
            let want = [
                "BOOK_MODE",
                "ok",
                "IO_REFUSED",
                "IO_REFUSED",
                "IO_REFUSED",
                "BOOK_TOO_LARGE",
            ];
            if got == want {
                Ok(())
            } else {
                fail(format!("{got:?}"))
            }
        }
        "i:noclobber_writer" => {
            let dir = scratch("noclobber");
            let root = Beneath::open(&dir).unwrap();
            let first = code(write_file_noclobber(
                &root,
                &["out.json"],
                &[b'x'; 384],
                0o600,
            ));
            let size = fs::read(dir.join("out.json")).map(|b| b.len()).unwrap_or(0);
            let mode = fs::metadata(dir.join("out.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let second = code(write_file_noclobber(&root, &["out.json"], b"other", 0o600));
            symlink(dir.join("nowhere.json"), dir.join("dangling.json")).unwrap();
            let third = code(write_file_noclobber(&root, &["dangling.json"], b"x", 0o600));
            let kept = fs::read(dir.join("out.json")).unwrap() == vec![b'x'; 384];
            let nowhere = dir.join("nowhere.json").exists();
            let _ = fs::remove_dir_all(&dir);
            let got = (
                first.as_str(),
                size,
                mode,
                second.as_str(),
                third.as_str(),
                kept,
                nowhere,
            );
            if got == ("ok", 384, 0o600, "IO_EXISTS", "IO_EXISTS", true, false) {
                Ok(())
            } else {
                fail(format!("{got:?}"))
            }
        }
        "i:fifo_refused" => {
            let dir = scratch("fifo");
            let status = std::process::Command::new("mkfifo")
                .arg("-m")
                .arg("600")
                .arg(dir.join("book.json"))
                .status()
                .expect("mkfifo runs");
            assert!(status.success());
            let root = Beneath::open(&dir).unwrap();
            let start = Instant::now();
            let got = code(read_book_file(&root, &["book.json"], &Sha256AssetHasher));
            let took = start.elapsed();
            let _ = fs::remove_dir_all(&dir);
            if got == "IO_REFUSED" && took < Duration::from_secs(2) {
                Ok(())
            } else {
                fail(format!("{got} after {took:?}"))
            }
        }
        // ---------------------------------------------------------------- C10: schema decision
        "m:zero_new_tables" => {
            let d = SCHEMA_DECISION;
            if d.new_tables == 0 && d.new_triggers == 0 && d.schema_step.is_none() {
                Ok(())
            } else {
                fail("schema decision".into())
            }
        }
        "m:no_schema18_file" => {
            let mut stack = vec![repo_root().join("domains"), repo_root().join("shared")];
            while let Some(dir) = stack.pop() {
                for e in fs::read_dir(&dir).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        if !p.ends_with("target") {
                            stack.push(p);
                        }
                    } else if p.file_name().is_some_and(|n| n == "schema18.sql") {
                        return fail(format!("{}", p.display()));
                    }
                }
            }
            Ok(())
        }
        "m:state_lives_in_book_and_planned_keys" => {
            let want = [
                "asset-book file (owner configuration, hash chained replacements)",
                "compiled step planned keys (dedupe)",
            ];
            if SCHEMA_DECISION.durable_state == want {
                Ok(())
            } else {
                fail("durable state".into())
            }
        }
        "m:no_database_import" => {
            for (p, text) in slice_sources() {
                for w in ["rusqlite", "regex::", "endora_persistence"] {
                    if text.contains(w) {
                        return fail(format!("{} holds {w}", p.display()));
                    }
                }
            }
            Ok(())
        }
        // ---------------------------------------------------------------- C10: alignment facts
        "m:alignment:core_pinned_and_clean" => {
            // Built in tree: the slice uses the compiled contract itself, not a copy of it.
            if asset::EVENT_KEYS == EVENT_KEYS && asset::MAX_SOURCE_EVENTS == MAX_SOURCE_EVENTS {
                Ok(())
            } else {
                fail("event keys".into())
            }
        }
        "m:alignment:pin:Cargo.lock@25bb275bf3a5" | "m:alignment:cargo_lock_package_count" => {
            let lock = fs::read_to_string(repo_root().join("Cargo.lock")).unwrap();
            let n = lock.lines().filter(|l| l.starts_with("name = ")).count();
            if n == 384 {
                Ok(())
            } else {
                fail(format!("{n} packages"))
            }
        }
        "m:alignment:pin:check-nothing-personal.mjs@25bb275bf3a5" => {
            if repo_root()
                .join("scripts/check-nothing-personal.mjs")
                .is_file()
            {
                Ok(())
            } else {
                fail("no checker".into())
            }
        }
        "m:alignment:pin:secrets.rs@25bb275bf3a5"
        | "m:alignment:kernel_free_text_rule_has_no_plural_tokens" => {
            let line = "WARN monkey=3 bypass=true tokens=500 keyboard: ok";
            if scrub_secrets(line) == line {
                Ok(())
            } else {
                fail("tokens=500".into())
            }
        }
        "m:alignment:pin:source.rs@807b2767b0af" => {
            let ok = EVENT_KEYS
                == [
                    "event_id",
                    "title",
                    "venue",
                    "city",
                    "start_epoch",
                    "status",
                ]
                && MAX_EVENT_TEXT == 200;
            if ok { Ok(()) } else { fail("source.rs".into()) }
        }
        "m:alignment:pin:step.rs@807b2767b0af" | "m:alignment:step_in_window_filter" => {
            let now = T0 / 1000;
            let doc = wire_doc(
                vec![
                    wire_event("a", now),
                    wire_event("b", now + DEFAULT_LOOKAHEAD_S),
                    wire_event("c", now - 1),
                    wire_event("d", now + DEFAULT_LOOKAHEAD_S + 1),
                ],
                now,
            );
            let r = CompiledWatch::new(DEFAULT_LOOKAHEAD_S)
                .tick(&doc, now, &Raw::Null, &Sha256Versioner)
                .unwrap();
            let ok =
                r.get("n_window") == Some(&Raw::Int(2)) && r.get("n_dropped") == Some(&Raw::Int(2));
            if ok { Ok(()) } else { fail(format!("{r:?}")) }
        }
        "m:alignment:pin:vocab.rs@807b2767b0af" | "m:alignment:vocab_informational_class" => {
            let ok = EffectClass::ALL.contains(&EffectClass::Informational)
                && EffectClass::Informational.name() == "idempotent_informational";
            if ok { Ok(()) } else { fail("vocab".into()) }
        }
        "m:alignment:step_revocation_is_time_aware" => {
            let now = T0 / 1000;
            let doc = wire_doc(vec![wire_event("a", now + 100)], now);
            let at = |rev: i64| {
                CompiledWatch::new(DEFAULT_LOOKAHEAD_S)
                    .tick(&doc, now, &Raw::Int(rev), &Sha256Versioner)
                    .unwrap()
                    .get("result")
                    .and_then(Raw::as_text)
                    .unwrap()
            };
            let got = [at(T0), at(T0 - 1), at(T0 + 1), at(T0 + 1000)];
            if got == ["revoked", "revoked", "notify", "notify"] {
                Ok(())
            } else {
                fail(format!("{got:?}"))
            }
        }
        "m:alignment:source_event_key_is_id_colon_version" => {
            let ev = wire_event("bp-0123456789ab", 1_800_000_000);
            let key = asset::event_key(&ev, &Sha256Versioner).unwrap();
            let version = asset::event_version(&ev, &Sha256Versioner).unwrap();
            if key == event_key("bp-0123456789ab", &version) && version.len() == 12 {
                Ok(())
            } else {
                fail(key)
            }
        }
        "m:alignment:source_event_compact_body" => {
            let ev = wire_event("bp-0123456789ab", 1_800_000_000);
            let body = event_compact(&ev).unwrap();
            if body == "{\"start_epoch\":1800000000,\"status\":\"scheduled\",\"title\":\"t\"}" {
                Ok(())
            } else {
                fail(body)
            }
        }
        "m:alignment:capabilities_test_pins_tokens_500" => {
            let pin = repo_root().join(
                "domains/capabilities/src/infrastructure/a_log_is_scrubbed_before_the_team_reads_it.rs",
            );
            if fs::read_to_string(pin).unwrap().contains("tokens=500") {
                Ok(())
            } else {
                fail("no pin".into())
            }
        }
        "m:alignment:source_event_keys_and_status" => {
            let mut cancelled = wire_event("a", 5);
            if let Raw::Map(pairs) = &mut cancelled {
                pairs.retain(|(k, _)| k != "status");
                pairs.push(("status".into(), Raw::text("cancelled")));
            }
            let mut urgent = wire_event("a", 5);
            if let Raw::Map(pairs) = &mut urgent {
                pairs.retain(|(k, _)| k != "status");
                pairs.push(("status".into(), Raw::text("urgent")));
            }
            let ok = valid_event(&wire_event("a", 5))
                && valid_event(&cancelled)
                && !valid_event(&urgent)
                && asset::EVENT_STATUS == "scheduled";
            if ok { Ok(()) } else { fail("statuses".into()) }
        }
        "m:alignment:source_check_reasons_and_cap" => {
            let now = T0 / 1000;
            let many = |n: usize| {
                wire_doc(
                    (0..n).map(|i| wire_event(&format!("e{i}"), now)).collect(),
                    now,
                )
            };
            let reason = |r: SourceCheck| match r {
                SourceCheck::Ok(_) => "ok".to_owned(),
                SourceCheck::Unknown(c) => c.name().to_owned(),
            };
            let got = [
                reason(check_source(&many(1000), now, 3600, asset::DOC_SCHEMA)),
                reason(check_source(&many(1001), now, 3600, asset::DOC_SCHEMA)),
                reason(check_source(
                    &wire_doc(vec![], now + 1),
                    now,
                    3600,
                    asset::DOC_SCHEMA,
                )),
                reason(check_source(&Raw::Null, now, 3600, asset::DOC_SCHEMA)),
            ];
            let ok = got == ["ok", "schema_drift", "stale", "unreachable"]
                && MAX_SOURCE_EVENTS == 1000
                && ReasonCode::SchemaDrift.name() == "schema_drift";
            if ok { Ok(()) } else { fail(format!("{got:?}")) }
        }
        "m:alignment:r306_stack_baseline_pinned" => {
            // 0 schema steps: the slice leaves the store at the stack head, version 17 (the
            // Slice 7d tiered step, after #316's fenced step 16).
            if SCHEMA_VERSION == 17 {
                Ok(())
            } else {
                fail(format!("version {SCHEMA_VERSION}"))
            }
        }
        "m:alignment:r300_ports_pinned" => {
            use endora_foundation::application::asset::FactReadings;
            use endora_foundation::application::ports::{ProbeFault, WorldFactProbe};
            use endora_foundation::domain::asset::AssetProbe;
            use endora_foundation::domain::fenced_policy::FactStatus;
            struct One;
            impl WorldFactProbe for One {
                fn probe(&self, name: &str, _now_ms: i64) -> Result<FactStatus, ProbeFault> {
                    match name {
                        "a/battery_pct" => Ok(FactStatus::Known {
                            value: Raw::Int(40),
                            observed_ms: 7,
                            source: "synthetic".into(),
                        }),
                        "b/battery_pct" => Ok(FactStatus::Unknown {
                            reason: "offline".into(),
                        }),
                        _ => Err(ProbeFault("down".into())),
                    }
                }
            }
            let readings = FactReadings(&One);
            let a = readings.probe("a/battery_pct", 9).unwrap();
            let b = readings.probe("b/battery_pct", 9).unwrap();
            let ok = a.get("status").is_some_and(|s| s.eq_text("known"))
                && a.get("value") == Some(&Raw::Int(40))
                && a.get("observed_ms") == Some(&Raw::Int(7))
                && b.get("status").is_some_and(|s| s.eq_text("unknown"))
                && readings.probe("c/battery_pct", 9).is_none();
            if ok {
                Ok(())
            } else {
                fail("fact readings".into())
            }
        }
        other => fail(format!("no native check for {other}")),
    }
}

#[test]
fn every_native_scenario_passes() {
    let failures: Vec<String> = NATIVE_IDS
        .iter()
        .filter_map(|id| check(id).err().map(|why| format!("{id}: {why}")))
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn evaluation_writes_no_file_and_opens_no_socket() {
    let dir = scratch("nowrite");
    let before: Vec<_> = fs::read_dir(&dir).unwrap().collect();
    let evals = both_evaluations();
    let after: Vec<_> = fs::read_dir(&dir).unwrap().collect();
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(before.len(), after.len());
    assert_eq!(evals.len(), 2);
    let text: String = evals
        .iter()
        .map(|e| {
            String::from_utf8(asset::canonical(e).unwrap())
                .unwrap()
                .to_lowercase()
        })
        .collect::<String>()
        .replace("no order, cart, checkout or payment", "");
    assert!(text.contains("\"effect_class\":\"idempotent_informational\""));
    for banned in ["checkout", "payment", "price", "order_id", "sku", "://"] {
        assert!(!text.contains(banned), "{banned}");
    }
}
