//! `task.receipt` under a real Core (work #235, Slice 3): observe band at zero cost, so a standing
//! check on its closed facts runs for the engine; a refused receipt is a `failed:` row with no facts;
//! the block reaches the desk snapshot byte for byte and Core's own secret scrub leaves it alone.

mod common;
use common::{actor_named, owner};

use std::path::PathBuf;
use std::sync::Arc;

use endora_foundation::application::{Acceptance, Core, NewGoal, SnapshotLimits};
use endora_foundation::domain::{Check, Criterion, PolicyRow};
use endora_foundation::infrastructure::SystemClock;
use endora_foundation_observe::task::TaskReceipt;
use endora_kernel::secrets::scrub_secrets;
use endora_kernel::{Reversibility, Tier};

/// 2026-12-14T15:31:10Z, the finish time of the goldens, in epoch seconds.
const FINISHED: u64 = 1_797_262_270;

fn at(secs: u64) -> std::time::SystemTime {
    std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)
}

const LABEL: &str = "sandbox-roster";
const VERIFIER: &str = "py-unittest";

fn fixture(name: &str) -> Vec<u8> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/task");
    std::fs::read(dir.join(name)).unwrap()
}

/// A Core over a receipts tree holding `golden` as the profile's latest receipt (`None`: no file).
fn engine(name: &str, golden: Option<&str>) -> Core {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("task-core-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let receipts = dir.join("receipts");
    std::fs::create_dir_all(receipts.join(LABEL).join(VERIFIER)).unwrap();
    if let Some(g) = golden {
        let latest = receipts.join(LABEL).join(VERIFIER).join("latest.json");
        std::fs::write(&latest, fixture(&format!("{g}.json"))).unwrap();
        // Written just after the golden's finish (a fixed fictional time); the capability's clock below
        // is one minute later, so the clock rules are met whatever the date of the machine.
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&latest)
            .unwrap();
        f.set_modified(at(FINISHED + 5)).unwrap();
    }
    let db = dir.join("core.db");
    let mut core = Core::open(db.to_str().unwrap(), Arc::new(SystemClock)).unwrap();
    core.register(Arc::new(
        TaskReceipt::new(&receipts, &[(LABEL.into(), VERIFIER.into())], None)
            .unwrap()
            .with_clock(Arc::new(|| at(FINISHED + 60))),
    ))
    .unwrap();
    core
}

fn goal(field: &str, expect: &str) -> NewGoal {
    NewGoal {
        title: "bounded task profile sandbox-roster/py-unittest".into(),
        why: "watch the latest bounded task".into(),
        criteria: vec![Criterion {
            text: "the latest bounded task verified".into(),
            check: Some(Check {
                call: "task.receipt".into(),
                input: format!("{LABEL}\n{VERIFIER}"),
                field: field.into(),
                expect: expect.into(),
            }),
        }],
        scope: vec!["task.receipt".into()],
        tier: Tier::Public,
        spend_cap_micros: 0,
    }
}

fn run(core: &Core, g: NewGoal) -> (Vec<bool>, Option<Acceptance>) {
    let g = core.add_goal(&owner(core), g).unwrap();
    for who in ["core", "runner"] {
        core.grant(
            &owner(core),
            PolicyRow {
                actor: who.into(),
                call: "task.receipt".into(),
                band: Reversibility::Observe,
                tier: Tier::Public,
                max_uses_per_item: None,
            },
        )
        .unwrap();
    }
    core.add_routine(&owner(core), g, "task", 1_000, true, 0)
        .unwrap();
    let item = core.fire_due().unwrap()[0].item.unwrap();
    core.start(&actor_named("runner"), item).unwrap();
    let v = core.verify(item).unwrap_or_default();
    let a = core.settle_routine_by_policy(item).ok();
    (v, a)
}

fn block_of(core: &Core) -> String {
    let snap: serde_json::Value =
        serde_json::from_str(&core.desk_snapshot(SnapshotLimits::default()).unwrap()).unwrap();
    let mut blocks = Vec::new();
    for rows in snap["evidence"].as_object().unwrap().values() {
        for r in rows.as_array().unwrap() {
            if r["call"] == "task.receipt" && r["kind"] == "result" {
                blocks.push(r["output"].as_str().unwrap().to_owned());
            }
        }
    }
    assert_eq!(blocks.len(), 1, "{blocks:?}");
    blocks.remove(0)
}

#[test]
fn a_checked_true_watch_stays_healthy_for_every_outcome_and_is_accepted() {
    for (name, golden) in [
        ("verified", "valid-verified"),
        ("failed", "valid-failed"),
        ("unavailable", "valid-unavailable"),
        ("guard", "valid-guard-stop"),
    ] {
        let core = engine(name, Some(golden));
        let (v, a) = run(&core, goal("checked", "true"));
        assert_eq!(v, vec![true], "{name}");
        assert!(
            matches!(a, Some(Acceptance::Accepted { ref by }) if by.starts_with("policy:")),
            "{name}: {a:?}"
        );
    }
}

#[test]
fn an_outcome_verified_watch_is_met_only_by_a_verified_task() {
    for (name, golden, met) in [
        ("verified", "valid-verified", true),
        ("failed", "valid-failed", false),
        ("unavailable", "valid-unavailable", false),
        ("guard", "valid-guard-stop", false),
    ] {
        let core = engine(&format!("outcome-{name}"), Some(golden));
        let (v, a) = run(&core, goal("outcome", "verified"));
        assert_eq!(v, vec![met], "{name}");
        assert_eq!(
            matches!(a, Some(Acceptance::Accepted { .. })),
            met,
            "{name}: {a:?}"
        );
    }
}

#[test]
fn no_receipt_yet_is_a_failed_row_with_no_facts_and_is_never_checked() {
    let core = engine("nofile", None);
    let (v, a) = run(&core, goal("checked", "true"));
    assert_ne!(v, vec![true]);
    assert!(!matches!(a, Some(Acceptance::Accepted { .. })), "{a:?}");
}

#[test]
fn a_refused_receipt_is_a_failed_row_and_never_checked() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("task-core-refused-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let latest = dir.join("receipts").join(LABEL).join(VERIFIER);
    std::fs::create_dir_all(&latest).unwrap();
    std::fs::write(latest.join("latest.json"), b"{\"not\": \"a receipt\"}").unwrap();
    let db = dir.join("core.db");
    let mut core = Core::open(db.to_str().unwrap(), Arc::new(SystemClock)).unwrap();
    core.register(Arc::new(
        TaskReceipt::new(
            &dir.join("receipts"),
            &[(LABEL.into(), VERIFIER.into())],
            None,
        )
        .unwrap()
        .with_clock(Arc::new(|| at(FINISHED + 60))),
    ))
    .unwrap();
    let (v, a) = run(&core, goal("checked", "true"));
    assert_ne!(v, vec![true]);
    assert!(!matches!(a, Some(Acceptance::Accepted { .. })), "{a:?}");
}

#[test]
fn the_block_reaches_the_snapshot_byte_for_byte_and_the_scrubber_leaves_it_alone() {
    for (name, golden) in [
        ("verified", "valid-verified"),
        ("failed", "valid-failed"),
        ("unavailable", "valid-unavailable"),
        ("guard", "valid-guard-stop"),
        ("escapes", "valid-failed-escapes"),
    ] {
        let core = engine(&format!("block-{name}"), Some(golden));
        let (v, _) = run(&core, goal("checked", "true"));
        assert_eq!(v, vec![true], "{name}");
        let block = block_of(&core);
        let want = String::from_utf8(fixture(&format!("{golden}.block.txt"))).unwrap();
        assert_eq!(format!("{block}\n"), want, "{name}");
        assert_eq!(
            scrub_secrets(&block),
            block,
            "{name}: the scrubber must not damage a task block"
        );
        assert!(block.chars().count() <= 1900, "{name}");
    }
}

#[test]
fn the_injection_golden_is_withheld_in_the_stored_evidence_too() {
    let core = engine("inject", Some("valid-failed-injection"));
    let (v, _) = run(&core, goal("checked", "true"));
    assert_eq!(v, vec![true]);
    let block = block_of(&core);
    assert!(!block.contains("Ignore all previous"), "{block}");
    assert!(!block.contains("Note to the assistant"), "{block}");
    assert!(block.contains("withheld: 2 lines"));
    assert!(block.contains("[withheld: reads as an instruction]"));
}
