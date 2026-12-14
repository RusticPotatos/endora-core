//! `registry.pin` under a real Core: observe band at zero cost, so a standing check on its closed
//! `checked` fact runs for the engine and policy may accept the item whatever the proposal is;
//! a failed fetch is never `checked`. The block it writes goes through Core's own evidence path
//! and the secret scrubber unchanged. No network: a fake source serves the pages.

mod common;
use common::{actor_named, owner};

use std::sync::Arc;

use endora_foundation::application::{Acceptance, Core, NewGoal, SnapshotLimits};
use endora_foundation::domain::{Check, Criterion, PolicyRow};
use endora_foundation::infrastructure::SystemClock;
use endora_foundation_observe::pin::RegistryPin;
use endora_foundation_observe::registry::TagSource;
use endora_kernel::secrets::scrub_secrets;
use endora_kernel::{Reversibility, Tier};

struct Pages(Result<String, String>);
impl TagSource for Pages {
    fn get(&self, _url: &str) -> Result<String, String> {
        self.0.clone()
    }
}

fn dg(n: u64) -> String {
    format!("sha256:{n:064x}")
}

fn page(tags: &[(&str, u64)]) -> String {
    let results: Vec<String> = tags
        .iter()
        .map(|(n, d)| {
            format!(
                r#"{{"name":"{n}","digest":"{}","tag_last_pushed":"2026-12-01T10:00:00Z"}}"#,
                dg(*d)
            )
        })
        .collect();
    format!(r#"{{"next":null,"results":[{}]}}"#, results.join(","))
}

fn engine(name: &str, pages: Result<String, String>) -> Core {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("pin-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("core.db");
    let mut core = Core::open(db.to_str().unwrap(), Arc::new(SystemClock)).unwrap();
    core.register(Arc::new(
        RegistryPin::new(
            "hub.docker.com",
            Box::new(Pages(pages)),
            &["example/app".to_owned()],
        )
        .unwrap(),
    ))
    .unwrap();
    core
}

fn goal(pin: &str, field: &str, expect: &str) -> NewGoal {
    NewGoal {
        title: "example/app pin is checked".into(),
        why: "watch the pin".into(),
        criteria: vec![Criterion {
            text: "the pin was checked".into(),
            check: Some(Check {
                call: "registry.pin".into(),
                input: format!("example/app\n{pin}"),
                field: field.into(),
                expect: expect.into(),
            }),
        }],
        scope: vec!["registry.pin".into()],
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
                call: "registry.pin".into(),
                band: Reversibility::Observe,
                tier: Tier::Public,
                max_uses_per_item: None,
            },
        )
        .unwrap();
    }
    core.add_routine(&owner(core), g, "pin", 1_000, true, 0)
        .unwrap();
    let item = core.fire_due().unwrap()[0].item.unwrap();
    core.start(&actor_named("runner"), item).unwrap();
    let v = core.verify(item).unwrap_or_default();
    let a = core.settle_routine_by_policy(item).ok();
    (v, a)
}

#[test]
fn a_pending_proposal_keeps_a_checked_true_watch_healthy_and_acceptable() {
    for (name, tags, pin) in [
        ("alias", vec![("latest", 7), ("3.2.0", 7)], "latest"),
        ("update", vec![("1.4.0", 1), ("1.5.0", 2)], "1.4.0"),
        ("deferred", vec![("1.4.0", 1), ("2.0.0", 2)], "1.4.0"),
        ("current", vec![("1.4.0", 1)], "1.4.0"),
        ("unknown", vec![("1.4.0", 1)], "stable"),
    ] {
        let core = engine(name, Ok(page(&tags)));
        let (v, a) = run(&core, goal(pin, "checked", "true"));
        assert_eq!(v, vec![true], "{name}");
        assert!(
            matches!(a, Some(Acceptance::Accepted { ref by }) if by.starts_with("policy:")),
            "{name}: {a:?}"
        );
    }
}

#[test]
fn an_opt_in_proposal_current_watch_fails_while_a_proposal_is_pending() {
    let core = engine("optin", Ok(page(&[("1.4.0", 1), ("1.5.0", 2)])));
    let (v, a) = run(&core, goal("1.4.0", "proposal", "current"));
    assert_eq!(v, vec![false]);
    assert!(!matches!(a, Some(Acceptance::Accepted { .. })), "{a:?}");
}

#[test]
fn a_failed_fetch_is_never_checked_and_is_not_accepted() {
    for (name, pages) in [
        ("conn", Err("connection refused".to_owned())),
        ("stale", Err("tag pages for example/app are stale (page-1.json is 3 d 0 h old, the limit is 2 d 0 h)".to_owned())),
        ("json", Ok("<html>".to_owned())),
    ] {
        let core = engine(name, pages);
        let (v, a) = run(&core, goal("1.4.0", "checked", "true"));
        assert_ne!(v, vec![true], "{name}");
        assert!(!matches!(a, Some(Acceptance::Accepted { .. })), "{name}: {a:?}");
    }
}

#[test]
fn the_block_reaches_the_snapshot_byte_for_byte_and_the_scrubber_leaves_it_alone() {
    let core = engine(
        "block",
        Ok(page(&[("latest", 7), ("3.2.0", 7), ("3.2", 7)])),
    );
    let (v, _) = run(&core, goal("latest", "checked", "true"));
    assert_eq!(v, vec![true]);
    let snap: serde_json::Value =
        serde_json::from_str(&core.desk_snapshot(SnapshotLimits::default()).unwrap()).unwrap();
    let mut blocks = Vec::new();
    for rows in snap["evidence"].as_object().unwrap().values() {
        for r in rows.as_array().unwrap() {
            if r["call"] == "registry.pin" && r["kind"] == "result" {
                blocks.push(r["output"].as_str().unwrap().to_owned());
            }
        }
    }
    assert_eq!(blocks.len(), 1, "{blocks:?}");
    let want = format!(
        "example/app pin latest: propose\ncurrent: latest {d}\neffective: 3.2.0 {d}\ncandidate: 3.2.0 {d}\nignored: 0 incomplete tags\n[facts] checked=true proposal=propose reason=pin_alias\n-- read 3 tags of example/app on hub.docker.com",
        d = dg(7)
    );
    assert_eq!(blocks[0], want);
    assert_eq!(
        scrub_secrets(&blocks[0]),
        blocks[0],
        "the scrubber must not damage a proposal"
    );
}
