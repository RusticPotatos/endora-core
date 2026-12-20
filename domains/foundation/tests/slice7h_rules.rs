//! Slice 7h (work #328) pure rules: the 32+ hex-run detector and the storable scrub (review R1),
//! the owner acknowledgement rule (`BAD_OWNER_ACK`) and the durable tier closure rule
//! (design #326 section 5.4). Every secret is built at run time.

use endora_foundation::application::owner_token::ack_ok;
use endora_foundation::application::tiered::closure_to_tier;
use endora_foundation::domain::egress_scrub::{has_hex_run, storable_clean};
use endora_foundation::domain::responsibility::Raw;
use endora_foundation::infrastructure::sha256_hex;

fn hex(label: &str) -> String {
    sha256_hex(label.as_bytes())
}

#[test]
fn r1_a_run_of_32_hex_characters_is_found_anywhere_in_the_text() {
    let h = hex("r328|rule");
    assert!(has_hex_run(&h));
    assert!(has_hex_run(&h[..32]));
    assert!(!has_hex_run(&h[..31]));
    assert!(has_hex_run(&format!("note: {} end", &h[..32])));
    // Inside a longer word, as the oracle's regex finds it.
    assert!(has_hex_run(&format!("zz{}zz", &h[..32])));
    assert!(has_hex_run(&h.to_uppercase()));
    assert!(!has_hex_run("owner ok owner ok owner ok owner ok"));
    assert!(!has_hex_run(""));
}

#[test]
fn r1_storable_text_is_clean_under_the_scrubber_and_has_no_hex_run() {
    let h = hex("r328|store");
    let jwt = format!("eyJ{}.{}.{}", &h[..12], &h[12..24], &h[24..36]);
    assert!(storable_clean(&Raw::text("set the lab to 21.5")));
    assert!(!storable_clean(&Raw::text(&h)));
    assert!(!storable_clean(&Raw::text(&jwt)));
    assert!(!storable_clean(&Raw::text(&format!("Bearer {}", &h[..20]))));
    let nested = Raw::map(vec![("was", Raw::text(&jwt)), ("expect", Raw::Float(21.5))]);
    assert!(!storable_clean(&nested));
    let plain = Raw::map(vec![
        ("was", Raw::Float(20.0)),
        ("expect", Raw::Float(21.5)),
    ]);
    assert!(storable_clean(&plain));
}

#[test]
fn bad_owner_ack_refuses_pasted_secrets_and_keeps_the_plain_control() {
    let h = hex("r328|ack");
    let jwt = format!("eyJ{}.{}.{}", &h[..12], &h[12..24], &h[24..36]);
    assert!(!ack_ok(&h));
    assert!(!ack_ok(&jwt));
    assert!(!ack_ok(&format!("Bearer {}", &h[..20])));
    assert!(!ack_ok("   "));
    assert!(!ack_ok(&"a".repeat(65)));
    assert!(!ack_ok("ok\u{e9}"));
    assert!(ack_ok(&"owner ok ".repeat(8)[..64]));
    assert!(ack_ok("owner approves"));
}

#[test]
fn the_durable_tier_closure_rule_matches_the_design_table() {
    // No intent: nothing was sent.
    assert_eq!(
        closure_to_tier(None, false, false, false),
        Some("unapplied")
    );
    assert_eq!(
        closure_to_tier(Some("skipped_with_reason/stale_token"), false, false, false),
        Some("unapplied")
    );
    // A done closure is a confirmation.
    assert_eq!(
        closure_to_tier(Some("done/confirmed"), true, false, false),
        Some("confirmed")
    );
    // Revoked in flight before the send: unapplied; any other closure is started.
    assert_eq!(
        closure_to_tier(
            Some("pending_or_unknown/revoked_in_flight"),
            true,
            true,
            false
        ),
        Some("unapplied")
    );
    assert_eq!(
        closure_to_tier(
            Some("pending_or_unknown/revoked_in_flight"),
            true,
            false,
            false
        ),
        Some("started_unconfirmed")
    );
    assert_eq!(
        closure_to_tier(Some("missed_and_reported/unconfirmed"), true, false, false),
        Some("started_unconfirmed")
    );
    // An intent with no closure: open, unless the log is frozen by a revocation.
    assert_eq!(closure_to_tier(None, true, false, false), None);
    assert_eq!(
        closure_to_tier(None, true, false, true),
        Some("started_unconfirmed")
    );
}
