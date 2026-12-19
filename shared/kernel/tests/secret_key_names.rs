//! The structured key-name rule (work #306 simplification S2, review note N1): a sibling of the
//! free-text scrubber, never a change to it. `scrub_secrets` keeps its words (a log line's
//! `tokens=500` stays readable); `names_a_secret_key` judges a key of a structured document by
//! every word in it, counts the plural `tokens` as secret, and exempts only the exact paths a
//! caller names (`budget.max_tokens`).

use endora_kernel::secrets::{BUDGET_MAX_TOKENS, names_a_secret_key, scrub_secrets};

#[test]
fn the_free_text_scrubber_still_leaves_tokens_500_alone() {
    let line = "WARN monkey=3 bypass=true tokens=500 keyboard: ok";
    assert_eq!(scrub_secrets(line), line);
}

#[test]
fn a_key_is_secret_when_any_word_in_it_is() {
    for key in [
        "password",
        "db_password",
        "client_secret",
        "api_key",
        "apiKey",
        "x-api-key",
        "accessToken",
        "refresh_token",
        "token_count",
        "tokens",
        "max_tokens",
        "auth",
        "Authorization",
        "session.cookie",
        "credentials",
        "passwd",
        "pwd",
        "PRIVATE_KEY",
        "dbpassword",
        "mysecret",
    ] {
        assert!(names_a_secret_key(key, &[]), "{key} names a secret");
    }
}

#[test]
fn ordinary_keys_are_not_secret() {
    for key in [
        "monkey",
        "bypass",
        "keyboard",
        "turkey",
        "passage",
        "author",
        "max_conn",
        "idle_s",
        "log_level",
        "units",
        "extent",
        "job_index",
        "payload_sha256",
        "risks",
        "",
    ] {
        assert!(!names_a_secret_key(key, &[]), "{key} is not a secret");
    }
}

#[test]
fn only_the_exact_exempt_path_is_exempt() {
    assert_eq!(BUDGET_MAX_TOKENS, "budget.max_tokens");
    assert!(!names_a_secret_key(
        "budget.max_tokens",
        &[BUDGET_MAX_TOKENS]
    ));
    // Not exempt: the same key at another path, a longer path, a case change, no allowlist.
    assert!(names_a_secret_key("budget.max_tokens", &[]));
    assert!(names_a_secret_key("max_tokens", &[BUDGET_MAX_TOKENS]));
    assert!(names_a_secret_key("other.max_tokens", &[BUDGET_MAX_TOKENS]));
    assert!(names_a_secret_key(
        "outer.budget.max_tokens",
        &[BUDGET_MAX_TOKENS]
    ));
    assert!(names_a_secret_key(
        "Budget.Max_Tokens",
        &[BUDGET_MAX_TOKENS]
    ));
    assert!(names_a_secret_key("budget.api_key", &[BUDGET_MAX_TOKENS]));
}

#[test]
fn the_key_rule_is_judged_on_the_last_segment_of_a_path() {
    assert!(names_a_secret_key("outer.inner.password", &[]));
    assert!(!names_a_secret_key("password_policy_doc.length", &[]));
    assert!(names_a_secret_key("settings.token", &[]));
}

/// Parity with the free-text rule: every name whose `name=value` the log scrubber hides is also a
/// secret key. The key rule is a superset (it adds every-word checks and the plural `tokens`).
#[test]
fn every_name_the_free_text_scrubber_hides_is_a_secret_key() {
    let names = [
        "password",
        "db_password",
        "passwd",
        "secret",
        "client_secret",
        "token",
        "github_token",
        "apikey",
        "credential",
        "credentials",
        "pass",
        "pwd",
        "key",
        "x-api-key",
        "auth",
        "authorization",
        "cookie",
        "monkey",
        "bypass",
        "tokens",
        "keyboard",
        "level",
    ];
    let mut hidden = 0;
    for name in names {
        let line = format!("{name}=plainvalue");
        if scrub_secrets(&line) != line {
            hidden += 1;
            assert!(
                names_a_secret_key(name, &[]),
                "{name} is hidden in free text, so it must be a secret key"
            );
        }
    }
    assert!(hidden >= 15, "the free-text rule hid {hidden} names");
}
