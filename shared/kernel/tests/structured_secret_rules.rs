//! Work #322 (Slice 7g): the structured scrubber's kernel rules, hardened by the #308 re-check
//! advisories R2 and R3. `scrub_secrets` (free text) is untouched: `tokens=500` stays readable.
//! Credential-shaped test strings are built at run time, never written whole in this file.

use endora_kernel::secrets::{
    names_a_secret_key, names_a_secret_name, scrub_secrets, structured_secret_rules,
};

fn sk() -> String {
    format!("{}{}", "sk-", "Zq7Lm2Xv9Bn4Tr8Wy3Kd".repeat(2))
}

fn aws() -> String {
    format!("{}{}", "AKIA", "ABCDEFGH23456789")
}

#[test]
fn the_free_text_rule_is_unchanged() {
    let line = "WARN monkey=3 bypass=true tokens=500 keyboard: ok";
    assert_eq!(scrub_secrets(line), line);
}

#[test]
fn r2_a_secret_ending_counts_per_word_and_after_a_digit_suffix() {
    for name in [
        "dbpassword2",
        "dbpassword_extra",
        "dbpassword2_extra",
        "extra-dbpassword2",
        "my_clientsecret3_value",
        "apiToken3",
        "ClientSecret2",
        "token2",
        "AuthToken2",
        "x-privatekey9-id",
    ] {
        assert!(names_a_secret_name(name), "{name} names a secret");
    }
}

#[test]
fn acronym_runs_and_camel_case_split_into_words() {
    for name in [
        "HTTPAuth",
        "AWSKey",
        "DBPass",
        "HTTPCookie",
        "HTTPBearer",
        "OAuth2Key",
        "SSHPrivateKey",
        "HTTP2Key",
        "secretKey",
        "passphrase",
    ] {
        assert!(names_a_secret_name(name), "{name} names a secret");
    }
    for name in [
        "HTTPServer",
        "HTMLParser",
        "PassengerCount",
        "KeyboardLayout",
        "monkey",
        "bypass",
        "keyboard",
        "authority",
        "tokenizer",
        "turkey",
        "passenger",
        "compass",
        "asset_id",
        "net_quantity",
        "voltage_mv",
        "",
    ] {
        assert!(!names_a_secret_name(name), "{name} is not a secret");
    }
}

#[test]
fn the_path_rule_still_judges_the_last_segment_and_the_exact_exemption() {
    assert!(!names_a_secret_key("password_policy_doc.length", &[]));
    assert!(names_a_secret_key("outer.dbpassword2_extra", &[]));
    assert!(!names_a_secret_key(
        "budget.max_tokens",
        &["budget.max_tokens"]
    ));
    assert!(names_a_secret_key("budget.max_tokens", &[]));
}

#[test]
fn r2_bearer_glued_to_a_name_by_equals_is_caught_and_keeps_its_padding() {
    let cred = format!("{}{}", "abc+def/ghi", "jklmnop12==");
    for text in [
        format!("token=Bearer {cred}"),
        format!("Authorization: Bearer {cred}"),
        format!("x token=bearer {cred} y"),
    ] {
        assert_eq!(structured_secret_rules(&text), ["bearer_token"], "{text}");
    }
    assert!(structured_secret_rules("token=Bearer short").is_empty());
    assert!(structured_secret_rules("a=b Bearer").is_empty());
}

/// The seam of #317 (Slice 7d) and #322 (Slice 7g): the words of a name judged run together with the
/// digits of each word dropped, and the 7d long words `passwords` and `sessionid`, stay secret.
#[test]
fn the_slice_7d_run_together_names_stay_secret_beside_the_7g_rule() {
    for key in [
        "session_1_id",
        "session-2-id",
        "sessionId",
        "pass_1_word",
        "passwords",
        "Passwords2",
        "x_passwords_v2",
        "pass_word",
        "private_key",
    ] {
        assert!(names_a_secret_name(key), "{key} names a secret");
        assert!(names_a_secret_key(key, &[]), "{key} names a secret key");
    }
    for key in [
        "session",
        "sessions",
        "session_count",
        "passenger",
        "keyboard",
    ] {
        assert!(!names_a_secret_name(key), "{key} is not a secret");
    }
}

/// B1 of the #322 rebase re-check: a secret word with an upper-case run before a lower-case letter
/// (`KEYs`, `SECRETs`, `SESSIONId`, `PASSword`) must stay secret as on #317, where a name was split
/// only at camelCase and never inside an upper-case run. The acronym split of #322 must not hide it.
#[test]
fn the_slice_7d_names_with_an_upper_case_run_before_a_lower_case_letter_stay_secret() {
    let secret = [
        "API_KEYs",
        "SSH_KEYs",
        "TLS_KEYs",
        "DB_SECRETs",
        "USER_COOKIEs",
        "TOKENs_extra",
        "PASSWORDs_list",
        "SESSIONId_extra",
        "SESSIONId_v2",
        "PASSword_extra",
        "CREDENTIALs_map",
    ];
    let missed: Vec<&str> = secret
        .into_iter()
        .filter(|key| {
            !(names_a_secret_name(key)
                && names_a_secret_key(key, &[])
                && names_a_secret_key(&format!("config.{key}"), &[]))
        })
        .collect();
    assert!(
        missed.is_empty(),
        "names a secret but not flagged: {missed:?}"
    );
    for key in [
        "IDs",
        "URLs",
        "API_URLs",
        "HTTPs",
        "HTTPServer",
        "HTMLParser",
        "PassengerCount",
        "KeyboardLayout",
    ] {
        assert!(!names_a_secret_name(key), "{key} is not a secret");
        assert!(!names_a_secret_key(key, &[]), "{key} is not a secret key");
    }
}

#[test]
fn r3_every_link_in_a_text_is_judged_for_credentials() {
    let creds = format!("https://user:{}@host.example.invalid/p", "hunter2synthetic");
    let clean = "https://host.example.invalid/path?a=1";
    assert_eq!(
        structured_secret_rules(&format!("{clean} then {creds}")),
        ["url_credentials"]
    );
    assert_eq!(
        structured_secret_rules(&format!("{clean} {clean} {creds}")),
        ["url_credentials"]
    );
    assert!(structured_secret_rules(&format!("{clean} and {clean}")).is_empty());
    assert!(
        structured_secret_rules("ftp://@host and https://host.example.invalid:8080/").is_empty()
    );
}

#[test]
fn credential_shapes_and_the_private_key_header_have_rule_names() {
    let pem = format!("{}{}{}", "-----", "BEGIN ", "PRIVATE KEY-----");
    assert_eq!(structured_secret_rules(&pem.to_lowercase()), ["pem_header"]);
    assert_eq!(
        structured_secret_rules(&format!("see {} ok", aws())),
        ["aws_key"]
    );
    assert_eq!(
        structured_secret_rules(&format!("see {} ok", sk())),
        ["api_key_shape"]
    );
    assert_eq!(
        structured_secret_rules(&format!("{} and {}", sk(), aws())),
        ["api_key_shape", "aws_key"]
    );
    assert!(structured_secret_rules("voltage_mv 3000, CR123A").is_empty());
}
