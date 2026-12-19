//! The two pure edges of the runtime (Slice 7b.3): the strict JSON decoder that turns a source
//! body into the contract's `Raw` (big integers stay big, the first of repeated keys is never
//! guessed at, a lone surrogate or NaN is malformed, never "no events"), and the source URL
//! grammar with its scope rule (one fixed refusal code per case, in one fixed order, never
//! echoing the URL).

use std::net::IpAddr;

use endora_foundation::application::ports::{FetchFault, FetchResult};
use endora_foundation::domain::responsibility::{Raw, check_source};
use endora_foundation::domain::source_url::{SourceUrl, SourceUrlRefusal, ip_in_public_scope};
use endora_foundation::infrastructure::{MAX_DOCUMENT_DEPTH, decode_document};

fn ok(text: &str) -> Raw {
    decode_document(text.as_bytes()).unwrap_or_else(|e| panic!("{text}: {e:?}"))
}
fn err(bytes: &[u8]) -> FetchFault {
    decode_document(bytes).unwrap_err()
}

#[test]
fn a_document_decodes_to_raw_with_every_scalar_kind() {
    let raw =
        ok(r#" {"s":"aé😀\n","i":-42,"b":true,"n":null,"f":1.5e2,"l":[1,[2]],"m":{"k":"v"}} "#);
    assert_eq!(
        raw.get("s").unwrap().as_text().unwrap(),
        "a\u{e9}\u{1f600}\n"
    );
    assert_eq!(raw.get("i"), Some(&Raw::Int(-42)));
    assert_eq!(raw.get("b"), Some(&Raw::Bool(true)));
    assert_eq!(raw.get("n"), Some(&Raw::Null));
    assert_eq!(raw.get("f"), Some(&Raw::Float(150.0)));
    assert_eq!(
        raw.get("l"),
        Some(&Raw::List(vec![Raw::Int(1), Raw::List(vec![Raw::Int(2)])]))
    );
    assert_eq!(
        raw.get("m").unwrap().get("k").unwrap().as_text().unwrap(),
        "v"
    );
    // Key order is kept as written.
    let keys: Vec<&str> = raw
        .as_map()
        .unwrap()
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(keys, ["s", "i", "b", "n", "f", "l", "m"]);
}

#[test]
fn an_integer_past_64_bits_stays_an_integer() {
    let raw = ok(
        r#"{"big":123456789012345678901234567890,"neg":-9223372036854775809,"max":9223372036854775807}"#,
    );
    assert_eq!(
        raw.get("big"),
        Some(&Raw::BigInt("123456789012345678901234567890".into()))
    );
    assert_eq!(
        raw.get("neg"),
        Some(&Raw::BigInt("-9223372036854775809".into()))
    );
    assert_eq!(raw.get("max"), Some(&Raw::Int(i64::MAX)));
    assert_eq!(
        raw.get("big").unwrap().as_wide_int(),
        Some(123_456_789_012_345_678_901_234_567_890)
    );
}

#[test]
fn every_adversarial_body_has_its_one_fault_word() {
    let cases: Vec<(&[u8], FetchFault)> = vec![
        (br#"{"a":1,"a":2}"#, FetchFault::JsonDuplicateKey),
        (br#"{"a":{"b":1,"b":1}}"#, FetchFault::JsonDuplicateKey),
        (br#"{"a":NaN}"#, FetchFault::JsonNonFinite),
        (br#"{"a":Infinity}"#, FetchFault::JsonNonFinite),
        (br#"{"a":-Infinity}"#, FetchFault::JsonNonFinite),
        (br#"{"a":1e999}"#, FetchFault::JsonNonFinite),
        (br#"{"a":"\ud800"}"#, FetchFault::JsonLoneSurrogate),
        (br#"{"a":"\udc00x"}"#, FetchFault::JsonLoneSurrogate),
        (b"{\"a\":\"\xff\"}", FetchFault::JsonInvalidUtf8),
        (br#"[1,2]"#, FetchFault::DocumentNotObject),
        (br#""text""#, FetchFault::DocumentNotObject),
        (br#"{"a":1"#, FetchFault::JsonSyntax),
        (br#"{"a":1} x"#, FetchFault::JsonSyntax),
        (br#"{"a":01}"#, FetchFault::JsonSyntax),
        (br#"{"a":'x'}"#, FetchFault::JsonSyntax),
        (b"{\"a\":\"\x01\"}", FetchFault::JsonSyntax),
        (br#"{"a":1,}"#, FetchFault::JsonSyntax),
        (b"", FetchFault::JsonSyntax),
    ];
    for (body, want) in cases {
        assert_eq!(err(body), want, "{}", String::from_utf8_lossy(body));
    }
}

#[test]
fn nesting_deeper_than_the_limit_is_refused() {
    assert_eq!(MAX_DOCUMENT_DEPTH, 16);
    let at = |depth: usize| {
        let mut s = String::new();
        for _ in 0..depth - 1 {
            s.push_str("{\"a\":");
        }
        s.push_str("{}");
        for _ in 0..depth - 1 {
            s.push('}');
        }
        s
    };
    assert!(decode_document(at(16).as_bytes()).is_ok());
    assert_eq!(err(at(17).as_bytes()), FetchFault::JsonTooDeep);
    let deep_list = format!("{{\"a\":{}{}}}", "[".repeat(40), "]".repeat(40));
    assert_eq!(err(deep_list.as_bytes()), FetchFault::JsonTooDeep);
}

#[test]
fn a_malformed_answer_reaches_the_domain_as_schema_drift_and_unreachable_as_null() {
    assert_eq!(
        FetchResult::Malformed(FetchFault::JsonSyntax).into_raw(),
        Raw::List(vec![])
    );
    assert_eq!(
        FetchResult::Unreachable(FetchFault::Timeout).into_raw(),
        Raw::Null
    );
    let drift = check_source(
        &FetchResult::Malformed(FetchFault::JsonSyntax).into_raw(),
        10,
        60,
        "s",
    );
    assert_eq!(format!("{drift:?}"), "Unknown(SchemaDrift)");
}

#[test]
fn the_seventeen_fault_words_are_fixed_and_carry_no_server_text() {
    let words: Vec<&str> = FetchFault::ALL.iter().map(|f| f.code()).collect();
    assert_eq!(words.len(), 17);
    let mut sorted = words.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 17);
    for w in words {
        assert!(
            w.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
            "{w}"
        );
    }
}

// ---------------------------------------------------------------- source URLs

fn refusal(text: &str) -> SourceUrlRefusal {
    SourceUrl::parse(text).unwrap_err()
}

#[test]
fn a_public_https_url_parses_with_its_path() {
    let u = SourceUrl::parse("https://feeds.example.com/v1/feed.json?x=1").unwrap();
    assert_eq!(u.host(), "feeds.example.com");
    assert_eq!(u.port(), None);
    assert_eq!(u.as_str(), "https://feeds.example.com/v1/feed.json?x=1");
    let v6 = SourceUrl::parse("https://[2606:4700:4700::1111]:8443/feed").unwrap();
    assert_eq!(v6.port(), Some(8443));
}

/// A dotted IPv4 literal built at run time (fixtures never carry a private address as text).
fn v4(o: [u8; 4]) -> String {
    o.map(|x| x.to_string()).join(".")
}

/// A host under a local suffix, built at run time.
fn under(label: &str, suffix: &str) -> String {
    format!("https://{label}.{suffix}/")
}

#[test]
fn each_refusal_has_its_code_in_the_fixed_order() {
    let private = v4([192, 168, 1, 10]);
    let cases: Vec<(String, SourceUrlRefusal)> = vec![
        (
            "https://ex\u{e4}mple.com/".into(),
            SourceUrlRefusal::NotAscii,
        ),
        ("not a url".into(), SourceUrlRefusal::Syntax),
        ("https://".into(), SourceUrlRefusal::Syntax),
        ("ftp://example.com/".into(), SourceUrlRefusal::Scheme),
        ("file://host/etc/passwd".into(), SourceUrlRefusal::Scheme),
        (
            "https://example.com/#frag".into(),
            SourceUrlRefusal::Fragment,
        ),
        (
            "https://user:pw@example.com/".into(),
            SourceUrlRefusal::Userinfo,
        ),
        ("https://Example.com/".into(), SourceUrlRefusal::Host),
        ("https://exa_mple.com/".into(), SourceUrlRefusal::Host),
        ("https://[fe80::1%25eth0]/".into(), SourceUrlRefusal::Host),
        ("https://example.com:0/".into(), SourceUrlRefusal::Port),
        ("https://example.com:080/".into(), SourceUrlRefusal::Port),
        ("https://example.com:70000/".into(), SourceUrlRefusal::Port),
        ("https://localhost/".into(), SourceUrlRefusal::Scope),
        (under("printer", "local"), SourceUrlRefusal::Scope),
        (
            under("box", ["home", "arpa"].join(".").as_str()),
            SourceUrlRefusal::Scope,
        ),
        (under("db", "internal"), SourceUrlRefusal::Scope),
        (under("box", "lan"), SourceUrlRefusal::Scope),
        ("https://a.localhost/".into(), SourceUrlRefusal::Scope),
        ("https://127.0.0.1/".into(), SourceUrlRefusal::Scope),
        ("https://[::1]/".into(), SourceUrlRefusal::Scope),
        (format!("https://{private}/"), SourceUrlRefusal::Scope),
        (format!("http://{private}/"), SourceUrlRefusal::Scope),
        (
            "http://feeds.example.com/".into(),
            SourceUrlRefusal::Cleartext,
        ),
    ];
    for (text, want) in cases {
        assert_eq!(refusal(&text), want, "{text}");
    }
    let long = format!("https://example.com/{}", "a".repeat(512));
    assert_eq!(refusal(&long), SourceUrlRefusal::Syntax);
    // The order line of the spec, word for word.
    let order: Vec<&str> = SourceUrlRefusal::ORDER.iter().map(|r| r.code()).collect();
    assert_eq!(
        order.join(" > "),
        "SOURCE_URL_NOT_ASCII > SOURCE_URL_SYNTAX_REFUSED > SOURCE_URL_SCHEME_REFUSED > SOURCE_URL_FRAGMENT_REFUSED > SOURCE_URL_USERINFO_REFUSED > SOURCE_URL_HOST_REFUSED > SOURCE_URL_PORT_REFUSED > SOURCE_URL_SCOPE_REFUSED > SOURCE_URL_CLEARTEXT_REFUSED"
    );
    // No refusal echoes the URL.
    let hostile = "https://user:hunter2@example.com/";
    assert!(!format!("{:?}", refusal(hostile)).contains("hunter2"));
}

#[test]
fn every_non_public_address_is_out_of_scope() {
    let built = [
        v4([10, 1, 2, 3]),
        v4([172, 16, 0, 1]),
        v4([192, 168, 1, 10]),
        v4([100, 64, 0, 1]),
        v4([255, 255, 255, 255]),
        v4([198, 18, 0, 1]),
    ];
    let mapped = format!("::ffff:{}", v4([10, 0, 0, 1]));
    for a in built.iter().chain([&mapped]) {
        let ip: IpAddr = a.parse().unwrap();
        assert!(!ip_in_public_scope(ip), "{a} is not public");
    }
    let out = [
        "127.0.0.1",
        "169.254.1.1",
        "0.0.0.0",
        "224.0.0.1",
        "192.0.2.1",
        "198.51.100.7",
        "203.0.113.9",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd12::1",
        "ff02::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",
    ];
    for a in out {
        let ip: IpAddr = a.parse().unwrap();
        assert!(!ip_in_public_scope(ip), "{a} is not public");
    }
    let google = v4([8, 8, 4, 4]);
    for a in [
        "1.1.1.1",
        google.as_str(),
        "2606:4700:4700::1111",
        "::ffff:1.1.1.1",
    ] {
        let ip: IpAddr = a.parse().unwrap();
        assert!(ip_in_public_scope(ip), "{a} is public");
    }
}

#[test]
fn a_wide_object_decodes_in_order_and_a_late_repeat_is_still_found() {
    // Many short distinct keys (the decoder checks repeats with a set, not a pairwise scan).
    let keys: Vec<String> = (0..20_000).map(|i| format!("k{i}")).collect();
    let body = format!(
        "{{{}}}",
        keys.iter()
            .map(|k| format!("\"{k}\":0"))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(body.len() < 262_144);
    match ok(&body) {
        Raw::Map(pairs) => {
            assert_eq!(pairs.len(), 20_000);
            assert_eq!(pairs[0].0, "k0");
            assert_eq!(pairs[19_999].0, "k19999");
        }
        other => panic!("not a map: {other:?}"),
    }
    let repeat = format!("{},\"k7\":1}}", body.trim_end_matches('}'));
    assert_eq!(err(repeat.as_bytes()), FetchFault::JsonDuplicateKey);
}

// ---------------------------------------------------------------- local adapters never follow a link (R314 B2)

#[cfg(unix)]
mod links {
    use std::path::PathBuf;

    use endora_foundation::application::ports::{
        Delivery, DeliveryOutcome, DeliverySink, FetchFault, FetchResult, SourceFetcher,
    };
    use endora_foundation::infrastructure::{OutboxSink, SOURCE_BODY_CAP, SnapshotFileSource};

    fn scratch(name: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("links-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn db_of(dir: &std::path::Path) -> String {
        dir.join("core.db").to_str().unwrap().to_owned()
    }

    fn entries(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir).unwrap().count()
    }

    const DOC: &str = r#"{"schema":"feed-v1","generated_at":1,"events":[]}"#;

    fn delivery() -> Delivery {
        Delivery {
            responsibility: "rt-a".to_owned(),
            occurrence: "rt-a@1".to_owned(),
            key: "rt-a@1:new".to_owned(),
            kind: "new".to_owned(),
            channel: "chat".to_owned(),
            attempt: 1,
        }
    }

    #[test]
    fn a_linked_outbox_directory_is_refused_when_the_spool_is_opened() {
        let dir = scratch("outbox-open");
        let victim = dir.join("victim-outbox");
        std::fs::create_dir(&victim).unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("core.db.outbox")).unwrap();
        assert!(OutboxSink::beside(&db_of(&dir)).is_err());
        assert_eq!(entries(&victim), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_outbox_directory_swapped_for_a_link_is_refused_at_delivery() {
        let dir = scratch("outbox-swap");
        let victim = dir.join("victim-outbox");
        std::fs::create_dir(&victim).unwrap();
        let sink = OutboxSink::beside(&db_of(&dir)).unwrap();
        let spool = dir.join("core.db.outbox");
        std::fs::remove_dir(&spool).unwrap();
        std::os::unix::fs::symlink(&victim, &spool).unwrap();
        assert!(
            matches!(sink.deliver(&delivery()), DeliveryOutcome::Refused(_)),
            "a delivery through a link is refused"
        );
        assert_eq!(entries(&victim), 0, "nothing was written through the link");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_linked_sources_directory_is_refused() {
        let dir = scratch("sources-dir");
        let victim = dir.join("victim-sources");
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("feed.json"), DOC).unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("core.db.sources")).unwrap();
        let got = SnapshotFileSource::beside(&db_of(&dir)).fetch("feed");
        assert_eq!(got, FetchResult::Unreachable(FetchFault::NotConfigured));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_linked_source_file_is_refused() {
        let dir = scratch("sources-leaf");
        let sources = dir.join("core.db.sources");
        std::fs::create_dir(&sources).unwrap();
        std::fs::write(dir.join("outside.json"), DOC).unwrap();
        std::os::unix::fs::symlink(dir.join("outside.json"), sources.join("feed.json")).unwrap();
        let got = SnapshotFileSource::beside(&db_of(&dir)).fetch("feed");
        assert_eq!(got, FetchResult::Unreachable(FetchFault::NotConfigured));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_named_pipe_in_place_of_a_source_file_returns_at_once_and_is_refused() {
        let dir = scratch("sources-fifo");
        let sources = dir.join("core.db.sources");
        std::fs::create_dir(&sources).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(sources.join("feed.json"))
            .status()
            .unwrap();
        assert!(made.success());
        let (tx, rx) = std::sync::mpsc::channel();
        let db = db_of(&dir);
        std::thread::spawn(move || {
            let _ = tx.send(SnapshotFileSource::beside(&db).fetch("feed"));
        });
        let got = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the fetch must not block on a pipe");
        assert_eq!(got, FetchResult::Unreachable(FetchFault::NotConfigured));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_plain_source_file_reads_and_an_oversize_one_is_too_large() {
        let dir = scratch("sources-plain");
        let sources = dir.join("core.db.sources");
        std::fs::create_dir(&sources).unwrap();
        std::fs::write(sources.join("feed.json"), DOC).unwrap();
        let src = SnapshotFileSource::beside(&db_of(&dir));
        assert!(matches!(src.fetch("feed"), FetchResult::Document(_)));
        let big = vec![b' '; usize::try_from(SOURCE_BODY_CAP).unwrap() + 1];
        std::fs::write(sources.join("feed.json"), big).unwrap();
        assert_eq!(
            src.fetch("feed"),
            FetchResult::Unreachable(FetchFault::TooLarge)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
