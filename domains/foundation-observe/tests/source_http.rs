//! `HttpJsonSource` (Slice 7b.3): one GET, a global timeout, no redirect, a body cap checked while
//! reading, a scope check on every resolved address, strict JSON. Every server here is an
//! ephemeral `127.0.0.1:0` listener in this process; nothing leaves the machine.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use endora_foundation::application::ports::{FetchFault, FetchResult, SourceFetcher};
use endora_foundation::domain::responsibility::Raw;
use endora_foundation_observe::source_http::{BODY_CAP, HttpJsonSource};

/// One loopback server: answers every connection with `reply` (after `delay`), counts hits and
/// keeps the request heads it read.
struct Server {
    port: u16,
    hits: Arc<AtomicUsize>,
    heads: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start(reply: Vec<u8>, delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let heads = Arc::new(Mutex::new(Vec::new()));
        let (h, hd) = (Arc::clone(&hits), Arc::clone(&heads));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { return };
                h.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0_u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                hd.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                thread::sleep(delay);
                let _ = s.write_all(&reply);
                let _ = s.flush();
            }
        });
        Self { port, hits, heads }
    }
    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

fn http(status: &str, ctype: &str, body: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(body);
    v
}

const DOC: &[u8] = br#"{"schema":"feed-v1","generated_at":1,"events":[]}"#;
const TOKEN_PARTS: [&str; 3] = ["tok", "en-canary-", "7f3a"];

fn token() -> String {
    TOKEN_PARTS.concat()
}

fn source(url: &str, cap: u64) -> HttpJsonSource {
    HttpJsonSource::for_tests(
        vec![("feed".to_owned(), url.to_owned(), Some(token()))],
        false,
        Duration::from_secs(1),
        cap,
    )
}

fn loopback(url: &str) -> HttpJsonSource {
    HttpJsonSource::for_tests(
        vec![("feed".to_owned(), url.to_owned(), Some(token()))],
        true,
        Duration::from_secs(1),
        BODY_CAP,
    )
}

#[test]
fn a_valid_document_decodes_once_with_the_token_in_its_header_only() {
    let s = Server::start(
        http("200 OK", "application/json; charset=utf-8", DOC),
        Duration::ZERO,
    );
    let src = loopback(&s.url("/feed"));
    let got = src.fetch("feed");
    let FetchResult::Document(raw) = got else {
        panic!("{got:?}")
    };
    assert_eq!(raw.get("generated_at"), Some(&Raw::Int(1)));
    assert_eq!(
        src.parse_count(),
        1,
        "positive control: a valid body is parsed once"
    );
    let head = s.heads.lock().unwrap()[0].clone();
    assert!(head.starts_with("GET /feed HTTP/1.1"), "{head}");
    assert!(
        head.to_ascii_lowercase()
            .contains("accept: application/json")
    );
    assert!(head.contains(&format!("Bearer {}", token())));
    assert!(
        !format!("{src:?}").contains(&token()),
        "Debug never shows the token"
    );
}

#[test]
fn an_unconfigured_source_name_is_not_fetched() {
    let s = Server::start(http("200 OK", "application/json", DOC), Duration::ZERO);
    let src = loopback(&s.url("/feed"));
    assert_eq!(
        src.fetch("other"),
        FetchResult::Unreachable(FetchFault::NotConfigured)
    );
    assert_eq!(s.hits(), 0);
}

#[test]
fn a_redirect_is_refused_and_its_target_never_contacted() {
    let target = Server::start(http("200 OK", "application/json", DOC), Duration::ZERO);
    let reply = format!(
        "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        target.url("/feed")
    );
    let s = Server::start(reply.into_bytes(), Duration::ZERO);
    let src = loopback(&s.url("/feed"));
    assert_eq!(
        src.fetch("feed"),
        FetchResult::Unreachable(FetchFault::RedirectRefused)
    );
    assert_eq!(target.hits(), 0);
    assert_eq!(src.parse_count(), 0);
}

#[test]
fn an_oversize_body_ends_at_the_cap_and_is_never_parsed() {
    let mut big = b"{\"pad\":\"".to_vec();
    big.extend(std::iter::repeat_n(b'a', 300_000));
    big.extend_from_slice(b"\"}");
    // By declared length.
    let s = Server::start(http("200 OK", "application/json", &big), Duration::ZERO);
    let src = loopback(&s.url("/feed"));
    assert_eq!(
        src.fetch("feed"),
        FetchResult::Unreachable(FetchFault::TooLarge)
    );
    assert_eq!(src.parse_count(), 0);
    // Chunked, no declared length.
    let mut chunked =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            .to_vec();
    for part in big.chunks(8192) {
        chunked.extend(format!("{:x}\r\n", part.len()).into_bytes());
        chunked.extend_from_slice(part);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let c = Server::start(chunked.clone(), Duration::ZERO);
    let src = loopback(&c.url("/feed"));
    assert_eq!(
        src.fetch("feed"),
        FetchResult::Unreachable(FetchFault::TooLarge)
    );
    assert_eq!(src.parse_count(), 0);
    // Mutation control: with the cap lifted the same body reaches the parser.
    let m = Server::start(chunked, Duration::ZERO);
    let lifted = HttpJsonSource::for_tests(
        vec![("feed".to_owned(), m.url("/feed"), None)],
        true,
        Duration::from_secs(2),
        10_000_000,
    );
    assert!(matches!(lifted.fetch("feed"), FetchResult::Document(_)));
    assert!(lifted.parse_count() > 0);
}

#[test]
fn every_failure_mode_has_its_fault_word() {
    let cases: Vec<(Vec<u8>, FetchResult)> = vec![
        (
            http("500 Internal Server Error", "application/json", DOC),
            FetchResult::Unreachable(FetchFault::Status),
        ),
        (
            http("404 Not Found", "text/plain", b"secret server text"),
            FetchResult::Unreachable(FetchFault::Status),
        ),
        (
            http("200 OK", "text/html", DOC),
            FetchResult::Malformed(FetchFault::ContentType),
        ),
        (
            http("200 OK", "application/json", b"{\"a\":"),
            FetchResult::Malformed(FetchFault::JsonSyntax),
        ),
        (
            http("200 OK", "application/json", br#"{"a":1,"a":2}"#),
            FetchResult::Malformed(FetchFault::JsonDuplicateKey),
        ),
        (
            http("200 OK", "application/json", br#"{"a":NaN}"#),
            FetchResult::Malformed(FetchFault::JsonNonFinite),
        ),
        (
            http("200 OK", "application/json", br#"{"a":"\ud800"}"#),
            FetchResult::Malformed(FetchFault::JsonLoneSurrogate),
        ),
        (
            http("200 OK", "application/json", b"[1]"),
            FetchResult::Malformed(FetchFault::DocumentNotObject),
        ),
    ];
    for (reply, want) in cases {
        let s = Server::start(reply, Duration::ZERO);
        let src = loopback(&s.url("/feed"));
        let got = src.fetch("feed");
        assert_eq!(got, want);
        assert!(!format!("{got:?}").contains("secret"));
    }
}

#[test]
fn a_slow_source_times_out_and_a_closed_port_is_unreachable() {
    let slow = Server::start(
        http("200 OK", "application/json", DOC),
        Duration::from_secs(3),
    );
    let src = loopback(&slow.url("/feed"));
    assert_eq!(
        src.fetch("feed"),
        FetchResult::Unreachable(FetchFault::Timeout)
    );
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let src = loopback(&format!("http://127.0.0.1:{port}/feed"));
    assert_eq!(
        src.fetch("feed"),
        FetchResult::Unreachable(FetchFault::Connect)
    );
}

#[test]
fn the_resolver_refuses_a_loopback_address_before_connecting() {
    let s = Server::start(http("200 OK", "application/json", DOC), Duration::ZERO);
    // Scope enforced (the production rule), cleartext allowed only so a loopback test can run.
    let src = source(&s.url("/feed"), BODY_CAP);
    assert_eq!(
        src.fetch("feed"),
        FetchResult::Unreachable(FetchFault::UrlRefused)
    );
    assert_eq!(s.hits(), 0, "the address checked is the address connected");
}

#[test]
fn the_production_constructor_refuses_cleartext_and_private_urls() {
    let private = format!(
        "https://{}/feed",
        [192, 168, 1, 10].map(|o: u8| o.to_string()).join(".")
    );
    for url in [
        "http://feeds.example.com/feed",
        "https://127.0.0.1/feed",
        "https://localhost/feed",
        private.as_str(),
    ] {
        let e = HttpJsonSource::new(vec![("feed".to_owned(), url.to_owned(), None)]).unwrap_err();
        assert!(e.starts_with("SOURCE_URL_"), "{url}: {e}");
        assert!(
            !e.contains("example") && !e.contains("feed"),
            "never echoes the URL"
        );
    }
    assert!(
        HttpJsonSource::new(vec![(
            "feed".to_owned(),
            "https://feeds.example.com/feed".to_owned(),
            None
        )])
        .is_ok()
    );
}

#[test]
fn the_locked_ureq_is_pinned_because_the_resolver_hook_is_unversioned() {
    let lock = include_str!("../../../Cargo.lock");
    let entry = lock
        .split("[[package]]")
        .find(|p| p.contains("\nname = \"ureq\"\n"))
        .expect("ureq is locked");
    assert!(entry.contains("\nversion = \"3.4.2\"\n"), "{entry}");
    let src = include_str!("../src/source_http.rs");
    assert!(src.contains("proxy(None)"));
    assert!(src.contains("max_redirects(0)"));
    assert!(src.contains("http_status_as_error(false)"));
    assert!(src.contains("max_redirects_will_error(false)"));
}
