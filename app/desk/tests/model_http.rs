//! The loopback-only OpenAI-compatible client the advisor asks through.

mod common;
use common::{Mock, MockModel};
use endora_desk::model_http::OpenAiCompat;
use endora_desk::ports::AdvisoryModel;
use endora_foundation::application::DiagnosisModel;
use std::time::Duration;

fn client(addr: &str, reasoning_none: bool) -> OpenAiCompat {
    OpenAiCompat::new("arm", addr, "model-x", reasoning_none)
        .unwrap()
        .with_timeouts(Duration::from_secs(2), Duration::from_secs(3))
}

#[test]
fn only_a_loopback_endpoint_is_accepted() {
    for ok in [
        "127.0.0.1:11437",
        "127.0.0.1:1",
        "localhost:11434",
        "[::1]:11434",
    ] {
        assert!(OpenAiCompat::new("a", ok, "m", false).is_ok(), "{ok}");
    }
    for bad in [
        "198.51.100.10:11434",
        "203.0.113.10:80",
        "0.0.0.0:11434",
        "example.com:80",
        "api.openai.com:443",
        "127.0.0.1",
        "127.0.0.1:0x50",
        "http://127.0.0.1:80",
        "127.0.0.1:80/v1",
        "",
    ] {
        assert!(OpenAiCompat::new("a", bad, "m", false).is_err(), "{bad}");
    }
}

#[test]
fn it_posts_one_chat_completion_and_returns_the_content_and_counts_tokens() {
    let m = MockModel::start(|_| Mock::Content("hello there".into()));
    let c = client(&m.addr, true);
    assert_eq!(c.ask("why did it fail?").unwrap(), "hello there");
    let b = &m.bodies.lock().unwrap()[0];
    assert_eq!(b["model"], "model-x");
    assert_eq!(b["messages"][0]["role"], "user");
    assert_eq!(b["messages"][0]["content"], "why did it fail?");
    assert_eq!(b["temperature"], 0);
    assert_eq!(b["seed"], 7);
    assert_eq!(b["max_tokens"], 800);
    assert_eq!(b["reasoning_effort"], "none");
    assert_eq!(b["stream"], false);
    let u = c.take_usage();
    assert_eq!(
        (u.calls, u.prompt_tokens, u.completion_tokens),
        (1, 100, 20)
    );
    assert_eq!(c.take_usage().calls, 0, "taking resets it");
    assert_eq!(c.label(), "arm");
}

#[test]
fn reasoning_effort_is_only_sent_when_the_arm_asks_for_it() {
    let m = MockModel::start(|_| Mock::Content("x".into()));
    client(&m.addr, false).ask("p").unwrap();
    assert!(
        m.bodies.lock().unwrap()[0]
            .get("reasoning_effort")
            .is_none()
    );
}

#[test]
fn enable_thinking_false_is_only_sent_when_the_arm_asks_for_it() {
    let m = MockModel::start(|_| Mock::Content("x".into()));
    client(&m.addr, false)
        .with_no_thinking(true)
        .ask("p")
        .unwrap();
    client(&m.addr, true)
        .with_no_thinking(true)
        .ask("p")
        .unwrap();
    client(&m.addr, false).ask("p").unwrap();
    let bodies = m.bodies.lock().unwrap();
    assert_eq!(bodies[0]["enable_thinking"], false);
    assert!(bodies[0].get("reasoning_effort").is_none());
    assert_eq!(bodies[1]["enable_thinking"], false);
    assert_eq!(bodies[1]["reasoning_effort"], "none");
    assert!(bodies[2].get("enable_thinking").is_none());
}

#[test]
fn a_chunked_reply_is_read_whole() {
    let json = serde_json::json!({"choices":[{"message":{"content":"chunky"}}]}).to_string();
    let (a, b) = json.split_at(10);
    let raw = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n{:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
        a.len(),
        b.len()
    );
    let m = MockModel::start(move |_| Mock::Raw(raw.clone()));
    assert_eq!(client(&m.addr, false).ask("p").unwrap(), "chunky");
}

#[test]
fn every_kind_of_failure_is_an_error_not_a_panic_and_not_an_answer() {
    let cases: Vec<(&str, Mock)> = vec![
        ("500", Mock::Raw("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nboom".into())),
        ("redirect", Mock::Raw("HTTP/1.1 302 Found\r\nLocation: http://example.com/\r\nContent-Length: 0\r\n\r\n".into())),
        ("not json", Mock::Raw("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnope".into())),
        ("no choices", Mock::Raw("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".into())),
        ("content not text", Mock::Raw("HTTP/1.1 200 OK\r\nContent-Length: 37\r\n\r\n{\"choices\":[{\"message\":{\"content\":7}}]}".into())),
        ("garbage", Mock::Raw("not http at all".into())),
        ("hangup", Mock::Hangup),
    ];
    for (name, mock) in cases {
        let mock = std::sync::Mutex::new(Some(mock));
        let m = MockModel::start(move |_| mock.lock().unwrap().take().unwrap_or(Mock::Hangup));
        assert!(client(&m.addr, false).ask("p").is_err(), "{name}");
    }
    // Nothing listening.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    drop(l);
    assert!(client(&addr, false).ask("p").is_err());
}

#[test]
fn an_oversized_reply_is_refused() {
    let big = "x".repeat(2 * 1024 * 1024);
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{big}",
        big.len()
    );
    let m = MockModel::start(move |_| Mock::Raw(raw.clone()));
    let e = client(&m.addr, false).ask("p").unwrap_err();
    assert!(e.contains("too large"), "{e}");
}
