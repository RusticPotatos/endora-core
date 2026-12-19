//! `HttpDeliverySink`: the owner-reserved webhook `DeliverySink` of the responsibility runtime
//! (Slice 7b.3, ADR 0152 and 0158). It lives in the composition root, never in a domain crate,
//! and no command constructs it: turning it on for a real host is the owner's decision.
//!
//! One POST of a fixed JSON body (schema `responsibility-delivery-v1`: the delivery fields only)
//! with `Idempotency-Key: KEY`; the receiver must dedupe on the key alone, whatever channel route
//! it came by. The agent is the source adapter's (10 s global timeout, zero redirects, https only,
//! no proxy, every address in public scope) with `http_status_as_error(false)`, so the body
//! (capped at 16 KiB) is read on every status. Answers: 200 `{"status":"delivered"}` or
//! `{"status":"duplicate"}` confirm; any 4xx is a refusal (nothing was taken); a 503 whose body
//! says `refused` is a refusal; a connection that never opened is a refusal (nothing was sent);
//! everything else after the send is uncertain and never treated as success.

use std::fmt;
use std::io::ErrorKind;
use std::time::Duration;

use endora_foundation::application::ports::{
    Delivery, DeliveryFault, DeliveryOutcome, DeliverySink,
};
use endora_foundation::domain::source_url::SourceUrl;
use endora_foundation_observe::source_http::{TIMEOUT, scoped_agent};

/// The schema word of every request body.
pub const DELIVERY_SCHEMA: &str = "responsibility-delivery-v1";
/// The largest answer body read, in bytes.
const ANSWER_CAP: u64 = 16_384;

/// The webhook sink.
pub struct HttpDeliverySink {
    url: String,
    token: Option<String>,
    cleartext_ok: bool,
    loopback_ok: bool,
    timeout: Duration,
}

impl fmt::Debug for HttpDeliverySink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpDeliverySink")
            .field("token", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl HttpDeliverySink {
    /// A sink for `url`, which must pass the source URL rules (https, public scope).
    ///
    /// # Errors
    /// The `SOURCE_URL_*` code of the refusal (the URL is never echoed).
    pub fn new(url: &str, token: Option<String>) -> Result<Self, String> {
        let url = SourceUrl::parse(url).map_err(|r| r.code().to_owned())?;
        Ok(Self {
            url: url.as_str().to_owned(),
            token,
            cleartext_ok: false,
            loopback_ok: false,
            timeout: TIMEOUT,
        })
    }

    fn body(d: &Delivery) -> String {
        let mut m = serde_json::Map::new();
        m.insert("attempt".into(), d.attempt.into());
        m.insert("channel".into(), d.channel.clone().into());
        m.insert("key".into(), d.key.clone().into());
        m.insert("kind".into(), d.kind.clone().into());
        m.insert("occurrence".into(), d.occurrence.clone().into());
        m.insert("responsibility".into(), d.responsibility.clone().into());
        m.insert("schema".into(), DELIVERY_SCHEMA.into());
        serde_json::Value::Object(m).to_string()
    }
}

/// What a transport error means for a delivery: before the connection opened nothing was sent.
fn outcome_of(e: &ureq::Error) -> DeliveryOutcome {
    use ureq::Timeout as T;
    match e {
        ureq::Error::Timeout(T::Resolve | T::Connect) => {
            DeliveryOutcome::Refused(DeliveryFault::Connect)
        }
        ureq::Error::Timeout(_) => DeliveryOutcome::Uncertain(DeliveryFault::Timeout),
        ureq::Error::Io(io) if io.kind() == ErrorKind::PermissionDenied => {
            DeliveryOutcome::Refused(DeliveryFault::UrlRefused)
        }
        ureq::Error::Io(io)
            if matches!(
                io.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::AddrNotAvailable
            ) =>
        {
            DeliveryOutcome::Refused(DeliveryFault::Connect)
        }
        ureq::Error::ConnectionFailed | ureq::Error::HostNotFound => {
            DeliveryOutcome::Refused(DeliveryFault::Connect)
        }
        ureq::Error::RequireHttpsOnly(_) | ureq::Error::BadUri(_) => {
            DeliveryOutcome::Refused(DeliveryFault::UrlRefused)
        }
        _ => DeliveryOutcome::Uncertain(DeliveryFault::Transport),
    }
}

fn answer_status(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    v.get("status")?.as_str().map(str::to_owned)
}

impl DeliverySink for HttpDeliverySink {
    fn deliver(&self, d: &Delivery) -> DeliveryOutcome {
        let key_ok =
            (1..=128).contains(&d.key.len()) && d.key.bytes().all(|b| (0x20..=0x7E).contains(&b));
        if !key_ok {
            return DeliveryOutcome::Refused(DeliveryFault::KeyRefused);
        }
        let agent = scoped_agent(self.timeout, self.cleartext_ok, self.loopback_ok);
        let mut req = agent
            .post(&self.url)
            .header("Content-Type", "application/json")
            .header("Idempotency-Key", d.key.as_str());
        if let Some(token) = &self.token {
            req = req.header("Authorization", format!("Bearer {token}"));
        }
        let mut resp = match req.send(Self::body(d)) {
            Ok(r) => r,
            Err(e) => return outcome_of(&e),
        };
        let status = resp.status().as_u16();
        if (400..500).contains(&status) {
            return DeliveryOutcome::Refused(DeliveryFault::Refused);
        }
        let Ok(body) = resp
            .body_mut()
            .with_config()
            .limit(ANSWER_CAP)
            .read_to_vec()
        else {
            return DeliveryOutcome::Uncertain(DeliveryFault::Unreadable);
        };
        let said = answer_status(&body);
        match (status, said.as_deref()) {
            (200, Some("delivered")) => DeliveryOutcome::Delivered,
            (200, Some("duplicate")) => DeliveryOutcome::Duplicate,
            (200, _) => DeliveryOutcome::Uncertain(DeliveryFault::Unreadable),
            (503, Some("refused")) => DeliveryOutcome::Refused(DeliveryFault::Refused),
            _ => DeliveryOutcome::Uncertain(DeliveryFault::Status),
        }
    }
}

#[cfg(test)]
mod tests {
    //! Every receiver here is an ephemeral `127.0.0.1:0` listener in this process.
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use super::*;

    struct Receiver {
        port: u16,
        hits: Arc<AtomicUsize>,
        requests: Arc<Mutex<Vec<String>>>,
    }

    impl Receiver {
        fn start(reply: Vec<u8>, delay: Duration) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let hits = Arc::new(AtomicUsize::new(0));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let (h, r) = (Arc::clone(&hits), Arc::clone(&requests));
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut s) = stream else { return };
                    h.fetch_add(1, Ordering::SeqCst);
                    s.set_read_timeout(Some(Duration::from_millis(300)))
                        .unwrap();
                    let mut got = Vec::new();
                    let mut buf = [0_u8; 4096];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        got.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&got);
                        if let Some((head, body)) = text.split_once("\r\n\r\n") {
                            let len = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                                })
                                .unwrap_or(0);
                            if body.len() >= len {
                                break;
                            }
                        }
                    }
                    r.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&got).into_owned());
                    thread::sleep(delay);
                    let _ = s.write_all(&reply);
                }
            });
            Self {
                port,
                hits,
                requests,
            }
        }
        fn url(&self) -> String {
            format!("http://127.0.0.1:{}/hook", self.port)
        }
    }

    fn reply(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn token() -> String {
        ["tok", "en-canary-", "51nk"].concat()
    }

    fn sink(url: String) -> HttpDeliverySink {
        HttpDeliverySink {
            url,
            token: Some(token()),
            cleartext_ok: true,
            loopback_ok: true,
            timeout: Duration::from_secs(1),
        }
    }

    fn delivery() -> Delivery {
        Delivery {
            responsibility: "rt-a".into(),
            occurrence: "rt-a@1799539200".into(),
            key: "e1:0123456789ab".into(),
            kind: "new".into(),
            channel: "chat".into(),
            attempt: 1,
        }
    }

    #[test]
    fn a_confirmation_maps_to_delivered_or_duplicate_with_the_key_header() {
        let r = Receiver::start(reply("200 OK", r#"{"status":"delivered"}"#), Duration::ZERO);
        assert_eq!(
            sink(r.url()).deliver(&delivery()),
            DeliveryOutcome::Delivered
        );
        let req = r.requests.lock().unwrap()[0].clone();
        assert!(req.starts_with("POST /hook HTTP/1.1"), "{req}");
        assert!(
            req.contains("Idempotency-Key: e1:0123456789ab")
                || req.contains("idempotency-key: e1:0123456789ab")
        );
        assert!(req.contains(&format!("Bearer {}", token())));
        assert!(req.contains(r#""schema":"responsibility-delivery-v1""#));
        let body = req.split_once("\r\n\r\n").unwrap().1;
        assert!(!body.contains(&token()), "the token is never in the body");
        let d = Receiver::start(reply("200 OK", r#"{"status":"duplicate"}"#), Duration::ZERO);
        assert_eq!(
            sink(d.url()).deliver(&delivery()),
            DeliveryOutcome::Duplicate
        );
    }

    #[test]
    fn a_4xx_is_refused_whatever_the_body_and_a_503_only_when_it_says_so() {
        for (status, body, want) in [
            (
                "400 Bad Request",
                "{}",
                DeliveryOutcome::Refused(DeliveryFault::Refused),
            ),
            (
                "409 Conflict",
                r#"{"status":"delivered"}"#,
                DeliveryOutcome::Refused(DeliveryFault::Refused),
            ),
            (
                "503 Service Unavailable",
                r#"{"status":"refused"}"#,
                DeliveryOutcome::Refused(DeliveryFault::Refused),
            ),
            (
                "503 Service Unavailable",
                "{}",
                DeliveryOutcome::Uncertain(DeliveryFault::Status),
            ),
            (
                "500 Internal Server Error",
                "boom",
                DeliveryOutcome::Uncertain(DeliveryFault::Status),
            ),
            (
                "200 OK",
                "not json",
                DeliveryOutcome::Uncertain(DeliveryFault::Unreadable),
            ),
        ] {
            let r = Receiver::start(reply(status, body), Duration::ZERO);
            assert_eq!(sink(r.url()).deliver(&delivery()), want, "{status} {body}");
        }
    }

    #[test]
    fn a_closed_port_is_refused_and_a_silent_receiver_is_uncertain() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        assert_eq!(
            sink(format!("http://127.0.0.1:{port}/hook")).deliver(&delivery()),
            DeliveryOutcome::Refused(DeliveryFault::Connect)
        );
        let slow = Receiver::start(
            reply("200 OK", r#"{"status":"delivered"}"#),
            Duration::from_secs(3),
        );
        assert_eq!(
            sink(slow.url()).deliver(&delivery()),
            DeliveryOutcome::Uncertain(DeliveryFault::Timeout)
        );
    }

    #[test]
    fn a_redirect_is_not_followed() {
        let target = Receiver::start(reply("200 OK", r#"{"status":"delivered"}"#), Duration::ZERO);
        let moved = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            target.url()
        );
        let r = Receiver::start(moved.into_bytes(), Duration::ZERO);
        assert_eq!(
            sink(r.url()).deliver(&delivery()),
            DeliveryOutcome::Uncertain(DeliveryFault::Status)
        );
        assert_eq!(target.hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_address_scope_holds_for_the_sink_too() {
        let r = Receiver::start(reply("200 OK", r#"{"status":"delivered"}"#), Duration::ZERO);
        let scoped = HttpDeliverySink {
            loopback_ok: false,
            ..sink(r.url())
        };
        assert_eq!(
            scoped.deliver(&delivery()),
            DeliveryOutcome::Refused(DeliveryFault::UrlRefused)
        );
        assert_eq!(r.hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_constructor_refuses_cleartext_and_private_urls_and_never_shows_the_token() {
        let private = format!(
            "https://{}/x",
            [10, 0, 0, 1].map(|o: u8| o.to_string()).join(".")
        );
        for url in [
            "http://hooks.example.com/x",
            private.as_str(),
            "https://localhost/x",
        ] {
            let e = HttpDeliverySink::new(url, None).unwrap_err();
            assert!(e.starts_with("SOURCE_URL_"), "{e}");
        }
        let s = HttpDeliverySink::new("https://hooks.example.com/x", Some(token())).unwrap();
        assert!(!format!("{s:?}").contains(&token()));
        let bad = Delivery {
            key: "a\nb".into(),
            ..delivery()
        };
        assert_eq!(
            s.deliver(&bad),
            DeliveryOutcome::Refused(DeliveryFault::KeyRefused)
        );
    }
}
