//! `HttpJsonSource`: the HTTP `SourceFetcher` of the responsibility runtime (Slice 7b.3,
//! ADR 0158). Owner-reserved (ADR 0152): compiled in, wired by no command until the owner sets a
//! source; the default runtime reads local files only.
//!
//! One GET per fetch with a fresh agent: a 10 s global timeout, zero redirects (a 3xx comes back
//! as a response and is refused; its target is never contacted), every status seen as a response
//! (`http_status_as_error(false)`), https only, no proxy whatever the environment says, a fixed
//! user agent, `Accept: application/json`. The body is capped while it is read (262144 bytes) and
//! never parsed past the cap; it must be `application/json` and one strict JSON object. Every
//! resolved address must be in public scope, checked in the resolver itself so the address
//! checked is the address connected. Faults are fixed words; a token is sent in its header only.
//!
//! The resolver hook is `ureq::unversioned`, so the locked ureq version is pinned by a test.

use std::collections::BTreeMap;
use std::fmt;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use endora_foundation::application::ports::{FetchFault, FetchResult, SourceFetcher};
use endora_foundation::domain::source_url::{SourceUrl, ip_in_public_scope};
use endora_foundation::infrastructure::decode_document;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

/// The largest body read, in bytes; byte 262145 ends the read.
pub const BODY_CAP: u64 = 262_144;
/// The whole request's time limit.
pub const TIMEOUT: Duration = Duration::from_secs(10);
const USER_AGENT: &str = "endora-foundation-runtime/1";

/// A resolver that refuses any answer holding an address outside public scope.
#[derive(Debug, Default)]
pub struct PublicResolver {
    inner: DefaultResolver,
    loopback_ok: bool,
}

impl PublicResolver {
    /// The production resolver: every address must be public.
    #[must_use]
    pub fn public() -> Self {
        Self::default()
    }

    /// A resolver that also accepts loopback addresses (tests on `127.0.0.1` only).
    #[doc(hidden)]
    #[must_use]
    pub fn loopback_for_tests() -> Self {
        Self {
            inner: DefaultResolver::default(),
            loopback_ok: true,
        }
    }

    fn allowed(&self, ip: IpAddr) -> bool {
        ip_in_public_scope(ip) || (self.loopback_ok && ip.is_loopback())
    }
}

impl Resolver for PublicResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let addrs = self.inner.resolve(uri, config, timeout)?;
        if addrs.is_empty() || !addrs.iter().all(|a| self.allowed(a.ip())) {
            return Err(ureq::Error::Io(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "SOURCE_URL_SCOPE_REFUSED",
            )));
        }
        Ok(addrs)
    }
}

/// A fresh agent with the adapters' fixed configuration (also used by the owner-reserved
/// delivery sink). `cleartext_ok` and `loopback_ok` are for loopback tests only.
#[must_use]
pub fn scoped_agent(timeout: Duration, cleartext_ok: bool, loopback_ok: bool) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .https_only(!cleartext_ok)
        .proxy(None)
        .save_redirect_history(false)
        .user_agent(USER_AGENT)
        .build();
    let resolver = if loopback_ok {
        PublicResolver::loopback_for_tests()
    } else {
        PublicResolver::public()
    };
    ureq::Agent::with_parts(config, DefaultConnector::default(), resolver)
}

/// The fault word of a transport error: never its text.
#[must_use]
pub fn fault_of(e: &ureq::Error) -> FetchFault {
    match e {
        ureq::Error::Timeout(_) => FetchFault::Timeout,
        ureq::Error::Io(io) if io.kind() == ErrorKind::PermissionDenied => FetchFault::UrlRefused,
        ureq::Error::Io(io)
            if matches!(
                io.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::AddrNotAvailable
            ) =>
        {
            FetchFault::Connect
        }
        ureq::Error::ConnectionFailed | ureq::Error::HostNotFound => FetchFault::Connect,
        ureq::Error::RequireHttpsOnly(_) | ureq::Error::BadUri(_) => FetchFault::UrlRefused,
        ureq::Error::BodyExceedsLimit(_) => FetchFault::TooLarge,
        _ => FetchFault::Transport,
    }
}

struct Configured {
    url: String,
    token: Option<String>,
}

/// The HTTP source adapter: configured source names to URLs (and an optional bearer token).
pub struct HttpJsonSource {
    sources: BTreeMap<String, Configured>,
    cleartext_ok: bool,
    loopback_ok: bool,
    timeout: Duration,
    cap: u64,
    parses: AtomicUsize,
}

impl fmt::Debug for HttpJsonSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpJsonSource")
            .field("sources", &self.sources.keys().collect::<Vec<_>>())
            .field("tokens", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl HttpJsonSource {
    /// The production adapter: every URL must pass the source URL rules (https, public scope).
    ///
    /// # Errors
    /// The `SOURCE_URL_*` code of the first refused URL (the URL itself is never echoed).
    pub fn new(sources: Vec<(String, String, Option<String>)>) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        for (name, url, token) in sources {
            let url = SourceUrl::parse(&url).map_err(|r| r.code().to_owned())?;
            map.insert(
                name,
                Configured {
                    url: url.as_str().to_owned(),
                    token,
                },
            );
        }
        Ok(Self {
            sources: map,
            cleartext_ok: false,
            loopback_ok: false,
            timeout: TIMEOUT,
            cap: BODY_CAP,
            parses: AtomicUsize::new(0),
        })
    }

    /// A loopback test adapter: cleartext allowed, URL rules skipped, loopback addresses allowed
    /// only when `loopback_ok`. Not reachable from any command.
    #[doc(hidden)]
    #[must_use]
    pub fn for_tests(
        sources: Vec<(String, String, Option<String>)>,
        loopback_ok: bool,
        timeout: Duration,
        cap: u64,
    ) -> Self {
        Self {
            sources: sources
                .into_iter()
                .map(|(name, url, token)| (name, Configured { url, token }))
                .collect(),
            cleartext_ok: true,
            loopback_ok,
            timeout,
            cap,
            parses: AtomicUsize::new(0),
        }
    }

    /// How many bodies reached the decoder (a body over the cap never does).
    #[must_use]
    pub fn parse_count(&self) -> usize {
        self.parses.load(Ordering::SeqCst)
    }
}

fn json_content_type(value: Option<&ureq::http::HeaderValue>) -> bool {
    value
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
}

impl SourceFetcher for HttpJsonSource {
    fn fetch(&self, source: &str) -> FetchResult {
        let Some(cfg) = self.sources.get(source) else {
            return FetchResult::Unreachable(FetchFault::NotConfigured);
        };
        let agent = scoped_agent(self.timeout, self.cleartext_ok, self.loopback_ok);
        let mut req = agent.get(&cfg.url).header("Accept", "application/json");
        if let Some(token) = &cfg.token {
            req = req.header("Authorization", format!("Bearer {token}"));
        }
        let mut resp = match req.call() {
            Ok(r) => r,
            Err(e) => return FetchResult::Unreachable(fault_of(&e)),
        };
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            return FetchResult::Unreachable(FetchFault::RedirectRefused);
        }
        if status != 200 {
            return FetchResult::Unreachable(FetchFault::Status);
        }
        if !json_content_type(resp.headers().get("content-type")) {
            return FetchResult::Malformed(FetchFault::ContentType);
        }
        let bytes = match resp.body_mut().with_config().limit(self.cap).read_to_vec() {
            Ok(b) => b,
            Err(e) => return FetchResult::Unreachable(fault_of(&e)),
        };
        if bytes.len() as u64 > self.cap {
            return FetchResult::Unreachable(FetchFault::TooLarge);
        }
        self.parses.fetch_add(1, Ordering::SeqCst);
        match decode_document(&bytes) {
            Ok(raw) => FetchResult::Document(raw),
            Err(f) => FetchResult::Malformed(f),
        }
    }
}
