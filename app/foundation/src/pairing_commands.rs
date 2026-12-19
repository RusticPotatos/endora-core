//! The pairing commands that need the transport (ADR 0159, Slice 8c): `pair start` with its own
//! listener and the owner's SAS prompt, `join` with the code read from stdin, `pair bind-slot`,
//! the revoke notice, and the loop hooks of `serve` and `run-due`. Without the config line
//! `pairing on` nothing here runs, opens, listens or prints (main checks the line first).
//!
//! Core stays on this thread (D19): the listener's threads hand each request over a bounded
//! inbox, and this thread answers it with [`pairing_http::serve_one`] between its own steps.

use std::collections::BTreeSet;
use std::io::{BufRead as _, Read as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, TryRecvError, channel, sync_channel};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use endora_foundation::application::{
    Ceremony, Core, HEARTBEAT_EVERY_MS, PAIRING_NOT_LIVE, PairingCode, PairingLoop,
    PairingNoticeStore, PairingTransport, Route, RouteTable, SlotTarget, TickLine, TransportError,
    refusal_body,
};
use endora_foundation::domain::pairing::endpoint::{self, PeerEndpoint, TlsRequirement};
use endora_foundation::domain::pairing::{
    EffectClass, Label, PairingRules, PairingState, PeerId, Refusal, Role,
};
use endora_foundation::domain::responsibility::Node;
use endora_foundation::infrastructure::{FsPairingNoticeStore, RingPairingCrypto, SystemClock};
use endora_kernel::{AppError, Clock};

use super::pairing_http::{self, HttpPairingClient, HttpPairingServer, Inbound, Listener, PinSlot};
use super::{Auth, Fail, OUT_FAILED, Out, Settings, err, flag, pairing_keys};

/// The pairing port when neither `--bind` nor `pairing-listen` names one.
const DEFAULT_PAIRING_PORT: u16 = 8443;
/// How long one pin poll waits on the listener side (under the client's 10 s I/O timeout).
const PIN_WAIT: Duration = Duration::from_secs(8);
/// How often the foreground loops look at the inbox, the prompt and the record.
const STEP: Duration = Duration::from_millis(20);
/// The most bytes of the one stdin line that carries the code.
const MAX_CODE_LINE: usize = 64;
/// The label a joiner gives the issuer when `--label` is absent.
const DEFAULT_ISSUER_LABEL: &str = "issuer";

/// A listen address: an in-scope IP literal (IPv6 in brackets) with an optional `:PORT` (1 to
/// 65535; default 8443). `None` for anything else, a hostname included.
pub(super) fn parse_listen(text: &str) -> Option<SocketAddr> {
    let addr = if let Ok(a) = text.parse::<SocketAddr>() {
        a
    } else if let Some(inner) = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
        SocketAddr::new(
            IpAddr::V6(inner.parse::<Ipv6Addr>().ok()?),
            DEFAULT_PAIRING_PORT,
        )
    } else {
        SocketAddr::new(
            IpAddr::V4(text.parse::<Ipv4Addr>().ok()?),
            DEFAULT_PAIRING_PORT,
        )
    };
    (addr.port() != 0 && endpoint::ip_in_scope(addr.ip())).then_some(addr)
}

/// What a bad listen address is answered with (the address itself is never echoed).
pub(super) const LISTEN_WORDS: &str = "is an IP on this network (loopback, 10/8, 172.16/12, 192.168/16 or fc00::/7, IPv6 in brackets) with an optional :PORT";

fn now_ms() -> i64 {
    SystemClock.now().unix_millis()
}

/// A Core refusal as the owner reads it: a conflict is refused (exit 2) with its code.
fn refused_or_err(e: AppError) -> Fail {
    match e {
        AppError::Conflict { code, message } => {
            Fail::Refused(format!("refused: {code}: {message}"))
        }
        other => err(other),
    }
}

/// A transport failure: a pin mismatch is refused (exit 2), anything else is an error (exit 1).
/// The endpoint is never echoed.
fn transport_fail(e: TransportError) -> Fail {
    match e {
        TransportError::PinMismatch => Fail::Refused(format!(
            "refused: {}: the other machine's TLS key is not the key it claims",
            e.code()
        )),
        _ => Fail::Error(format!("the other machine was not reached: {}", e.code())),
    }
}

/// The listener, its inbox and the loop state one process keeps for pairing.
pub(super) struct Runtime {
    crypto: Arc<RingPairingCrypto>,
    notices: FsPairingNoticeStore,
    routes: Arc<RwLock<RouteTable>>,
    inbox: Option<Receiver<Inbound>>,
    server: Option<HttpPairingServer>,
    client: HttpPairingClient,
    state: PairingLoop,
    next_tick: Instant,
}

impl Runtime {
    /// Keys and notices (made when listening, read-only otherwise) and, with an address, a
    /// listener. Busy: exit 1 `PAIRING_LISTEN_BUSY`.
    fn open(
        db: &Path,
        listen: Option<SocketAddr>,
        pin: Option<Arc<PinSlot>>,
    ) -> Result<Self, Fail> {
        let keys = pairing_keys(db);
        let (crypto, notices) = if listen.is_some() {
            (
                RingPairingCrypto::open(keys.clone()).map_err(err)?,
                FsPairingNoticeStore::open(keys.clone())
                    .map_err(|e| Fail::Error(e.code().into()))?,
            )
        } else {
            (
                RingPairingCrypto::open_read_only(keys.clone()).map_err(err)?,
                FsPairingNoticeStore::open_read_only(keys.clone())
                    .map_err(|e| Fail::Error(e.code().into()))?,
            )
        };
        let crypto = Arc::new(crypto);
        let routes = Arc::new(RwLock::new(RouteTable::default()));
        let client = HttpPairingClient::new().map_err(transport_fail)?;
        let mut rt = Self {
            crypto,
            notices,
            routes,
            inbox: None,
            server: None,
            client,
            state: PairingLoop::new(),
            next_tick: Instant::now(),
        };
        if let Some(addr) = listen {
            let (tx, rx) = sync_channel(8);
            let server = HttpPairingServer::bind(
                addr,
                Listener {
                    crypto: Arc::clone(&rt.crypto),
                    key_dir: keys,
                    routes: Arc::clone(&rt.routes),
                    inbox: tx,
                    pin,
                    pin_wait: PIN_WAIT,
                    now_ms: Arc::new(now_ms),
                },
            )
            .map_err(|e| {
                Fail::Error(format!(
                    "{}: the pairing address could not be used",
                    e.code()
                ))
            })?;
            rt.server = Some(server);
            rt.inbox = Some(rx);
        }
        Ok(rt)
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.server.as_ref().map(HttpPairingServer::local_addr)
    }

    /// Rewrites the route table the listener selects keys from.
    fn refresh(&self, core: &Core, offer: Option<i64>) {
        if let Ok(table) = core.pairing_routes(&*self.crypto, &self.notices, offer) {
            if let Ok(mut held) = self.routes.write() {
                *held = table;
            }
        }
    }

    /// Answers every request waiting in the inbox.
    fn drain(&mut self, core: &Core, mut ceremony: Option<&mut Ceremony>, offer: Option<i64>) {
        let Some(rx) = self.inbox.as_ref() else {
            return;
        };
        while let Ok(inbound) = rx.try_recv() {
            pairing_http::serve_one(
                core,
                &*self.crypto,
                &self.notices,
                ceremony.as_deref_mut(),
                &mut self.state,
                inbound,
            );
            self.refresh(core, offer);
        }
    }

    /// One pairing round (heartbeats and log exchanges); the lines whose text changed. The
    /// joiner declares the two classes v1 can grant, so a grant notice can be recorded.
    fn tick(&mut self, core: &Core) -> Vec<String> {
        let declared: BTreeSet<EffectClass> =
            [EffectClass::ReadOnly, EffectClass::IdempotentInformational].into();
        let lines = match core.pairing_tick(
            &*self.crypto,
            &self.client,
            &self.notices,
            &mut self.state,
            &declared,
        ) {
            Ok(lines) => lines.iter().map(TickLine::to_string).collect(),
            Err(e) => vec![format!("pairing: tick failed ({e})")],
        };
        self.refresh(core, None);
        lines
    }

    /// `serve`'s 50 ms step: the inbox, and a tick when one is due (every 60 s).
    pub(super) fn step(&mut self, core: &Core) {
        self.drain(core, None, None);
        if Instant::now() >= self.next_tick {
            for line in self.tick(core) {
                println!("{line}");
            }
            self.next_tick = Instant::now()
                + Duration::from_millis(u64::try_from(HEARTBEAT_EVERY_MS).unwrap_or(60_000));
        }
    }

    /// `serve` with responsibilities on: the inbox and one pairing round now, in the order the
    /// runtime needs (Slice 8d section 6, amendment 4); the 60 s clock starts again.
    pub(super) fn tick_now(&mut self, core: &Core) {
        self.drain(core, None, None);
        for line in self.tick(core) {
            println!("{line}");
        }
        self.next_tick = Instant::now()
            + Duration::from_millis(u64::try_from(HEARTBEAT_EVERY_MS).unwrap_or(60_000));
    }

    /// Stops the listener (waits for open connections, forgets the notice key).
    pub(super) fn stop(self) {
        if let Some(server) = self.server {
            server.stop();
        }
    }
}

/// `serve` with `pairing on`: a listener when `pairing-listen` is set, and the loop state.
pub(super) fn serve_runtime(core: &Core, s: &Settings, db: &Path) -> Result<Runtime, Fail> {
    let rt = Runtime::open(db, s.pairing_listen, None)?;
    rt.refresh(core, None);
    if let Some(addr) = rt.local_addr() {
        println!("pairing: listening on {addr}");
    }
    Ok(rt)
}

/// `run-due` with `pairing on`: one tick after the run, read-only keys, no listener.
pub(super) fn run_due_tick(core: &Core, db: &Path) {
    match Runtime::open(db, None, None) {
        Ok(mut rt) => {
            for line in rt.tick(core) {
                println!("{line}");
            }
        }
        Err(Fail::Error(why) | Fail::Refused(why)) => println!("pairing: not run ({why})"),
    }
}

/// Reads one line from stdin on its own thread (the foreground keeps serving meanwhile).
fn read_line_later() -> Receiver<String> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        if std::io::stdin()
            .lock()
            .read_line(&mut line)
            .is_ok_and(|n| n > 0)
        {
            let _ = tx.send(line);
        }
    });
    rx
}

/// `pair start`: prove the owner, bind, open the offer, print the endpoint and the code once,
/// serve the join, ask the owner to compare the SAS, serve the pin poll and wait for the first
/// heartbeat. Exit 0 when the pairing is active; exit 2 when the offer ends, is refused or the
/// window passes.
pub(super) fn pair_start(core: &Core, auth: &Auth, s: &Settings, db: &Path, w: &[String]) -> Out {
    let proof = auth.prove(core)?;
    let rules = PairingRules::V1;
    let addr = flag(w, "--bind")
        .and_then(parse_listen)
        .or(s.pairing_listen)
        .unwrap_or(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            DEFAULT_PAIRING_PORT,
        ));
    let pin = Arc::new(PinSlot::new());
    let mut rt = Runtime::open(db, Some(addr), Some(Arc::clone(&pin)))?;
    let ttl = flag(w, "--ttl")
        .and_then(|t| t.parse::<i64>().ok())
        .unwrap_or(rules.ttl_default_s);
    let label = flag(w, "--label").and_then(Label::from_wire);
    let issuer = match core.pair_start(&proof, &*rt.crypto, ttl, label) {
        Ok(issuer) => issuer,
        Err(e) => {
            rt.stop();
            return Err(refused_or_err(e));
        }
    };
    let id = issuer.pairing_id();
    let code = issuer.code().render();
    let mut ceremony = Ceremony::Issuer(issuer);
    rt.refresh(core, Some(id));
    let outcome = issuer_loop(
        core,
        &proof,
        &mut rt,
        &pin,
        &mut ceremony,
        id,
        &code,
        &rules,
    );
    rt.stop();
    outcome
}

#[allow(clippy::too_many_arguments)]
fn issuer_loop(
    core: &Core,
    proof: &endora_foundation::application::OwnerProof,
    rt: &mut Runtime,
    pin: &PinSlot,
    ceremony: &mut Ceremony,
    id: i64,
    code: &str,
    rules: &PairingRules,
) -> Out {
    let stored = core
        .store()
        .pairing(id)
        .map_err(err)?
        .ok_or_else(|| Fail::Error("the offer was not recorded".into()))?;
    if let Some(addr) = rt.local_addr() {
        println!("endpoint https://{addr}");
    }
    println!("code {code}");
    println!("issuer {}", stored.own_id);
    println!("offer ends at_ms {}", stored.expires_ms);
    println!("on the other machine: join ENDPOINT, then type the code there");
    let activation_ms = rules.activation_window_s.saturating_mul(1000);
    let mut asked: Option<Receiver<String>> = None;
    let mut pinned_at: Option<i64> = None;
    loop {
        rt.drain(core, Some(ceremony), Some(id));
        let p = core
            .store()
            .pairing(id)
            .map_err(err)?
            .ok_or_else(|| Fail::Error("the offer is gone".into()))?;
        if p.state == PairingState::Active {
            println!("pairing {id}: active");
            return Ok(());
        }
        if p.ended() {
            return Err(Fail::Refused(format!(
                "refused: the offer ended ({}); nothing was pinned",
                p.state.as_str()
            )));
        }
        let now = now_ms();
        match pinned_at {
            None if now >= p.expires_ms => {
                return Err(Fail::Refused(
                    "refused: the pairing window passed; nothing was pinned".into(),
                ));
            }
            Some(at) if now >= at.saturating_add(activation_ms) => {
                return Err(Fail::Refused(
                    "refused: no first heartbeat from the other machine in time".into(),
                ));
            }
            _ => {}
        }
        let Ceremony::Issuer(c) = &mut *ceremony else {
            return Err(Fail::Error("not an issuer ceremony".into()));
        };
        if asked.is_none() && pinned_at.is_none() {
            if let Some(sas) = c.sas() {
                println!("SAS {sas}");
                println!("same six digits on both screens? [y/N]");
                asked = Some(read_line_later());
            }
        }
        if let Some(rx) = asked.as_ref() {
            let answer = match rx.try_recv() {
                Ok(line) => Some(matches!(line.trim(), "y" | "Y" | "yes")),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(false),
            };
            if let Some(yes) = answer {
                asked = None;
                let done = core
                    .pair_confirm(proof, &*rt.crypto, c, yes)
                    .map_err(refused_or_err)?;
                if !yes {
                    // The poll that is open hears the refusal; the key is already unlinked.
                    pin.set(refusal_body(Refusal::SasMismatch, "pin"));
                    return Err(Fail::Refused(
                        "refused: SAS_MISMATCH: the digits differ; nothing was pinned".into(),
                    ));
                }
                let bytes = done
                    .reply
                    .ok_or_else(|| Fail::Error("no pin confirmation was made".into()))?;
                pin.set(bytes);
                pinned_at = Some(now_ms());
                println!("pinned: waiting for the other machine's first heartbeat");
                rt.refresh(core, Some(id));
            }
        }
        std::thread::sleep(STEP);
    }
}

/// The one plain word of `join` (its only option, `--label`, takes one value).
fn join_endpoint_word(w: &[String]) -> &str {
    let mut i = 1;
    while w.get(i).is_some_and(|x| x == "--label") {
        i += 2;
    }
    w.get(i).map_or("", String::as_str)
}

/// The code: one stdin line of at most 64 bytes, never echoed.
fn read_code() -> Result<PairingCode, Fail> {
    let not_code = || Fail::Error("not a pairing code".into());
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .take(u64::try_from(MAX_CODE_LINE + 2).unwrap_or(66))
        .read_line(&mut line)
        .map_err(|_| not_code())?;
    let text = line.trim_end_matches(['\r', '\n']);
    if text.is_empty() || text.len() > MAX_CODE_LINE {
        return Err(not_code());
    }
    PairingCode::parse(text.trim()).ok_or_else(not_code)
}

/// `join ENDPOINT`: the hello, the code from stdin, the join, the SAS, the pin poll, the first
/// heartbeat. Exit 0 when active; 2 when the other machine refuses or ends the ceremony.
pub(super) fn join(core: &Core, auth: &Auth, db: &Path, w: &[String]) -> Out {
    let ep = endpoint::parse(join_endpoint_word(w), TlsRequirement::Required)
        .map_err(|r| Fail::Error(format!("the endpoint is refused: {}", r.code())))?;
    let proof = auth.prove(core)?;
    let client = HttpPairingClient::new().map_err(transport_fail)?;
    let hello = client.hello(&ep).map_err(transport_fail)?;
    let code = read_code()?;
    let keys = pairing_keys(db);
    let crypto = RingPairingCrypto::open(keys.clone()).map_err(err)?;
    let notices = FsPairingNoticeStore::open(keys).map_err(|e| Fail::Error(e.code().into()))?;
    let label = flag(w, "--label")
        .and_then(Label::from_wire)
        .or_else(|| Label::from_wire(DEFAULT_ISSUER_LABEL))
        .ok_or_else(|| Fail::Error("the default label is not a label".into()))?;
    let (joiner, request) = core
        .join_begin(&proof, &crypto, &ep, code, &hello, label)
        .map_err(refused_or_err)?;
    let id = joiner.pairing_id();
    let mut ceremony = Ceremony::Joiner(joiner);
    let route = Route::Offer {
        issuer: hello.issuer_pub.clone(),
    };
    let reply = client.send(&ep, &route, &request).map_err(transport_fail)?;
    if reply.status != 200 {
        return Err(Fail::Refused(format!(
            "refused: the other machine answered {}{}",
            reply.status,
            refusal_code(&reply.body).map_or_else(String::new, |c| format!(" ({c})"))
        )));
    }
    let verified = core
        .process_pairing_message(
            &crypto,
            Some(&mut ceremony),
            id,
            &BTreeSet::new(),
            &reply.body,
        )
        .map_err(refused_or_err)?;
    if verified.decision.code() != "JOIN_ACCEPT_VERIFIED" {
        return Err(Fail::Refused(format!(
            "refused: {}",
            verified.decision.code()
        )));
    }
    let sas = verified
        .sas
        .ok_or_else(|| Fail::Error("no SAS was derived".into()))?;
    println!("SAS {sas}");
    println!("confirm on the other machine");
    wait_for_pin(core, &client, &crypto, &mut ceremony, id, &ep, &hello)?;
    let mut state = PairingLoop::new();
    for line in core
        .pairing_tick(&crypto, &client, &notices, &mut state, &BTreeSet::new())
        .map_err(err)?
    {
        println!("{line}");
    }
    let p = core.store().pairing(id).map_err(err)?;
    if p.is_some_and(|p| p.state == PairingState::Active) {
        return Ok(());
    }
    Err(Fail::Refused(
        "refused: the first heartbeat was not answered; the pairing stays key_pinned and serve or run-due retries it"
            .into(),
    ))
}

fn wait_for_pin(
    core: &Core,
    client: &HttpPairingClient,
    crypto: &RingPairingCrypto,
    ceremony: &mut Ceremony,
    id: i64,
    ep: &PeerEndpoint,
    hello: &endora_foundation::application::OfferHello,
) -> Out {
    let until_ms = hello.expires_at.0.saturating_mul(1000);
    loop {
        if now_ms() >= until_ms {
            return Err(Fail::Refused(
                "refused: the offer ended before the other machine's owner confirmed".into(),
            ));
        }
        match client.poll_pin(ep, &hello.issuer_pub) {
            Ok(None) => {}
            Ok(Some(bytes)) => {
                let done = core
                    .process_pairing_message(crypto, Some(ceremony), id, &BTreeSet::new(), &bytes)
                    .map_err(refused_or_err)?;
                return match done.decision.code() {
                    "KEY_PINNED" => Ok(()),
                    "REFUSAL_NOTED" => Err(Fail::Refused(
                        "refused: SAS_MISMATCH: the other machine's owner said the digits differ"
                            .into(),
                    )),
                    other => Err(Fail::Refused(format!("refused: {other}"))),
                };
            }
            Err(TransportError::TlsFailed) => {
                return Err(Fail::Refused(
                    "refused: the other machine ended the ceremony (TRANSPORT_TLS_FAILED)".into(),
                ));
            }
            Err(e) => return Err(transport_fail(e)),
        }
    }
}

/// The `code` of a wire refusal body, if it is one (only an uppercase code word is shown).
fn refusal_code(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let rest = text.split("\"code\":\"").nth(1)?;
    let code = rest.split('"').next()?;
    (!code.is_empty()
        && code.len() <= 40
        && code.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'))
    .then(|| code.to_owned())
}

/// `pair bind-slot SLOT TARGET` (owner; offline). The words were checked before the database
/// opened.
pub(super) fn bind_slot(core: &Core, auth: &Auth, w: &[String]) -> Out {
    let proof = auth.prove(core)?;
    let slot = w
        .get(2)
        .and_then(|t| Node::from_name(t))
        .ok_or_else(|| Fail::Error(SLOT_WORDS.into()))?;
    let target = match w.get(3).map(String::as_str) {
        Some("this-machine") => SlotTarget::ThisMachine,
        Some(t) => {
            SlotTarget::Peer(PeerId::from_hex(t).ok_or_else(|| Fail::Error(TARGET_WORDS.into()))?)
        }
        None => return Err(Fail::Error(TARGET_WORDS.into())),
    };
    let seq = core
        .bind_node_slot(&proof, slot, target)
        .map_err(|e| match e {
            AppError::Conflict { code, .. } if code == PAIRING_NOT_LIVE => {
                Fail::Error("no active pairing with that peer".into())
            }
            other => err(other),
        })?;
    match target {
        SlotTarget::ThisMachine => {
            println!("slot {} bound to this machine (seq {seq})", slot.name());
        }
        SlotTarget::Peer(_) => {
            let pairing = core
                .node_slots()
                .map_err(err)?
                .into_iter()
                .find(|b| b.seq == seq)
                .and_then(|b| b.pairing_id);
            match pairing {
                Some(p) => println!("slot {} bound to pairing {p} (seq {seq})", slot.name()),
                None => println!("slot {} bound (seq {seq})", slot.name()),
            }
        }
    }
    Ok(())
}

/// What a bad `SLOT` is answered with.
pub(super) const SLOT_WORDS: &str = "SLOT is node-primary or node-watchdog";
/// What a bad `TARGET` is answered with (the word is never echoed).
pub(super) const TARGET_WORDS: &str =
    "TARGET is this-machine or a peer id (32 lowercase hex characters)";

/// After `pair revoke` with `pairing on`: keep the signed notice beside the keys (7 days), and a
/// joiner pushes it once now (the tick retries it).
pub(super) fn after_revoke(core: &Core, db: &Path, pairing_id: i64, notice: Option<&[u8]>) {
    let Some(notice) = notice else {
        return;
    };
    let Ok(Some(p)) = core.store().pairing(pairing_id) else {
        return;
    };
    let notices = match FsPairingNoticeStore::open(pairing_keys(db)) {
        Ok(n) => n,
        Err(e) => {
            println!("revoke notice: not kept ({})", e.code());
            return;
        }
    };
    if let Err(e) = notices.put(&p.own_id, notice) {
        println!("revoke notice: not kept ({})", e.code());
        return;
    }
    println!("revoke notice kept for the other machine (7 days)");
    if p.role != Role::Joiner {
        return;
    }
    let Ok(client) = HttpPairingClient::new() else {
        return;
    };
    match core.pairing_push_notice(&client, &notices, pairing_id) {
        Ok(Some(line)) if line.starts_with("peer notified") => println!("{line}"),
        Ok(Some(line)) => println!("peer not reached ({line}); the revoke stands"),
        Ok(None) => {}
        Err(e) => println!("peer not reached ({e}); the revoke stands"),
    }
}
