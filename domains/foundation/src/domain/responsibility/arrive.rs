//! The environment's answer to one send (contract 4.13), as a pure function of the request,
//! the channel or fence state and the sender's condition.

use super::fence::{Channel, FenceApply, LeaseFence};
use super::log::{DurableLog, LogRecord};
use super::raw::{Raw, ToRaw};
use super::vocab::{Epoch, NodeId, RecordKind, Refusal, Refused};

/// Everything one arrival sees.
#[derive(Debug, Clone, PartialEq)]
pub struct ArriveWorld {
    /// The request as sent (`kind` `notify` or `apply`, plus `drop` or `ack_lost` flags).
    pub req: Raw,
    /// When it arrives.
    pub now: Epoch,
    /// Whether the sender is up.
    pub sender_up: bool,
    /// Whether the sender is paused.
    pub sender_paused: bool,
    /// Whether the sender has a view (it does not, between a crash and its rebuild).
    pub sender_has_view: bool,
    /// The channel's name.
    pub channel: Raw,
    /// The channel's scripted outcome, if any (else `ok`).
    pub outcome: Option<Raw>,
    /// Whether the channel dedupes.
    pub dedupe_supported: bool,
    /// Deliveries of the request's key before this one.
    pub delivered_before: Option<i64>,
    /// The fence state, if given (else a fresh fence).
    pub target: Option<LeaseFence>,
}

impl ArriveWorld {
    /// A world from its wire form.
    ///
    /// # Errors
    /// `bad_config` for a malformed world; `bad_target` for a malformed fence.
    pub fn from_raw(world: &Raw) -> Refused<Self> {
        let bad = || Refusal::new("bad_config");
        let flag = |value: Option<&Raw>| match value {
            Some(Raw::Bool(f)) => Ok(*f),
            _ => Err(bad()),
        };
        let sender = world.get("sender").ok_or_else(bad)?;
        Ok(Self {
            req: world.get("req").cloned().ok_or_else(bad)?,
            now: world.get("now").and_then(Raw::as_int).ok_or_else(bad)?,
            sender_up: flag(sender.get("up"))?,
            sender_paused: flag(sender.get("paused"))?,
            sender_has_view: flag(sender.get("has_view"))?,
            channel: world
                .get("channel")
                .cloned()
                .unwrap_or_else(|| Raw::text("push")),
            outcome: world.get("outcome").cloned(),
            dedupe_supported: world.get("dedupe_supported").is_some_and(Raw::truthy),
            delivered_before: match world.get("delivered_before") {
                None => None,
                Some(n) => Some(n.as_int().ok_or_else(bad)?),
            },
            target: world.get("target").map(LeaseFence::from_raw).transpose()?,
        })
    }
}

/// What an arrival did.
#[derive(Debug, Clone, PartialEq)]
pub struct ArriveOutcome {
    /// The receipts the sender logged, in order.
    pub appended: Vec<LogRecord>,
    /// Ground truth: what really took effect, `[kind, key or token, t, sender]`.
    pub effects_truth: Vec<Raw>,
    /// For a notify: the channel after it.
    pub channel: Option<Channel>,
    /// For an apply: the fence after it.
    pub target: Option<LeaseFence>,
    /// For an apply: `applied`, `stale_token_rejected`, `unreachable`, or none when dropped.
    pub target_result: Option<&'static str>,
}

impl ToRaw for ArriveOutcome {
    fn to_raw(&self) -> Raw {
        let mut pairs = vec![
            ("appended", self.appended.to_raw()),
            ("effects_truth", Raw::List(self.effects_truth.clone())),
            ("target_result", Raw::opt(self.target_result, Raw::text)),
        ];
        if let Some(channel) = &self.channel {
            pairs.push((
                "channel",
                Raw::map(vec![
                    ("delivered", channel.delivered_raw()),
                    ("suppressed", Raw::Int(i64::from(channel.suppressed))),
                ]),
            ));
        }
        if let Some(target) = &self.target {
            pairs.push(("target", target.to_raw()));
        }
        Raw::map(pairs)
    }
}

/// The environment's answer to one send (engine `Sim.arrive`). A notify takes the channel
/// outcome; an apply goes through the fence. The sender logs a receipt only when the request
/// was not dropped, its answer was not lost, and the sender is up, not paused and has a view.
///
/// # Errors
/// `bad_channel` or `bad_channel_outcome` for a bad channel (or a request on another channel),
/// `bad_node` for an unknown sender, `bad_apply` for a malformed apply, and any refusal of the
/// receipt append.
pub fn arrive(world: &ArriveWorld) -> Refused<ArriveOutcome> {
    let req = &world.req;
    let get = |key: &str| req.get(key).unwrap_or(&Raw::Null);
    let script = Raw::List(world.outcome.iter().cloned().collect());
    let mut channel = Channel::new(
        &world.channel,
        world.dedupe_supported,
        &script,
        &Raw::text("ok"),
    )?;
    if let (Some(n), Some(key)) = (world.delivered_before, get("key").as_text()) {
        channel.delivered.insert(key, n);
    }
    let mut fence = world.target.clone().unwrap_or_default();
    let sender = NodeId::from_raw(get("sender")).ok_or(Refusal::new("bad_node"))?;
    let notify = get("kind").eq_text("notify");
    let before_rejections = fence.stale_rejections;
    let mut truth = Vec::new();
    let mut log = DurableLog::of(sender);
    let now = world.now;
    let sender_raw = Raw::text(sender.name());
    let response = if get("drop").truthy() {
        None
    } else if notify {
        if get("channel").as_text().as_deref() != Some(channel.name.as_str()) {
            return Err(Refusal::new("bad_channel"));
        }
        let key = get("key")
            .as_text()
            .ok_or(Refusal::new("bad_channel_key"))?;
        let outcome = channel.attempt(&key);
        if outcome == "ok" || outcome == "timeout_delivered" {
            truth.push(Raw::List(vec![
                Raw::text("notify"),
                get("key").clone(),
                Raw::Int(now),
                sender_raw.clone(),
            ]));
        }
        match outcome {
            "ok" | "suppressed" => Some(true),
            "fail" => Some(false),
            _ => None,
        }
    } else {
        match fence.apply(get("occ"), get("token")) {
            Err(refusal) if refusal.code() == "target_unreachable" => None,
            Err(refusal) => return Err(refusal),
            Ok(result) => {
                if result == FenceApply::Applied {
                    truth.push(Raw::List(vec![
                        Raw::text("apply"),
                        get("token").clone(),
                        Raw::Int(now),
                        sender_raw.clone(),
                    ]));
                }
                Some(result == FenceApply::Applied)
            }
        }
    };
    let receipt = response.filter(|_| {
        !get("ack_lost").truthy()
            && world.sender_up
            && !world.sender_paused
            && world.sender_has_view
    });
    if let Some(ok) = receipt {
        let occ = ("occ", get("occ").clone());
        if notify {
            let kind = if ok {
                RecordKind::EffectConfirmed
            } else {
                RecordKind::EffectFailed
            };
            log.write(
                now,
                kind,
                vec![
                    occ,
                    ("key", get("key").clone()),
                    ("channel", get("channel").clone()),
                    ("no", get("no").clone()),
                ],
            )?;
        } else if ok {
            log.write(
                now,
                RecordKind::EffectConfirmed,
                vec![occ, ("token", get("token").clone())],
            )?;
        } else {
            log.write(
                now,
                RecordKind::EffectRejected,
                vec![
                    occ,
                    ("token", get("token").clone()),
                    ("reason", Raw::text("stale_token")),
                ],
            )?;
        }
    }
    let target_result = if notify || get("drop").truthy() {
        None
    } else if !fence.reachable {
        Some("unreachable")
    } else if fence.stale_rejections > before_rejections {
        Some("stale_token_rejected")
    } else {
        Some("applied")
    };
    Ok(ArriveOutcome {
        appended: log.records().to_vec(),
        effects_truth: truth,
        channel: notify.then_some(channel),
        target: (!notify).then_some(fence),
        target_result,
    })
}
