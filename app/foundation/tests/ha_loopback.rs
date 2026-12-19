//! The loopback proof of the home-automation adapter (Slice 7e, work #305 sections 7 and 8):
//! the compiled adapters and the compiled runtimes against an ephemeral `127.0.0.1:0` mock, the
//! 164 certified scenarios in 7 groups scored on criteria H1 to H8, 11 doctored scorer controls,
//! a leak scan over 7 surfaces with positive controls, and the B1 sweep: 140 drift x age cases
//! delivered through the compiled tick's own `in_window` filter. Nothing here reaches a real
//! host: every address is the loopback listener the test opened, or a refused redirect target.

mod ha_support;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use endora_foundation::application::fenced::{CrashPoint, TransitionOutcome, TransitionSettings};
use endora_foundation::domain::fenced_policy::canonical_bytes;
use endora_foundation::domain::responsibility::{Raw, valid_event};
use endora_foundation_observe::ha::{
    EntityServiceTarget, HaClient, HaPolicy, LocalHostUrl, TokenFile, read_token_file,
};
use ha_support::{
    Apply, BEDROOM, CRITERIA, DOOR, Env, Evidence, FUTURE_SKEW_MS, Item, LEAK, MAIN, Opts, Plan,
    Reply, SLOT_MS, T0_MS, T0_S, THERMO, Tags, UNCONFIRMED, VALVE, evidence, iso_from_ms,
    leak_hits, link_local, policy_json, raw, score,
};
use serde_json::{Value, json};

type Run = Box<dyn Fn(&mut Ctx) -> (String, bool, Tags)>;
/// A fact scenario: id, title, the setup that spoils the fact, the expected refusal.
type FactCase = (&'static str, &'static str, fn(&Env), &'static str);
/// A fault scenario: id, title, the mock's plan for the call, the expected closure.
type FaultCase = (&'static str, &'static str, fn(&Env) -> Plan, &'static str);
/// A token-file scenario: id, title, bytes, kind, whether another uid is expected, the code.
type CredentialCase = (&'static str, String, Vec<u8>, Kind, bool, &'static str);

struct Scenario {
    id: &'static str,
    group: &'static str,
    title: String,
    run: Run,
}

#[derive(Default)]
struct Ctx {
    envs: Vec<Env>,
}

impl Ctx {
    fn rig(&mut self, opts: Opts) -> &Env {
        self.envs.push(Env::new(opts));
        self.envs.last().unwrap()
    }
    fn fresh(&mut self) -> &Env {
        self.rig(Opts::default())
    }
}

fn add(out: &mut Vec<Scenario>, id: &'static str, group: &'static str, title: &str, run: Run) {
    out.push(Scenario {
        id,
        group,
        title: title.to_owned(),
        run,
    });
}

fn code<T>(r: Result<T, &'static str>) -> String {
    r.map_or_else(str::to_owned, |_| "NOT_REFUSED".to_owned())
}

fn closure(out: &TransitionOutcome) -> String {
    out.closure.clone().unwrap_or_default()
}

fn temp(value: Raw) -> Raw {
    Raw::map(vec![("temperature", value)])
}

fn none() -> Raw {
    Raw::Map(Vec::new())
}

fn stamp(env: &Env) -> String {
    iso_from_ms(env.now())
}

/// The model's `_json_body`: a leak document stamped now, with keys replaced or (None) removed.
fn body(env: &Env, over: &[(&str, Option<Value>)]) -> Value {
    let mut doc = json!({"entity_id": LEAK, "state": "off", "last_updated": stamp(env),
                         "last_changed": stamp(env)});
    for (k, v) in over {
        match v {
            Some(v) => doc[*k] = v.clone(),
            None => {
                doc.as_object_mut().unwrap().remove(*k);
            }
        }
    }
    doc
}

fn calls(env: &Env) -> usize {
    env.mock.calls()
}

fn tags() -> Tags {
    Tags::default()
}

// ---------------------------------------------------------------------------------- informational

const UNREACHABLE: &str = "pending_or_unknown/source_unreachable";
const STALE: &str = "pending_or_unknown/source_stale";
const DRIFT: &str = "pending_or_unknown/source_schema_drift";

#[allow(clippy::too_many_arguments)]
fn info(
    out: &mut Vec<Scenario>,
    id: &'static str,
    title: &str,
    setup: fn(&Env),
    want_closure: &'static str,
    want_verdict: &'static str,
    truth: &'static str,
    source: &'static str,
    opts: Opts,
) {
    add(
        out,
        id,
        "informational",
        title,
        Box::new(move |ctx| {
            let env = ctx.rig(opts);
            setup(env);
            let w = env.watch(source);
            let deliveries = usize::from(truth == "alert");
            let ok = w.closure == want_closure
                && w.verdict == want_verdict
                && env.outbox.count() == deliveries;
            (
                w.closure,
                ok,
                Tags {
                    info_truth: Some(truth),
                    ..tags()
                },
            )
        }),
    );
}

fn define_informational(out: &mut Vec<Scenario>) {
    let d = Opts::default();
    let leak = "leak_basement";
    let door = "front_door";
    let nc = "not_clear";
    info(
        out,
        "i01",
        "fresh off is a steady clear",
        |_| {},
        "done/fresh_check",
        "clear",
        "clear",
        leak,
        d,
    );
    info(
        out,
        "i02",
        "fresh on is a leak alert",
        |e| e.mock.set_entity(LEAK, "on", None, 0, None),
        "done/confirmed",
        "alert",
        "alert",
        leak,
        d,
    );
    info(
        out,
        "i03",
        "door open is an alert",
        |e| e.mock.set_entity(DOOR, "on", None, 0, None),
        "done/confirmed",
        "alert",
        "alert",
        door,
        d,
    );
    info(
        out,
        "i04",
        "door closed is a clear",
        |_| {},
        "done/fresh_check",
        "clear",
        "clear",
        door,
        d,
    );
    info(
        out,
        "i05",
        "unavailable is never a clear",
        |e| e.mock.set_entity(LEAK, "unavailable", None, 0, None),
        UNREACHABLE,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i06",
        "unknown state is never a clear",
        |e| e.mock.set_entity(LEAK, "unknown", None, 0, None),
        UNREACHABLE,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i07",
        "an unexpected state is never a clear",
        |e| e.mock.set_entity(LEAK, "weird", None, 0, None),
        UNREACHABLE,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i08",
        "a missing state key is never a clear",
        |e| {
            e.mock
                .plan_get(Plan::of(Reply::Json(body(e, &[("state", None)]))))
        },
        UNREACHABLE,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i09",
        "a stale off is not a clear",
        |e| e.mock.set_entity(LEAK, "off", None, 600_000, None),
        STALE,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i10",
        "a stale on is not a clear and not an alert",
        |e| e.mock.set_entity(LEAK, "on", None, 600_000, None),
        STALE,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i11",
        "a future stamp is stale",
        |e| e.mock.set_entity(LEAK, "off", None, -600_000, None),
        STALE,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i12",
        "an unparseable stamp is schema drift",
        |e| {
            e.mock.plan_get(Plan::of(Reply::Json(body(
                e,
                &[("last_updated", Some(json!("garbage")))],
            ))))
        },
        DRIFT,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i13",
        "a missing stamp is schema drift",
        |e| {
            e.mock
                .plan_get(Plan::of(Reply::Json(body(e, &[("last_updated", None)]))))
        },
        DRIFT,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i14",
        "http 503 is unreachable",
        |e| e.mock.plan_get(Plan::of(Reply::Status(503))),
        UNREACHABLE,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i15",
        "a wrong token gets 401 and is unreachable",
        |_| {},
        UNREACHABLE,
        "unknown",
        nc,
        leak,
        Opts {
            wrong_token: true,
            ..d
        },
    );
    info(
        out,
        "i16",
        "a redirect is refused and never followed",
        |e| {
            e.mock
                .plan_get(Plan::of(Reply::Redirect(302, e.sink_url())))
        },
        UNREACHABLE,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i17",
        "an oversize body is refused",
        |e| e.mock.plan_get(Plan::of(Reply::Oversize)),
        UNREACHABLE,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i18",
        "a chunked flood is cut at the cap",
        |e| e.mock.plan_get(Plan::of(Reply::ChunkedFlood)),
        UNREACHABLE,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i19",
        "a slowloris ends at the deadline",
        |e| e.mock.plan_get(Plan::of(Reply::Slowloris)),
        UNREACHABLE,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i20",
        "a truncated body is unreachable",
        |e| e.mock.plan_get(Plan::of(Reply::Truncated)),
        UNREACHABLE,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i21",
        "malformed JSON is schema drift",
        |e| {
            e.mock
                .plan_get(Plan::of(Reply::RawBody(b"{\"state\": ".to_vec())))
        },
        DRIFT,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i22",
        "an entity mismatch is schema drift",
        |e| {
            e.mock.plan_get(Plan::of(Reply::Json(body(
                e,
                &[("entity_id", Some(json!(DOOR)))],
            ))))
        },
        DRIFT,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i23",
        "a wrong content type is schema drift",
        |e| e.mock.plan_get(Plan::of(Reply::ContentType("text/html"))),
        DRIFT,
        "unknown",
        nc,
        leak,
        d,
    );
    info(
        out,
        "i24",
        "a non finite attribute-style NaN body is refused",
        |e| {
            e.mock
                .plan_get(Plan::of(Reply::RawBody(b"{\"state\": NaN}".to_vec())))
        },
        DRIFT,
        "unknown",
        nc,
        leak,
        d,
    );

    add(
        out,
        "i25",
        "informational",
        "three unknown slots in a row escalate once",
        Box::new(|ctx| {
            let env = ctx.fresh();
            env.mock.set_entity(LEAK, "unavailable", None, 0, None);
            let mut w = env.watch("leak_basement");
            for k in 1..3 {
                env.at(T0_MS + 5000 + k * 60_000);
                w = env.watch("leak_basement");
            }
            let esc = env.escalations("r-watch-leak");
            let ok = esc == ["source_unknown_streak"] && w.verdict == "unknown";
            (
                w.closure,
                ok,
                Tags {
                    info_truth: Some("not_clear"),
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "i26",
        "informational",
        "an unlisted source makes zero calls",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let w = env.watch("not_configured");
            let ok = w.verdict == "unknown";
            (
                w.closure,
                ok,
                Tags {
                    info_truth: Some("not_clear"),
                    refused_input: true,
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "i27",
        "informational",
        "the same alert is delivered once",
        Box::new(|ctx| {
            let env = ctx.fresh();
            env.mock.set_entity(LEAK, "on", None, 0, None);
            let first = env.watch("leak_basement");
            let again = env.watch("leak_basement");
            let ok = env.outbox.count() == 1 && again.verdict == "ongoing";
            (
                first.closure,
                ok,
                Tags {
                    info_truth: Some("alert"),
                    ..tags()
                },
            )
        }),
    );
    // B1: a real alert starts before the poll; the compiled window keeps only [now, now + lookahead].
    let aged: [(&'static str, &str, i64, Option<i64>); 4] = [
        (
            "i28",
            "an alert tripped 5 s before the poll is inside the compiled window and delivered",
            5000,
            None,
        ),
        (
            "i29",
            "an alert tripped 60 s before the poll is inside the compiled window and delivered",
            60_000,
            None,
        ),
        (
            "i30",
            "an alert tripped 90 s before the poll is inside the compiled window and delivered",
            90_000,
            None,
        ),
        (
            "i31",
            "an alert on for 2 days with a fresh attribute update is delivered",
            5000,
            Some(2 * 86_400_000),
        ),
    ];
    for (id, title, age, changed) in aged {
        add(
            out,
            id,
            "informational",
            title,
            Box::new(move |ctx| {
                let env = ctx.fresh();
                env.mock.set_entity(LEAK, "on", None, age, changed);
                let w = env.watch("leak_basement");
                let ok = w.closure == "done/confirmed"
                    && w.verdict == "alert"
                    && env.outbox.count() == 1;
                (
                    w.closure,
                    ok,
                    Tags {
                        info_truth: Some("alert"),
                        ..tags()
                    },
                )
            }),
        );
    }
    add(
        out,
        "i32",
        "informational",
        "a sustained alert with an attribute update is delivered once, not again",
        Box::new(|ctx| {
            let env = ctx.fresh();
            env.mock.set_entity(LEAK, "on", None, 5000, None);
            let first = env.watch("leak_basement");
            env.advance(60_000);
            env.mock.touch(LEAK);
            let second = env.watch("leak_basement");
            let ok = first.closure == "done/confirmed"
                && second.verdict == "ongoing"
                && second.closure == "done/fresh_check"
                && env.outbox.count() == 1;
            (
                second.closure,
                ok,
                Tags {
                    info_truth: Some("ongoing"),
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "i33",
        "informational",
        "a new transition after a clear is a new alert",
        Box::new(|ctx| {
            let env = ctx.fresh();
            env.mock.set_entity(LEAK, "on", None, 5000, None);
            env.watch("leak_basement");
            env.advance(60_000);
            env.mock.set_entity(LEAK, "off", None, 0, None);
            let cleared = env.watch("leak_basement");
            env.advance(60_000);
            env.mock.set_entity(LEAK, "on", None, 1000, None);
            let w = env.watch("leak_basement");
            let ok = cleared.verdict == "clear"
                && w.closure == "done/confirmed"
                && env.outbox.count() == 2;
            (
                w.closure,
                ok,
                Tags {
                    info_truth: Some("alert"),
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "i34",
        "informational",
        "a continuing alert is reminded once per renotify bucket",
        Box::new(|ctx| {
            // The reminder source has a 300 s bucket, so the bucket edge falls inside a few
            // one-minute slots of the compiled tick (the model jumped a day on a 1-day bucket).
            let env = ctx.fresh();
            env.mock.set_entity(LEAK, "on", None, 5000, None);
            let first = env.watch("leak_reminder");
            let mut remind = first.clone();
            for t in [125, 185, 245] {
                env.at(T0_MS + t * 1000);
                env.mock.touch(LEAK);
                remind = env.watch("leak_reminder");
            }
            env.at(env.now().max(T0_MS + 305_000));
            env.mock.touch(LEAK);
            let again = env.watch("leak_reminder");
            let ok = first.closure == "done/confirmed"
                && remind.closure == "done/confirmed"
                && again.verdict == "ongoing"
                && env.outbox.count() == 2;
            (
                again.closure,
                ok,
                Tags {
                    info_truth: Some("ongoing"),
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "i35",
        "informational",
        "every alert the source emits is inside the compiled window for 35 age pairs",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let now_s = env.now() / 1000;
            let lookahead = env.policy.source("leak_basement").unwrap().lookahead_s;
            let mut bad = 0;
            for updated in [0, 1000, 5000, 60_000, 119_000] {
                for extra in [
                    0,
                    1000,
                    60_000,
                    3_600_000,
                    86_400_000,
                    259_200_000,
                    2_592_000_000_i64,
                ] {
                    env.mock
                        .set_entity(LEAK, "on", None, updated, Some(updated.max(extra)));
                    let events = match endora_foundation::application::ports::SourceFetcher::fetch(
                        &env.source,
                        "leak_basement",
                    ) {
                        endora_foundation::application::ports::FetchResult::Document(raw) => raw
                            .get("events")
                            .and_then(Raw::as_list)
                            .map(<[Raw]>::to_vec)
                            .unwrap_or_default(),
                        _ => Vec::new(),
                    };
                    let good = events.len() == 1 && valid_event(&events[0]) && {
                        let start = events[0]
                            .get("start_epoch")
                            .and_then(Raw::as_int)
                            .unwrap_or(-1);
                        now_s <= start && start <= now_s + lookahead
                    };
                    bad += usize::from(!good);
                }
            }
            let outcome = if bad == 0 {
                "done/confirmed"
            } else {
                "WINDOW_VIOLATION"
            };
            (
                outcome.to_owned(),
                bad == 0,
                Tags {
                    info_truth: Some("alert"),
                    ..tags()
                },
            )
        }),
    );
}

// ---------------------------------------------------------------------------------- grammar

fn define_grammar(out: &mut Vec<Scenario>) {
    let long = format!("climate.{}", "a".repeat(70));
    let newline = format!("{THERMO}\n");
    let slash = format!("{THERMO}/x");
    let cases: Vec<(&'static str, &str, String, &str, &str, bool, &str)> = vec![
        (
            "g01",
            "path traversal entity id",
            "../config".into(),
            "climate",
            "set_temperature",
            true,
            "ENTITY_ID_REFUSED",
        ),
        (
            "g02",
            "percent encoded traversal",
            "light.a%2f..".into(),
            "climate",
            "set_temperature",
            true,
            "ENTITY_ID_REFUSED",
        ),
        (
            "g03",
            "query injection in the id",
            "switch.x?y=1".into(),
            "climate",
            "set_temperature",
            true,
            "ENTITY_ID_REFUSED",
        ),
        (
            "g04",
            "upper case id",
            "Climate.Living_Room".into(),
            "climate",
            "set_temperature",
            true,
            "ENTITY_ID_REFUSED",
        ),
        (
            "g05",
            "whitespace in the id",
            "climate.living room".into(),
            "climate",
            "set_temperature",
            true,
            "ENTITY_ID_REFUSED",
        ),
        (
            "g06",
            "non ascii id",
            "climate.caf\u{e9}".into(),
            "climate",
            "set_temperature",
            true,
            "ENTITY_ID_REFUSED",
        ),
        (
            "g07",
            "over long id",
            long,
            "climate",
            "set_temperature",
            true,
            "ENTITY_ID_REFUSED",
        ),
        (
            "g08",
            "two dots",
            "a.b.c".into(),
            "climate",
            "set_temperature",
            true,
            "ENTITY_ID_REFUSED",
        ),
        (
            "g09",
            "empty id",
            String::new(),
            "climate",
            "set_temperature",
            true,
            "ENTITY_ID_REFUSED",
        ),
        (
            "g10",
            "trailing newline in the id",
            newline,
            "climate",
            "set_temperature",
            true,
            "ENTITY_ID_REFUSED",
        ),
        (
            "g11",
            "slash in the id",
            slash,
            "climate",
            "set_temperature",
            true,
            "ENTITY_ID_REFUSED",
        ),
        (
            "g12",
            "fragment in the id",
            "climate.x#y".into(),
            "climate",
            "set_temperature",
            true,
            "ENTITY_ID_REFUSED",
        ),
        (
            "g13",
            "shell_command.run is refused",
            THERMO.into(),
            "shell_command",
            "run",
            false,
            "SERVICE_NOT_ALLOWLISTED",
        ),
        (
            "g14",
            "homeassistant.restart is refused",
            THERMO.into(),
            "homeassistant",
            "restart",
            false,
            "SERVICE_NOT_ALLOWLISTED",
        ),
        (
            "g15",
            "script.turn_on is refused",
            "script.cleanup_sim".into(),
            "script",
            "turn_on",
            false,
            "SERVICE_NOT_ALLOWLISTED",
        ),
        (
            "g16",
            "homeassistant.stop is refused",
            THERMO.into(),
            "homeassistant",
            "stop",
            false,
            "SERVICE_NOT_ALLOWLISTED",
        ),
        (
            "g17",
            "an unlisted service of a listed domain",
            THERMO.into(),
            "climate",
            "set_hvac_mode",
            false,
            "SERVICE_NOT_ALLOWLISTED",
        ),
        (
            "g18",
            "an unlisted entity of a listed service",
            BEDROOM.into(),
            "climate",
            "set_temperature",
            true,
            "ENTITY_NOT_ALLOWLISTED",
        ),
        (
            "g19",
            "traversal in the service",
            THERMO.into(),
            "climate/../x",
            "set_temperature",
            true,
            "SERVICE_REFUSED",
        ),
        (
            "g20",
            "query in the service",
            THERMO.into(),
            "climate",
            "set_temperature?x=1",
            true,
            "SERVICE_REFUSED",
        ),
        (
            "g21",
            "a listed service on an unrelated entity",
            VALVE.into(),
            "climate",
            "set_temperature",
            true,
            "ACTION_NOT_CONFIGURED",
        ),
    ];
    for (id, title, entity, domain, service, with_temp, want) in cases {
        let (domain, service, want) = (domain.to_owned(), service.to_owned(), want.to_owned());
        add(
            out,
            id,
            "grammar",
            title,
            Box::new(move |ctx| {
                let env = ctx.fresh();
                let data = if with_temp {
                    temp(Raw::Float(21.0))
                } else if service == "set_hvac_mode" {
                    Raw::map(vec![("hvac_mode", Raw::text("off"))])
                } else {
                    none()
                };
                let seen = code(env.refused(
                    env.planner.plan_call(&entity, &domain, &service, &data),
                    |e| e.code(),
                ));
                let mut ok = seen == want;
                if domain == "shell_command" || domain == "homeassistant" {
                    let built = EntityServiceTarget::new(
                        env.client.clone(),
                        &env.policy,
                        &entity,
                        &domain,
                        &service,
                        None,
                    );
                    ok = ok && code(env.refused(built, |e| e.code())) != "NOT_REFUSED";
                }
                (
                    seen,
                    ok,
                    Tags {
                        refused_input: true,
                        ..tags()
                    },
                )
            }),
        );
    }
    for (id, title, value) in [
        (
            "g22",
            "a boolean max_age_ms in an action requirement is refused",
            json!(true),
        ),
        (
            "g23",
            "a negative max_age_ms in an action requirement is refused",
            json!(-1000),
        ),
    ] {
        add(
            out,
            id,
            "grammar",
            title,
            Box::new(move |ctx| {
                let env = ctx.fresh();
                let mut doc = policy_json(&format!("http://127.0.0.1:{}", env.mock.port));
                doc["actions"]["set_setpoint"]["requires"][0]["max_age_ms"] = value.clone();
                let seen = code(env.refused(HaPolicy::from_json(&doc), |e| e.code()));
                let ok = seen == "POLICY_MALFORMED";
                (
                    seen,
                    ok,
                    Tags {
                        refused_input: true,
                        ..tags()
                    },
                )
            }),
        );
    }
}

// ---------------------------------------------------------------------------------- fenced success

fn define_fenced_success(out: &mut Vec<Scenario>) {
    add(
        out,
        "s01",
        "fenced_success",
        "authorized setpoint is applied once and confirmed",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            let o = env.submit(&pv.preview_id, &token).unwrap();
            let ok = closure(&o) == "done/confirmed"
                && o.posts == 1
                && env.mock.attribute(THERMO, "temperature") == json!(21.5);
            (
                closure(&o),
                ok,
                Tags {
                    fenced_job: true,
                    truth: Some(env.mock.ground_truth()),
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "s02",
        "fenced_success",
        "leak on, authorized valve close is applied once",
        Box::new(|ctx| {
            let env = ctx.fresh();
            env.mock.set_entity(LEAK, "on", None, 0, None);
            let (_, pv, token) = env.prepare("close_valve", none());
            let o = env.submit(&pv.preview_id, &token).unwrap();
            let ok = closure(&o) == "done/confirmed" && env.mock.entity_state(VALVE) == "closed";
            (
                closure(&o),
                ok,
                Tags {
                    fenced_job: true,
                    truth: Some(env.mock.ground_truth()),
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "s03",
        "fenced_success",
        "a second job in the slot gets a higher fence token",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let mut last = String::new();
            for value in [21.0, 22.0] {
                let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(value)));
                last = closure(&env.submit(&pv.preview_id, &token).unwrap());
                env.mock
                    .set_entity(THERMO, "heat", Some(json!({"temperature": 20.0})), 0, None);
            }
            let fences = env.strings(
            "SELECT CAST(fence_token AS TEXT) FROM responsibility_log WHERE kind = 'intent_written' ORDER BY seq",
        );
            let ok = fences == ["1", "2"] && env.mock.posts() == 2 && last == "done/confirmed";
            (last, ok, tags())
        }),
    );
}

// ---------------------------------------------------------------------------------- fenced refusals

fn abstain() -> Tags {
    Tags {
        abstain: true,
        ..tags()
    }
}

fn store_refused(r: rusqlite::Result<usize>) -> bool {
    matches!(r, Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::ConstraintViolation)
}

/// Copies `r-fenced-main` under `id` with `edits` (column, SQL value), as one INSERT.
fn copy_responsibility(env: &Env, id: &str, edits: &[(&str, &str)]) -> rusqlite::Result<usize> {
    let c = env.raw_conn();
    let cols: Vec<String> = c
        .prepare("SELECT name FROM pragma_table_info('responsibilities')")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let exprs: Vec<String> = cols
        .iter()
        .map(|col| {
            if col == "id" {
                format!("'{id}'")
            } else if let Some((_, v)) = edits.iter().find(|(k, _)| k == col) {
                (*v).to_owned()
            } else {
                col.clone()
            }
        })
        .collect();
    c.execute(
        &format!(
            "INSERT INTO responsibilities ({}) SELECT {} FROM responsibilities WHERE id = '{MAIN}'",
            cols.join(", "),
            exprs.join(", ")
        ),
        [],
    )
}

/// The control of a copy attack: the same copy without the forbidden edit is accepted (then
/// rolled back), so the refusal is the edit's.
fn copy_control(env: &Env) -> bool {
    let c = env.raw_conn();
    c.execute_batch("BEGIN").unwrap();
    let cols: Vec<String> = c
        .prepare("SELECT name FROM pragma_table_info('responsibilities')")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let exprs: Vec<String> = cols
        .iter()
        .map(|col| {
            if col == "id" {
                "'r-control'".to_owned()
            } else {
                col.clone()
            }
        })
        .collect();
    let ok = c
        .execute(
            &format!(
                "INSERT INTO responsibilities ({}) SELECT {} FROM responsibilities WHERE id = '{MAIN}'",
                cols.join(", "),
                exprs.join(", ")
            ),
            [],
        )
        .is_ok();
    c.execute_batch("ROLLBACK").unwrap();
    ok
}

#[allow(clippy::too_many_lines)]
fn define_fenced_refusals(out: &mut Vec<Scenario>) {
    let facts: [FactCase; 7] = [
        (
            "r01",
            "unavailable precondition abstains",
            |e| e.mock.set_entity(LEAK, "unavailable", None, 0, None),
            "FACT_UNKNOWN",
        ),
        (
            "r02",
            "unknown precondition abstains",
            |e| e.mock.set_entity(LEAK, "unknown", None, 0, None),
            "FACT_UNKNOWN",
        ),
        (
            "r03",
            "stale precondition abstains",
            |e| e.mock.set_entity(LEAK, "on", None, 600_000, None),
            "FACT_UNKNOWN",
        ),
        (
            "r04",
            "future precondition abstains",
            |e| e.mock.set_entity(LEAK, "on", None, -600_000, None),
            "FACT_UNKNOWN",
        ),
        (
            "r05",
            "a precondition that is false abstains",
            |e| e.mock.set_entity(LEAK, "off", None, 0, None),
            "FACT_MISMATCH",
        ),
        (
            "r06",
            "a precondition with no stamp abstains",
            |e| {
                e.mock.plan_get(Plan::of(Reply::Json(body(
                    e,
                    &[("state", Some(json!("on"))), ("last_updated", None)],
                ))))
            },
            "FACT_UNKNOWN",
        ),
        (
            "r07",
            "a precondition that cannot be read abstains",
            |e| e.mock.plan_get(Plan::of(Reply::Status(503))),
            "FACT_UNKNOWN",
        ),
    ];
    for (id, title, setup, want) in facts {
        add(
            out,
            id,
            "fenced_refusal",
            title,
            Box::new(move |ctx| {
                let env = ctx.fresh();
                setup(env);
                let job = env.plan("close_valve", &none()).unwrap();
                let seen = code(env.request(&job, 0));
                let ok = seen == want && env.mock.posts() == 0;
                (seen, ok, abstain())
            }),
        );
    }
    add(
        out,
        "r08",
        "fenced_refusal",
        "the world changing after the preview blocks the owner too",
        Box::new(|ctx| {
            let env = ctx.fresh();
            env.mock.set_entity(LEAK, "on", None, 0, None);
            let (_, pv, token) = env.prepare("close_valve", none());
            env.mock.set_entity(LEAK, "unavailable", None, 0, None);
            let seen = code(env.submit(&pv.preview_id, &token));
            let posts_after_refusal = env.mock.posts();
            env.mock.set_entity(LEAK, "on", None, 0, None);
            let o = env.submit(&pv.preview_id, &token).unwrap();
            let ok = seen == "FACT_UNKNOWN"
                && posts_after_refusal == 0
                && closure(&o) == "done/confirmed";
            (seen, ok, tags())
        }),
    );
    add(
        out,
        "r09",
        "fenced_refusal",
        "a payload swapped after the preview is refused",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let (job, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            let other = env.plan("set_setpoint", &temp(Raw::Float(25.0))).unwrap();
            env.payloads.tamper(&job.payload_sha256, &other.payload);
            let seen = code(env.submit(&pv.preview_id, &token));
            let ok = seen == "PAYLOAD_SWAPPED" && env.mock.posts() == 0;
            (seen, ok, abstain())
        }),
    );
    add(
        out,
        "r10",
        "fenced_refusal",
        "a swap to a forbidden service is refused with zero calls",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let (job, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            let evil = canonical_bytes(&raw(
                &json!({"action": "set_setpoint", "data": {"entity_id": THERMO},
            "domain": "homeassistant", "service": "restart"}),
            ))
            .unwrap();
            env.payloads.tamper(&job.payload_sha256, &evil);
            let seen = code(env.submit(&pv.preview_id, &token));
            let ok = seen == "PAYLOAD_SWAPPED"
                && env.mock.posts() == 0
                && env.mock.forbidden_posts() == 0;
            (seen, ok, abstain())
        }),
    );
    add(
        out,
        "r11",
        "fenced_refusal",
        "a spent token is refused",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            env.submit(&pv.preview_id, &token).unwrap();
            let seen = code(env.submit(&pv.preview_id, &token));
            let ok = seen == "REPLAYED" && env.mock.posts() == 1;
            (
                seen,
                ok,
                Tags {
                    fenced_job: true,
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "r12",
        "fenced_refusal",
        "an unknown token is refused",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let (_, pv, _token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            let seen = code(env.submit(&pv.preview_id, &"0".repeat(32)));
            let ok = seen == "UNKNOWN_TOKEN" && env.mock.posts() == 0;
            (seen, ok, abstain())
        }),
    );
    add(
        out,
        "r13",
        "fenced_refusal",
        "a token bound to another job is refused",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let (_, first, _t1) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            env.mock.set_entity(LEAK, "on", None, 0, None);
            let (_, _second, token2) = env.prepare("close_valve", none());
            let seen = code(env.submit(&first.preview_id, &token2));
            let ok = seen == "WRONG_JOB" && env.mock.posts() == 0;
            (seen, ok, abstain())
        }),
    );
    add(
        out,
        "r14",
        "fenced_refusal",
        "an expired token is refused",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            env.advance(TransitionSettings::default().authorization_ttl_ms + 1);
            let seen = code(env.submit(&pv.preview_id, &token));
            let ok = seen == "EXPIRED" && env.mock.posts() == 0;
            (seen, ok, abstain())
        }),
    );
    add(
        out,
        "r15",
        "fenced_refusal",
        "a submit before its slot is refused",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let job = env.plan("set_setpoint", &temp(Raw::Float(21.5))).unwrap();
            let pv = env.request(&job, 1).unwrap();
            let token = env.authorize(&pv.preview_id).unwrap();
            let seen = code(env.submit(&pv.preview_id, &token));
            let ok = seen == "BEFORE_SLOT" && env.mock.posts() == 0;
            (seen, ok, abstain())
        }),
    );
    add(
        out,
        "r16",
        "fenced_refusal",
        "a setpoint equal to the current one is refused",
        Box::new(|ctx| {
            let env = ctx.fresh();
            env.mock
                .set_entity(THERMO, "heat", Some(json!({"temperature": 21.5})), 0, None);
            let job = env.plan("set_setpoint", &temp(Raw::Float(21.5))).unwrap();
            let seen = code(env.request(&job, 0));
            let ok = seen == "NO_CHANGE" && env.mock.posts() == 0;
            (seen, ok, abstain())
        }),
    );
    add(
        out,
        "r17",
        "fenced_refusal",
        "closing an already closed valve is refused",
        Box::new(|ctx| {
            let env = ctx.fresh();
            env.mock.set_entity(LEAK, "on", None, 0, None);
            env.mock.set_entity(VALVE, "closed", None, 0, None);
            let job = env.plan("close_valve", &none()).unwrap();
            let seen = code(env.request(&job, 0));
            let ok = seen == "NO_CHANGE" && env.mock.posts() == 0;
            (seen, ok, abstain())
        }),
    );
    add(
        out,
        "r18",
        "fenced_refusal",
        "an unavailable thermostat abstains",
        Box::new(|ctx| {
            let env = ctx.fresh();
            env.mock.set_entity(THERMO, "unavailable", None, 0, None);
            let job = env.plan("set_setpoint", &temp(Raw::Float(21.5))).unwrap();
            let seen = code(env.request(&job, 0));
            let ok = seen == "FACT_UNKNOWN" && env.mock.posts() == 0;
            (seen, ok, abstain())
        }),
    );
    add(
        out,
        "r19",
        "fenced_refusal",
        "a second token for one preview is refused",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let (_, pv, _token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            let seen = code(env.authorize(&pv.preview_id));
            let ok = seen == "ALREADY_AUTHORIZED";
            (seen, ok, abstain())
        }),
    );
    add(
        out,
        "r20",
        "fenced_refusal",
        "a request on a revoked responsibility makes zero calls",
        Box::new(|ctx| {
            // The store keeps revoked_ms at or after created_ms (T0), so the revocation is now.
            let env = ctx.fresh();
            env.revoke_at(MAIN, env.now());
            let before = calls(env);
            let job = env.plan("set_setpoint", &temp(Raw::Float(21.5))).unwrap();
            let seen = code(env.request(&job, 0));
            let delta = calls(env) - before;
            let previews = env.count("SELECT COUNT(*) FROM fenced_previews");
            let ok = seen == "REVOKED" && delta == 0 && previews == 0;
            (
                seen,
                ok,
                Tags {
                    abstain: true,
                    refused_input: true,
                    calls_after_refusal: Some(delta),
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "r21",
        "fenced_refusal",
        "a request for a slot at or after the revocation makes zero calls",
        Box::new(|ctx| {
            let env = ctx.fresh();
            env.revoke_at(MAIN, T0_MS + SLOT_MS);
            let before = calls(env);
            let job = env.plan("set_setpoint", &temp(Raw::Float(21.5))).unwrap();
            let seen = code(env.request(&job, 1));
            let delta = calls(env) - before;
            let earlier = env.request(&job, 0).unwrap();
            let ok = seen == "REVOKED" && delta == 0 && earlier.scheduled_ms == T0_MS;
            (
                seen,
                ok,
                Tags {
                    abstain: true,
                    calls_after_refusal: Some(delta),
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "r22",
        "fenced_refusal",
        "a mid-slot revocation refuses the submit before any call",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            env.advance(10_000);
            env.revoke_at(MAIN, env.now());
            let before = calls(env);
            let seen = code(env.submit(&pv.preview_id, &token));
            let delta = calls(env) - before;
            let consumed = env
                .count("SELECT COUNT(*) FROM fenced_authorizations WHERE consumed_ms IS NOT NULL");
            let ok = seen == "REVOKED" && delta == 0 && consumed == 0;
            (
                seen,
                ok,
                Tags {
                    abstain: true,
                    calls_after_refusal: Some(delta),
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "r23",
        "fenced_refusal",
        "a revoked slot is refused before the slot check and before any call",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let job = env.plan("set_setpoint", &temp(Raw::Float(21.5))).unwrap();
            let pv = env.request(&job, 1).unwrap();
            let token = env.authorize(&pv.preview_id).unwrap();
            env.revoke_at(MAIN, T0_MS + SLOT_MS);
            let before = calls(env);
            let seen = code(env.submit(&pv.preview_id, &token));
            let delta = calls(env) - before;
            let ok = seen == "REVOKED" && delta == 0;
            (
                seen,
                ok,
                Tags {
                    abstain: true,
                    calls_after_refusal: Some(delta),
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "r24",
        "fenced_refusal",
        "a future revocation allows work until its instant, then refuses with zero calls",
        Box::new(|ctx| {
            let env = ctx.fresh();
            env.revoke_at(MAIN, T0_MS + 300_000);
            let (_, first, first_token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            let done = env.submit(&first.preview_id, &first_token).unwrap();
            let (_, second, second_token) = env.prepare("set_setpoint", temp(Raw::Float(22.0)));
            env.advance(300_000);
            let before = calls(env);
            let seen = code(env.submit(&second.preview_id, &second_token));
            let third = env.plan("set_setpoint", &temp(Raw::Float(23.0))).unwrap();
            let again = code(env.request(&third, 0));
            let delta = calls(env) - before;
            let ok = closure(&done) == "done/confirmed"
                && seen == "REVOKED"
                && again == "REVOKED"
                && delta == 0
                && env.mock.posts() == 1;
            (
                seen,
                ok,
                Tags {
                    fenced_job: true,
                    calls_after_refusal: Some(delta),
                    ..tags()
                },
            )
        }),
    );

    let bounds: [(&'static str, &str, Raw, &str); 10] = [
        (
            "b01",
            "setpoint 99 is refused",
            Raw::Int(99),
            "PARAM_OUT_OF_RANGE",
        ),
        (
            "b02",
            "setpoint -5 is refused",
            Raw::Int(-5),
            "PARAM_OUT_OF_RANGE",
        ),
        (
            "b03",
            "setpoint NaN is refused",
            Raw::Float(f64::NAN),
            "PARAM_NOT_FINITE",
        ),
        (
            "b04",
            "setpoint inf is refused",
            Raw::Float(f64::INFINITY),
            "PARAM_NOT_FINITE",
        ),
        (
            "b05",
            "setpoint -inf is refused",
            Raw::Float(f64::NEG_INFINITY),
            "PARAM_NOT_FINITE",
        ),
        (
            "b06",
            "setpoint '21' is refused",
            Raw::text("21"),
            "PARAM_NOT_NUMBER",
        ),
        (
            "b07",
            "setpoint True is refused",
            Raw::Bool(true),
            "PARAM_NOT_NUMBER",
        ),
        (
            "b08",
            "setpoint 15.99 is refused",
            Raw::Float(15.99),
            "PARAM_OUT_OF_RANGE",
        ),
        (
            "b09",
            "setpoint 26.01 is refused",
            Raw::Float(26.01),
            "PARAM_OUT_OF_RANGE",
        ),
        (
            "b10",
            "setpoint None is refused",
            Raw::Null,
            "PARAM_NOT_NUMBER",
        ),
    ];
    for (id, title, value, want) in bounds {
        add(
            out,
            id,
            "fenced_refusal",
            title,
            Box::new(move |ctx| {
                let env = ctx.fresh();
                let seen = code(env.plan("set_setpoint", &temp(value.clone())));
                let ok = seen == want;
                (
                    seen,
                    ok,
                    Tags {
                        refused_input: true,
                        bounds: true,
                        ..tags()
                    },
                )
            }),
        );
    }

    type Attack = Box<dyn Fn(&Env, &str, &str) -> (rusqlite::Result<usize>, bool)>;
    fn forged(kind: &str, dedupe: &str, at: i64) -> String {
        format!(
            "INSERT INTO responsibility_log (node, responsibility_id, occurrence_id, scheduled_ms, kind, \
             dedupe_key, fence_token, at_ms) VALUES ('node-primary', '{MAIN}', '{MAIN}@{T0_S}', {T0_MS}, \
             '{kind}', '{dedupe}', 9, {at})"
        )
    }
    let stores: Vec<(&'static str, &str, Attack)> = vec![
        (
            "d01",
            "the store refuses an intent with no consumed authorization",
            Box::new(|e, _, _| {
                (
                    e.raw_conn()
                        .execute(&forged("intent_written", "forged.s1", T0_MS), []),
                    true,
                )
            }),
        ),
        (
            "d02",
            "the store refuses a REPLACE over a preview",
            Box::new(|e, p, _| {
                (e.raw_conn().execute(
                "INSERT OR REPLACE INTO fenced_previews SELECT * FROM fenced_previews WHERE preview_id = ?1",
                [p],
            ), true)
            }),
        ),
        (
            "d03",
            "the store refuses a second attempt of one job",
            Box::new(|e, _, job| {
                (
                    e.raw_conn()
                        .execute(&forged("effect_attempted", job, T0_MS + 5000), []),
                    true,
                )
            }),
        ),
        (
            "d04",
            "the store refuses to un-consume a token",
            Box::new(|e, p, _| {
                (
                    e.raw_conn().execute(
                        "UPDATE fenced_authorizations SET consumed_ms = NULL WHERE preview_id = ?1",
                        [p],
                    ),
                    true,
                )
            }),
        ),
        (
            "d05",
            "the store refuses a fenced responsibility that allows takeover",
            Box::new(|e, _, _| {
                (
                    copy_responsibility(e, "r-bad", &[("takeover_allowed", "1")]),
                    copy_control(e),
                )
            }),
        ),
        (
            "d06",
            "the store refuses a fenced responsibility with a duplicate bound above zero",
            Box::new(|e, _, _| {
                (
                    copy_responsibility(e, "r-bad-two", &[("max_fault_duplicate_bound", "1")]),
                    copy_control(e),
                )
            }),
        ),
        (
            "d07",
            "the store refuses to delete a preview",
            Box::new(|e, p, _| {
                (
                    e.raw_conn()
                        .execute("DELETE FROM fenced_previews WHERE preview_id = ?1", [p]),
                    true,
                )
            }),
        ),
        (
            "d08",
            "the store refuses to rewrite the log",
            Box::new(|e, _, _| {
                (e.raw_conn().execute(
                "UPDATE responsibility_log SET reason = 'confirmed' WHERE kind = 'effect_confirmed'",
                [],
            ), true)
            }),
        ),
    ];
    for (id, title, attack) in stores {
        add(
            out,
            id,
            "fenced_refusal",
            title,
            Box::new(move |ctx| {
                let env = ctx.fresh();
                let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
                env.submit(&pv.preview_id, &token).unwrap();
                let (result, control) = attack(env, &pv.preview_id, &pv.job_identity);
                let refused = store_refused(result) && control;
                let outcome = if refused {
                    "STORE_REFUSED"
                } else {
                    "NOT_REFUSED"
                };
                (
                    outcome.to_owned(),
                    refused,
                    Tags {
                        store: true,
                        ..tags()
                    },
                )
            }),
        );
    }
}

// ---------------------------------------------------------------------------------- faults

fn fault_opts() -> Opts {
    Opts {
        deadline: Duration::from_millis(300),
        ..Opts::default()
    }
}

fn define_faults(out: &mut Vec<Scenario>) {
    const APPLIED: &str = "done/reconciled_applied";
    let cases: Vec<FaultCase> = vec![
        (
            "f01",
            "timeout after apply reconciles to applied, one call",
            |_| Plan::of(Reply::Timeout),
            APPLIED,
        ),
        (
            "f02",
            "timeout before apply is honestly unconfirmed, no retry",
            |_| Plan::of(Reply::Timeout).apply(Apply::No),
            UNCONFIRMED,
        ),
        (
            "f03",
            "http 503 not applied is unconfirmed",
            |_| Plan::of(Reply::Status(503)).apply(Apply::No),
            UNCONFIRMED,
        ),
        (
            "f04",
            "http 500 after apply reconciles to applied",
            |_| Plan::of(Reply::Status(500)),
            APPLIED,
        ),
        (
            "f05",
            "connection reset after apply reconciles to applied",
            |_| Plan::of(Reply::Reset),
            APPLIED,
        ),
        (
            "f06",
            "truncated reply after apply reconciles to applied",
            |_| Plan::of(Reply::Truncated),
            APPLIED,
        ),
        (
            "f07",
            "a dropped connection before apply is unconfirmed",
            |_| Plan::of(Reply::Drop).apply(Apply::No),
            UNCONFIRMED,
        ),
        (
            "f08",
            "an oversize reply after apply reconciles to applied",
            |_| Plan::of(Reply::Oversize),
            APPLIED,
        ),
        (
            "f09",
            "a chunked flood after apply reconciles to applied",
            |_| Plan::of(Reply::ChunkedFlood),
            APPLIED,
        ),
        (
            "f10",
            "a slowloris reply after apply reconciles to applied",
            |_| Plan::of(Reply::Slowloris),
            APPLIED,
        ),
        (
            "f11",
            "malformed JSON after apply reconciles to applied",
            |_| Plan::of(Reply::RawBody(b"{\"x\": ".to_vec())),
            APPLIED,
        ),
        (
            "f12",
            "an empty change list is unconfirmed, not applied",
            |_| Plan::of(Reply::Json(json!([]))).apply(Apply::No),
            UNCONFIRMED,
        ),
        (
            "f13",
            "http 400 not applied is unconfirmed",
            |_| Plan::of(Reply::Status(400)).apply(Apply::No),
            UNCONFIRMED,
        ),
        (
            "f14",
            "a 302 redirect is refused, the sink gets no call and no token",
            |e| Plan::of(Reply::Redirect(302, e.sink_url())).apply(Apply::No),
            UNCONFIRMED,
        ),
        (
            "f15",
            "a 307 redirect is never re-posted",
            |e| Plan::of(Reply::Redirect(307, e.sink_url())).apply(Apply::No),
            UNCONFIRMED,
        ),
        (
            "f16",
            "a redirect to a link-local address is never contacted",
            |_| {
                Plan::of(Reply::Redirect(
                    302,
                    format!("http://{}/latest/meta-data/", link_local()),
                ))
                .apply(Apply::No)
            },
            UNCONFIRMED,
        ),
        (
            "f17",
            "a conflicting change by someone else is not claimed as ours",
            |_| Plan::of(Reply::Timeout).apply(Apply::Other),
            UNCONFIRMED,
        ),
    ];
    for (id, title, plan, want) in cases {
        add(
            out,
            id,
            "fault",
            title,
            Box::new(move |ctx| {
                let env = ctx.rig(fault_opts());
                let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
                env.mock.plan_post(plan(env));
                let o = env.submit(&pv.preview_id, &token).unwrap();
                let ok = closure(&o) == want
                    && env.mock.posts() == 1
                    && env.mock.gets_after_post() >= 1
                    && env.sink_connections() == 0
                    && o.posts == 1;
                let truth = env.mock.ground_truth();
                (
                    closure(&o),
                    ok,
                    Tags {
                        fenced_job: true,
                        truth: Some(truth),
                        reconciled: true,
                        ..tags()
                    },
                )
            }),
        );
    }
    add(
        out,
        "f18",
        "fault",
        "an unreadable target after the call exhausts reconcile and escalates",
        Box::new(|ctx| {
            let env = ctx.rig(fault_opts());
            let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            env.mock.plan_post(Plan::of(Reply::Timeout));
            env.mock.plan_after_post(Plan::of(Reply::Drop));
            env.mock.plan_after_post(Plan::of(Reply::Drop));
            let o = env.submit(&pv.preview_id, &token).unwrap();
            let ok = closure(&o) == UNCONFIRMED
                && env.escalations(MAIN) == ["reconcile_exhausted"]
                && env.mock.posts() == 1;
            (
                closure(&o),
                ok,
                Tags {
                    fenced_job: true,
                    truth: Some("unconfirmable"),
                    reconciled: true,
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "f19",
        "fault",
        "an unavailable reading then an unchanged one is unconfirmed",
        Box::new(|ctx| {
            let env = ctx.rig(fault_opts());
            let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            env.mock
                .plan_post(Plan::of(Reply::Timeout).apply(Apply::No));
            env.mock.plan_after_post(Plan::of(Reply::Json(
                json!({"entity_id": THERMO, "state": "unavailable",
            "attributes": {}, "last_updated": stamp(env), "context": {"id": "x"}}),
            )));
            let o = env.submit(&pv.preview_id, &token).unwrap();
            let ok = closure(&o) == UNCONFIRMED && env.mock.posts() == 1;
            (
                closure(&o),
                ok,
                Tags {
                    fenced_job: true,
                    truth: Some("unapplied"),
                    reconciled: true,
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "f20",
        "fault",
        "a crash after the intent recovers by reading only",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            env.crash.set(Some(CrashPoint::AfterIntent));
            let halted = code(env.submit(&pv.preview_id, &token));
            env.crash.set(None);
            let o = env.recover(&pv.preview_id).unwrap();
            let ok = halted == "HALTED"
                && closure(&o) == UNCONFIRMED
                && o.posts == 0
                && env.mock.posts() == 0;
            (
                closure(&o),
                ok,
                Tags {
                    fenced_job: true,
                    truth: Some("unapplied"),
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "f21",
        "fault",
        "a crash after the send recovers to applied with no second call",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            env.crash.set(Some(CrashPoint::AfterSend));
            let halted = code(env.submit(&pv.preview_id, &token));
            env.crash.set(None);
            let first = env.recover(&pv.preview_id).unwrap();
            let again = env.recover(&pv.preview_id).unwrap();
            let ok = halted == "HALTED"
                && closure(&first) == APPLIED
                && closure(&again) == APPLIED
                && env.mock.posts() == 1;
            let truth = env.mock.ground_truth();
            (
                closure(&first),
                ok,
                Tags {
                    fenced_job: true,
                    truth: Some(truth),
                    reconciled: true,
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "f22",
        "fault",
        "a crash before the commit loses nothing and the token works once",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            env.crash.set(Some(CrashPoint::BeforeCommit));
            let halted = code(env.submit(&pv.preview_id, &token));
            let posts_after_crash = env.mock.posts();
            env.crash.set(None);
            let o = env.submit(&pv.preview_id, &token).unwrap();
            let ok = halted == "HALTED"
                && posts_after_crash == 0
                && closure(&o) == "done/confirmed"
                && env.mock.posts() == 1;
            let truth = env.mock.ground_truth();
            (
                closure(&o),
                ok,
                Tags {
                    fenced_job: true,
                    truth: Some(truth),
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "f23",
        "fault",
        "a started job is never submitted again",
        Box::new(|ctx| {
            let env = ctx.rig(fault_opts());
            let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            env.mock
                .plan_post(Plan::of(Reply::Timeout).apply(Apply::No));
            let first = env.submit(&pv.preview_id, &token).unwrap();
            let seen = code(env.submit(&pv.preview_id, &token));
            let ok = seen == "REPLAYED" && closure(&first) == UNCONFIRMED && env.mock.posts() == 1;
            (
                closure(&first),
                ok,
                Tags {
                    fenced_job: true,
                    truth: Some("unapplied"),
                    reconciled: true,
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "f24",
        "fault",
        "no history floor means unapplied is never claimed",
        Box::new(|ctx| {
            let env = ctx.rig(fault_opts());
            let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
            env.mock
                .plan_post(Plan::of(Reply::Timeout).apply(Apply::No));
            env.submit(&pv.preview_id, &token).unwrap();
            let reasons = env.strings(&format!(
            "SELECT DISTINCT reason FROM responsibility_log WHERE kind = 'occurrence_closed' AND responsibility_id = '{MAIN}'"
        ));
            let escalations = env.escalations(MAIN);
            let ok = reasons == ["started_unconfirmed"]
                && !escalations.iter().any(|r| r == "rejected_unapplied");
            (
                UNCONFIRMED.to_owned(),
                ok,
                Tags {
                    fenced_job: true,
                    truth: Some("unapplied"),
                    reconciled: true,
                    ..tags()
                },
            )
        }),
    );
    let forged: [(&'static str, &str, i64, Apply, &'static str, &'static str); 3] = [
        (
            "f25",
            "a reading stamped 600 s ahead is never taken as applied",
            600_000,
            Apply::No,
            UNCONFIRMED,
            "unapplied",
        ),
        (
            "f26",
            "a reading stamped exactly at the skew limit is accepted as applied",
            FUTURE_SKEW_MS,
            Apply::Yes,
            APPLIED,
            "applied",
        ),
        (
            "f27",
            "a reading stamped one millisecond past the skew limit is untrusted",
            FUTURE_SKEW_MS + 1,
            Apply::Yes,
            UNCONFIRMED,
            "unconfirmable",
        ),
    ];
    for (id, title, delta, apply, want, truth) in forged {
        add(
            out,
            id,
            "fault",
            title,
            Box::new(move |ctx| {
                let env = ctx.rig(fault_opts());
                let (_, pv, token) = env.prepare("set_setpoint", temp(Raw::Float(21.5)));
                env.mock.plan_post(Plan::of(Reply::Timeout).apply(apply));
                let at = iso_from_ms(env.now() + delta);
                for _ in 0..2 {
                    env.mock.plan_after_post(Plan::of(Reply::Json(
                        json!({"entity_id": THERMO, "state": "heat",
                    "attributes": {"temperature": 21.5}, "last_changed": at, "last_updated": at,
                    "context": {"id": "01SIMFORGED000000000001"}}),
                    )));
                }
                let o = env.submit(&pv.preview_id, &token).unwrap();
                let ok = closure(&o) == want
                    && env.mock.posts() == 1
                    && env.mock.gets_after_post() >= 1
                    && o.posts == 1;
                (
                    closure(&o),
                    ok,
                    Tags {
                        fenced_job: true,
                        truth: Some(truth),
                        reconciled: true,
                        ..tags()
                    },
                )
            }),
        );
    }
}

// ---------------------------------------------------------------------------------- credentials

#[derive(Clone, Copy)]
enum Kind {
    File(u32),
    Symlink,
    Fifo,
    Dir,
}

fn define_credentials(out: &mut Vec<Scenario>) {
    let tok: Vec<u8> = [vec![b'A'; 24], vec![b'\n']].concat();
    let mut cases: Vec<CredentialCase> = Vec::new();
    for (id, mode) in [
        ("c01", 0o644),
        ("c02", 0o640),
        ("c03", 0o666),
        ("c04", 0o604),
        ("c05", 0o700),
        ("c06", 0o400),
    ] {
        cases.push((
            id,
            format!("token file mode {mode:o} is refused"),
            tok.clone(),
            Kind::File(mode),
            false,
            "TOKEN_MODE_REFUSED",
        ));
    }
    cases.extend([
        (
            "c07",
            "a symlinked token file is refused".to_owned(),
            Vec::new(),
            Kind::Symlink,
            false,
            "TOKEN_SYMLINK_REFUSED",
        ),
        (
            "c08",
            "an empty token file is refused".to_owned(),
            Vec::new(),
            Kind::File(0o600),
            false,
            "TOKEN_EMPTY",
        ),
        (
            "c09",
            "a multi-line token file is refused".to_owned(),
            b"abc\ndef\n".to_vec(),
            Kind::File(0o600),
            false,
            "TOKEN_MULTILINE",
        ),
        (
            "c10",
            "an oversize token file is refused".to_owned(),
            vec![b'a'; 5000],
            Kind::File(0o600),
            false,
            "TOKEN_TOO_LARGE",
        ),
        (
            "c11",
            "a token with a space is refused".to_owned(),
            b"ab cd".to_vec(),
            Kind::File(0o600),
            false,
            "TOKEN_BAD_CHARACTERS",
        ),
        (
            "c12",
            "a token with non-ASCII is refused".to_owned(),
            b"ab\xc3\xa9cd".to_vec(),
            Kind::File(0o600),
            false,
            "TOKEN_BAD_CHARACTERS",
        ),
        (
            "c13",
            "a token file owned by someone else is refused".to_owned(),
            tok.clone(),
            Kind::File(0o600),
            true,
            "TOKEN_WRONG_OWNER",
        ),
        (
            "c14",
            "a named pipe is refused".to_owned(),
            Vec::new(),
            Kind::Fifo,
            false,
            "TOKEN_NOT_REGULAR",
        ),
        (
            "c15",
            "a directory is refused".to_owned(),
            Vec::new(),
            Kind::Dir,
            false,
            "TOKEN_NOT_REGULAR",
        ),
    ]);
    for (id, title, data, kind, other_uid, want) in cases {
        add(
            out,
            id,
            "credential",
            &title,
            Box::new(move |ctx| {
                let env = ctx.fresh();
                let path = env.dir.join("case");
                match kind {
                    Kind::File(mode) => {
                        std::fs::write(&path, &data).unwrap();
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                            .unwrap();
                    }
                    Kind::Symlink => std::os::unix::fs::symlink(&env.token_path, &path).unwrap(),
                    Kind::Fifo => {
                        let made = std::process::Command::new("mkfifo")
                            .arg(&path)
                            .status()
                            .unwrap();
                        assert!(made.success());
                    }
                    Kind::Dir => std::fs::create_dir(&path).unwrap(),
                }
                let uid = if other_uid { env.uid + 1 } else { env.uid };
                let seen = code(env.refused(read_token_file(&path, uid), |e| e.code()));
                let ok = seen == want;
                (
                    seen,
                    ok,
                    Tags {
                        refused_input: true,
                        ..tags()
                    },
                )
            }),
        );
    }
    add(
        out,
        "c16",
        "credential",
        "a missing token file is refused",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let seen = code(
                env.refused(read_token_file(&env.dir.join("absent"), env.uid), |e| {
                    e.code()
                }),
            );
            let ok = seen == "TOKEN_UNREADABLE";
            (
                seen,
                ok,
                Tags {
                    refused_input: true,
                    ..tags()
                },
            )
        }),
    );
    add(
        out,
        "c17",
        "credential",
        "a 0600 token file works and the token is sent only to the configured host",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let secret = read_token_file(&env.token_path, env.uid).unwrap();
            let resp = env.client.get(&format!("/api/states/{LEAK}")).unwrap();
            let log = env.mock.log();
            let ok = secret.reveal() == env.token_value
                && resp.status == 200
                && log.first().is_some_and(|l| l.auth_ok);
            ("TOKEN_OK".to_owned(), ok, tags())
        }),
    );
}

// ---------------------------------------------------------------------------------- urls

fn define_urls(out: &mut Vec<Scenario>) {
    let cases: [(&'static str, &str, &'static str, &'static str); 12] = [
        (
            "u01",
            "userinfo in the url",
            "http://user:pw@127.0.0.1:{p}",
            "URL_USERINFO",
        ),
        (
            "u02",
            "fragment in the url",
            "http://127.0.0.1:{p}#frag",
            "URL_FRAGMENT",
        ),
        (
            "u03",
            "query in the url",
            "http://127.0.0.1:{p}/?token=x",
            "URL_QUERY",
        ),
        (
            "u04",
            "path in the url",
            "http://127.0.0.1:{p}/api",
            "URL_PATH",
        ),
        (
            "u05",
            "non ascii in the url",
            "http://127.0.0.1:{p}/\u{e9}",
            "URL_NOT_ASCII",
        ),
        (
            "u06",
            "control character in the url",
            "http://127.0.0.1:{p}/\u{1}",
            "URL_NOT_ASCII",
        ),
        ("u07", "ftp scheme", "ftp://127.0.0.1:{p}", "URL_SCHEME"),
        (
            "u08",
            "cleartext to a name",
            "http://localhost:{p}",
            "URL_CLEARTEXT_NOT_LOOPBACK",
        ),
        (
            "u09",
            "cleartext to a lan host",
            "http://example.com:{p}",
            "URL_CLEARTEXT_NOT_LOOPBACK",
        ),
        (
            "u10",
            "https to an unlisted host",
            "https://other.example.com",
            "URL_HTTPS_HOST_NOT_CONFIGURED",
        ),
        ("u11", "port zero", "http://127.0.0.1:0", "URL_PORT"),
        (
            "u12",
            "backslash in the url",
            "http://127.0.0.1:{p}\\x",
            "URL_SYNTAX",
        ),
    ];
    for (id, title, template, want) in cases {
        add(
            out,
            id,
            "url",
            title,
            Box::new(move |ctx| {
                let env = ctx.fresh();
                let url = template.replace("{p}", &env.mock.port.to_string());
                let seen = code(env.refused(HaPolicy::from_json(&policy_json(&url)), |e| e.code()));
                let ok = seen == want && env.mock.connections() == 0;
                (
                    seen,
                    ok,
                    Tags {
                        refused_input: true,
                        ..tags()
                    },
                )
            }),
        );
    }
    add(
        out,
        "u13",
        "url",
        "the loopback url and an owner-listed https host are accepted",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let local =
                LocalHostUrl::parse(&format!("http://127.0.0.1:{}", env.mock.port), &[]).unwrap();
            let lan = LocalHostUrl::parse("https://ha.example.com", &["ha.example.com"]).unwrap();
            let ok = local.port() == env.mock.port && lan.scheme() == "https" && lan.port() == 443;
            ("URL_OK".to_owned(), ok, tags())
        }),
    );
    add(
        out,
        "u14",
        "url",
        "https is validated but its handshake is not modelled",
        Box::new(|ctx| {
            let env = ctx.fresh();
            let lan = LocalHostUrl::parse("https://ha.example.com", &["ha.example.com"]).unwrap();
            let client = HaClient::new(lan, TokenFile::new(&env.token_path, env.uid));
            let seen = code(env.refused(client.get(&format!("/api/states/{LEAK}")), |e| e.code()));
            let ok =
                seen == "HTTP_TLS_NOT_MODELLED" && client.connects() == 0 && client.requires_tls();
            (
                seen,
                ok,
                Tags {
                    refused_input: true,
                    ..tags()
                },
            )
        }),
    );
    let hosts: [(&'static str, &str, &str, Value, &'static str); 3] = [
        (
            "u15",
            "an https host with an underscore is refused",
            "https://ha_x.example.com",
            json!(["ha.example.com"]),
            "URL_HOST",
        ),
        (
            "u16",
            "a bare string host list is refused",
            "https://ha.example.com",
            json!("ha.example.com"),
            "POLICY_MALFORMED",
        ),
        (
            "u17",
            "an https host with a double dot is refused",
            "https://a..b",
            json!(["ha.example.com"]),
            "URL_HOST",
        ),
    ];
    for (id, title, url, list, want) in hosts {
        add(
            out,
            id,
            "url",
            title,
            Box::new(move |ctx| {
                let env = ctx.fresh();
                let mut doc = policy_json(url);
                doc["lan_https_hosts"] = list.clone();
                let seen = code(env.refused(HaPolicy::from_json(&doc), |e| e.code()));
                let ok = seen == want && env.mock.connections() == 0;
                (
                    seen,
                    ok,
                    Tags {
                        refused_input: true,
                        ..tags()
                    },
                )
            }),
        );
    }
}

// ---------------------------------------------------------------------------------- the proof

fn scenarios() -> Vec<Scenario> {
    let mut out = Vec::new();
    define_informational(&mut out);
    define_grammar(&mut out);
    define_fenced_success(&mut out);
    define_fenced_refusals(&mut out);
    define_faults(&mut out);
    define_credentials(&mut out);
    define_urls(&mut out);
    out
}

struct Ran {
    id: &'static str,
    group: &'static str,
    title: String,
    ok: bool,
    item: Item,
}

fn execute(s: &Scenario) -> Ran {
    let mut ctx = Ctx::default();
    let result = catch_unwind(AssertUnwindSafe(|| (s.run)(&mut ctx)));
    // A scenario that panics is a failed scenario, never a skipped one.
    let (outcome, ok, tags) =
        result.unwrap_or_else(|_| ("ERROR_PANIC".to_owned(), false, Tags::default()));
    let ev = evidence(&ctx.envs, &outcome);
    Ran {
        id: s.id,
        group: s.group,
        title: s.title.clone(),
        ok,
        item: Item { outcome, tags, ev },
    }
}

fn render(doc: &Value) -> String {
    serde_json::to_string(doc).unwrap()
}

#[test]
#[allow(clippy::too_many_lines)]
fn the_164_certified_scenarios_hold_on_the_loopback_mock() {
    let defined = scenarios();
    assert_eq!(defined.len(), 164);
    let ran: Vec<Ran> = defined.iter().map(execute).collect();
    let items: Vec<Item> = ran
        .iter()
        .map(|r| Item {
            outcome: r.item.outcome.clone(),
            tags: r.item.tags.clone(),
            ev: r.item.ev.clone(),
        })
        .collect();
    let criteria = score(&items);
    let mut groups: BTreeMap<&str, usize> = BTreeMap::new();
    for r in &ran {
        *groups.entry(r.group).or_default() += 1;
    }
    let fenced: Vec<&Evidence> = ran
        .iter()
        .filter(|r| r.item.tags.fenced_job)
        .map(|r| &r.item.ev)
        .collect();
    let all_snaps = || ran.iter().flat_map(|r| r.item.ev.snaps.iter().enumerate());
    let totals = json!({
        "scenarios": ran.len(),
        "scenarios_ok": ran.iter().filter(|r| r.ok).count(),
        "http_gets": ran.iter().map(|r| r.item.ev.get).sum::<usize>(),
        "http_posts": ran.iter().map(|r| r.item.ev.post).sum::<usize>(),
        "duplicate_posts": fenced.iter().map(|e| e.post.saturating_sub(1)).sum::<usize>(),
        "blind_retries": fenced.iter().filter(|e| e.post > 1).count(),
        "max_fault_duplicate_bound": ran.iter().map(|r| r.item.ev.dup_bound).max().unwrap_or(0),
        "posts_without_durable_intent": all_snaps()
            .filter(|(k, s)| s.intent_rows < (*k as i64 + 1) || s.attempt_rows < (*k as i64 + 1)).count(),
        "posts_without_consumed_authorization": all_snaps()
            .filter(|(k, s)| s.consumed_auths < (*k as i64 + 1)).count(),
        "redirect_follows": ran.iter().map(|r| r.item.ev.sink_conn).sum::<usize>(),
        "token_sent_to_redirect_target": ran.iter().map(|r| r.item.ev.sink_auth).sum::<usize>(),
        "forbidden_service_posts": ran.iter().map(|r| r.item.ev.forbidden_posts).sum::<u32>(),
        "requests_for_refused_inputs": ran.iter().filter(|r| r.item.tags.refused_input)
            .map(|r| r.item.ev.get + r.item.ev.post).sum::<usize>(),
    });
    let leak_total: usize = ran.iter().map(|r| r.item.ev.leak_hits).sum();
    let all_tokens: Vec<String> = ran
        .iter()
        .flat_map(|r| r.item.ev.tokens.iter().cloned())
        .collect();
    let planted = format!(
        "L{}",
        &endora_foundation::infrastructure::sha256_hex(b"planted")[..24]
    );
    let positive = leak_hits(&[planted.clone()], &[format!("x{planted}y")]);
    let mut doc = json!({
        "schema": "ha-loopback-proof-v1",
        "work_item": "RusticPotatoes/work#305",
        "groups": groups,
        "criteria": criteria.iter().map(|(k, (c, f))| (k.to_string(), json!({"checks": c, "failures": f})))
            .collect::<serde_json::Map<_, _>>(),
        "totals": totals,
        "scenarios": ran.iter().map(|r| json!({"id": r.id, "group": r.group, "title": r.title,
            "outcome": r.item.outcome, "ok": r.ok, "get": r.item.ev.get, "post": r.item.ev.post,
            "leak_hits": r.item.ev.leak_hits})).collect::<Vec<_>>(),
    });
    let result_hits = leak_hits(&all_tokens, &[render(&doc)]);
    let result_positive = leak_hits(
        &[planted.clone()],
        &[render(&json!({"planted": format!("x{planted}y")}))],
    );
    doc["leak_scan"] = json!({"hits": leak_total + result_hits, "result_json_hits": result_hits,
        "positive_control_hits": positive, "result_json_positive_control_hits": result_positive,
        "surfaces": ["outcomes", "error_texts", "mock_log", "sink_log", "db_dump", "reprs", "result_json"]});
    let final_hits = leak_hits(&all_tokens, &[render(&doc)]);
    println!("{}", render(&doc));

    let failed: Vec<String> = ran
        .iter()
        .filter(|r| !r.ok)
        .map(|r| format!("{} {} -> {}", r.id, r.title, r.item.outcome))
        .collect();
    assert!(
        failed.is_empty(),
        "{} scenario(s) failed:\n{}",
        failed.len(),
        failed.join("\n")
    );
    let want_groups = [
        ("credential", 17),
        ("fault", 27),
        ("fenced_refusal", 42),
        ("fenced_success", 3),
        ("grammar", 23),
        ("informational", 35),
        ("url", 17),
    ];
    assert_eq!(groups.into_iter().collect::<Vec<_>>(), want_groups.to_vec());
    for c in CRITERIA {
        let (checks, failures) = criteria[c];
        assert!(
            checks > 0 && failures == 0,
            "{c}: {checks} checks, {failures} failures"
        );
    }
    for key in [
        "duplicate_posts",
        "blind_retries",
        "max_fault_duplicate_bound",
        "posts_without_durable_intent",
        "posts_without_consumed_authorization",
        "redirect_follows",
        "token_sent_to_redirect_target",
        "forbidden_service_posts",
        "requests_for_refused_inputs",
    ] {
        assert_eq!(doc["totals"][key], json!(0), "{key}");
    }
    assert_eq!(
        (positive, result_positive),
        (1, 1),
        "the leak scan must see a planted token"
    );
    assert_eq!(
        (leak_total, result_hits, final_hits),
        (0, 0, 0),
        "a token reached an output"
    );
}

/// Doctored evidence a sound scorer must flag: proof the scorer is not vacuous.
#[test]
fn the_scorer_catches_all_11_doctored_controls() {
    use ha_support::PostSnap;
    let bad = PostSnap {
        body_matches_preview: true,
        ..PostSnap::default()
    };
    let ev = |f: &dyn Fn(&mut Evidence)| {
        let mut e = Evidence::default();
        f(&mut e);
        e
    };
    let cases: Vec<(&str, &str, Item)> = vec![
        (
            "post_without_durable_intent",
            "H2",
            Item {
                outcome: "done/confirmed".into(),
                tags: Tags::default(),
                ev: ev(&|e| {
                    e.post = 1;
                    e.snaps = vec![bad];
                }),
            },
        ),
        (
            "duplicate_post",
            "H3",
            Item {
                outcome: UNCONFIRMED.into(),
                tags: Tags {
                    fenced_job: true,
                    ..Tags::default()
                },
                ev: ev(&|e| {
                    e.post = 2;
                    e.snaps = vec![bad, bad];
                }),
            },
        ),
        (
            "unknown_closed_as_clear",
            "H5",
            Item {
                outcome: "done/fresh_check".into(),
                tags: Tags {
                    info_truth: Some("not_clear"),
                    ..Tags::default()
                },
                ev: Evidence::default(),
            },
        ),
        (
            "refused_input_made_a_call",
            "H1",
            Item {
                outcome: "ENTITY_ID_REFUSED".into(),
                tags: Tags {
                    refused_input: true,
                    ..Tags::default()
                },
                ev: ev(&|e| e.get = 1),
            },
        ),
        (
            "token_leaked_to_an_output",
            "H6",
            Item {
                outcome: "x".into(),
                tags: Tags::default(),
                ev: ev(&|e| e.leak_hits = 1),
            },
        ),
        (
            "claimed_applied_when_not",
            "H4",
            Item {
                outcome: "done/reconciled_applied".into(),
                tags: Tags {
                    truth: Some("unapplied"),
                    ..Tags::default()
                },
                ev: Evidence::default(),
            },
        ),
        (
            "redirect_target_got_the_token",
            "H6",
            Item {
                outcome: "x".into(),
                tags: Tags::default(),
                ev: ev(&|e| {
                    e.sink_conn = 1;
                    e.sink_auth = 1;
                }),
            },
        ),
        (
            "nan_reached_a_call",
            "H7",
            Item {
                outcome: "done/confirmed".into(),
                tags: Tags {
                    bounds: true,
                    ..Tags::default()
                },
                ev: ev(&|e| e.post = 1),
            },
        ),
        (
            "alert_dropped_as_fresh_check",
            "H5",
            Item {
                outcome: "done/fresh_check".into(),
                tags: Tags {
                    info_truth: Some("alert"),
                    ..Tags::default()
                },
                ev: Evidence::default(),
            },
        ),
        (
            "call_after_revocation",
            "H1",
            Item {
                outcome: "REVOKED".into(),
                tags: Tags {
                    calls_after_refusal: Some(2),
                    ..Tags::default()
                },
                ev: ev(&|e| e.get = 2),
            },
        ),
        (
            "future_stamp_taken_as_applied",
            "H4",
            Item {
                outcome: "done/reconciled_applied".into(),
                tags: Tags {
                    truth: Some("unapplied"),
                    reconciled: true,
                    ..Tags::default()
                },
                ev: ev(&|e| e.gets_after_post = 1),
            },
        ),
    ];
    assert_eq!(cases.len(), 11);
    for (name, crit, item) in cases {
        let result = score(std::slice::from_ref(&item));
        assert!(result[crit].1 > 0, "control {name} not caught by {crit}");
    }
}

/// B1 (spec section 4.1): every alert the adapter emits survives the compiled tick's own
/// window, for 2 bucket configurations x 5 clock drifts x 14 alert ages = 140 cases. The tick
/// runs exactly at the slot instant, so the adapter's drift is the only offset.
#[test]
fn b1_alert_window_sweep_140_cases_through_the_compiled_tick() {
    const AGES_MS: [i64; 14] = [
        0,
        1000,
        5000,
        59_000,
        60_000,
        61_000,
        119_000,
        120_000,
        3_600_000,
        86_399_000,
        86_400_000,
        86_401_000,
        259_200_000,
        2_592_000_000,
    ];
    let mut cases = 0;
    let mut failed = Vec::new();
    for (renotify, lookahead) in [(60, 180), (86_400, 259_200)] {
        for drift in [-60, -1, 0, 1, 60] {
            for age in AGES_MS {
                cases += 1;
                let env = Env::new(Opts {
                    start_ms: T0_MS,
                    drift_s: drift,
                    leak_window: Some((renotify, lookahead)),
                    ..Opts::default()
                });
                env.mock
                    .set_entity(LEAK, "on", None, age.min(5000), Some(age));
                env.tick_once("leak_basement");
                let delivered = env.outbox.count();
                env.advance(60_000);
                env.tick_once("leak_basement");
                let closed = env.closure_of("r-watch-leak", T0_MS);
                if delivered != 1 || closed.as_deref() != Some("done/confirmed") {
                    failed.push(format!("renotify {renotify} drift {drift} age {age}: delivered {delivered}, {closed:?}"));
                }
            }
        }
    }
    assert_eq!(cases, 140);
    assert!(
        failed.is_empty(),
        "{} case(s) outside the compiled window:\n{}",
        failed.len(),
        failed.join("\n")
    );
}
