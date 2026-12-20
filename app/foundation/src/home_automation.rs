//! The `ha` commands (Slice 7h, work #328, certified design #326 section 9): the owner's path
//! from a home-automation preview to one tiered handoff, wired here and nowhere else.
//! Owner-reserved and OFF by default: without all three config lines `home-automation-url`,
//! `home-automation-token-file` and `home-automation-policy` every `ha` command is refused
//! (exit 2) before the database is opened, and a partial, repeated or malformed set refuses the
//! config (exit 1) before the database is opened.
//!
//! * `ha preview --responsibility ID --action NAME [--param V]`: reads the target and the facts,
//!   writes one preview (`TransitionRuntime::request`), prints its id and document. Never sends.
//! * `ha authorize --preview PV --ack TEXT --token-out PATH` (OWNER): the owner console; the
//!   single-use token goes to a NEW 0600 file, never to stdout, stderr or argv.
//! * `ha handoff --responsibility ID --incident ID --preview PV --owner-token-file PATH
//!   --facts-age-ms N`: the owner token is read through the hardened token reader (never from
//!   argv), granted to `TransitionRuntimeHandoff` and spent by one `handoff_fenced` (origin
//!   `deterministic`). At most one POST.
//! * `ha recover --responsibility ID`: `recover_handoffs`, reads only, never sends.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use endora_foundation::application::fenced::{
    OsTokenSource, OwnerConsole, TransitionPorts, TransitionRuntime,
};
use endora_foundation::application::ports::{
    FencedHandoffPort, FrontierPort, HandoffJobState, HandoffRefusal, HandoffUncertain,
    LocalModelPort, LocalRequest, ModelUnavailable, PayloadStore, StateTransitionTarget,
    VerifierPort,
};
use endora_foundation::application::tiered::{
    HandoffTarget, TieredError, TieredPorts, TieredRuntime, TransitionRuntimeHandoff,
};
use endora_foundation::application::{Core, OwnerProof};
use endora_foundation::domain::responsibility::{NodeId, Raw};
use endora_foundation::domain::tiered_policy::TieredPolicy;
use endora_foundation::infrastructure::{
    Beneath, StoredResponsibility, SystemClock, decode_document,
};
use endora_foundation_observe::ha::{
    EntityFactProbe, EntityServiceTarget, HaActionPlanner, HaClient, HaPolicy, LocalHostUrl,
    TokenFile, read_token_file,
};
use endora_kernel::Clock;
use serde_json::{Value, json};

use crate::{Fail, OUT_FAILED};

/// What every `ha` command answers when the config lacks the three lines.
pub const HOME_AUTOMATION_OFF: &str = "refused: home automation is off (no home-automation-url, home-automation-token-file and home-automation-policy lines in the config); nothing was opened";

/// The oldest facts a handoff accepts (the tier's own bound, compiled).
const FACTS_MAX_AGE_MS: i64 = 120_000;
/// The largest policy file read, in bytes.
const POLICY_MAX_BYTES: u64 = 65_536;
/// The largest payload file read, in bytes.
const PAYLOAD_MAX_BYTES: u64 = 16_384;

/// The three config lines as read (each at most once).
#[derive(Default)]
pub struct Lines {
    url: Option<String>,
    token_file: Option<PathBuf>,
    policy: Option<PathBuf>,
}

impl Lines {
    /// Takes one `home-automation-*` line.
    ///
    /// # Errors
    /// The line is given twice.
    pub fn set(&mut self, keyword: &str, value: &str) -> Result<(), String> {
        let twice = || format!("{keyword} is given twice");
        match keyword {
            "home-automation-url" if self.url.is_none() => self.url = Some(value.to_owned()),
            "home-automation-token-file" if self.token_file.is_none() => {
                self.token_file = Some(value.into());
            }
            "home-automation-policy" if self.policy.is_none() => self.policy = Some(value.into()),
            _ => return Err(twice()),
        }
        Ok(())
    }

    /// The configuration, `None` when no line is there (off).
    ///
    /// # Errors
    /// A partial set, an unreadable or invalid policy, or a URL the policy does not name. The
    /// message is fixed text and codes: never a file's content.
    pub fn load(&self) -> Result<Option<Config>, String> {
        let (url, token_file, policy) = match (&self.url, &self.token_file, &self.policy) {
            (None, None, None) => return Ok(None),
            (Some(u), Some(t), Some(p)) => (u, t, p),
            _ => {
                return Err("config: home-automation-url, home-automation-token-file and home-automation-policy go together (all three or none)".into());
            }
        };
        let policy = Arc::new(read_policy(policy)?);
        let base = policy.base_url();
        let parsed = LocalHostUrl::parse(url, &[base.host()])
            .map_err(|e| format!("config: home-automation-url is refused ({})", e.code()))?;
        if &parsed != base {
            return Err("config: home-automation-url is not the policy's base_url".into());
        }
        Ok(Some(Config {
            url: parsed,
            token_file: token_file.clone(),
            policy,
        }))
    }
}

fn read_policy(path: &Path) -> Result<HaPolicy, String> {
    let refused = |why: &str| format!("config: home-automation-policy {why}");
    let meta = std::fs::metadata(path).map_err(|e| refused(&format!("({:?})", e.kind())))?;
    if !meta.is_file() || meta.len() > POLICY_MAX_BYTES {
        return Err(refused("is not a regular file of at most 64 KiB"));
    }
    let bytes = std::fs::read(path).map_err(|e| refused(&format!("({:?})", e.kind())))?;
    let doc: Value =
        serde_json::from_slice(&bytes).map_err(|_| refused("is not a JSON document"))?;
    HaPolicy::from_json(&doc).map_err(|e| refused(&format!("is refused ({})", e.code())))
}

/// The loaded configuration.
pub struct Config {
    url: LocalHostUrl,
    token_file: PathBuf,
    policy: Arc<HaPolicy>,
}

/// The words of one `ha` command, already checked against its spec.
struct Words<'w>(&'w [String]);

impl Words<'_> {
    fn get(&self, option: &str) -> Option<&str> {
        self.0
            .iter()
            .position(|w| w == option)
            .and_then(|i| self.0.get(i + 1))
            .map(String::as_str)
    }

    fn need(&self, option: &str) -> Result<&str, Fail> {
        self.get(option)
            .ok_or_else(|| Fail::Error(format!("missing {option}")))
    }
}

/// Content-addressed payload bytes beside the database (`DB.ha-payloads/SHA256`, 0700 and
/// 0600), so a preview and its later handoff, in two processes, see the same bytes. The arm
/// re-hashes what it reads before any send.
struct FilePayloads {
    dir: PathBuf,
}

/// A payload name is the lowercase hex of a SHA-256: nothing else is ever a file name here.
fn payload_name_ok(sha256: &str) -> bool {
    sha256.len() == 64
        && sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl PayloadStore for FilePayloads {
    /// The payload directory is held open once (a link in its place is refused) and the file is
    /// opened beneath it without following a link (review N3); what is read is the open file's
    /// own bytes, never a second look at a name.
    fn get(&self, sha256: &str) -> Option<Vec<u8>> {
        use std::io::Read as _;
        if !payload_name_ok(sha256) {
            return None;
        }
        let file = Beneath::open(&self.dir)
            .and_then(|root| root.open_file(&[sha256]))
            .ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > PAYLOAD_MAX_BYTES {
            return None;
        }
        let mut data = Vec::new();
        file.take(PAYLOAD_MAX_BYTES + 1)
            .read_to_end(&mut data)
            .ok()?;
        (u64::try_from(data.len()).ok()? <= PAYLOAD_MAX_BYTES).then_some(data)
    }

    fn put(&self, sha256: &str, data: &[u8]) {
        use std::io::Write as _;
        if !payload_name_ok(sha256) {
            return;
        }
        let mut dir = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        let _ = dir.recursive(true).create(&self.dir);
        // Created beneath the held directory, never through a link; an existing file holds the
        // same bytes by name (or is caught by the arm's hash check).
        if let Ok(mut f) =
            Beneath::open(&self.dir).and_then(|root| root.create_new(&[sha256], 0o600))
        {
            let _ = f.write_all(data);
        }
    }
}

/// No model is ever asked on this path: a handoff's origin is deterministic.
struct NoModel;
impl LocalModelPort for NoModel {
    fn propose(&self, _: &str, _: &LocalRequest) -> Result<Raw, ModelUnavailable> {
        Err(ModelUnavailable)
    }
}
impl FrontierPort for NoModel {
    fn propose(&self, _: &Raw, _: i64) -> Result<Raw, ModelUnavailable> {
        Err(ModelUnavailable)
    }
}
impl VerifierPort for NoModel {
    fn verify(&self, _: &str, _: &Raw, _: &str) -> Result<Raw, ModelUnavailable> {
        Err(ModelUnavailable)
    }
}

/// One `ha` command's world: the configured client, policy and payload store.
struct Env<'c> {
    core: &'c Core,
    clock: SystemClock,
    cfg: &'c Config,
    client: Arc<HaClient>,
    payloads: FilePayloads,
    node: NodeId,
}

/// The action a stored preview document names.
fn action_of_preview(preview: &str) -> Option<String> {
    serde_json::from_str::<Value>(preview)
        .ok()
        .and_then(|d| d.get("action").and_then(Value::as_str).map(str::to_owned))
}

/// The directory that will hold `out`, held open (a link in its place, or a missing directory, is
/// refused), and the file's name (review N3). Only the last directory is held without following a
/// link; the parts above it are the caller's own path.
fn out_parent(out: &Path) -> Result<(Beneath, String), Fail> {
    let refuse = || Fail::Error(format!("cannot create {}", out.display()));
    if out.as_os_str().as_encoded_bytes().ends_with(b"/") {
        return Err(refuse());
    }
    let name = out
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or_else(refuse)?;
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let root = Beneath::open(parent).map_err(|_| refuse())?;
    Ok((root, name.to_owned()))
}

/// Writes `text` to the NEW file `name` beneath `root` (mode 0600, never overwriting, never
/// through a link); a file it cannot fill is removed again.
fn write_new_beneath(root: &Beneath, name: &str, out: &Path, text: &str) -> Result<(), Fail> {
    use std::io::Write as _;
    let mut f = root.create_new(&[name], 0o600).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Fail::Error(format!(
                "refusing to overwrite {}: it already exists",
                out.display()
            ))
        } else {
            Fail::Error(format!("cannot create {}: {}", out.display(), e.kind()))
        }
    })?;
    if f.write_all(text.as_bytes()).is_err() {
        let _ = root.remove_file(&[name]);
        return Err(Fail::Error(format!("cannot write {}", out.display())));
    }
    Ok(())
}

/// What `ha recover` asks of the fenced side: each open job is answered by an adapter bound to
/// the action ITS preview names (review N1). Recovery reads only: nothing is ever submitted.
struct PerJobRecovery<'a> {
    jobs: BTreeMap<String, TransitionRuntimeHandoff<'a>>,
    fallback: TransitionRuntimeHandoff<'a>,
}

impl PerJobRecovery<'_> {
    fn of(&self, job_id: &str) -> &TransitionRuntimeHandoff<'_> {
        self.jobs.get(job_id).unwrap_or(&self.fallback)
    }
}

impl FencedHandoffPort for PerJobRecovery<'_> {
    fn authorized(&self, _: &str) -> bool {
        false
    }

    fn submit(&self, _: &str) -> Result<(), HandoffUncertain> {
        Err(HandoffUncertain)
    }

    fn query(&self, job_id: &str) -> Result<HandoffJobState, HandoffUncertain> {
        self.of(job_id).query(job_id)
    }

    fn recover(&self, job_id: &str) -> Result<HandoffJobState, HandoffUncertain> {
        self.of(job_id).recover(job_id)
    }
}

fn refusal_of(code: &str) -> HandoffRefusal {
    match code {
        "SERVICE_NOT_ALLOWLISTED" | "SERVICE_REFUSED" => HandoffRefusal::ServiceNotAllowlisted,
        "ENTITY_NOT_ALLOWLISTED" | "ENTITY_ID_REFUSED" => HandoffRefusal::EntityNotAllowlisted,
        _ => HandoffRefusal::WrongTarget,
    }
}

fn tiered_refused(e: &TieredError) -> Fail {
    match e {
        TieredError::Refused(r) => Fail::Refused(format!("refused: {}", r.code())),
        TieredError::Store(_) => Fail::Error("the store failed (STORE_ERROR)".into()),
    }
}

impl Env<'_> {
    fn responsibility(&self, rid: &str) -> Result<StoredResponsibility, Fail> {
        self.core
            .store()
            .responsibility(rid)
            .map_err(|_| Fail::Error("the store failed (STORE_ERROR)".into()))?
            .ok_or_else(|| Fail::Error("unknown responsibility (UNKNOWN_RESPONSIBILITY)".into()))
    }

    fn probe(&self) -> EntityFactProbe {
        EntityFactProbe::new(self.client.clone(), self.cfg.policy.clone())
    }

    /// The target of `action`, or the refusal its construction gave.
    fn target(&self, action: &str) -> Result<EntityServiceTarget, HandoffRefusal> {
        EntityServiceTarget::for_action(self.client.clone(), &self.cfg.policy, action)
            .map_err(|e| refusal_of(e.code()))
    }

    /// The configured action bound to `entity` (the first by name), if any.
    fn action_of(&self, entity: &str) -> Option<String> {
        self.cfg
            .policy
            .actions()
            .find(|(_, a)| a.entity_id == entity)
            .map(|(name, _)| name.clone())
    }

    /// A handoff adapter of `rid` bound to `target_id` through `port`.
    fn adapter<'a>(
        &'a self,
        rid: &str,
        target_id: String,
        port: &'a Result<EntityServiceTarget, HandoffRefusal>,
        probe: &'a EntityFactProbe,
    ) -> TransitionRuntimeHandoff<'a> {
        TransitionRuntimeHandoff::new(
            self.core.store(),
            &self.clock,
            rid,
            self.node,
            HandoffTarget {
                target_id,
                port: port
                    .as_ref()
                    .map(|t| t as &dyn StateTransitionTarget)
                    .map_err(|r| *r),
            },
            probe,
            &self.payloads,
        )
    }

    /// The target of the action bound to `entity` (the first by name), or why there is none.
    fn entity_target(&self, entity: &str) -> Result<EntityServiceTarget, HandoffRefusal> {
        self.action_of(entity)
            .ok_or(HandoffRefusal::WrongTarget)
            .and_then(|a| self.target(&a))
    }

    fn arm<T>(
        &self,
        rid: &str,
        target: &dyn StateTransitionTarget,
        f: impl FnOnce(&TransitionRuntime<'_>) -> T,
    ) -> Result<T, Fail> {
        let probe = self.probe();
        let rt = TransitionRuntime::new(
            self.core.store(),
            &self.clock,
            TransitionPorts {
                target,
                probe: &probe,
                payloads: &self.payloads,
            },
            rid,
            self.node,
        )
        .map_err(|e| Fail::Error(format!("cannot act on this responsibility ({})", e.code())))?;
        Ok(f(&rt))
    }

    /// The tiered runtime of `rid`, around `fenced`.
    fn tiered<T>(
        &self,
        r: &StoredResponsibility,
        fenced: &dyn endora_foundation::application::ports::FencedHandoffPort,
        f: impl FnOnce(&TieredRuntime<'_>) -> T,
    ) -> Result<T, Fail> {
        let doc = json!({
            "responsibility_id": r.record.id.as_str(), "owner_node": r.record.owner.name(),
            "tier1_default_profile": "local35b", "tier1_max_files": 1, "tier1_max_entries": 1,
            "tier1_max_calls": 1, "escalate_after_failclosed": 1, "per_call_cap_units": 1,
            "period_cap_units": 1, "period_ms": 86_400_000, "max_tier2_per_class": 1,
            "auth_ttl_max_ms": 600_000, "max_guard_complexity": 1,
            "facts_max_age_ms": FACTS_MAX_AGE_MS, "max_tokens": 1, "max_wall_ms": 1000,
            "denylist": [],
            "models": {"local35b": {"family": "none-a", "tier": "local35b"},
                       "nas9b": {"family": "none-b", "tier": "nas9b"},
                       "frontier": {"family": "none-c", "tier": "frontier"},
                       "verifier": {"family": "none-d", "tier": "verifier"}}
        });
        let policy = decode_document(doc.to_string().as_bytes())
            .ok()
            .and_then(|raw| TieredPolicy::from_raw(&raw).ok())
            .ok_or_else(|| Fail::Error("the compiled handoff policy is refused".into()))?;
        let rt = TieredRuntime::new(
            self.core.store(),
            &self.clock,
            policy,
            TieredPorts {
                tier1: &NoModel,
                frontier: &NoModel,
                verifier: &NoModel,
                fenced,
                payloads: &self.payloads,
            },
            &OsTokenSource,
        )
        .with_node(self.node);
        Ok(f(&rt))
    }

    fn preview(&self, w: &Words<'_>) -> Result<(), Fail> {
        let rid = w.need("--responsibility")?;
        let action = w.need("--action")?;
        let params = match w.get("--param") {
            None => Raw::Map(Vec::new()),
            Some(v) => {
                let value: f64 = v
                    .parse()
                    .ok()
                    .filter(|x: &f64| x.is_finite())
                    .ok_or_else(|| Fail::Error("--param must be a finite number".into()))?;
                let name = self
                    .cfg
                    .policy
                    .action(action)
                    .and_then(|a| a.param.clone())
                    .ok_or_else(|| Fail::Error("this action takes no --param".into()))?;
                Raw::Map(vec![(name, Raw::Float(value))])
            }
        };
        let job = HaActionPlanner::new(self.cfg.policy.clone())
            .plan(action, &params)
            .map_err(|e| Fail::Refused(format!("refused: {}", e.code())))?;
        let target = self
            .target(action)
            .map_err(|r| Fail::Refused(format!("refused: {}", r.code())))?;
        let r = self.responsibility(rid)?;
        let slot = slot_index(&r, self.clock.now().unix_millis());
        let pv = self
            .arm(rid, &target, |rt| rt.request(&job, slot))?
            .map_err(|e| Fail::Refused(format!("refused: {}", e.code())))?;
        let doc = self
            .core
            .store()
            .fenced_preview_by_id(&pv.preview_id)
            .map_err(|_| Fail::Error("the store failed (STORE_ERROR)".into()))?
            .map(|stored| stored.preview)
            .unwrap_or_default();
        println!("preview {}", pv.preview_id);
        println!("expires_ms {}", pv.expires_ms);
        println!("{doc}");
        Ok(())
    }

    fn authorize(&self, w: &Words<'_>, proof: &OwnerProof, out: &Path) -> Result<(), Fail> {
        let _owner = proof;
        let preview = w.need("--preview")?;
        let ack = w.need("--ack")?;
        // The destination is vetted BEFORE the console commits the one authorization: a parent
        // that is a link or missing, or a leaf that exists, refuses with nothing spent.
        let (parent, name) = out_parent(out)?;
        if std::fs::symlink_metadata(out).is_ok() {
            return Err(Fail::Error(format!(
                "refusing to overwrite {}: it already exists",
                out.display()
            )));
        }
        let token = OwnerConsole::new(self.core.store(), &self.clock, &OsTokenSource)
            .authorize(preview, ack)
            .map_err(|e| Fail::Refused(format!("refused: {}", e.code())))?;
        write_new_beneath(&parent, &name, out, &format!("{token}\n"))?;
        println!(
            "authorized {preview}; the single-use token is in {}",
            out.display()
        );
        Ok(())
    }

    fn handoff(&self, w: &Words<'_>) -> Result<(), Fail> {
        let rid = w.need("--responsibility")?;
        let incident = w.need("--incident")?;
        let preview_id = w.need("--preview")?;
        let token_path = w.need("--owner-token-file")?;
        let age: i64 = w
            .need("--facts-age-ms")?
            .parse()
            .ok()
            .filter(|n| *n >= 0)
            .ok_or_else(|| Fail::Error("--facts-age-ms must be a whole number of ms".into()))?;
        let uid = crate::home::effective_uid()
            .ok_or_else(|| Fail::Error("cannot tell this process's user id".into()))?;
        // The owner's token comes from a file through the hardened reader, never from argv.
        let secret = read_token_file(Path::new(token_path), uid)
            .map_err(|e| Fail::Refused(format!("refused: owner token file ({})", e.code())))?;
        let r = self.responsibility(rid)?;
        let pv = self
            .core
            .store()
            .fenced_preview_by_id(preview_id)
            .map_err(|_| Fail::Error("the store failed (STORE_ERROR)".into()))?
            .filter(|pv| pv.responsibility_id == rid)
            .ok_or_else(|| Fail::Refused("refused: FENCED_NOT_AUTHORIZED".into()))?;
        let action = action_of_preview(&pv.preview)
            .ok_or_else(|| Fail::Error("the preview is unreadable".into()))?;
        let bound = self.target(&action);
        let target_id = self
            .cfg
            .policy
            .action(&action)
            .map_or_else(String::new, |a| a.entity_id.clone());
        let probe = self.probe();
        let adapter = TransitionRuntimeHandoff::new(
            self.core.store(),
            &self.clock,
            rid,
            self.node,
            HandoffTarget {
                target_id,
                port: bound
                    .as_ref()
                    .map(|t| t as &dyn StateTransitionTarget)
                    .map_err(|r| *r),
            },
            &probe,
            &self.payloads,
        );
        let job_id = adapter
            .grant(preview_id, secret.reveal())
            .map_err(|e| tiered_refused(&e))?;
        drop(secret);
        let request = Raw::map(vec![
            ("incident_id", Raw::text(incident)),
            ("job_id", Raw::text(&job_id)),
            ("origin", Raw::text("deterministic")),
            (
                "facts",
                Raw::map(vec![
                    ("age_ms", Raw::Int(age)),
                    ("state", Raw::text("known")),
                ]),
            ),
        ]);
        let out = self
            .tiered(&r, &adapter, |rt| rt.handoff_fenced(&request))?
            .map_err(|e| tiered_refused(&e))?;
        let code = out.code.map_or_else(String::new, |c| format!(" code {c}"));
        if out.status == "abstained" {
            println!("abstained {}", out.reason);
            return Ok(());
        }
        println!("{} {}{code}", out.status, out.closure.unwrap_or("open"));
        Ok(())
    }

    fn recover(&self, w: &Words<'_>) -> Result<(), Fail> {
        let rid = w.need("--responsibility")?;
        let r = self.responsibility(rid)?;
        let entity = r.record.params.target.clone().unwrap_or_default();
        let store_failed = || Fail::Error("the store failed (STORE_ERROR)".into());
        // Each open job is read back through the action its own preview names: two actions may
        // share an entity and differ in the attribute they observe (review N1). A job with no
        // readable preview falls back to the action bound to the responsibility's entity.
        let mut bound = Vec::new();
        for row in self
            .core
            .store()
            .open_tier_fenced_jobs(rid)
            .map_err(|_| store_failed())?
        {
            let preview = self
                .core
                .store()
                .fenced_preview_by_job_id(rid, &row.job_id)
                .map_err(|_| store_failed())?;
            let action = preview.and_then(|pv| action_of_preview(&pv.preview));
            let (target_id, port) = match action {
                Some(a) => (
                    self.cfg
                        .policy
                        .action(&a)
                        .map_or_else(String::new, |c| c.entity_id.clone()),
                    self.target(&a),
                ),
                None => (entity.clone(), self.entity_target(&entity)),
            };
            bound.push((row.job_id, target_id, port));
        }
        let fallback_port = self.entity_target(&entity);
        let probe = self.probe();
        let router = PerJobRecovery {
            jobs: bound
                .iter()
                .map(|(job, target_id, port)| {
                    (
                        job.clone(),
                        self.adapter(rid, target_id.clone(), port, &probe),
                    )
                })
                .collect(),
            fallback: self.adapter(rid, entity.clone(), &fallback_port, &probe),
        };
        let list = self
            .tiered(&r, &router, |rt| rt.recover_handoffs())?
            .map_err(|e| tiered_refused(&e))?;
        println!("recovered {} open handoff(s)", list.len());
        for (job_id, closure) in list {
            println!("job {job_id} {}", closure.unwrap_or("open"));
        }
        Ok(())
    }
}

/// The slot a preview is made for: the one whose window is open now, else the next one.
fn slot_index(r: &StoredResponsibility, now_ms: i64) -> i64 {
    let first = r.record.first_epoch_utc.saturating_mul(1000);
    let cadence = r.record.cadence_s.saturating_mul(1000).max(1);
    let window = r.record.window_s.saturating_mul(1000);
    if now_ms < first {
        return 0;
    }
    let i = (now_ms - first) / cadence;
    if now_ms >= first + i * cadence + window {
        i + 1
    } else {
        i
    }
}

/// Runs one checked `ha` command over an opened Core.
///
/// # Errors
/// A refusal (exit 2) or an error (exit 1).
pub fn run(
    core: &Core,
    cfg: &Config,
    node: Option<NodeId>,
    db: &Path,
    words: &[String],
    prove: impl FnOnce() -> Result<OwnerProof, Fail>,
    token_out: Option<&Path>,
) -> Result<(), Fail> {
    let client = Arc::new(HaClient::new(
        cfg.url.clone(),
        TokenFile::new(
            &cfg.token_file,
            crate::home::effective_uid()
                .ok_or_else(|| Fail::Error("cannot tell this process's user id".into()))?,
        ),
    ));
    let mut dir = db.as_os_str().to_owned();
    dir.push(".ha-payloads");
    let env = Env {
        core,
        clock: SystemClock,
        cfg,
        client,
        payloads: FilePayloads { dir: dir.into() },
        node: node.unwrap_or(NodeId::Primary),
    };
    let w = Words(words);
    match words.get(1).map(String::as_str) {
        Some("preview") => env.preview(&w),
        Some("authorize") => {
            let out = token_out
                .ok_or_else(|| Fail::Error("ha authorize needs --token-out <path>".into()))?;
            let proof = prove()?;
            env.authorize(&w, &proof, out)
        }
        Some("handoff") => env.handoff(&w),
        Some("recover") => env.recover(&w),
        _ => Err(Fail::Error("unknown ha command (see --help)".into())),
    }
}
