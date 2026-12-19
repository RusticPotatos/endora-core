//! `OutboxSink`: the default, network-free `DeliverySink` (Slice 7b.3). A schema-free file spool
//! beside the database: the directory `DB.outbox/` (mode 0700), one file per effect key, named by
//! the lower-case hex SHA-256 of the key plus `.json` (so a hostile key never names a path), mode
//! 0600, holding only the delivery fields. A file is written to a fresh temp name, fsynced and
//! hard-linked into place: a link that finds the name taken is `Duplicate` (never a replace),
//! a fresh link is `Delivered`. It adds no table and no migration; the stored `effect_confirmed`
//! rows stay the truth and the spool is delivery evidence.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::Beneath;
use super::digest::sha256_hex;
use crate::application::ports::{Delivery, DeliveryFault, DeliveryOutcome, DeliverySink};

/// The schema word of every spool file.
pub const OUTBOX_SCHEMA: &str = "responsibility-outbox-v1";
/// The longest effect key the spool takes.
const MAX_KEY: usize = 128;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// The `DB.outbox/` spool.
#[derive(Debug, Clone)]
pub struct OutboxSink {
    dir: PathBuf,
}

impl OutboxSink {
    /// The spool beside the database file `db` (`db` + `.outbox`), created 0700 if missing.
    ///
    /// # Errors
    /// The IO error when the directory cannot be made.
    pub fn beside(db: &str) -> std::io::Result<Self> {
        let dir = PathBuf::from(format!("{db}.outbox"));
        let mut b = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        match b.create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        // A directory that is already there must be a real one: `is_dir` follows a link, so a
        // `DB.outbox` linked elsewhere would have the spool written into the link's target
        // (R314 B2). `Beneath::open` refuses a link and a non-directory (`O_NOFOLLOW`).
        Beneath::open(&dir)?;
        Ok(Self { dir })
    }

    /// How many effect files the spool holds (the Desk's only view of it).
    #[must_use]
    pub fn file_count(&self) -> u64 {
        fs::read_dir(&self.dir).map_or(0, |d| {
            let n = d
                .filter_map(Result::ok)
                .filter(|e| {
                    let name = e.file_name();
                    let name = name.to_string_lossy();
                    name.ends_with(".json") && !name.starts_with('.')
                })
                .count();
            u64::try_from(n).unwrap_or(u64::MAX)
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
        m.insert("schema".into(), OUTBOX_SCHEMA.into());
        serde_json::Value::Object(m).to_string()
    }
}

fn key_ok(key: &str) -> bool {
    (1..=MAX_KEY).contains(&key.len()) && key.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

impl DeliverySink for OutboxSink {
    fn deliver(&self, d: &Delivery) -> DeliveryOutcome {
        if !key_ok(&d.key) {
            return DeliveryOutcome::Refused(DeliveryFault::KeyRefused);
        }
        // The spool may have been swapped for a link since it was opened: nothing is written
        // through one.
        if Beneath::open(&self.dir).is_err() {
            return DeliveryOutcome::Refused(DeliveryFault::Io);
        }
        let name = format!("{}.json", sha256_hex(d.key.as_bytes()));
        let target = self.dir.join(&name);
        let temp = self.dir.join(format!(
            ".tmp-{}-{}-{name}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let written = o.open(&temp).and_then(|mut f| {
            f.write_all(Self::body(d).as_bytes())?;
            f.sync_all()
        });
        if written.is_err() {
            let _ = fs::remove_file(&temp);
            return DeliveryOutcome::Refused(DeliveryFault::Io);
        }
        let linked = fs::hard_link(&temp, &target);
        let _ = fs::remove_file(&temp);
        match linked {
            Ok(()) => match File::open(&self.dir).and_then(|f| f.sync_all()) {
                Ok(()) => DeliveryOutcome::Delivered,
                Err(_) => DeliveryOutcome::Uncertain(DeliveryFault::Io),
            },
            Err(e) if e.kind() == ErrorKind::AlreadyExists => DeliveryOutcome::Duplicate,
            Err(_) => DeliveryOutcome::Refused(DeliveryFault::Io),
        }
    }
}
