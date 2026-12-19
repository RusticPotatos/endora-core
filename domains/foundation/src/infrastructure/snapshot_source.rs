//! The default, network-free source and the two small runtime helpers (Slice 7b.3):
//! `SnapshotFileSource` reads one JSON document a host process wrote under `DB.sources/NAME.json`
//! (strict decoder, size cap, no link followed); `Sha256Versioner` is the domain's
//! `EventVersioner` (first 12 hex digits of the SHA-256 of the compact event); `ConfiguredSlot`
//! is the slot a config line names, until the slot table lands.

use std::io::Read;
use std::path::PathBuf;

use super::Beneath;
use super::digest::sha256_hex;
use super::raw_json::decode_document;
use crate::application::ports::{FetchFault, FetchResult, SlotView, SourceFetcher};
use crate::domain::responsibility::{EventVersioner, NodeId};

/// The largest source document, in bytes (the HTTP adapter's cap too).
pub const SOURCE_BODY_CAP: u64 = 262_144;

/// Documents a host process wrote under `DB.sources/`.
#[derive(Debug, Clone)]
pub struct SnapshotFileSource {
    dir: PathBuf,
}

impl SnapshotFileSource {
    /// The source directory beside the database file `db` (`db` + `.sources`).
    #[must_use]
    pub fn beside(db: &str) -> Self {
        Self {
            dir: PathBuf::from(format!("{db}.sources")),
        }
    }
}

/// A source name: a lower-case letter, then lower-case letters, digits or `-`, at most 40.
fn name_ok(name: &str) -> bool {
    (1..=40).contains(&name.len())
        && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl SourceFetcher for SnapshotFileSource {
    fn fetch(&self, source: &str) -> FetchResult {
        let missing = FetchResult::Unreachable(FetchFault::NotConfigured);
        if !name_ok(source) {
            return missing;
        }
        // The directory is held open and the file opened beneath it (`O_NOFOLLOW` at every step,
        // `O_NONBLOCK` on the file), so a linked `DB.sources`, a linked file, a swap between a
        // check and an open, and a named pipe are all refused (R314 B2).
        let file_name = format!("{source}.json");
        let Ok(root) = Beneath::open(&self.dir) else {
            return missing;
        };
        let Ok(file) = root.open_file(&[file_name.as_str()]) else {
            return missing;
        };
        match file.metadata() {
            Ok(m) if m.is_file() => {}
            _ => return missing,
        }
        let mut bytes = Vec::new();
        let read = file.take(SOURCE_BODY_CAP + 1).read_to_end(&mut bytes);
        if read.is_err() {
            return FetchResult::Unreachable(FetchFault::Transport);
        }
        if bytes.len() as u64 > SOURCE_BODY_CAP {
            return FetchResult::Unreachable(FetchFault::TooLarge);
        }
        match decode_document(&bytes) {
            Ok(raw) => FetchResult::Document(raw),
            Err(f) => FetchResult::Malformed(f),
        }
    }
}

/// The domain's event version: the first 12 hex digits of the SHA-256 of the compact body.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha256Versioner;

impl EventVersioner for Sha256Versioner {
    fn version(&self, compact_body: &str) -> String {
        sha256_hex(compact_body.as_bytes())[..12].to_owned()
    }
}

/// The slot a config line binds this machine to (`None`: unbound, the runtime does nothing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfiguredSlot(pub Option<NodeId>);

impl SlotView for ConfiguredSlot {
    fn bound_slot(&self) -> Option<NodeId> {
        self.0
    }
}
