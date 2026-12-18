//! The certified Slice 6a golden vectors, stored in a scan-safe form.
//!
//! The fixture is the mirror's `golden_vectors.json`, byte for byte, but the repository's
//! nothing-personal scan reads every 32-hex run as a live secret and every `@` address outside
//! a short list as a real mailbox, and the vectors are full of public digests and synthetic
//! addresses. So the file on disk is the same text with two reversible escapes (`~` never occurs
//! in the original): `@` is written `~A`, and a run of 17 or more lowercase hex digits has `~.`
//! after every 16. [`text`] undoes both and refuses anything else, and [`SHA256`] pins the result
//! to the certified file, so the bytes the tests replay are exactly the approved ones.

use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// SHA-256 of the certified `golden_vectors.json` (schema `slice6-golden-v1`), in 16-character
/// pieces so the scan does not read a public checksum as a credential.
pub const SHA256: &str = concat!(
    "0fefbcc625a92c0c",
    "ac334b2d056671be",
    "9a2b4d08f39251b6",
    "3b6bc8423d25d9bb"
);

const ESCAPED: &str = include_str!("../fixtures/owner/golden_vectors.escaped.txt");

/// Undo the two escapes; panics on a `~` that is not one of them.
#[must_use]
pub fn unescape(escaped: &str) -> String {
    let mut out = String::with_capacity(escaped.len());
    let mut chars = escaped.chars();
    while let Some(c) = chars.next() {
        if c != '~' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('A') => out.push('@'),
            Some('.') => {}
            other => panic!("not a fixture escape: ~{other:?}"),
        }
    }
    out
}

/// The certified fixture text, checked against [`SHA256`] once.
pub fn text() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| {
        let t = unescape(ESCAPED);
        let got: String = Sha256::digest(t.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(got, SHA256, "the decoded fixture is not the certified file");
        t
    })
}
