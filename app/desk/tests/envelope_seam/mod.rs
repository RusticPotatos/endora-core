//! The file adapter's seam tests (work #247), compiled into the library's own test build from
//! `src/reader_envelope.rs` so they reach its `pub(crate)` seam. They live under `tests/` because they
//! create, grow and replace files in scratch directories, and the crate's boundary test forbids those
//! calls in every file under `src/`, test modules included. The production reader never runs them.

#[path = "../envelope_support/mod.rs"]
mod support;

use std::io::Write as _;

use super::{FileEnvelopeReader, read_capped};
use crate::envelopes::{self as env, FileFault, HISTORY_FILE, Input};

fn matches_vector(id: &str, input: &Input) {
    let v = support::vector(id);
    let r = env::evaluate(input, support::now_s(v));
    let text = crate::api::envelopes(&r).to_string();
    assert!(
        support::same_json(&text, &v["expect"]["api"]),
        "{id}: {input:?} gave {text}"
    );
    let h = &v["expect"]["html"];
    assert_eq!(
        h["banner_text"],
        env::banner_text(r.status).as_str(),
        "{id}"
    );
    assert_eq!(
        h["chip_text"],
        env::chip_text(&r).map_or(serde_json::Value::Null, serde_json::Value::from),
        "{id}"
    );
}

#[test]
fn a_history_file_replaced_between_lstat_and_open_is_reported_changed() {
    let id = "io_history_swapped_after_lstat";
    let v = support::vector(id);
    assert_eq!(
        support::fs(v).unwrap()["envelope.jsonl"]["kind"],
        "swap_after_lstat"
    );
    let dir = support::scratch("seam-swap");
    support::write_files(&dir, v);
    let reader = FileEnvelopeReader::new(&dir);
    let swap = |name: &str| {
        if name != HISTORY_FILE {
            return;
        }
        // A different file (a new inode) with the same content takes the name.
        let tmp = dir.join("replacement.tmp");
        std::fs::write(&tmp, support::history_bytes(v)).unwrap();
        std::fs::rename(&tmp, dir.join(HISTORY_FILE)).unwrap();
    };
    let input = reader.read_with(&swap);
    let Input::Files { history, .. } = &input else {
        panic!("{input:?}")
    };
    assert_eq!(history, &Err(FileFault::Changed));
    matches_vector(id, &input);
    // The same reader with a no-op seam reads the replacement normally: the check is identity,
    // not content.
    let Input::Files { history, .. } = reader.read_with(&|_| {}) else {
        panic!()
    };
    assert!(history.is_ok());
}

#[test]
fn a_history_file_that_grows_past_the_cap_after_lstat_is_too_large_and_never_partially_read() {
    let id = "io_history_grows_while_read";
    let v = support::vector(id);
    assert_eq!(
        support::fs(v).unwrap()["envelope.jsonl"]["kind"],
        "grow_during_read"
    );
    let dir = support::scratch("seam-grow");
    support::write_files(&dir, v);
    let reader = FileEnvelopeReader::new(&dir);
    let grow = |name: &str| {
        if name != HISTORY_FILE {
            return;
        }
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join(HISTORY_FILE))
            .unwrap();
        f.write_all(&vec![b'\n'; usize::try_from(env::HISTORY_CAP).unwrap()])
            .unwrap();
    };
    let input = reader.read_with(&grow);
    let Input::Files { history, .. } = &input else {
        panic!("{input:?}")
    };
    assert_eq!(history, &Err(FileFault::TooLarge));
    matches_vector(id, &input);
}

/// The bounded read itself: a source that never ends (or grows while it is read, after the size
/// check) stops at the cap plus one byte, which the caller reports as too large.
#[test]
fn the_bounded_read_stops_at_the_cap_plus_one_byte() {
    let mut endless = std::io::repeat(b'x');
    let got = read_capped(&mut endless, 1_000).unwrap();
    assert_eq!(got.len(), 1_001);
    let mut short = std::io::Cursor::new(vec![b'y'; 999]);
    assert_eq!(read_capped(&mut short, 1_000).unwrap().len(), 999);
    let mut exact = std::io::Cursor::new(vec![b'z'; 1_000]);
    assert_eq!(read_capped(&mut exact, 1_000).unwrap().len(), 1_000);
}

#[test]
fn the_production_seam_is_a_no_op() {
    let v = support::vector("sum_all_ok_full_history");
    let dir = support::scratch("seam-noop");
    support::write_files(&dir, v);
    let reader = FileEnvelopeReader::new(&dir);
    assert_eq!(
        crate::ports::EnvelopeReader::read(&reader),
        reader.read_with(&|_| {})
    );
}
