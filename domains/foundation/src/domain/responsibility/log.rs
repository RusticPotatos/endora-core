//! The append-only durable log of one node (contract 4.9). The hash chain is the store's
//! (contract section 7): records here carry no `h`.

use super::identity::need_id;
use super::raw::{Raw, ToRaw};
use super::vocab::{Epoch, NodeId, OccurrenceState, RecordKind, Refusal, Refused};

/// Field names a record may not carry: the log sets them.
pub const RESERVED_FIELDS: [&str; 5] = ["seq", "t", "node", "kind", "h"];
/// The deepest a record value may nest.
pub const MAX_VALUE_DEPTH: usize = 5;

/// One record of a node's log.
#[derive(Debug, Clone, PartialEq)]
pub struct LogRecord {
    /// Position in its log, from 1.
    pub seq: u64,
    /// When it was written.
    pub t: Epoch,
    /// The node whose log holds it.
    pub node: String,
    /// What it records.
    pub kind: RecordKind,
    /// Its other fields, in the order written.
    pub fields: Vec<(String, Raw)>,
}

impl LogRecord {
    /// The field `key`.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&Raw> {
        self.fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// The field `key`, or null.
    #[must_use]
    pub fn get(&self, key: &str) -> &Raw {
        self.field(key).unwrap_or(&Raw::Null)
    }

    /// Whether the record has the field `key`.
    #[must_use]
    pub fn has(&self, key: &str) -> bool {
        self.field(key).is_some()
    }

    /// The occurrence text, when the record names one.
    #[must_use]
    pub fn occ(&self) -> Option<String> {
        self.field("occ").and_then(Raw::as_text)
    }

    /// The text of the field `key`.
    #[must_use]
    pub fn text(&self, key: &str) -> Option<String> {
        self.field(key).and_then(Raw::as_text)
    }

    /// The record as the log returns it: `seq`, `t`, `node`, `kind` and the fields.
    #[must_use]
    pub fn to_logged(&self) -> Raw {
        let mut pairs = vec![
            (
                "seq".to_owned(),
                Raw::Int(i64::try_from(self.seq).unwrap_or(i64::MAX)),
            ),
            ("node".to_owned(), Raw::text(&self.node)),
        ];
        pairs.extend(self.wire_pairs());
        Raw::Map(pairs)
    }

    /// The record as a step reports it: `t`, `kind` and the fields (no position, no node).
    #[must_use]
    pub fn to_wire(&self) -> Raw {
        Raw::Map(self.wire_pairs())
    }

    fn wire_pairs(&self) -> Vec<(String, Raw)> {
        let mut pairs = vec![
            ("t".to_owned(), Raw::Int(self.t)),
            ("kind".to_owned(), Raw::text(self.kind.name())),
        ];
        pairs.extend(self.fields.iter().cloned());
        pairs
    }
}

impl ToRaw for LogRecord {
    fn to_raw(&self) -> Raw {
        self.to_wire()
    }
}

/// Whether `value` may be stored at `depth` (the fields map itself is depth 0). Depth is
/// checked before type, as the engine does.
fn value_ok(value: &Raw, depth: usize) -> bool {
    if depth > MAX_VALUE_DEPTH {
        return false;
    }
    match value {
        Raw::Null | Raw::Bool(_) | Raw::Int(_) | Raw::BigInt(_) => true,
        Raw::Text(_) => value.as_text().is_some(),
        Raw::List(items) => items.iter().all(|v| value_ok(v, depth + 1)),
        Raw::Map(pairs) => pairs.iter().all(|(_, v)| value_ok(v, depth + 1)),
        Raw::Float(_) => false,
    }
}

/// A node's append-only log. The only mutator is [`DurableLog::append`].
#[derive(Debug, Clone, PartialEq)]
pub struct DurableLog {
    node: String,
    records: Vec<LogRecord>,
}

impl DurableLog {
    /// An empty log of `node`.
    ///
    /// # Errors
    /// `bad_node` unless `node` is an id.
    pub fn new(node: &Raw) -> Refused<Self> {
        Ok(Self {
            node: need_id(node, "bad_node")?,
            records: Vec::new(),
        })
    }

    /// An empty log of one of the two nodes.
    #[must_use]
    pub fn of(node: NodeId) -> Self {
        Self {
            node: node.name().to_owned(),
            records: Vec::new(),
        }
    }

    /// The node whose log this is.
    #[must_use]
    pub fn node(&self) -> &str {
        &self.node
    }

    /// The records, oldest first.
    #[must_use]
    pub fn records(&self) -> &[LogRecord] {
        &self.records
    }

    /// The number of records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the log is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Append from raw parts. A refused append writes nothing and does not advance `seq`.
    ///
    /// # Errors
    /// In order: `bad_log_kind`, `bad_log_time` (not a non negative 64 bit integer),
    /// `log_time_backwards`, `bad_record_field` (a reserved name), `bad_record_value` (not
    /// null, bool, integer, text, list or text-keyed map, or nested past five levels; fields
    /// that are not a map), `bad_closure` (an `occurrence_closed` without a wire state and
    /// text `occ` and `reason`).
    pub fn append(&mut self, t: &Raw, kind: &Raw, fields: &Raw) -> Refused<&LogRecord> {
        let kind = kind
            .as_text()
            .and_then(|k| RecordKind::from_name(&k))
            .ok_or(Refusal::new("bad_log_kind"))?;
        let t = t
            .as_int()
            .filter(|t| *t >= 0)
            .ok_or(Refusal::new("bad_log_time"))?;
        if self.records.last().is_some_and(|last| t < last.t) {
            return Err(Refusal::new("log_time_backwards"));
        }
        let Some(pairs) = fields.as_map() else {
            return Err(Refusal::new("bad_record_value"));
        };
        if pairs
            .iter()
            .any(|(k, _)| RESERVED_FIELDS.contains(&k.as_str()))
        {
            return Err(Refusal::new("bad_record_field"));
        }
        if !value_ok(fields, 0) {
            return Err(Refusal::new("bad_record_value"));
        }
        if kind == RecordKind::OccurrenceClosed {
            let get = |key: &str| fields.get(key).unwrap_or(&Raw::Null);
            let closed = OccurrenceState::from_raw(get("state")).is_some()
                && get("occ").as_text().is_some()
                && get("reason").as_text().is_some();
            if !closed {
                return Err(Refusal::new("bad_closure"));
            }
        }
        let seq = u64::try_from(self.records.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        self.records.push(LogRecord {
            seq,
            t,
            node: self.node.clone(),
            kind,
            fields: pairs.to_vec(),
        });
        Ok(&self.records[self.records.len() - 1])
    }

    /// Append a record a node writes itself.
    ///
    /// # Errors
    /// As [`DurableLog::append`].
    pub fn write(
        &mut self,
        t: Epoch,
        kind: RecordKind,
        fields: Vec<(&str, Raw)>,
    ) -> Refused<LogRecord> {
        let fields = Raw::map(fields);
        self.append(&Raw::Int(t), &Raw::text(kind.name()), &fields)
            .cloned()
    }

    /// Append a record in wire form (`t`, `kind` and the other fields side by side).
    ///
    /// # Errors
    /// As [`DurableLog::append`].
    pub fn append_wire(&mut self, record: &Raw) -> Refused<&LogRecord> {
        let null = Raw::Null;
        let fields = Raw::Map(
            record
                .as_map()
                .unwrap_or(&[])
                .iter()
                .filter(|(k, _)| k != "t" && k != "kind")
                .cloned()
                .collect(),
        );
        self.append(
            record.get("t").unwrap_or(&null),
            record.get("kind").unwrap_or(&null),
            &fields,
        )
    }
}

/// The answers to a run of appends.
#[derive(Debug, Clone, PartialEq)]
pub struct LogRun {
    /// One answer per append: the record as logged, or the refusal.
    pub results: Vec<Refused<LogRecord>>,
}

impl ToRaw for LogRun {
    fn to_raw(&self) -> Raw {
        let results = self
            .results
            .iter()
            .map(|r| match r {
                Ok(record) => Raw::map(vec![("ok", record.to_logged())]),
                Err(refusal) => Raw::map(vec![("error", Raw::text(refusal.code()))]),
            })
            .collect();
        Raw::map(vec![("results", Raw::List(results))])
    }
}

/// Append each `{t, kind, fields}` to a fresh log of `node`; a refused append is recorded and
/// the run continues.
///
/// # Errors
/// `bad_node` unless `node` is an id.
pub fn durable_log(node: &Raw, ops: &[Raw]) -> Refused<LogRun> {
    let mut log = DurableLog::new(node)?;
    let null = Raw::Null;
    let empty = Raw::Map(Vec::new());
    let results = ops
        .iter()
        .map(|op| {
            log.append(
                op.get("t").unwrap_or(&null),
                op.get("kind").unwrap_or(&null),
                op.get("fields").unwrap_or(&empty),
            )
            .cloned()
        })
        .collect();
    Ok(LogRun { results })
}

/// Records of several logs merged in `(t, node, seq)` order.
#[must_use]
pub fn sorted_records(lists: &[&[LogRecord]]) -> Vec<LogRecord> {
    let mut merged: Vec<LogRecord> = lists.iter().flat_map(|l| l.iter().cloned()).collect();
    merged.sort_by(|a, b| (a.t, &a.node, a.seq).cmp(&(b.t, &b.node, b.seq)));
    merged
}
