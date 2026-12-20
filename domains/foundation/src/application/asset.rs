//! The asset domain's reading port over the #300 world-fact probe (Slice 7g, work #322).
//!
//! A reading is a world fact named `<asset_id>/<metric>`: a known fact becomes
//! `{"status": "known", "value", "observed_ms", "source"}`, an unknown one `{"status": "unknown",
//! "reason"}`, and a probe fault `None` (an offline sensor, never a clear). Nothing here wires a
//! live sensor: the composition root that supplies a real probe stays owner-reserved.

use super::ports::WorldFactProbe;
use crate::domain::asset::AssetProbe;
use crate::domain::fenced_policy::FactStatus;
use crate::domain::responsibility::Raw;

/// The asset reading port over a world-fact probe.
pub struct FactReadings<'a>(pub &'a dyn WorldFactProbe);

impl std::fmt::Debug for FactReadings<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FactReadings")
    }
}

impl AssetProbe for FactReadings<'_> {
    fn probe(&self, name: &str, now_ms: i64) -> Option<Raw> {
        let reading = match self.0.probe(name, now_ms).ok()? {
            FactStatus::Known {
                value,
                observed_ms,
                source,
            } => Raw::map(vec![
                ("status", Raw::text("known")),
                ("value", value),
                ("observed_ms", Raw::Int(observed_ms)),
                ("source", Raw::text(&source)),
            ]),
            FactStatus::Unknown { reason } => Raw::map(vec![
                ("status", Raw::text("unknown")),
                ("reason", Raw::text(&reason)),
            ]),
        };
        Some(reading)
    }
}
