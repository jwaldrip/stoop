//! Runtime hook evidence, combined with the tracer rather than used in its place.

pub(crate) mod compose;
pub(crate) mod events;

use std::collections::BTreeMap;

/// The hook observations retained for this launch. Values never enter evidence.
#[derive(Debug, Default)]
pub(crate) struct Evidence {
    pub env: BTreeMap<String, &'static str>,
    pub enumerated: Option<&'static str>,
    pub hellos: BTreeMap<&'static str, u32>,
    pub file_events: u32,
    pub capped: bool,
}
