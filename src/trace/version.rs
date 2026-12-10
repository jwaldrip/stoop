//! Recorder versions, in one place. A change that makes earlier observations or
//! proofs unsound bumps the block below, and nothing else.

// BEGIN recorder versions
/// Version of the overlay observer's recording semantics.
#[allow(dead_code)] // Integration tests include this module without every recorder.
pub const OVERLAY_VERSION: u32 = 2;
/// Overlay semantics older than this floor cannot be planned.
#[allow(dead_code)]
pub const MIN_PLANNABLE_OVERLAY_VERSION: u32 = 2;
/// Proof file format. Older files stay cold: they load, list and import, but no planner reads them.
/// A version bump must revisit which older proofs prune treats as unreferenced.
// Integration tests include this file by path and do not read every constant.
#[allow(dead_code)]
pub const PROOF_VERSION: u32 = 9;
// END recorder versions
