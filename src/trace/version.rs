//! Releases share a cache only when each can safely read the other's observations,
//! proofs and store. Change the block below if either direction breaks. This includes
//! observation kinds an older planner would ignore, proof fields, store layout and
//! attestation files. The release generator hashes every line between the markers,
//! including comments, so even a comment change starts a new cache generation.

// BEGIN recorder versions
// Shared proofs distinguish metadata observations on directories with protected-looking names.
/// Increment when a change to the tracer invalidates existing observations.
// Integration tests include this module without every recorder.
#[allow(dead_code)]
pub const TRACER_VERSION: u32 = 15;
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
/// Recorder semantics older than this floor may produce unsound plan proofs.
/// Raise it together with `TRACER_VERSION` when recorder changes make earlier proofs unsound.
#[allow(dead_code)]
pub const MIN_PLANNABLE_RECORDER_VERSION: u32 = 15;
// END recorder versions
