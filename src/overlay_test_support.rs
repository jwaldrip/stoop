//! Shared fixture for an overlay launch that fails before starting a command.

pub fn fail_overlay_start(command: &mut std::process::Command, root: &std::path::Path) {
    command.env("TMPDIR", root.join("missing-overlay-temp"));
}
