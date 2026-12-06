//! Integration checks for the opt-in CPython runtime hook.

mod common;
mod support;

use common::shim::{require, ShimFixture};
use std::path::PathBuf;

fn python() -> Option<PathBuf> {
    require("python", if cfg!(windows) { "python" } else { "python3" })
}

#[cfg(debug_assertions)]
#[test]
fn python_loads_and_reports_dynamic_environment() {
    let Some(python) = python() else { return };
    let fixture = ShimFixture::new("python-loads");
    fixture.write(
        "main.py",
        "import os\nprint(os.environ.get('GITHUB_' + 'STOOP_PROBE', 'unset'))\n",
    );
    let argv = [python.to_str().unwrap(), "main.py"];
    let events = fixture.events(
        &argv,
        &[("STOOP_SHIMS", "python"), ("STOOP_SHIM_DIAGNOSTIC", "1")],
    );
    assert!(
        events
            .iter()
            .any(|e| e["t"] == "hello" && e["rt"] == "python"),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["t"] == "env" && e["name"] == "GITHUB_STOOP_PROBE"),
        "{events:?}"
    );
}
