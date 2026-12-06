//! Integration coverage for the Node.js runtime hook.
#![cfg(debug_assertions)]

mod common;
mod support;

use common::shim::{require, ShimFixture};

#[test]
fn node_loads() {
    let Some(node) = require("node", "node") else {
        return;
    };
    let fixture = ShimFixture::new("node-loads");
    fixture.write("main.cjs", "process.stdout.write('node-started\\n');\n");
    let argv = [node.to_str().unwrap(), "main.cjs"];
    let events = fixture.events(
        &argv,
        &[("STOOP_SHIMS", "node"), ("STOOP_SHIM_DIAGNOSTIC", "1")],
    );
    assert!(
        events
            .iter()
            .any(|event| event["t"] == "hello" && event["rt"] == "node"),
        "Node hook did not emit hello: {events:?}"
    );
}
