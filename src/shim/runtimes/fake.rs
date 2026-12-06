//! The debug-only reference emitter. Selecting it does not inject a runtime.

use super::{Asset, EnvEdit, PlanCtx, Runtime, Skip};
use std::borrow::Cow;

fn assets() -> Vec<Asset> {
    vec![
        Asset {
            path: "fake/emit.sh".into(),
            bytes: Cow::Borrowed(include_bytes!("../../../shims/protocol/emit.sh")),
            executable: true,
        },
        Asset {
            path: "fake/emit.py".into(),
            bytes: Cow::Borrowed(include_bytes!("../../../shims/protocol/emit.py")),
            executable: false,
        },
    ]
}

fn plan(_: &PlanCtx<'_>) -> Result<Vec<EnvEdit>, Skip> {
    Ok(Vec::new())
}

pub(super) const RUNTIME: Runtime = Runtime {
    id: "fake",
    default_on: false,
    windows: true,
    reason: "read through the fake hook",
    assets,
    plan,
    path_shims: &[],
};
