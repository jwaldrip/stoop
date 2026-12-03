pub(crate) mod attribution;
pub(crate) mod bundle;
pub(crate) mod config;
pub(crate) mod engine;
pub(crate) mod expand;
pub(crate) mod fds;
pub(crate) mod filter;
pub(crate) mod hook;
pub(crate) mod hook_store;
pub(crate) mod independence;
pub(crate) mod launch;
pub(crate) mod policy;
pub(crate) mod profile;
mod registry;
pub(crate) mod residue;
pub(crate) mod subset;
pub(crate) mod universe;

pub(super) use registry::diagnostic;

#[cfg(test)]
mod relevance_fixture {
    use super::bundle::{self, Pending, PendingSpec};
    use crate::proof::{Proof, Store};
    use crate::run::{command_mentions, Opts, RunCx};
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::path::PathBuf;

    pub(super) fn assert_guard_relevance(guard: impl Fn(&RunCx<'_>, &Pending, &Proof) -> String) {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let options = Opts {
            env: vec!["RELEVANT".into()],
            ..Opts::default()
        };
        let rel = String::new();
        let scope = None;
        let store = Store::new(root.join(".stoop"));
        let hook = None;
        let full = None;
        let salt = None;
        let words: Vec<OsString> = vec!["runner".into()];
        let pending = bundle::pending(PendingSpec {
            argv: &words,
            cwd: "",
            scope: None,
            label: None,
            source: "tests",
            filter: "*.t",
            units: vec!["tests/a.t".into()],
            config: None,
            config_suite: None,
            unit_env: BTreeMap::new(),
            listings: Vec::new(),
        })
        .unwrap();
        let names = vec!["RELEVANT".into(), "UNRELATED".into()];
        let mut proof: Proof = serde_json::from_value(serde_json::json!({
            "created": 1,
            "argv": [],
            "env": {"RELEVANT": "old"},
            "inputs": []
        }))
        .unwrap();
        proof.env_relevance = Some(crate::env_relevance::record(
            &root,
            &[],
            &names,
            &command_mentions(&options),
            &options.env,
        ));
        let mut cx = RunCx {
            o: &options,
            cwd: &root,
            root: &root,
            rel_cwd: &rel,
            scope: &scope,
            store: &store,
            hook: &hook,
            full_reason: &full,
            max_age: 0,
            bypass: false,
            explain: false,
            observe_runners: true,
            env_now: BTreeMap::from([
                ("RELEVANT".into(), "old".into()),
                ("UNRELATED".into(), "first".into()),
            ]),
            env_excluded: Vec::new(),
            env_learned: Vec::new(),
            salt: &salt,
            remote: None,
        };
        let original = guard(&cx, &pending, &proof);
        cx.env_now.insert("UNRELATED".into(), "second".into());
        assert_eq!(
            guard(&cx, &pending, &proof),
            original,
            "unrelated env must not change the guard"
        );
        cx.env_now.insert("RELEVANT".into(), "new".into());
        assert_ne!(
            guard(&cx, &pending, &proof),
            original,
            "relevant env must change the guard"
        );
    }
}
