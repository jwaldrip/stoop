use serde_json::Value;
use std::collections::BTreeMap;
#[derive(serde::Deserialize, serde::Serialize)]
struct ModelOidBasis {
    text: String,
    eol: String,
    filter: String,
    ident: String,
    working_tree_encoding: String,
    export_subst: String,
    crlf: String,
    autocrlf: String,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct ModelProofInput {
    path: String,
    id: String,
    #[serde(default)]
    oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oid_basis: Option<ModelOidBasis>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct ModelProvenance {
    os: String,
    arch: String,
    tracer: String,
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    contract: Option<u32>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct ModelEnvRelevance {
    reasons: BTreeMap<String, String>,
    ignored: Vec<String>,
    complete: bool,
    mention_hash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mention_ignore: Vec<String>,
    #[serde(default)]
    full_environment: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    write_targets: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hook_floor: Option<std::collections::BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hook_enumeration_floor: Option<bool>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    hook_floor_legacy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active_runtime_hooks: Option<std::collections::BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    metadata_only: std::collections::BTreeSet<String>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct ModelShellIdentity {
    body_hash: String,
    cwd: String,
    args: Vec<String>,
    matrix: Option<String>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct ModelRestore {
    v: u32,
    roots: Vec<String>,
    manifest: String,
    entries: u64,
    bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    content: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    derived: bool,
}

#[derive(serde::Deserialize)]
struct ModelStoredProof {
    inputs: Vec<ModelProofInput>,
    #[serde(default)]
    outputs: Vec<ModelProofInput>,
    #[serde(default)]
    removed: Vec<String>,
    env: BTreeMap<String, String>,
    env_relevance: Option<ModelEnvRelevance>,
    #[serde(default)]
    probes: BTreeMap<String, String>,
    #[serde(default)]
    env_excluded: Vec<String>,
    #[serde(default)]
    env_learned: Option<Vec<String>>,
    #[serde(default)]
    ignore: Option<Vec<String>>,
    #[serde(default)]
    allow_network: Option<bool>,
    #[serde(default)]
    priors: Option<Vec<ModelProofInput>>,
    #[serde(default)]
    unplannable: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    provenance: Option<ModelProvenance>,
    view: Option<String>,
    shell_identity: Option<ModelShellIdentity>,
    command_identity: Option<String>,
    actions_source: Option<String>,
    restore: Option<ModelRestore>,
}

pub(crate) fn model_proof_digest(value: &Value) -> String {
    let proof: ModelStoredProof =
        serde_json::from_value(value.clone()).expect("a stored proof must match the model");
    let mut bytes = serde_json::to_vec(&(
        &proof.inputs,
        &proof.outputs,
        &proof.removed,
        &proof.env,
        &proof.probes,
        &proof.env_excluded,
        &proof.ignore,
        &proof.allow_network,
        &proof.priors,
        &proof.unplannable,
        &proof.cwd,
        &proof.scope,
        &proof.provenance,
    ))
    .expect("model proof fields serialize");
    if let Some(view) = &proof.view {
        assert_eq!(bytes.pop(), Some(b']'));
        bytes.extend_from_slice(b",{\"view\":");
        serde_json::to_writer(&mut bytes, view).unwrap();
        bytes.extend_from_slice(b"}]");
    }
    if let Some(relevance) = &proof.env_relevance {
        assert_eq!(bytes.pop(), Some(b']'));
        bytes.extend_from_slice(b",{\"env_relevance\":");
        serde_json::to_writer(&mut bytes, relevance).expect("relevance serializes");
        bytes.extend_from_slice(b"}]");
    }
    if let Some(learned) = &proof.env_learned {
        assert_eq!(bytes.pop(), Some(b']'));
        bytes.extend_from_slice(b",{\"env_learned\":");
        serde_json::to_writer(&mut bytes, learned).expect("learned names serialize");
        bytes.extend_from_slice(b"}]");
    }
    if let Some(identity) = &proof.shell_identity {
        assert_eq!(bytes.pop(), Some(b']'));
        bytes.extend_from_slice(b",{\"shell_identity\":");
        serde_json::to_writer(&mut bytes, identity).unwrap();
        bytes.extend_from_slice(b"}]");
    }
    for (field, value) in [
        ("command_identity", proof.command_identity),
        ("actions_source", proof.actions_source),
    ] {
        if let Some(value) = value {
            assert_eq!(bytes.pop(), Some(b']'));
            bytes.push(b',');
            serde_json::to_writer(&mut bytes, &BTreeMap::from([(field, value)])).unwrap();
            bytes.push(b']');
        }
    }
    if let Some(restore) = &proof.restore {
        assert_eq!(bytes.pop(), Some(b']'));
        bytes.push(b',');
        serde_json::to_writer(&mut bytes, restore).unwrap();
        bytes.push(b']');
    }
    format!("p-{}", &blake3::hash(&bytes).to_hex()[..32])
}
