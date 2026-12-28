use super::*;

#[test]
fn signature_binds_both_objects_and_the_execution_identity() {
    let pair = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(pair.as_ref()).unwrap();
    let public = key.public_key().as_ref().try_into().unwrap();
    let mut statement = Statement {
        schema: SCHEMA,
        stoop: VERSION,
        repository: "example/repo",
        check: "build",
        identity: "spec".into(),
        tree: "tree",
        engine: "container",
        started_ns: BILLION,
        finished_ns: 2 * BILLION,
        exit: 0,
        log: Object::of(b"log"),
        outputs: Object::of(b"artifacts"),
    };
    let (leaf, bytes) = statement.seal(&key, b"log", b"artifacts");
    let window = (0, 2 * BILLION);
    let verify = |input: &[u8]| {
        open(input, &leaf, public, "tree", "spec", VERSION, window).map(|v| v.passed)
    };
    assert_eq!(verify(&bytes), Ok(true));
    for (position, reason) in [
        (10, "signature"),
        (bytes.len() - 12, "digest"),
        (bytes.len() - 1, "digest"),
    ] {
        let mut corrupt = bytes.clone();
        corrupt[position] ^= 1;
        assert!(verify(&corrupt).unwrap_err().contains(reason));
    }
    assert!(verify(&bytes[..bytes.len() - 1])
        .unwrap_err()
        .contains("missing"));
    assert!(open(&bytes, &leaf, &[0; 32], "tree", "spec", VERSION, window).is_err());
    assert!(open(&bytes, &leaf, public, "other", "spec", VERSION, window).is_err());
    assert!(open(&bytes, &leaf, public, "tree", "changed", VERSION, window).is_err());
    assert!(open(&bytes, &leaf, public, "tree", "spec", "other", window).is_err());
    assert!(open(
        &bytes,
        &leaf,
        public,
        "tree",
        "spec",
        VERSION,
        (3 * BILLION, 4 * BILLION)
    )
    .is_err());
    statement.finished_ns = 400 * BILLION;
    let (future, raw) = statement.seal(&key, b"log", b"artifacts");
    assert!(open(&raw, &future, public, "tree", "spec", VERSION, window).is_err());
}

#[test]
fn time_spent_fetching_counts_against_the_trusted_max_age() {
    let finished = 10 * BILLION;
    assert!(fresh(finished, 1, 11 * BILLION).is_ok());
    assert!(fresh(finished, 1, 11 * BILLION + 1).is_err());
}
// The fixture is a real Apple container publication made with a disposable
// signer. Evaluate it at receipt time, not today's clock or the next release.
#[test]
fn verifies_apple_arm64_publication() {
    let check = Check::parse(
        include_bytes!("../../../tests/fixtures/check/policy.toml"),
        "build",
    )
    .unwrap();
    let bytes = include_bytes!("../../../tests/fixtures/check/apple.record");
    let record = open(
        bytes,
        "106bf94cef0721de-1798440926-aa1099b217ced762",
        &check.keys["106bf94cef0721de"],
        "1aa4312b3c98b751a53d1b02f725c8060e6dde25",
        &check.identity(),
        "0.23.0",
        (1_798_440_926 * BILLION, 1_798_440_927 * BILLION),
    )
    .unwrap();
    assert!(record.passed);
    assert_eq!(record.log, b"signed-on-apple\n");
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("stoop-apple-replay-{}", std::process::id()));
    outputs::restore(record.outputs, &check.spec.outputs, &dir).unwrap();
    assert_eq!(std::fs::read(dir.join("dist/arch")).unwrap(), b"aarch64\n");
    std::fs::remove_dir_all(dir).unwrap();
}
