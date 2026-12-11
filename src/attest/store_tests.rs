//! Store attestations use the same test-only RSA keys as job records. No network is used.

use super::tests::{header, pair, published, token, Fixed, KEY_1, NOW, OWNER_ID, REPO, REPO_ID};
use super::*;
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
const SCOPE: &str = "test-job";

struct Store(PathBuf);

impl Store {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-attest-store-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::create_dir(path.join("proofs")).unwrap();
        fs::write(path.join("proofs/a.json"), b"original proof").unwrap();
        Self(path)
    }

    fn attest(&self, edit_header: impl FnOnce(&mut Value), edit_claims: impl FnOnce(&mut Value)) {
        attest_store_with(&self.0, SCOPE, |audience| {
            let mut header = header("test-key-1");
            let mut claims = json!({
                "iss": ISSUER,
                "aud": audience,
                "repository": REPO,
                "repository_id": REPO_ID,
                "repository_owner_id": OWNER_ID,
                "ref": "refs/heads/main",
                "event_name": "push",
                "iat": NOW,
            });
            edit_header(&mut header);
            edit_claims(&mut claims);
            Ok(token(&header, &claims, &pair(KEY_1)))
        })
        .unwrap();
    }

    fn verify(&self) -> Result<VerifiedStore, String> {
        let verifier = Verifier::new(
            Policy::repository(REPO, REPO_ID, OWNER_ID),
            Fixed(published()),
            NOW,
            STORE_MAX_AGE,
        );
        verify_store_with(&verifier, &self.0, SCOPE)
    }

    fn refuses(&self, expected: &str) {
        let reason = match self.verify() {
            Ok(_) => panic!("expected store refusal: {expected}"),
            Err(reason) => reason,
        };
        assert!(
            reason.contains(expected),
            "{reason:?} does not contain {expected:?}"
        );
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn valid_signed_store_is_accepted_without_record_only_claims() {
    let store = Store::new();
    store.attest(|_| {}, |_| {});
    let verified = store
        .verify()
        .unwrap_or_else(|reason| panic!("valid store: {reason}"));
    assert_eq!(verified.event, "push");
    assert_eq!(verified.git_ref, "refs/heads/main");
    assert_eq!(verified.issued_at, "2025-11-17T17:20:00Z");
}

#[test]
fn changed_byte_is_refused() {
    let store = Store::new();
    store.attest(|_| {}, |_| {});
    fs::write(store.0.join("proofs/a.json"), b"original proog").unwrap();
    store.refuses("store digest does not match attestation");
}

#[test]
fn added_file_is_refused() {
    let store = Store::new();
    store.attest(|_| {}, |_| {});
    fs::write(store.0.join("proofs/added.json"), b"additional proof").unwrap();
    store.refuses("store digest does not match attestation");
}

#[test]
fn every_ref_and_event_of_the_repository_is_accepted_and_recorded() {
    // A run is accepted for the store it made, not for the ref or event that ran it.
    for (git_ref, event) in [
        ("refs/pull/1/merge", "pull_request"),
        ("refs/pull/1/merge", "pull_request_target"),
        ("refs/heads/gh-readonly-queue/main/pr-1-abc", "merge_group"),
        ("refs/heads/feature", "push"),
        ("refs/tags/v1", "workflow_dispatch"),
        ("refs/heads/main", "issue_comment"),
    ] {
        let store = Store::new();
        store.attest(
            |_| {},
            |claims| {
                claims["ref"] = json!(git_ref);
                claims["event_name"] = json!(event);
            },
        );
        let verified = store
            .verify()
            .unwrap_or_else(|reason| panic!("{event} on {git_ref}: {reason}"));
        assert_eq!(verified.event, event);
        assert_eq!(verified.git_ref, git_ref);
    }
}

#[test]
fn provenance_records_the_run_and_commit_when_the_token_names_them() {
    let store = Store::new();
    store.attest(
        |_| {},
        |claims| {
            claims["run_id"] = json!("9001");
            claims["run_attempt"] = json!("2");
            claims["sha"] = json!("0123456789abcdef0123456789abcdef01234567");
        },
    );
    let verified = store.verify().unwrap();
    assert_eq!(verified.run_id.as_deref(), Some("9001"));
    assert_eq!(verified.run_attempt.as_deref(), Some("2"));
    assert_eq!(
        verified.sha.as_deref(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );
    let plain = Store::new();
    plain.attest(|_| {}, |_| {});
    let verified = plain.verify().unwrap();
    assert_eq!(verified.run_id, None);
    assert_eq!(verified.sha, None);
}

#[test]
fn a_token_that_cannot_say_where_the_store_came_from_is_refused() {
    let store = Store::new();
    store.attest(
        |_| {},
        |claims| {
            claims.as_object_mut().unwrap().remove("ref");
        },
    );
    store.refuses("token has no ref");
    let store = Store::new();
    store.attest(
        |_| {},
        |claims| {
            claims.as_object_mut().unwrap().remove("event_name");
        },
    );
    store.refuses("token has no event name");
}

#[test]
fn another_repository_is_refused_on_every_ref_and_event() {
    // The one boundary left: a token for any other repository, owner or repository id fails
    // wherever it was minted, including on the default branch.
    for (field, event, git_ref) in [
        ("repository", "push", "refs/heads/main"),
        ("repository_id", "pull_request", "refs/pull/1/merge"),
        ("repository_owner_id", "merge_group", "refs/heads/queue"),
    ] {
        let store = Store::new();
        store.attest(
            |_| {},
            |claims| {
                claims[field] = json!("different");
                claims["event_name"] = json!(event);
                claims["ref"] = json!(git_ref);
            },
        );
        store.refuses(&format!("{field} does not match the trusted repository"));
    }
}

#[test]
fn different_repository_id_is_refused() {
    let store = Store::new();
    store.attest(
        |_| {},
        |claims| claims["repository_id"] = json!("different"),
    );
    store.refuses("repository_id does not match the trusted repository");
}

#[test]
fn expired_iat_is_refused() {
    let store = Store::new();
    store.attest(
        |_| {},
        |claims| claims["iat"] = json!(NOW - STORE_MAX_AGE - 1),
    );
    store.refuses("token issue time is outside the store window");
}

#[test]
fn unknown_kid_is_refused() {
    let store = Store::new();
    store.attest(|header| header["kid"] = json!("unknown"), |_| {});
    store.refuses("signing key unknown is no longer published");
    assert!(!store
        .verify()
        .err()
        .unwrap()
        .contains("the record is unattested"));
}

#[test]
fn jwk_header_is_refused() {
    let store = Store::new();
    store.attest(|header| header["jwk"] = json!({}), |_| {});
    store.refuses("token declares its own key");
}

#[test]
fn non_rs256_algorithm_is_refused() {
    let store = Store::new();
    store.attest(|header| header["alg"] = json!("HS256"), |_| {});
    store.refuses("token algorithm is not RS256");
}

#[cfg(unix)]
#[test]
fn store_symlink_is_refused() {
    use std::os::unix::fs::symlink;
    let store = Store::new();
    store.attest(|_| {}, |_| {});
    symlink("a.json", store.0.join("proofs/link.json")).unwrap();
    store.refuses("is a symlink");
}

#[test]
fn digest_hashes_sorted_relative_paths_size_and_file_content() {
    let store = Store::new();
    fs::write(store.0.join("z"), b"z").unwrap();
    let first = format!(
        "proofs/a.json\0{}\0{}\n",
        14,
        blake3::hash(b"original proof").to_hex()
    );
    let second = format!("z\0{}\0{}\n", 1, blake3::hash(b"z").to_hex());
    let expected = blake3::hash(format!("scope\0{SCOPE}\n{first}{second}").as_bytes()).to_hex();
    assert_eq!(
        store_digest(&store.0, SCOPE).unwrap(),
        format!("s-{}", &expected[..32])
    );
}

#[test]
fn lock_contents_and_existing_attestation_do_not_change_digest() {
    let store = Store::new();
    let before = store_digest(&store.0, SCOPE).unwrap();
    fs::create_dir(store.0.join("locks")).unwrap();
    fs::write(store.0.join("locks/active"), b"lock").unwrap();
    store.attest(|_| {}, |_| {});
    assert_eq!(store_digest(&store.0, SCOPE).unwrap(), before);
    store
        .verify()
        .unwrap_or_else(|reason| panic!("valid store with locks: {reason}"));
}

#[test]
fn local_metrics_do_not_change_store_attestation() {
    let store = Store::new();
    let before = store_digest(&store.0, SCOPE).unwrap();
    fs::create_dir_all(store.0.join("metrics/v1")).unwrap();
    fs::write(store.0.join("metrics/v1/days.json"), b"first").unwrap();
    assert_eq!(store_digest(&store.0, SCOPE).unwrap(), before);
    store.attest(|_| {}, |_| {});
    fs::write(store.0.join("metrics/v1/days.json"), b"second").unwrap();
    assert_eq!(store_digest(&store.0, SCOPE).unwrap(), before);
    store
        .verify()
        .expect("metrics must not invalidate the attestation");
}

#[test]
fn metrics_file_and_nested_metrics_directory_are_attested() {
    let store = Store::new();
    let before = store_digest(&store.0, SCOPE).unwrap();
    fs::write(store.0.join("metrics"), b"ordinary file").unwrap();
    assert_ne!(store_digest(&store.0, SCOPE).unwrap(), before);
    store.attest(|_| {}, |_| {});
    fs::write(store.0.join("metrics"), b"modified file").unwrap();
    store.refuses("store digest does not match attestation");

    fs::remove_file(store.0.join("metrics")).unwrap();
    fs::create_dir_all(store.0.join("proofs/metrics")).unwrap();
    fs::write(store.0.join("proofs/metrics/item"), b"nested").unwrap();
    assert_ne!(store_digest(&store.0, SCOPE).unwrap(), before);
    store.attest(|_| {}, |_| {});
    fs::write(store.0.join("proofs/metrics/item"), b"changed").unwrap();
    store.refuses("store digest does not match attestation");
}

#[cfg(unix)]
#[test]
fn metrics_symlink_is_refused() {
    use std::os::unix::fs::symlink;
    let store = Store::new();
    symlink("proofs", store.0.join("metrics")).unwrap();
    let error = store_digest(&store.0, SCOPE).unwrap_err();
    assert!(error.contains("symlink"), "{error}");
}

#[test]
fn token_audience_must_match_even_when_document_digest_matches() {
    let store = Store::new();
    store.attest(|_| {}, |claims| claims["aud"] = json!("stoop:s-wrong"));
    store.refuses("token audience does not match the store");
}

#[test]
fn untrusted_issuer_is_refused() {
    let store = Store::new();
    store.attest(
        |_| {},
        |claims| claims["iss"] = json!("https://example.invalid"),
    );
    store.refuses("token issuer is not GitHub Actions");
}

#[test]
fn signature_from_wrong_key_is_refused() {
    let store = Store::new();
    let digest = store_digest(&store.0, SCOPE).unwrap();
    let claims = json!({"iss": ISSUER, "aud": format!("stoop:{digest}")});
    let token = token(&header("test-key-1"), &claims, &pair(super::tests::KEY_2));
    let record = StoreAttestation {
        v: 1,
        digest,
        token,
    };
    fs::write(
        store.0.join(STORE_ATTESTATION),
        serde_json::to_vec(&record).unwrap(),
    )
    .unwrap();
    store.refuses("token signature does not verify");
}

#[test]
fn iat_window_is_inclusive_at_both_boundaries() {
    for iat in [NOW - STORE_MAX_AGE, NOW + 300] {
        let store = Store::new();
        store.attest(|_| {}, |claims| claims["iat"] = json!(iat));
        assert!(store.verify().is_ok(), "iat {iat}");
    }
}

#[test]
fn future_iat_is_refused() {
    let store = Store::new();
    store.attest(|_| {}, |claims| claims["iat"] = json!(NOW + 301));
    store.refuses("token issue time is outside the store window");
}

#[test]
fn iso_time_formats_epoch_and_leap_day() {
    assert_eq!(iso_time(0).unwrap(), "1970-01-01T00:00:00Z");
    assert_eq!(iso_time(951_782_400).unwrap(), "2000-02-29T00:00:00Z");
}

#[test]
fn the_store_policy_is_the_repository_identity_and_nothing_about_refs_or_events() {
    if std::env::var_os("STOOP_TEST_STORE_POLICY").is_some() {
        let policy = store_policy().unwrap();
        assert_eq!(policy.repository, "example/project");
        assert_eq!(policy.repository_id, "11");
        assert_eq!(policy.repository_owner_id, "22");
        assert!(policy.refs.is_empty());
        assert!(policy.events.is_empty());
        return;
    }
    // No event file: the old policy read the default branch from it.
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "attest::store_tests::the_store_policy_is_the_repository_identity_and_nothing_about_refs_or_events",
        ])
        .env("STOOP_TEST_STORE_POLICY", "1")
        .env("GITHUB_REPOSITORY", "example/project")
        .env("GITHUB_REPOSITORY_ID", "11")
        .env("GITHUB_REPOSITORY_OWNER_ID", "22")
        .env_remove("GITHUB_EVENT_PATH")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn repository_name_and_owner_id_are_both_required() {
    for field in ["repository", "repository_owner_id"] {
        let store = Store::new();
        store.attest(|_| {}, |claims| claims[field] = json!("different"));
        store.refuses(&format!("{field} does not match the trusted repository"));
    }
}

#[test]
fn unprotected_runners_and_other_workflows_are_accepted() {
    for event in ["schedule", "workflow_dispatch"] {
        let store = Store::new();
        store.attest(
            |_| {},
            |claims| {
                claims["event_name"] = json!(event);
                claims["ref_protected"] = json!("false");
                claims["runner_environment"] = json!("self-hosted");
                claims["workflow_ref"] = json!("a different workflow");
            },
        );
        assert!(store.verify().is_ok(), "{event}");
    }
}

#[test]
fn token_mint_failure_does_not_create_an_attestation() {
    let store = Store::new();
    let result = attest_store_with(&store.0, SCOPE, |_| Err("mint unavailable".into()));
    assert_eq!(result, Err("mint unavailable".into()));
    assert!(!store.0.join(STORE_ATTESTATION).exists());
}

#[cfg(unix)]
#[test]
fn public_store_entry_points_mint_and_verify_without_network() {
    use std::os::unix::fs::PermissionsExt;

    const CHILD: &str = "STOOP_TEST_STORE_ENTRY_CHILD";
    if let Some(path) = std::env::var_os(CHILD) {
        let store = PathBuf::from(path);
        let digest = attest_store(&store, SCOPE).unwrap();
        assert_eq!(digest, store_digest(&store, SCOPE).unwrap());
        let verified = verify_store(&store, SCOPE).unwrap();
        assert_eq!(verified.event, "push");
        assert_eq!(verified.git_ref, "refs/heads/main");
        return;
    }

    let store = Store::new();
    let locks = store.0.join("locks");
    let bin = locks.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let digest = store_digest(&store.0, SCOPE).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = json!({
        "iss": ISSUER,
        "aud": format!("stoop:{digest}"),
        "repository": REPO,
        "repository_id": REPO_ID,
        "repository_owner_id": OWNER_ID,
        "ref": "refs/heads/main",
        "event_name": "push",
        "iat": now,
    });
    let token = token(&header("test-key-1"), &claims, &pair(KEY_1));
    let response = locks.join("token.json");
    fs::write(
        &response,
        serde_json::to_vec(&json!({"value": token})).unwrap(),
    )
    .unwrap();
    let keys = locks.join("jwks.json");
    fs::write(&keys, super::tests::JWKS).unwrap();
    let capture = locks.join("request.txt");
    let curl = bin.join("curl");
    fs::write(
        &curl,
        "#!/bin/sh\ninput=$(/bin/cat)\ncase \"$input\" in\n  *token-endpoint*) printf '%s\\n' \"$input\" > \"$STOOP_TEST_CAPTURE\"; /bin/cat \"$STOOP_TEST_TOKEN_RESPONSE\";;\n  *.well-known/jwks*) /bin/cat \"$STOOP_TEST_JWKS_RESPONSE\";;\n  *) exit 1;;\nesac\n",
    )
    .unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "attest::store_tests::public_store_entry_points_mint_and_verify_without_network",
        ])
        .env(CHILD, &store.0)
        .env("PATH", &bin)
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "https://example.invalid/token-endpoint",
        )
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "test-bearer")
        .env("GITHUB_REPOSITORY", REPO)
        .env("GITHUB_REPOSITORY_ID", REPO_ID)
        .env("GITHUB_REPOSITORY_OWNER_ID", OWNER_ID)
        .env_remove("GITHUB_EVENT_PATH")
        .env("STOOP_TEST_CAPTURE", &capture)
        .env("STOOP_TEST_TOKEN_RESPONSE", response)
        .env("STOOP_TEST_JWKS_RESPONSE", keys)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "entry points failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let request = fs::read_to_string(capture).unwrap();
    assert!(request.contains(&format!("audience=stoop%3A{digest}")));
}

#[test]
fn different_scopes_produce_different_digests() {
    let store = Store::new();
    assert_ne!(
        store_digest(&store.0, SCOPE).unwrap(),
        store_digest(&store.0, "other-job").unwrap()
    );
}

#[test]
fn store_attested_for_another_scope_is_refused() {
    let store = Store::new();
    store.attest(|_| {}, |_| {});
    let verifier = Verifier::new(
        Policy::repository(REPO, REPO_ID, OWNER_ID),
        Fixed(published()),
        NOW,
        STORE_MAX_AGE,
    );
    assert_eq!(
        verify_store_with(&verifier, &store.0, "other-job")
            .err()
            .unwrap(),
        "store digest does not match attestation"
    );
}

fn invalid_scopes() -> Vec<String> {
    ["", "a b", "a.b", "a/b", "a\nb", "é"]
        .into_iter()
        .map(str::to_owned)
        .chain(std::iter::once("a".repeat(129)))
        .collect()
}

const SCOPE_ERROR: &str =
    "store scope must be 1 to 128 ASCII letters, digits, underscores or hyphens";

#[test]
fn public_attest_rejects_invalid_scope_before_store_or_mint() {
    let store = Store::new();
    for scope in invalid_scopes() {
        assert_eq!(
            attest_store(&store.0.join("missing"), &scope).unwrap_err(),
            SCOPE_ERROR
        );
    }
}

#[test]
fn injected_attest_rejects_invalid_scope_before_store_or_mint() {
    let store = Store::new();
    for scope in invalid_scopes() {
        assert_eq!(
            attest_store_with(&store.0.join("missing"), &scope, |_| panic!(
                "mint must not run"
            ))
            .unwrap_err(),
            SCOPE_ERROR
        );
    }
}

#[test]
fn public_verify_rejects_invalid_scope_before_policy() {
    let store = Store::new();
    for scope in invalid_scopes() {
        assert_eq!(
            verify_store(&store.0.join("missing"), &scope)
                .err()
                .unwrap(),
            SCOPE_ERROR
        );
    }
}

#[test]
fn injected_verify_rejects_invalid_scope_before_store() {
    let store = Store::new();
    let verifier = Verifier::new(
        Policy::repository(REPO, REPO_ID, OWNER_ID),
        Fixed(published()),
        NOW,
        STORE_MAX_AGE,
    );
    for scope in invalid_scopes() {
        assert_eq!(
            verify_store_with(&verifier, &store.0.join("missing"), &scope)
                .err()
                .unwrap(),
            SCOPE_ERROR
        );
    }
}

#[test]
fn valid_scope_length_and_character_boundaries_are_accepted() {
    let store = Store::new();
    assert!(store_digest(&store.0, "a").is_ok());
    assert!(store_digest(&store.0, &"A0_-".repeat(32)).is_ok());
}

#[test]
fn unsafe_key_ids_are_refused_before_fetch_without_echoing_them() {
    struct NoFetch;
    impl KeySource for NoFetch {
        fn fetch(&self) -> Result<Vec<Key>, String> {
            panic!("invalid key id must not fetch keys")
        }
    }
    let oversized = "a".repeat(129);
    for kid in ["a\n::error::injected", "a b", "é", &oversized] {
        let store = Store::new();
        store.attest(|header| header["kid"] = json!(kid), |_| {});
        let verifier = Verifier::new(
            Policy::repository(REPO, REPO_ID, OWNER_ID),
            NoFetch,
            NOW,
            STORE_MAX_AGE,
        );
        assert_eq!(
            verify_store_with(&verifier, &store.0, SCOPE).err().unwrap(),
            "token has invalid key id"
        );
    }
}

#[test]
fn well_formed_key_ids_at_both_length_boundaries_reach_key_lookup() {
    let longest = "a".repeat(128);
    for kid in ["a", "A0._-", longest.as_str()] {
        let store = Store::new();
        store.attest(|header| header["kid"] = json!(kid), |_| {});
        assert_eq!(
            store.verify().err().unwrap(),
            format!("signing key {kid} is no longer published by GitHub")
        );
    }
}

#[cfg(unix)]
fn add_fifo(path: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
}

#[cfg(unix)]
#[test]
fn fifo_in_proofs_is_refused() {
    let store = Store::new();
    store.attest(|_| {}, |_| {});
    add_fifo(&store.0.join("proofs/fifo"));
    store.refuses("is not a regular file or directory");
}

#[cfg(unix)]
#[test]
fn fifo_in_locks_is_refused_before_exclusion() {
    let store = Store::new();
    store.attest(|_| {}, |_| {});
    fs::create_dir(store.0.join("locks")).unwrap();
    add_fifo(&store.0.join("locks/fifo"));
    store.refuses("is not a regular file or directory");
}

#[cfg(unix)]
#[test]
fn symlink_in_locks_is_refused_before_exclusion() {
    use std::os::unix::fs::symlink;
    let store = Store::new();
    store.attest(|_| {}, |_| {});
    fs::create_dir(store.0.join("locks")).unwrap();
    symlink("../proofs/a.json", store.0.join("locks/link")).unwrap();
    store.refuses("is a symlink");
}

#[cfg(unix)]
#[test]
fn symlinked_store_root_is_refused() {
    use std::os::unix::fs::symlink;
    let store = Store::new();
    let link = store.0.with_extension("root-link");
    symlink(&store.0, &link).unwrap();
    let result = store_digest(&link, SCOPE);
    fs::remove_file(link).unwrap();
    assert_eq!(result.unwrap_err(), "store is not a directory");
}

#[test]
fn nested_locks_file_changes_the_digest() {
    let store = Store::new();
    let before = store_digest(&store.0, SCOPE).unwrap();
    fs::create_dir(store.0.join("proofs/locks")).unwrap();
    fs::write(store.0.join("proofs/locks/x"), b"proof").unwrap();
    assert_ne!(store_digest(&store.0, SCOPE).unwrap(), before);
}

#[test]
fn nested_attestation_file_changes_the_digest() {
    let store = Store::new();
    let before = store_digest(&store.0, SCOPE).unwrap();
    fs::write(store.0.join("proofs/attest-v1.json"), b"proof").unwrap();
    assert_ne!(store_digest(&store.0, SCOPE).unwrap(), before);
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_store_name_is_refused() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let store = Store::new();
    fs::write(
        store.0.join("proofs").join(OsString::from_vec(vec![0xff])),
        b"proof",
    )
    .unwrap();
    assert_eq!(
        store_digest(&store.0, SCOPE).unwrap_err(),
        "store path is not UTF-8"
    );
}

#[test]
fn oversized_attestation_is_refused() {
    let store = Store::new();
    store.attest(|_| {}, |_| {});
    let path = store.0.join(STORE_ATTESTATION);
    let mut bytes = fs::read(&path).unwrap();
    bytes.resize(65_537, b' ');
    fs::write(path, bytes).unwrap();
    store.refuses("store attestation is too large");
}

#[test]
fn unsupported_attestation_version_is_refused() {
    let store = Store::new();
    store.attest(|_| {}, |_| {});
    let path = store.0.join(STORE_ATTESTATION);
    let mut attestation: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    attestation["v"] = json!(2);
    fs::write(path, serde_json::to_vec(&attestation).unwrap()).unwrap();
    store.refuses("unsupported store attestation version");
}

#[test]
fn missing_attestation_is_refused() {
    let store = Store::new();
    store.refuses("cannot open");
}

#[test]
fn already_attested_store_can_be_attested_again() {
    let store = Store::new();
    store.attest(|_| {}, |_| {});
    let digest = store_digest(&store.0, SCOPE).unwrap();
    store.attest(|_| {}, |_| {});
    assert_eq!(store_digest(&store.0, SCOPE).unwrap(), digest);
    assert!(store.verify().is_ok());
}

#[test]
fn empty_expected_repository_is_refused_even_if_claim_is_empty() {
    let store = Store::new();
    store.attest(|_| {}, |claims| claims["repository"] = json!(""));
    let verifier = Verifier::new(
        Policy::repository("", REPO_ID, OWNER_ID),
        Fixed(published()),
        NOW,
        STORE_MAX_AGE,
    );
    assert_eq!(
        verify_store_with(&verifier, &store.0, SCOPE).err().unwrap(),
        "repository does not match the trusted repository"
    );
}

#[test]
fn non_integer_store_iat_is_refused() {
    let store = Store::new();
    store.attest(|_| {}, |claims| claims["iat"] = json!(NOW.to_string()));
    store.refuses("token has no integer iat");
}

#[cfg(unix)]
fn public_verify_refusal(
    test_name: &str,
    expected: &str,
    missing_env: Option<&str>,
    expect_curl: bool,
) {
    use std::os::unix::fs::PermissionsExt;

    const CHILD: &str = "STOOP_TEST_STORE_VERIFY_CHILD";
    if let Some(path) = std::env::var_os(CHILD) {
        let reason = verify_store(&PathBuf::from(path), SCOPE).err().unwrap();
        assert!(
            reason.contains(expected),
            "{reason:?} does not contain {expected:?}"
        );
        return;
    }

    let store = Store::new();
    store.attest(|_| {}, |_| {});
    let locks = store.0.join("locks");
    let bin = locks.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let capture = locks.join("curl-called");
    let curl = bin.join("curl");
    fs::write(
        &curl,
        "#!/bin/sh\nwhile IFS= read -r line; do :; done\nprintf called > \"$STOOP_TEST_CURL_CALLED\"\nprintf '%s\\n' 'curl: (22) HTTP error' >&2\nexit 22\n",
    )
    .unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", test_name])
        .env(CHILD, &store.0)
        .env("PATH", &bin)
        .env("GITHUB_REPOSITORY", REPO)
        .env("GITHUB_REPOSITORY_ID", REPO_ID)
        .env("GITHUB_REPOSITORY_OWNER_ID", OWNER_ID)
        .env_remove("GITHUB_EVENT_PATH")
        .env("STOOP_TEST_CURL_CALLED", &capture);
    if let Some(name) = missing_env {
        child.env_remove(name);
    }
    let output = child.output().unwrap();
    assert!(
        output.status.success(),
        "child failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(capture.exists(), expect_curl);
}

#[cfg(unix)]
#[test]
fn public_verify_refuses_curl_exit_22() {
    public_verify_refusal(
        "attest::store_tests::public_verify_refuses_curl_exit_22",
        "cannot read GitHub's signing keys: curl failed: curl: (22) HTTP error",
        None,
        true,
    );
}

#[cfg(unix)]
#[test]
fn public_verify_refuses_missing_required_environment() {
    public_verify_refusal(
        "attest::store_tests::public_verify_refuses_missing_required_environment",
        "GITHUB_REPOSITORY_ID is not set",
        Some("GITHUB_REPOSITORY_ID"),
        false,
    );
}
