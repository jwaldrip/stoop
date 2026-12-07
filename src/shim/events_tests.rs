use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

const INSTANCE: &str = "0123456789abcdef";
const HELLO: &str = "{\"t\":\"hello\",\"v\":1,\"run\":\"fixture\",\"rt\":\"fake\",\"rtv\":\"1\",\"pid\":1,\"ppid\":0,\"inst\":\"0123456789abcdef\",\"sync\":true,\"seq\":0}\n";
static SERIAL: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-shim-events-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn write(&self, instance: &str, bytes: impl AsRef<[u8]>) {
        fs::write(self.0.join(format!("1-{instance}.ndjson")), bytes).unwrap();
    }

    fn read(&self) -> Collected {
        read(&self.0, "fixture", runtime)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn runtime(name: &str) -> Option<Runtime> {
    (name == "fake").then_some(Runtime {
        id: "fake",
        reason: "read through the fake hook",
    })
}

#[test]
fn vectors_cover_ordering_names_enumeration_and_refusals() {
    let fixture = Fixture::new();
    let path = serde_json::to_string(&fixture.0.join("input")).unwrap();
    let vector = include_str!("../../shims/protocol/good.ndjson").replace("\"/path/input\"", &path);
    fixture.write(INSTANCE, vector);
    let good = fixture.read();
    assert!(good.problems.is_empty(), "{:?}", good.problems);
    assert_eq!(good.evidence.hellos.get("fake"), Some(&1));
    assert_eq!(
        good.evidence.env.get("GITHUB_DYNAMIC"),
        Some(&"read through the fake hook")
    );
    assert_eq!(
        good.evidence.env.get("GITHUB_RAW"),
        Some(&"read through the fake hook")
    );
    assert_eq!(good.evidence.enumerated, Some("read through the fake hook"));
    assert_eq!(good.evidence.file_events, 1);
    assert!(good.evidence.capped);
    assert_eq!(good.files.len(), 1);

    for (vector, expected) in [
        (
            include_bytes!("../../shims/protocol/bad-sequence.ndjson").as_slice(),
            "sequence has a gap",
        ),
        (
            include_bytes!("../../shims/protocol/bad-truncated.ndjson").as_slice(),
            "without a newline",
        ),
        (
            include_bytes!("../../shims/protocol/bad-lost.ndjson").as_slice(),
            "lost: too many names",
        ),
        (
            include_bytes!("../../shims/protocol/bad-operation.ndjson").as_slice(),
            "unknown file operation",
        ),
        (
            include_bytes!("../../shims/protocol/bad-async.ndjson").as_slice(),
            "no bye",
        ),
    ] {
        fixture.write(INSTANCE, vector);
        let bad = fixture.read();
        assert!(
            bad.problems.iter().any(|why| why.contains(expected)),
            "{expected}: {:?}",
            bad.problems
        );
    }
}

#[test]
fn duplicate_json_members_refuse_even_when_the_last_value_looks_valid() {
    let fixture = Fixture::new();
    fixture.write(
        INSTANCE,
        format!("{HELLO}{{\"t\":\"bye\",\"extension\":{{\"one\":1}},\"seq\":1}}\n"),
    );
    assert!(fixture.read().problems.is_empty());

    let vectors = [
        (
            "type",
            include_bytes!("../../shims/protocol/bad-duplicate-type.ndjson").as_slice(),
        ),
        (
            "sequence",
            include_bytes!("../../shims/protocol/bad-duplicate-sequence.ndjson").as_slice(),
        ),
        (
            "sync",
            include_bytes!("../../shims/protocol/bad-duplicate-sync.ndjson").as_slice(),
        ),
        (
            "unknown",
            include_bytes!("../../shims/protocol/bad-duplicate-unknown.ndjson").as_slice(),
        ),
        (
            "nested",
            include_bytes!("../../shims/protocol/bad-duplicate-nested.ndjson").as_slice(),
        ),
    ];
    let failures: Vec<_> = vectors
        .into_iter()
        .filter_map(|(name, vector)| {
            fixture.write(INSTANCE, vector);
            let result = fixture.read();
            (!result
                .problems
                .iter()
                .any(|problem| problem.contains("duplicate JSON member")))
            .then_some((name, result.problems))
        })
        .collect();
    assert!(
        failures.is_empty(),
        "missing duplicate-member refusals: {failures:?}"
    );
}

#[test]
fn oversized_sequence_is_bounded_by_the_stream_and_stops_collection() {
    let fixture = Fixture::new();
    fixture.write(
        INSTANCE,
        format!(
            "{HELLO}{{\"t\":\"bye\",\"seq\":{MAX_FILE_BYTES}}}\n\
             {{\"t\":\"env\",\"op\":\"get\",\"name\":\"GITHUB_AFTER\",\"seq\":1}}\n"
        ),
    );
    fixture.write(
        "fedcba9876543210",
        HELLO.replace(INSTANCE, "fedcba9876543210"),
    );

    let result = fixture.read();
    assert_eq!(result.problems.len(), 1, "{:?}", result.problems);
    assert!(
        result.problems[0].contains("sequence exceeds"),
        "{:?}",
        result.problems
    );
    assert_eq!(result.evidence.hellos.get("fake"), Some(&1));
    assert!(!result.evidence.env.contains_key("GITHUB_AFTER"));
}

#[test]
fn lost_event_stops_later_records_and_files() {
    let fixture = Fixture::new();
    fixture.write(
        INSTANCE,
        format!(
            "{HELLO}{{\"t\":\"lost\",\"why\":\"lost evidence\",\"seq\":1}}\n\
             {{\"t\":\"env\",\"op\":\"get\",\"name\":\"GITHUB_AFTER\",\"seq\":2}}\n"
        ),
    );
    fixture.write(
        "fedcba9876543210",
        HELLO.replace(INSTANCE, "fedcba9876543210"),
    );

    let result = fixture.read();
    assert_eq!(result.problems, ["lost: lost evidence"]);
    assert_eq!(result.evidence.hellos.get("fake"), Some(&1));
    assert!(!result.evidence.env.contains_key("GITHUB_AFTER"));
}

#[test]
fn duplicate_instance_identities_refuse_even_with_distinct_filenames() {
    let mut accepted = Vec::new();
    for (case, filename, contents) in [
        (
            "pid padding",
            format!("01-{INSTANCE}.ndjson"),
            HELLO.to_owned(),
        ),
        (
            "hex case",
            "01-0123456789ABCDEF.ndjson".to_owned(),
            HELLO.replace(INSTANCE, "0123456789ABCDEF"),
        ),
        (
            "hex padding",
            "1-000123456789abcdef.ndjson".to_owned(),
            HELLO.replace(INSTANCE, "000123456789abcdef"),
        ),
    ] {
        let fixture = Fixture::new();
        fixture.write(INSTANCE, HELLO);
        fs::write(fixture.0.join(filename), contents).unwrap();
        let result = fixture.read();
        if !result
            .problems
            .iter()
            .any(|problem| problem.contains("duplicate event instance identity"))
        {
            accepted.push((case, result.problems));
        }
    }
    assert!(
        accepted.is_empty(),
        "duplicate identities accepted: {accepted:?}"
    );

    let distinct = Fixture::new();
    distinct.write(INSTANCE, HELLO);
    fs::write(
        distinct.0.join(format!("2-{INSTANCE}.ndjson")),
        HELLO.replace("\"pid\":1", "\"pid\":2"),
    )
    .unwrap();
    assert!(distinct.read().problems.is_empty());
}

fn event_refusal(event: Value) -> String {
    let fixture = Fixture::new();
    fixture.write(INSTANCE, format!("{HELLO}{event}\n"));
    let mut trace = crate::trace::Trace::default();
    let ignore = crate::ignore::Ignore::new(&[], None, &[]);
    crate::shim::compose::apply(
        &mut trace,
        fixture.read(),
        &ignore,
        &fixture.0,
        &fixture.0,
        None,
        true,
    );
    trace.unsound.into_iter().next().expect("expected refusal")
}

#[test]
fn refusal_display_escapes_hook_text_and_paths() {
    let text = if cfg!(windows) {
        "C:\\secret-refusal-path\n::error::forged\u{1b}[31m\u{202e}"
    } else {
        "/secret-refusal-path\n::error::forged\u{1b}[31m\u{202e}"
    };
    let events = [
        serde_json::json!({"t":"lost", "why":text, "seq":1}),
        serde_json::json!({"t":"fault", "why":text, "seq":1}),
        serde_json::json!({"t":"file", "op":"open", "p":text, "ok":true, "seq":1}),
    ];
    let failures: Vec<_> = events
        .into_iter()
        .filter_map(|event| {
            let reason = event_refusal(event);
            let shown = refusal_for_display(&reason, false);
            (!(shown.contains("\\u{a}")
                && shown.contains("\\u{1b}")
                && shown.contains("\\u{202e}")
                && shown.contains("%3A%3A")
                && !shown.contains('\n')
                && !shown.contains('\u{1b}')))
            .then_some(shown)
        })
        .collect();
    assert!(failures.is_empty(), "unsafe refusal output: {failures:?}");
}

#[test]
fn refusal_display_redacts_hook_paths_and_freeform_details() {
    let text = if cfg!(windows) {
        "C:\\secret-refusal-path"
    } else {
        "/secret-refusal-path"
    };
    let events = [
        serde_json::json!({"t":"lost", "why":text, "seq":1}),
        serde_json::json!({"t":"fault", "why":text, "seq":1}),
        serde_json::json!({"t":"file", "op":"open", "p":text, "ok":true, "seq":1}),
    ];
    let failures: Vec<_> = events
        .into_iter()
        .filter_map(|event| {
            let reason = event_refusal(event);
            assert!(reason.contains("secret-refusal-path"), "{reason}");
            let shown = refusal_for_display(&reason, true);
            (shown.contains("secret-refusal-path") || !shown.contains("[details redacted]"))
                .then_some(shown)
        })
        .collect();
    assert!(
        failures.is_empty(),
        "unredacted refusal output: {failures:?}"
    );
}

#[test]
fn framing_hello_sequence_and_record_validation_are_fail_closed() {
    let fixture = Fixture::new();
    let cases = [
        ("not json\n".to_owned(), "not a JSON object"),
        ("[]\n".to_owned(), "not a JSON object"),
        ("{\"t\":\"env\",\"op\":\"enum\",\"seq\":0}\n".to_owned(), "first event"),
        (HELLO.replace("\"v\":1", "\"v\":3"), "unsupported"),
        (HELLO.replace("fixture", "another"), "run token"),
        (HELLO.replace("\"fake\"", "\"unknown\""), "unknown event runtime"),
        (HELLO.replace("0123456789abcdef", "fedcba9876543210"), "filename"),
        (format!("{HELLO}{{\"t\":\"bye\",\"seq\":0}}\n"), "duplicated"),
        (format!("{HELLO}{{\"t\":\"bye\",\"seq\":18446744073709551615}}\n"), "sequence exceeds"),
        (format!("{HELLO}{{\"t\":\"mystery\",\"seq\":1}}\n"), "unknown event type"),
        (format!("{HELLO}{{\"t\":\"env\",\"op\":\"lookup\",\"name\":\"X\",\"seq\":1}}\n"), "unknown environment operation"),
        (format!("{HELLO}{{\"t\":\"env\",\"op\":\"get\",\"name\":\"X\",\"namex\":\"58\",\"seq\":1}}\n"), "missing or ambiguous"),
        (format!("{HELLO}{{\"t\":\"env\",\"op\":\"enum\",\"name\":\"X\",\"seq\":1}}\n"), "enumeration has a name"),
        (format!("{HELLO}{{\"t\":\"file\",\"op\":\"open\",\"p\":\"relative\",\"ok\":true,\"seq\":1}}\n"), "not an absolute path"),
        (format!("{HELLO}{{\"t\":\"cap\",\"what\":\"env\",\"seq\":1}}\n"), "unknown event cap"),
        (format!("{HELLO}{{\"t\":\"fault\",\"why\":\"broken\",\"seq\":1}}\n"), "fault: broken"),
    ];
    for (contents, expected) in cases {
        fixture.write(INSTANCE, contents);
        let result = fixture.read();
        assert!(
            result.problems.iter().any(|why| why.contains(expected)),
            "{expected}: {:?}",
            result.problems
        );
    }
}

#[test]
fn empty_stream_refuses_but_synchronous_hello_needs_no_bye() {
    let fixture = Fixture::new();
    fixture.write(
        INSTANCE,
        include_bytes!("../../shims/protocol/bad-empty.ndjson"),
    );
    assert_eq!(
        fixture.read().problems,
        ["the event stream of process 1 has no opening record"]
    );
    fixture.write(INSTANCE, HELLO);
    assert!(fixture.read().problems.is_empty());
    fixture.write(INSTANCE, HELLO.replace("\"v\":1", "\"v\":2"));
    assert!(fixture.read().problems.is_empty());
}

#[test]
fn post_bye_and_out_of_order_v2_records_refuse() {
    let fixture = Fixture::new();
    fixture.write(
        INSTANCE,
        include_bytes!("../../shims/protocol/bad-after-bye.ndjson"),
    );
    assert_eq!(
        fixture.read().problems,
        ["the event stream of process 1 continues after bye"]
    );
    let v2_hello = HELLO.replace("\"v\":1", "\"v\":2");
    fixture.write(
        INSTANCE,
        format!(
            "{v2_hello}{{\"t\":\"env\",\"op\":\"enum\",\"seq\":2}}\n{{\"t\":\"bye\",\"seq\":1}}\n"
        ),
    );
    assert!(fixture
        .read()
        .problems
        .iter()
        .any(|problem| problem.contains("order")));
    fixture.write(
        INSTANCE,
        format!(
            "{HELLO}{{\"t\":\"env\",\"op\":\"enum\",\"seq\":2}}\n{{\"t\":\"bye\",\"seq\":1}}\n"
        ),
    );
    assert!(fixture.read().problems.is_empty(), "v1 remains readable");
}

#[test]
fn names_ignore_writes_and_internal_controls() {
    let fixture = Fixture::new();
    let text = format!(
        "{HELLO}{{\"t\":\"env\",\"op\":\"set\",\"name\":\"GITHUB_WRITE\",\"seq\":1}}\n\
         {{\"t\":\"env\",\"op\":\"get\",\"name\":\"STOOP_SHIM_EVENTS\",\"seq\":2}}\n\
         {{\"t\":\"env\",\"op\":\"has\",\"name\":\"GITHUB_READ\",\"seq\":3}}\n"
    );
    fixture.write(INSTANCE, text);
    let result = fixture.read();
    assert!(result.problems.is_empty(), "{:?}", result.problems);
    assert_eq!(result.evidence.env.len(), 1);
    assert!(result.evidence.env.contains_key("GITHUB_READ"));
}

#[cfg(unix)]
#[test]
fn non_utf8_names_use_env_keys_and_internal_prefixes_are_excluded() {
    let fixture = Fixture::new();
    fixture.write(
        INSTANCE,
        format!(
            "{HELLO}{{\"t\":\"env\",\"op\":\"get\",\"namex\":\"4749544855425fff\",\"seq\":1}}\n\
         {{\"t\":\"env\",\"op\":\"get\",\"namex\":\"53544f4f505f5348494dff\",\"seq\":2}}\n"
        ),
    );
    let result = fixture.read();
    assert!(result.problems.is_empty(), "{:?}", result.problems);
    assert_eq!(result.evidence.env.len(), 1);
    assert!(result.evidence.env.contains_key("\u{0}4749544855425fff"));
}

#[test]
fn bounded_reader_checks_every_limit_and_the_boundary() {
    let fixture = Fixture::new();
    fixture.write(INSTANCE, HELLO);
    let boundary = Limits {
        files: 1,
        line: HELLO.len(),
        file: HELLO.len() as u64,
        total: HELLO.len() as u64,
    };
    assert!(read_with_limits(&fixture.0, "fixture", runtime, boundary)
        .problems
        .is_empty());
    for (limits, message) in [
        (
            Limits {
                line: HELLO.len() - 1,
                ..boundary
            },
            "line exceeds",
        ),
        (
            Limits {
                file: HELLO.len() as u64 - 1,
                ..boundary
            },
            "file exceeds",
        ),
        (
            Limits {
                total: HELLO.len() as u64 - 1,
                ..boundary
            },
            "total event bytes",
        ),
    ] {
        let result = read_with_limits(&fixture.0, "fixture", runtime, limits);
        assert!(
            result.problems.iter().any(|why| why.contains(message)),
            "{message}: {:?}",
            result.problems
        );
    }
    fixture.write(
        "fedcba9876543210",
        HELLO.replace(INSTANCE, "fedcba9876543210"),
    );
    let too_many = read_with_limits(&fixture.0, "fixture", runtime, boundary);
    assert!(too_many
        .problems
        .iter()
        .any(|why| why.contains("file count")));
    let too_large = read_with_limits(
        &fixture.0,
        "fixture",
        runtime,
        Limits {
            files: 2,
            ..boundary
        },
    );
    assert!(too_large
        .problems
        .iter()
        .any(|why| why.contains("total event bytes")));
}

#[test]
fn unexpected_directory_entry_is_a_refusal() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("extra"), "").unwrap();
    assert!(fixture
        .read()
        .problems
        .iter()
        .any(|why| why.contains("unexpected entry")));
}

#[cfg(unix)]
#[test]
fn symlink_event_files_are_rejected() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let target = fixture.0.join("target");
    fs::write(&target, HELLO).unwrap();
    symlink(&target, fixture.0.join(format!("1-{INSTANCE}.ndjson"))).unwrap();
    let result = fixture.read();
    assert!(result
        .problems
        .iter()
        .any(|why| why.contains("cannot open event file")));
}

#[cfg(unix)]
#[test]
fn reference_emitter_writes_a_readable_event_and_requires_private_directory() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let fixture = Fixture::new();
    let emitter = Path::new(env!("CARGO_MANIFEST_DIR")).join("shims/protocol/emit.sh");
    let execute = || {
        Command::new("sh")
            .arg(&emitter)
            .args(["env", "get", "GITHUB_DYNAMIC"])
            .env("STOOP_SHIM_EVENTS", &fixture.0)
            .env("STOOP_SHIM_RUN", "fixture")
            .output()
            .unwrap()
    };
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o755)).unwrap();
    let inert = execute();
    assert!(inert.status.success());
    assert!(inert.stdout.is_empty() && inert.stderr.is_empty());
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 0);

    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
    let emitted = execute();
    assert!(emitted.status.success(), "{:?}", emitted.stderr);
    assert!(emitted.stdout.is_empty() && emitted.stderr.is_empty());
    let events = fixture.read();
    assert!(events.problems.is_empty(), "{:?}", events.problems);
    assert_eq!(
        events.evidence.env.get("GITHUB_DYNAMIC"),
        Some(&"read through the fake hook")
    );
}
