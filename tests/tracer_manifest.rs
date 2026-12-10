use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

mod support;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a> {
    Word(&'a str),
    String(&'a str),
    Symbol(u8),
}

// Only the Rust syntax needed to identify tests and observer selections matters here. Skip
// comments, character literals, and string contents so fixture scripts cannot create fake tests.
fn tokens(source: &str) -> Vec<Token<'_>> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if bytes[i..].starts_with(b"//") {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i..].starts_with(b"/*") {
            i += 2;
            let mut depth = 1;
            while i < bytes.len() && depth > 0 {
                if bytes[i..].starts_with(b"/*") {
                    depth += 1;
                    i += 2;
                } else if bytes[i..].starts_with(b"*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            assert_eq!(depth, 0, "unterminated block comment");
        } else if bytes[i] == b'r' && {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                j += 1;
            }
            j < bytes.len() && bytes[j] == b'"'
        } {
            let mut quote = i + 1;
            while bytes[quote] == b'#' {
                quote += 1;
            }
            let hashes = quote - i - 1;
            i = quote + 1;
            let content = i;
            loop {
                assert!(i < bytes.len(), "unterminated raw string");
                if bytes[i] == b'"'
                    && i + hashes < bytes.len()
                    && bytes[i + 1..=i + hashes].iter().all(|&b| b == b'#')
                {
                    tokens.push(Token::String(&source[content..i]));
                    i += hashes + 1;
                    break;
                }
                i += 1;
            }
        } else if bytes[i] == b'"' {
            i += 1;
            let content = i;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            assert!(i < bytes.len(), "unterminated string");
            tokens.push(Token::String(&source[content..i]));
            i += 1;
        } else if bytes[i] == b'\''
            && i + 2 < bytes.len()
            && (bytes[i + 2] == b'\''
                || (bytes[i + 1] == b'\\' && i + 3 < bytes.len() && bytes[i + 3] == b'\''))
        {
            i += if bytes[i + 1] == b'\\' { 4 } else { 3 };
        } else if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(Token::Word(&source[start..i]));
        } else {
            tokens.push(Token::Symbol(bytes[i]));
            i += 1;
        }
    }
    tokens
}

fn has_tracer_pin(body: &[Token<'_>]) -> bool {
    let helper = body.windows(4).any(|part| {
        part[..3]
            == [
                Token::Word("support"),
                Token::Symbol(b':'),
                Token::Symbol(b':'),
            ]
            && matches!(
                part[3],
                Token::Word("pin_tracer" | "pin_tracer_for_unavailable_case")
            )
    });
    let command = body
        .iter()
        .any(|t| matches!(t, Token::Word("Command" | "stoop")));
    let string_args: Vec<_> = body
        .iter()
        .filter_map(|t| match t {
            Token::String(s) => Some(*s),
            _ => None,
        })
        .collect();
    let explicit_cli = command
        && string_args
            .windows(2)
            .any(|args| args[0] == "--observer" && matches!(args[1], "ptrace" | "dtrace"));
    let explicit_in_process = body.iter().enumerate().any(|(i, token)| {
        *token == Token::Word("observer")
            && body
                .get(i + 1)
                .is_some_and(|next| matches!(next, Token::Symbol(b':' | b'=')))
            && body[i + 2..].windows(4).take(4).any(|part| {
                part == [
                    Token::Word("Observer"),
                    Token::Symbol(b':'),
                    Token::Symbol(b':'),
                    Token::Word("Ptrace"),
                ] || part
                    == [
                        Token::Word("Observer"),
                        Token::Symbol(b':'),
                        Token::Symbol(b':'),
                        Token::Word("Dtrace"),
                    ]
            })
    });
    helper || explicit_cli || explicit_in_process
}

fn tests_in_file(
    path: &str,
    source: &str,
    all: &mut BTreeSet<String>,
    pinned: &mut BTreeSet<String>,
) {
    let tokens = tokens(source);
    let mut i = 0;
    while i + 4 < tokens.len() {
        if tokens[i..i + 4]
            != [
                Token::Symbol(b'#'),
                Token::Symbol(b'['),
                Token::Word("test"),
                Token::Symbol(b']'),
            ]
        {
            i += 1;
            continue;
        }
        let Some(offset) = tokens[i + 4..].iter().position(|t| *t == Token::Word("fn")) else {
            panic!("test without a function in {path}");
        };
        let function = i + 4 + offset;
        let Some(Token::Word(name)) = tokens.get(function + 1) else {
            panic!("test without a name in {path}");
        };
        let Some(offset) = tokens[function + 2..]
            .iter()
            .position(|t| *t == Token::Symbol(b'{'))
        else {
            panic!("test without a body in {path}");
        };
        let start = function + 2 + offset;
        let mut end = start + 1;
        let mut depth = 1;
        while end < tokens.len() && depth > 0 {
            match tokens[end] {
                Token::Symbol(b'{') => depth += 1,
                Token::Symbol(b'}') => depth -= 1,
                _ => {}
            }
            end += 1;
        }
        assert_eq!(depth, 0, "unclosed test {path}::{name}");
        let id = format!("{path}::{name}");
        all.insert(id.clone());
        let removed = tokens[i + 4..function].windows(5).any(|part| {
            matches!(
                part,
                [
                    Token::Symbol(b'#'),
                    Token::Symbol(b'['),
                    Token::Word("ignore"),
                    Token::Symbol(b'='),
                    Token::String("removed in Z1" | "removed in Z2"),
                ]
            )
        });
        if removed || has_tracer_pin(&tokens[start + 1..end - 1]) {
            pinned.insert(id);
        }
        i = end;
    }
}

fn collect_rust_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read source directory") {
        let entry = entry.expect("read source entry");
        let kind = entry.file_type().expect("source entry type");
        if kind.is_dir() {
            collect_rust_files(&entry.path(), files);
        } else if kind.is_file() && entry.path().extension().is_some_and(|ext| ext == "rs") {
            files.push(entry.path());
        }
    }
}

#[test]
fn tracer_manifest_covers_pins_and_existing_tests() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    collect_rust_files(&root.join("tests"), &mut files);
    collect_rust_files(&root.join("src"), &mut files);
    let mut all = BTreeSet::new();
    let mut pinned = BTreeSet::new();
    for file in files {
        let relative = file
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        tests_in_file(
            &relative,
            &fs::read_to_string(&file).expect("read Rust source"),
            &mut all,
            &mut pinned,
        );
    }
    let manifest =
        fs::read_to_string(root.join("tests/tracer_only.txt")).expect("read tracer manifest");
    let mut listed = BTreeMap::new();
    for (index, line) in manifest.lines().enumerate() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let name = fields
            .next()
            .unwrap_or_else(|| panic!("empty manifest line {}", index + 1));
        let phase = fields
            .next()
            .unwrap_or_else(|| panic!("missing phase on manifest line {}", index + 1));
        let qualifier = fields.next();
        assert!(
            matches!((phase, qualifier), ("Z1", None) | ("Z2", Some("tracer")))
                && fields.next().is_none(),
            "invalid manifest line {}: {line}",
            index + 1
        );
        assert!(
            listed.insert(name.to_owned(), phase).is_none(),
            "duplicate tracer manifest entry: {name}"
        );
    }
    let listed_names: BTreeSet<_> = listed.keys().cloned().collect();
    let nonexistent: Vec<_> = listed_names.difference(&all).collect();
    let unlisted: Vec<_> = pinned.difference(&listed_names).collect();
    let unpinned: Vec<_> = listed_names.difference(&pinned).collect();
    assert!(nonexistent.is_empty() && unlisted.is_empty() && unpinned.is_empty(),
        "tracer manifest mismatch: missing tests={nonexistent:?}; unlisted pins={unlisted:?}; listed without a pin={unpinned:?}");
}

#[test]
fn a_macos_pin_selects_dtrace_only_where_the_job_selected_it() {
    // An unconditional `dtrace` makes a pinned test record on a runner whose
    // job expects the run to stay untraced.
    assert_eq!(support::macos_pinned_observer(None, None), "auto");
    assert_eq!(
        support::macos_pinned_observer(Some("off"), Some("overlay")),
        "auto"
    );
    assert_eq!(
        support::macos_pinned_observer(Some("dtrace"), None),
        "dtrace"
    );
    assert_eq!(
        support::macos_pinned_observer(None, Some("dtrace")),
        "dtrace"
    );
}

#[cfg(target_os = "macos")]
fn exercise_unselected_macos_pin() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    panic!("an unselected DTrace pin must not enter the test body");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_pin_skips_when_dtrace_is_not_selected() {
    const CHILD: &str = "STOOP_TEST_UNSELECTED_PIN_CHILD";
    if std::env::var_os(CHILD).is_some() {
        exercise_unselected_macos_pin();
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "macos_pin_skips_when_dtrace_is_not_selected",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env_remove("STOOP_MACOS_TRACE")
        .env_remove("STOOP_OBSERVER")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains("tracer test skipped: macOS DTrace was not selected"),
        "{stderr}"
    );
}
