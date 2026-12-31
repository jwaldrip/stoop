//! A project namespace authorizes remote storage. It must not leak per-run
//! metadata into the command identity used to find a proof within the project.
use std::path::{Path, PathBuf};
use std::process::Command;

struct Root(PathBuf);
impl Drop for Root {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn key(dir: &Path, provider: &str, run: &str, shard: &str, locked: bool) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_stoop"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("STOOP_") {
            command.env_remove(name);
        }
    }
    command
        .current_dir(dir)
        .env("STOOP_REPORT", "off")
        .env("STOOP_MATRIX", shard)
        .env(provider, "true")
        .env(
            match provider {
                "GITHUB_ACTIONS" => "GITHUB_RUN_ID",
                "GITLAB_CI" => "CI_PIPELINE_ID",
                "CIRCLECI" => "CIRCLE_WORKFLOW_ID",
                "BUILDKITE" => "BUILDKITE_BUILD_ID",
                "BITBUCKET_BUILD_NUMBER" => "BITBUCKET_PIPELINE_UUID",
                _ => unreachable!(),
            },
            run,
        )
        .args(["explain", "--root", "..", "--", "cargo", "test"]);
    if locked {
        command.arg("--locked");
    }
    let result = command.output().unwrap();
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert_eq!(result.status.code(), Some(1), "{stderr}");
    stderr
        .lines()
        .find_map(|line| {
            line.strip_prefix("stoop: would run ")?
                .split_once(':')
                .map(|(key, _)| key.to_string())
        })
        .expect(&stderr)
}

#[test]
fn parallel_shards_of_one_command_get_their_own_keys() {
    let temp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let root = Root(temp.join(format!("stoop-shard-identity-{}", std::process::id())));
    std::fs::create_dir(&root.0).unwrap();
    let key = |index_name: &str, total_name: &str, index: &str, total: &str, matrix: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_stoop"));
        command
            .current_dir(&root.0)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &root.0)
            .env("CI", "true")
            .env("STOOP_REPORT", "off")
            .env(index_name, index)
            .env(total_name, total)
            .args(["explain", "--root", ".", "--", "cargo", "test"]);
        if !matrix.is_empty() {
            command.env("STOOP_MATRIX", matrix);
        }
        let result = command.output().unwrap();
        let stderr = String::from_utf8(result.stderr).unwrap();
        stderr
            .lines()
            .find_map(|line| line.strip_prefix("stoop: would run ")?.split_once(':'))
            .map(|(key, _)| key.to_owned())
            .expect(&stderr)
    };
    for (index, total) in [
        ("CI_NODE_INDEX", "CI_NODE_TOTAL"),
        ("CIRCLE_NODE_INDEX", "CIRCLE_NODE_TOTAL"),
        ("BUILDKITE_PARALLEL_JOB", "BUILDKITE_PARALLEL_JOB_COUNT"),
        ("BITBUCKET_PARALLEL_STEP", "BITBUCKET_PARALLEL_STEP_COUNT"),
    ] {
        assert_ne!(
            key(index, total, "0", "2", ""),
            key(index, total, "1", "2", ""),
            "{index}"
        );
        // Splitting differently is other work.
        assert_ne!(
            key(index, total, "1", "2", ""),
            key(index, total, "1", "3", "")
        );
        // A job that is not split keeps the key it always had.
        assert_eq!(
            key(index, total, "0", "1", ""),
            key(index, total, "7", "1", "")
        );
        // An explicit matrix wins.
        assert_eq!(
            key(index, total, "0", "2", r#"{"leg":1}"#),
            key(index, total, "1", "2", r#"{"leg":1}"#)
        );
    }
}

#[test]
fn runner_metadata_and_absolute_checkout_location_do_not_partition_default_store_keys() {
    // Windows runners can give TEMP an 8.3 alias. Start the two checkouts
    // under the same physical path spelling used to resolve --root.
    let temp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let root = Root(temp.join(format!("stoop-provider-identity-{}", std::process::id())));
    std::fs::create_dir(&root.0).unwrap();
    let a = root.0.join("first/src");
    let b = root.0.join("elsewhere/src");
    let c = root.0.join("elsewhere/tests");
    for dir in [&a, &b, &c] {
        std::fs::create_dir_all(dir).unwrap();
    }
    for provider in [
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "CIRCLECI",
        "BUILDKITE",
        "BITBUCKET_BUILD_NUMBER",
    ] {
        let baseline = key(&a, provider, "100", "", false);
        assert_eq!(baseline, key(&b, provider, "101", "", false));
        assert_ne!(baseline, key(&c, provider, "101", "", false));
        assert_ne!(baseline, key(&b, provider, "101", "", true));
        let one = key(&a, provider, "100", r#"{"shard":1}"#, false);
        assert_eq!(one, key(&b, provider, "101", r#"{ "shard": 1 }"#, false));
        assert_ne!(one, key(&b, provider, "101", r#"{"shard":2}"#, false));
    }
}

#[cfg(all(unix, debug_assertions))]
const OK: (&str, &str) = (
    "200 OK",
    r#"{"url":"https://reports.stoop.build/-/gitlab/gitlab.com/group/app"}"#,
);

/// Hand each job report back to the test. Only debug builds honor the loopback URL.
#[cfg(all(unix, debug_assertions))]
fn report_service(
    responses: &'static [(&str, &str)],
) -> (String, std::sync::mpsc::Receiver<String>) {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1/jobs", listener.local_addr().unwrap());
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for (index, stream) in listener.incoming().enumerate() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut head, mut length) = (String::new(), 0);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                head.push_str(&line);
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            head.push_str(std::str::from_utf8(&body).unwrap());
            sender.send(head).unwrap();
            let (status, answer) = responses[index.min(responses.len() - 1)];
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            )
            .unwrap();
        }
    });
    (url, receiver)
}

#[cfg(all(unix, debug_assertions))]
fn report_root(case: &str) -> Root {
    let temp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let root = Root(temp.join(format!("stoop-job-report-{case}-{}", std::process::id())));
    std::fs::create_dir(&root.0).unwrap();
    root
}

#[cfg(all(unix, debug_assertions))]
fn report_command(root: &Root, job: &str, url: &str) -> Command {
    std::fs::create_dir_all(root.0.join(job)).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_stoop"));
    command
        .current_dir(&root.0)
        .env_clear()
        .env("PATH", format!("{}:/usr/bin:/bin", root.0.display()))
        .env("HOME", &root.0)
        .env("STOOP_JOB_TEMP", root.0.join(job))
        .env("STOOP_PASS_MODE", "off")
        .env("STOOP_NO_OUTPUTS", "1")
        .env("STOOP_REPORT", "off")
        .env("STOOP_TEST_HISTORY_URL", url);
    command
}

#[cfg(all(unix, debug_assertions))]
fn gitlab_command(root: &Root, job: &str, url: &str) -> Command {
    let mut command = report_command(root, job, url);
    command
        .env("GITLAB_CI", "true")
        .env("CI_SERVER_HOST", "gitlab.com")
        .env("CI_PROJECT_ID", "37")
        .env("CI_JOB_ID", job)
        .env("STOOP_REPORT_TOKEN", "job.report.token");
    command
}

#[cfg(all(unix, debug_assertions))]
const BITBUCKET_TOKEN: &str = "e30.eyJhdWQiOlsiYXJpOmNsb3VkOmJpdGJ1Y2tldDo6d29ya3NwYWNlL3ciLCJodHRwczovL3Bhc3Nlcy5zdG9vcC5idWlsZCIsImh0dHBzOi8vcmVwb3J0cy5zdG9vcC5idWlsZC92MS9qb2JzIl19.signature";

#[cfg(all(unix, debug_assertions))]
fn sent(requests: &std::sync::mpsc::Receiver<String>) -> serde_json::Value {
    let request = requests.try_recv().expect("job report missing");
    assert!(request.starts_with("POST /v1/jobs "));
    assert!(request.lines().any(|header| matches!(
        header.strip_prefix("Authorization: Bearer "),
        Some("job.report.token" | BITBUCKET_TOKEN)
    )));
    let body = &request[request.find('{').unwrap()..];
    assert!(body.len() <= 64 * 1024);
    assert!(!body.contains("job.report.token"));
    serde_json::from_str(body).unwrap()
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn a_job_report_is_opt_in_counts_as_summary_does_and_stops_after_a_refusal() {
    let root = report_root("counts");
    let stoop = |job: &str, history: Option<&str>, url: &str, args: &[&str]| {
        let mut command = gitlab_command(&root, job, url);
        command.env("STOOP_OFF", "1").args(args);
        if let Some(history) = history {
            command.env("STOOP_HISTORY", history);
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8([output.stdout, output.stderr].concat()).unwrap()
    };
    let run = ["run", "--", "true"];
    let (url, requests) = report_service(&[OK]);
    stoop("1", None, &url, &run);
    assert!(requests.try_recv().is_err(), "sent without STOOP_HISTORY");

    let message = stoop("2", Some("private"), &url, &run);
    assert!(message.contains("https://reports.stoop.build/-/gitlab/gitlab.com/group/app"));
    let first = sent(&requests);
    let again = stoop("2", Some("private"), &url, &run);
    assert!(!again.contains("job history sent"));
    let second = sent(&requests);
    assert_eq!(second["v"], 2);
    assert!(first["started_at"].as_u64().unwrap() > 0);
    assert_eq!(first["started_at"], second["started_at"]);
    assert_eq!(second["comparison"]["matched"], 2);
    assert_eq!(second["comparison"]["unmatched"], 0);
    assert_eq!(
        second["comparison"]["without_ms"],
        second["totals"]["command_ms"]
    );
    assert_eq!(
        second["comparison"]["with_ms"],
        second["totals"]["command_ms"]
    );
    for key in ["commands", "facts", "pr", "source", "sha", "rate"] {
        assert!(second.get(key).is_none(), "{key}");
    }
    assert_eq!(first["seq"], 1);
    assert_eq!(second["seq"], 2);
    assert_eq!(second["mode"], "private");
    let summary = stoop("2", None, &url, &["summary"]);
    let summary = summary
        .lines()
        .find_map(|line| line.strip_prefix("stoop: totals "))
        .unwrap();
    let summary: serde_json::Value = serde_json::from_str(summary).unwrap();
    let totals = second["totals"].as_object().unwrap();
    assert_eq!(totals.len(), 16);
    assert_eq!(totals["commands"], 2);
    for (name, value) in totals {
        assert_eq!(value, &summary[name], "{name}");
    }

    let (url, requests) = report_service(&[("403 Forbidden", r#"{"refusal":"tenant"}"#)]);
    let first = stoop("3", Some("private"), &url, &run);
    assert!(first.contains("not admitted"), "{first}");
    sent(&requests);
    stoop("3", Some("private"), &url, &run);
    assert!(requests.try_recv().is_err(), "asked again after a refusal");
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn provider_job_reports_carry_scoped_clocks_and_no_command_text_or_tokens() {
    use std::os::unix::fs::PermissionsExt;

    let root = report_root("clocks");
    for (program, args) in [
        ("circleci", "run oidc get --v2 --root-issuer --aud"),
        ("buildkite-agent", "oidc request-token --audience"),
    ] {
        let path = root.0.join(program);
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\n[ \"$*\" = '{args} https://reports.stoop.build/v1/jobs' ] || exit 7\n\
                 [ -z \"${{STOOP_HISTORY_CIRCLECI_TOKEN+x}}${{STOOP_HISTORY_BUILDKITE_TOKEN+x}}\" ] || exit 8\n\
                 echo job.report.token\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let (url, requests) = report_service(&[OK]);
    let mut digests = std::collections::BTreeSet::new();
    let sha = "a".repeat(40);
    let bitbucket = BITBUCKET_TOKEN;
    for (job, kind, pr) in [
        ("gitlab", "merge_queue", Some(37)),
        ("circleci", "pull_request", Some(51)),
        ("buildkite", "tag", None),
        ("bitbucket", "pull_request", Some(68)),
    ] {
        // The fixture's PATH contains an executable named circleci.
        let directory = format!("{job}-job");
        let mut command = if job == "gitlab" {
            gitlab_command(&root, &directory, &url)
        } else {
            report_command(&root, &directory, &url)
        };
        match job {
            "gitlab" => {
                command
                    .env("CI_MERGE_REQUEST_EVENT_TYPE", "merge_train")
                    .env("CI_MERGE_REQUEST_IID", "37");
            }
            "circleci" => {
                command
                    .env("CIRCLECI", "true")
                    .env("CIRCLE_PROJECT_ID", "project-1")
                    .env("CIRCLE_SHA1", &sha)
                    .env(
                        "CIRCLE_PULL_REQUEST",
                        "https://github.com/group/app/pull/51",
                    )
                    .env("CIRCLE_NODE_INDEX", "7");
            }
            "buildkite" => {
                command
                    .env("BUILDKITE", "true")
                    .env("BUILDKITE_PIPELINE_ID", "project-1")
                    .env(
                        "BUILDKITE_REPO",
                        "https://git:secret-userinfo@github.com/group/app.git?token=secret-query",
                    )
                    .env("BUILDKITE_TAG", "secret-tag")
                    .env("BUILDKITE_BRANCH", "secret-branch")
                    .env("BUILDKITE_PULL_REQUEST", "false");
            }
            "bitbucket" => {
                command
                    .env("BITBUCKET_BUILD_NUMBER", "7")
                    .env("BITBUCKET_STEP_OIDC_TOKEN", bitbucket)
                    .env("BITBUCKET_REPO_UUID", "project-1")
                    .env("BITBUCKET_PR_ID", "68");
            }
            _ => unreachable!(),
        }
        let output = command
            .env("STOOP_HISTORY", "public")
            .env("STOOP_HISTORY_COMMANDS", "1")
            .env("STOOP_HISTORY_USD_MICROS_PER_MINUTE", "0")
            .env("STOOP_HISTORY_CIRCLECI_TOKEN", "secret-circle")
            .env("STOOP_HISTORY_BUILDKITE_TOKEN", "secret-kite")
            .env("CI_JOB_TOKEN", "secret-original")
            .args([
                "run",
                "--always",
                "--key",
                "secret-key",
                "--",
                "sh",
                "-c",
                r#"test -z "${STOOP_HISTORY_CIRCLECI_TOKEN+x}${STOOP_HISTORY_BUILDKITE_TOKEN+x}" &&
                   test "$CI_JOB_TOKEN" = secret-original && printf secret-output"#,
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{job}");
        assert_eq!(output.stdout, b"secret-output");
        let stderr = String::from_utf8(output.stderr).unwrap();
        let ledger =
            std::fs::read_to_string(root.0.join(directory).join("stoop/ledger-v1.jsonl")).unwrap();
        for secret in [
            "secret-circle",
            "secret-kite",
            "job.report.token",
            bitbucket,
        ] {
            assert!(!stderr.contains(secret) && !ledger.contains(secret));
        }
        let row: serde_json::Value = serde_json::from_str(&ledger).unwrap();
        let report = sent(&requests);
        let body = report.to_string();
        assert!(!body.contains("secret-") && !body.contains(bitbucket));
        assert!(!body.contains(root.0.to_str().unwrap()));
        assert_eq!(report["mode"], "public");
        assert_eq!(report["rate"], 0);
        assert!(report.get("facts").is_none());
        assert_eq!(report["ref_kind"], kind);
        assert_eq!(report["pr"].as_u64(), pr);
        assert_eq!(report["shard"], if job == "circleci" { 7 } else { 0 });
        assert_eq!(
            report.get("sha").and_then(|s| s.as_str()),
            (job == "circleci").then_some(sha.as_str())
        );
        assert_eq!(
            report.get("source").and_then(|s| s.as_str()),
            (job == "buildkite").then_some("github.com/group/app")
        );
        assert_eq!(report["started_at"], row["started_at"]);
        let command = &report["commands"][0];
        let digest = command["cmd"].as_str().unwrap();
        assert_eq!(digest.len(), 32);
        assert!(digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert!(
            digests.insert(digest.to_owned()),
            "same digest across providers"
        );
        assert_eq!(command["decision"], "run");
        assert_eq!(command["ms"], row["command_ms"]);
        assert_eq!(command["lookup_ms"], row["lookup_ms"]);
        assert_eq!(command["without_ms"], row["full_ms"]);
        assert_eq!(command["with_ms"], row["work_ms"]);
        assert_eq!(report["comparison"]["without_ms"], command["without_ms"]);
        assert_eq!(report["comparison"]["with_ms"], command["with_ms"]);
        assert_eq!(report["comparison"]["matched"], 1);
    }
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn job_report_detail_requires_explicit_opt_in_and_a_stable_project() {
    let root = report_root("private");
    let (url, requests) = report_service(&[OK]);
    let run = |job: &str, extra: &[(&str, &str)]| {
        let out = gitlab_command(&root, job, &url)
            .env("STOOP_HISTORY", "public")
            .env("CI_COMMIT_BRANCH", "secret-branch")
            .envs(extra.iter().copied())
            .args(["run", "--always", "--key", "private-check", "--", "true"])
            .output()
            .unwrap();
        assert!(out.status.success());
    };
    let details = ("STOOP_HISTORY_COMMANDS", "1");
    let rate = "STOOP_HISTORY_USD_MICROS_PER_MINUTE";
    for config in [
        vec![],
        vec![("STOOP_HISTORY_COMMANDS", "true"), (rate, "1.5")],
        vec![details, ("CI_PROJECT_ID", ""), (rate, "10000001")],
        vec![details, ("CI_SERVER_HOST", ""), (rate, "-1")],
    ] {
        run("open", &config);
        let report = sent(&requests);
        assert_eq!(report["ref_kind"], "branch");
        assert!(report.get("commands").is_none());
        assert!(report.get("rate").is_none());
        assert!(!report.to_string().contains("secret-branch"));
    }
    let mut digests = Vec::new();
    for (job, id) in [("one", "37"), ("two", "37"), ("three", "38")] {
        run(
            job,
            &[
                details,
                ("STOOP_HISTORY", "private"),
                ("CI_PROJECT_ID", id),
                (rate, "10000000"),
            ],
        );
        let report = sent(&requests);
        assert_eq!(report["rate"], 10_000_000);
        digests.push(report["commands"][0]["cmd"].as_str().unwrap().to_owned());
    }
    assert_eq!(digests[0], digests[1]);
    assert_ne!(digests[0], digests[2]);
    for option in [
        ("DO_NOT_TRACK", "1"),
        ("STOOP_HISTORY", "off"),
        ("CI_MERGE_REQUEST_SOURCE_PROJECT_ID", "38"),
        ("GITHUB_ACTIONS", "true"),
        ("STOOP_REPORT_TOKEN", ""),
    ] {
        run("refused", &[details, option]);
        assert!(requests.try_recv().is_err(), "reported with {}", option.0);
    }
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn job_reports_count_unpaired_skips_and_early_work_beyond_the_detail_cap() {
    use serde_json::{json, Value};
    use std::io::Write;

    let root = report_root("prefix");
    let (url, requests) = report_service(&[OK]);
    let run = || {
        let status = gitlab_command(&root, "job", &url)
            .env("STOOP_HISTORY", "private")
            .env("STOOP_HISTORY_COMMANDS", "1")
            .args(["run", "--always", "--", "true"])
            .output()
            .unwrap();
        assert!(status.status.success());
        sent(&requests)
    };
    let first = run();
    let path = root.0.join("job/stoop/ledger-v1.jsonl");
    let mut row: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    // Earlier invocations of this job, including a pre-v2 row with only net savings.
    row["decision"] = json!("skipped");
    row["command_ms"] = json!(0);
    row["saved_ms"] = json!(900);
    for name in ["started_at", "work_ms", "full_ms"] {
        row.as_object_mut().unwrap().remove(name);
    }
    writeln!(file, "{row}").unwrap();
    row["decision"] = json!("exited-early");
    row["command_ms"] = json!(25);
    row["saved_ms"] = json!(0);
    writeln!(file, "{row}").unwrap();
    row["full_ms"] = json!(100);
    row["work_ms"] = json!(25);
    writeln!(file, "{row}").unwrap();
    row["decision"] = json!("skipped");
    row["full_ms"] = json!(0);
    row["work_ms"] = json!(0);
    row["command_ms"] = json!(0);
    for _ in 4..256 {
        writeln!(file, "{row}").unwrap();
    }
    row["full_ms"] = json!(500);
    writeln!(file, "{row}").unwrap();
    drop(file);
    let report = run();
    assert_eq!(report["seq"], 258);
    assert_eq!(report["totals"]["saved_ms"], 900);
    assert_eq!(report["totals"]["exited_early"], 2);
    assert_eq!(report["started_at"], first["started_at"]);
    let commands = report["commands"].as_array().unwrap();
    assert_eq!(commands.len(), 256);
    assert_eq!(commands[0], first["commands"][0]);
    for c in &commands[1..=2] {
        assert!(c.get("without_ms").is_none() && c.get("with_ms").is_none());
        assert!(c["prior_ms"].is_null());
    }
    assert_eq!(commands[1]["decision"], "skip");
    assert_eq!(commands[2]["decision"], "early");
    assert_eq!(commands[2]["ms"], 25);
    assert_eq!(commands[3]["without_ms"], 100);
    assert_eq!(commands[3]["with_ms"], 25);
    assert_eq!(commands[255]["without_ms"], 0);
    assert_eq!(commands[255]["with_ms"], 0);
    let comparison = &report["comparison"];
    assert_eq!(comparison["matched"], 256);
    assert_eq!(comparison["unmatched"], 2);
    assert_eq!(
        comparison["without_ms"].as_u64().unwrap() - comparison["with_ms"].as_u64().unwrap(),
        575
    );
}

#[cfg(all(unix, debug_assertions))]
#[test]
fn job_report_downgrades_only_on_bad_request_and_retries_transient_v2_once() {
    let root = report_root("delivery");
    let run = |job: &str, url: &str| {
        let output = gitlab_command(&root, job, url)
            .env("STOOP_HISTORY", "private")
            .env("STOOP_HISTORY_COMMANDS", "1")
            .env("STOOP_HISTORY_USD_MICROS_PER_MINUTE", "1200")
            .args(["run", "--always", "--", "sh", "-c", "exit 23"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(23));
        String::from_utf8(output.stderr).unwrap()
    };
    let (url, requests) = report_service(&[("400 Bad Request", "{}"), OK]);
    assert!(run("old", &url).contains("job history sent"));
    let v2 = sent(&requests);
    assert_eq!(v2["v"], 2);
    assert_eq!(v2["totals"]["failed"], 1);
    assert_eq!(
        sent(&requests),
        serde_json::json!({
            "v": 1, "mode": "private", "seq": 1, "shard": 0, "totals": v2["totals"]
        })
    );
    assert!(requests.try_recv().is_err());

    let (url, requests) = report_service(&[("503 Service Unavailable", "{}")]);
    run("unavailable", &url);
    let first = sent(&requests);
    assert_eq!(first["v"], 2);
    assert_eq!(first, sent(&requests));
    assert!(requests.try_recv().is_err());

    for (job, responses) in [
        ("identity", &[("401 Unauthorized", "{}")][..]),
        ("tenant", &[("403 Forbidden", "{}")][..]),
        ("quota", &[("429 Too Many Requests", "{}")][..]),
    ] {
        let (url, requests) = report_service(responses);
        run(job, &url);
        assert_eq!(sent(&requests)["v"], 2);
        assert!(requests.try_recv().is_err(), "retried {job}");
    }
    let (url, requests) = report_service(&[(
        "200 OK",
        r#"{"url":"https://reports.stoop.build.example/-/gitlab/gitlab.com/org/secret-response"}"#,
    )]);
    let output = run("lookalike", &url);
    assert_eq!(sent(&requests)["v"], 2);
    assert!(output.contains("job history sent to reports.stoop.build"));
    assert!(!output.contains("https://") && !output.contains("secret-response"));
}
