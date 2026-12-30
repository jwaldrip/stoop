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

/// Answer each job report with `status`, and hand the request back to the test.
#[cfg(unix)]
fn report_service(status: &'static str) -> (String, std::sync::mpsc::Receiver<String>) {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1/jobs", listener.local_addr().unwrap());
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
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
            let answer = r#"{"refusal":"tenant"}"#;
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

#[cfg(unix)]
#[test]
fn a_job_report_is_opt_in_counts_as_summary_does_and_stops_after_a_refusal() {
    let temp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let root = Root(temp.join(format!("stoop-job-report-{}", std::process::id())));
    std::fs::create_dir(&root.0).unwrap();
    let stoop = |job: &str, history: Option<&str>, url: &str, args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_stoop"));
        command
            .current_dir(&root.0)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &root.0)
            .env("GITLAB_CI", "true")
            .env("CI_SERVER_HOST", "gitlab.com")
            .env("CI_JOB_ID", job)
            .env("STOOP_JOB_TEMP", root.0.join(job))
            .env("STOOP_OFF", "1")
            .env("STOOP_REPORT", "off")
            .env("STOOP_REPORT_TOKEN", "job.report.token")
            .env("STOOP_TEST_HISTORY_URL", url)
            .args(args);
        if let Some(history) = history {
            command.env("STOOP_HISTORY", history);
        }
        std::fs::create_dir_all(root.0.join(job)).unwrap();
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8([output.stdout, output.stderr].concat()).unwrap()
    };
    let run = ["run", "--", "true"];
    let sent = |requests: &std::sync::mpsc::Receiver<String>| {
        let request = requests.try_recv().unwrap();
        assert!(
            request.contains("Authorization: Bearer job.report.token"),
            "{request}"
        );
        serde_json::from_str::<serde_json::Value>(&request[request.find('{').unwrap()..]).unwrap()
    };

    let (url, requests) = report_service("200 OK");
    stoop("1", None, &url, &run);
    assert!(requests.try_recv().is_err(), "sent without STOOP_HISTORY");

    stoop("2", Some("private"), &url, &run);
    let first = sent(&requests);
    stoop("2", Some("private"), &url, &run);
    let second = sent(&requests);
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

    let (url, requests) = report_service("403 Forbidden");
    let first = stoop("3", Some("private"), &url, &run);
    assert!(first.contains("not admitted"), "{first}");
    sent(&requests);
    stoop("3", Some("private"), &url, &run);
    assert!(requests.try_recv().is_err(), "asked again after a refusal");
}
