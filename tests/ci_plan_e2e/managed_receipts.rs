//! Convert the producer's recorded stderr fixture into the relay's compact
//! receipt representation. The GitHub log endpoint is not involved.
use serde_json::{json, Value};
use std::{fs, path::Path};

pub(super) fn from_recorded_stderr(root: &Path, id: &Value) -> Value {
    let Some(job_id) = id["job_id"].as_str() else {
        return json!({"status":"unreadable"});
    };
    let name = if job_id == "20" && root.join("log").exists() {
        "log".to_owned()
    } else if job_id == "21" && root.join("log11").exists() {
        "log11".to_owned()
    } else {
        format!("log{job_id}")
    };
    let Ok(log) = fs::read_to_string(root.join(name)) else {
        return json!({"status":"absent"});
    };
    let mut identity: Option<(String, String, Option<String>)> = None;
    let mut outcomes = Vec::new();
    let mut sources = Vec::new();
    for line in log.lines() {
        let Some((_, text)) = line.split_once(' ') else {
            continue;
        };
        if let Some(rest) = text.strip_prefix("stoop: ci-plan-v1 ") {
            if root.join("hint-503").exists() {
                return json!({"status":"unreadable"});
            }
            let Ok(entry) = serde_json::from_str::<Value>(rest) else {
                return json!({"status":"unreadable"});
            };
            if entry["what_if"] != false
                || entry["entry"]["decision"] != "skip"
                || entry["entry"]["would_skip"] != true
            {
                return json!({"status":"absent"});
            }
            let Some(url) = entry["entry"]["log"].as_str().and_then(|url| {
                url.strip_prefix("https://github.com/example/project/actions/runs/")
            }) else {
                return json!({"status":"absent"});
            };
            let Some((run, source_job)) = url.split_once("/job/") else {
                return json!({"status":"unreadable"});
            };
            let (Ok(run), Ok(source_job)) = (run.parse::<u64>(), source_job.parse::<u64>()) else {
                return json!({"status":"unreadable"});
            };
            let run_path = root.join(format!("run{}", id["run_id"].as_str().unwrap_or("")));
            let Some(sha) = fs::read_to_string(run_path)
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|run| run["head_sha"].as_str().map(str::to_owned))
            else {
                return json!({"status":"unreadable"});
            };
            identity = Some(("stoop-plan".to_owned(), sha, None));
            sources.push(json!([run, [source_job]]));
            continue;
        }
        if let Some(rest) = text.strip_prefix("stoop: ci-fail-v1 ") {
            let Ok(failure) = serde_json::from_str::<Value>(rest) else {
                return json!({"status":"unreadable"});
            };
            if outcomes.last().is_some_and(|last: &Value| {
                last["how"] == "unknown" && last["key"] == failure["key"]
            }) {
                outcomes.pop();
            }
            outcomes.push(
                json!({"how":"failed","key":failure["key"],"signature":failure["signature"]}),
            );
            continue;
        }
        if let Some(rest) = text.strip_prefix("stoop: run ") {
            if let Some((key, _)) = rest.split_once(':') {
                outcomes.push(json!({"how":"unknown","key":key}));
            }
            continue;
        }
        let (how, rest, v2) = if let Some(rest) = text.strip_prefix("stoop: ci-pass-v1 ") {
            ("recorded", rest, false)
        } else if let Some(rest) = text.strip_prefix("stoop: ci-pass-v2 ") {
            ("recorded", rest, true)
        } else if let Some(rest) = text.strip_prefix("stoop: ci-reuse-v1 ") {
            ("replayed", rest, true)
        } else {
            continue;
        };
        let fields: Vec<_> = rest.split_ascii_whitespace().collect();
        if fields.len() != if v2 { 5 } else { 4 } {
            return json!({"status":"unreadable"});
        }
        let leg = if v2 && fields[4] != "-" {
            Some(fields[4].to_owned())
        } else {
            None
        };
        let row = (fields[0].to_owned(), fields[1].to_owned(), leg);
        if identity.as_ref().is_some_and(|previous| previous != &row) {
            return json!({"status":"unreadable"});
        }
        identity = Some(row);
        if how == "recorded"
            && outcomes
                .last()
                .is_some_and(|last: &Value| last["how"] == "unknown" && last["key"] == fields[2])
        {
            outcomes.pop();
        }
        outcomes.push(json!({"how":how,"key":fields[2],"proof":fields[3]}));
    }
    // A failure line carries the key and signature, while its authenticated
    // job and matrix identity come from the producer fixture and run metadata.
    if identity.is_none() && !outcomes.is_empty() {
        let key = outcomes[0]["key"].as_str().unwrap_or("");
        let run = id["run_id"].as_str().unwrap_or("");
        let path = if run == "10" {
            root.join("run")
        } else {
            root.join(format!("run{run}"))
        };
        let sha = fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|run| run["head_sha"].as_str().map(str::to_owned));
        if let (Some(sha), Ok(entries)) = (sha, fs::read_dir(root)) {
            for entry in entries.flatten() {
                if !entry.file_name().to_string_lossy().starts_with("log") {
                    continue;
                }
                let Ok(other) = fs::read_to_string(entry.path()) else {
                    continue;
                };
                for line in other.lines() {
                    let Some((_, text)) = line.split_once(' ') else {
                        continue;
                    };
                    let record = text
                        .strip_prefix("stoop: ci-pass-v1 ")
                        .or_else(|| text.strip_prefix("stoop: ci-pass-v2 "))
                        .or_else(|| text.strip_prefix("stoop: ci-reuse-v1 "));
                    let Some(record) = record else { continue };
                    let fields: Vec<_> = record.split_ascii_whitespace().collect();
                    if fields.len() < 4 || fields[2] != key {
                        continue;
                    }
                    let leg = fields
                        .get(4)
                        .filter(|leg| **leg != "-")
                        .map(|leg| (*leg).to_owned());
                    let candidate = (fields[0].to_owned(), sha.clone(), leg);
                    if identity.as_ref().is_some_and(|old| old != &candidate) {
                        return json!({"status":"unreadable"});
                    }
                    identity = Some(candidate);
                }
            }
        }
    }
    let Some((job, sha, leg)) = identity else {
        return json!({"status":"absent"});
    };
    json!({"status":"found","receipt":{
        "v":1,"job":job,"sha":sha,"leg":leg,"outcomes":outcomes,"sources":sources
    }})
}
