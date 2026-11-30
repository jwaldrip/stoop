use super::spec::Decision;
use serde_json::{json, Value};
use std::io::Write;

/// Bidirectional formatting characters reorder the text after them on screen, so a line can read
/// differently from its bytes. They print as `\u{..}` text.
fn bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub fn escape(s: &str) -> String {
    let escaped = s
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
        .replace("##[", "#%23[")
        .replace("::", "%3A%3A");
    let mut out = String::with_capacity(escaped.len());
    for ch in escaped.chars() {
        if bidi(ch) {
            out.push_str(&format!("\\u{{{:x}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn job(id: &str, gated: bool, decision: &Decision, key: Option<&str>) -> Value {
    let evidence = decision.evidence.as_ref();
    let leg = json!({"matrix": null, "key": key, "decision": if decision.skip {"skip"} else {"run"},
        "code": decision.code, "detail": decision.detail,
        "record": evidence.filter(|_| decision.skip).map(|e| json!({"run": e.run, "created": e.created, "commit": e.commit, "digest": e.record_digest, "proofs": e.proofs})),
        "checked": evidence.map(|e| json!({"steps":e.steps,"inputs":e.inputs,"priors":e.priors,"hashed":e.hashed,"by_oid":e.by_oid,"blob_reads":e.blob_reads,"declined":e.declined,"overlay":e.overlay})),
        "assumed": evidence.map(|e| json!({"outside_inputs":e.assumed_outside,"env":e.assumed_env})),
        "mismatch": decision.mismatches.first().map(|(step,path,why)| json!({"step":step,"path":path,"why":why}))});
    json!({"id":id,"gated":gated,"decision":if decision.skip {"skip"} else {"run"},"code":decision.code,"detail":decision.detail,"legs":[leg]})
}

fn refusal_warnings(refusals: &[(String, Vec<String>)]) -> Vec<String> {
    let mut groups: std::collections::BTreeMap<&str, (usize, Vec<&str>)> = Default::default();
    for (id, reasons) in refusals {
        for reason in reasons {
            if crate::attest::refusal_fix(reason).is_none() {
                continue;
            }
            let group = groups.entry(reason).or_default();
            group.0 += 1;
            if group.1.len() < 5 {
                group.1.push(id);
            }
        }
    }
    groups
        .into_iter()
        .filter_map(|(reason, (count, jobs))| {
            let fix = crate::attest::refusal_fix(reason)?;
            Some(format!(
                "stoop plan: {count} job(s): a record whose inputs matched was refused: {reason}; its later checks were not evaluated. {fix} Jobs: {}.",
                jobs.join(", ")
            ))
        })
        .collect()
}

pub fn emit(
    plan: &Value,
    refusals: &[(String, Vec<String>)],
    format: &str,
    dest: Option<&str>,
    quiet: bool,
    warning: Option<&str>,
) -> Result<(), String> {
    let json = serde_json::to_string_pretty(plan)
        .map_err(|e| e.to_string())?
        .replace("##[", "#\\u0023[")
        .replace("::", "\\u003a\\u003a");
    if !quiet {
        if let Some(jobs) = plan["jobs"].as_array() {
            for job in jobs {
                let detail = if job["decision"] == "skip" {
                    "proved".to_string()
                } else if let Some(m) = job["legs"][0]["mismatch"].as_object() {
                    format!(
                        "{} {} (step {})",
                        m["path"].as_str().unwrap_or("?"),
                        m["why"].as_str().unwrap_or("changed"),
                        m["step"]
                    )
                } else {
                    job["detail"].as_str().unwrap_or("error").to_string()
                };
                eprintln!(
                    "stoop: {} {}: {}",
                    escape(job["decision"].as_str().unwrap_or("run")),
                    escape(job["id"].as_str().unwrap_or("?")),
                    escape(&detail)
                );
            }
        }
    }
    for warning in refusal_warnings(refusals) {
        eprintln!("::warning::{}", escape(&warning));
    }
    if let Some(warning) = warning {
        eprintln!("::warning::stoop plan: {}; every job runs", escape(warning));
    }
    let output = match format {
        "github" => {
            let skips = plan["skip"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>();
            let mut out = format!(
                "skip=,{}",
                if skips.is_empty() {
                    String::new()
                } else {
                    format!("{},", skips.join(","))
                }
            );
            out.push('\n');
            if json.len() <= 900 * 1024 {
                use ring::rand::SecureRandom;
                let mut random = [0u8; 8];
                if ring::rand::SystemRandom::new().fill(&mut random).is_ok() {
                    let delimiter = format!("STOOP_PLAN_{:016x}", u64::from_be_bytes(random));
                    out.push_str(&format!("plan<<{delimiter}\n{json}\n{delimiter}\n"));
                } else {
                    eprintln!(
                        "::warning::stoop plan: random delimiter unavailable; plan output omitted"
                    );
                }
            } else {
                eprintln!("::warning::stoop plan: JSON exceeds 900 KiB; plan output omitted");
            }
            if let Ok(path) = std::env::var("GITHUB_STEP_SUMMARY") {
                let mut summary =
                    String::from("| Job | Decision | Code | Detail |\n| --- | --- | --- | --- |\n");
                for j in plan["jobs"].as_array().into_iter().flatten() {
                    let cell = |key: &str| {
                        let text = j[key]
                            .as_str()
                            .unwrap_or("")
                            .replace('&', "&amp;")
                            .replace('<', "&lt;")
                            .replace('>', "&gt;")
                            .replace('|', "&#124;")
                            .replace('`', "&#96;")
                            .replace(['\n', '\r'], " ");
                        format!("`{text}`")
                    };
                    summary.push_str(&format!(
                        "| {} | {} | {} | {} |\n",
                        cell("id"),
                        cell("decision"),
                        cell("code"),
                        cell("detail")
                    ));
                }
                if let Err(e) = append(&path, &summary) {
                    eprintln!("::warning::stoop plan: summary: {}", escape(&e));
                }
            }
            out
        }
        "json" => format!("{json}\n"),
        _ => String::new(),
    };
    if let Some(path) = dest {
        std::fs::write(path, &output).map_err(|e| e.to_string())
    } else if let Some(path) = (format == "github")
        .then(|| std::env::var("GITHUB_OUTPUT").ok())
        .flatten()
    {
        append(&path, &output)
    } else {
        print!("{output}");
        Ok(())
    }
}
fn append(path: &str, text: &str) -> Result<(), String> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::{escape, refusal_warnings};

    #[test]
    fn escape_writes_bidi_formatting_characters_as_text() {
        let escaped = escape("a\u{202E}b\u{2066}c\u{200F}d\u{061C}e");
        assert_eq!(escaped, "a\\u{202e}b\\u{2066}c\\u{200f}d\\u{61c}e");
    }

    #[test]
    fn escape_keeps_the_workflow_command_escapes() {
        assert_eq!(escape("##[error]x::y\n"), "#%23[error]x%3A%3Ay%0A");
    }

    #[test]
    fn refusal_warnings_group_reasons_and_limit_job_names() {
        let mut jobs = (0..7)
            .map(|i| {
                (
                    format!("job{i}"),
                    vec!["branch is not protected".to_string()],
                )
            })
            .collect::<Vec<_>>();
        jobs.extend([
            (
                "other-branch".into(),
                vec!["ref refs/heads/feature is not a trusted branch".into()],
            ),
            (
                "event".into(),
                vec!["event pull_request may not publish job records".into()],
            ),
            (
                "missing-token".into(),
                vec!["record has no attestation".into()],
            ),
            (
                "other".into(),
                vec!["token signature does not verify".into()],
            ),
        ]);
        let warnings = refusal_warnings(&jobs);
        assert_eq!(warnings.len(), 4, "{warnings:?}");
        let protected = warnings
            .iter()
            .find(|warning| warning.contains("branch is not protected"))
            .unwrap();
        assert!(protected.contains("7 job(s)"), "{protected}");
        assert!(protected.contains("a record whose inputs matched was refused: branch is not protected; its later checks were not evaluated."), "{protected}");
        assert!(
            protected.contains("Jobs: job0, job1, job2, job3, job4."),
            "{protected}"
        );
        assert!(!protected.contains("job5"), "{protected}");
        assert!(warnings
            .iter()
            .any(|warning| warning.contains("Only records from the default branch are used.")));
        assert!(warnings
            .iter()
            .any(|warning| warning
                .contains("Only push, schedule and workflow_dispatch runs are used.")));
        assert!(warnings.iter().any(|warning| warning.contains("record has no attestation; its later checks were not evaluated. Grant `id-token: write` to the job that records.")));
        assert!(warnings
            .iter()
            .all(|warning| !warning.contains("token signature does not verify")));
        let multiple = vec![(
            "one-job".to_string(),
            vec![
                "branch is not protected".into(),
                "event pull_request may not publish job records".into(),
            ],
        )];
        let multiple = refusal_warnings(&multiple);
        assert_eq!(multiple.len(), 2, "{multiple:?}");
        assert!(multiple
            .iter()
            .all(|warning| warning.contains("Jobs: one-job.")));
    }

    #[test]
    fn refusal_warning_escapes_untrusted_job_and_claim_text() {
        let refusals = vec![(
            "job\n::error::bad".to_string(),
            vec!["event fake\n::error::bad may not publish job records".to_string()],
        )];
        let warning = escape(&refusal_warnings(&refusals)[0]);
        assert!(!warning.contains('\n'), "{warning}");
        assert!(!warning.contains("::error::"), "{warning}");
        assert!(warning.contains("%0A%3A%3Aerror%3A%3A"), "{warning}");
    }
}
