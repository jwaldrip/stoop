//! GitHub Actions setup and pre-runner planning share the same workflow inventory.
mod edit;
#[cfg(unix)]
mod env_files;
#[cfg(unix)]
pub(crate) mod environment;
mod model;
#[cfg(unix)]
pub(crate) mod plan;
// The recorder and admission are Unix only; the overlay needs `sibling` everywhere.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) mod portable;
#[cfg(unix)]
mod record;
#[cfg(unix)]
mod runner;
mod setup;
#[cfg(unix)]
mod signed;
mod verify;

#[cfg(unix)]
pub(crate) fn job_identity() -> Option<(String, String, Option<String>)> {
    let job = crate::run::env_str("GITHUB_JOB")?;
    let sha = crate::run::env_str("GITHUB_SHA")?;
    if job.len() > 256
        || !model::valid_id(&job)
        || sha.len() != 40
        || !sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let leg = match std::env::var("STOOP_MATRIX_CONTEXT") {
        Err(std::env::VarError::NotPresent) => None,
        Ok(matrix) if matrix.len() <= 64 * 1024 => {
            let value: serde_json::Value = serde_json::from_str(&matrix).ok()?;
            if !value.is_object() {
                return None;
            }
            Some(model::leg_digest(&value))
        }
        _ => return None,
    };
    Some((job, sha, leg))
}

// GitHub supplies start and finish timestamps even when a job never
// acquired a runner. A missing steps list or missing runner id is inconclusive.
pub(crate) fn cancelled_before_assignment(job: &serde_json::Value) -> bool {
    if job["status"] != "completed"
        || job["conclusion"] != "cancelled"
        || !job["steps"].as_array().is_some_and(Vec::is_empty)
    {
        return false;
    }
    // Older rows can omit the names and group when runner_id is null.
    // The zero sentinel needs all three fields to confirm no assignment.
    let allow_missing = match job.get("runner_id") {
        Some(serde_json::Value::Null) => true,
        Some(id) if id.as_u64() == Some(0) => false,
        _ => return false,
    };
    let unnamed = |key: &str| match job.get(key) {
        Some(name) => name.is_null() || name.as_str() == Some(""),
        None => allow_missing,
    };
    let no_group = match job.get("runner_group_id") {
        Some(id) => id.is_null() || id.as_u64() == Some(0),
        None => allow_missing,
    };
    no_group && unnamed("runner_name") && unnamed("runner_group_name")
}

#[cfg(unix)]
pub(crate) fn pass_cmd(args: &[std::ffi::OsString]) -> i32 {
    record::cmd(args)
}

pub(crate) fn cmd(args: &[std::ffi::OsString]) -> i32 {
    match args.split_first() {
        Some((sub, rest)) if sub == "setup" => setup::cmd(rest),
        Some((sub, rest)) if sub == "verify" => verify::cmd(rest),
        Some((sub, rest)) if sub == "key" && rest.is_empty() => key_cmd(),
        #[cfg(unix)]
        Some((sub, rest)) if sub == "token" => crate::login::token_cmd(rest),
        Some((sub, _)) if sub == "--help" || sub == "-h" => {
            println!("stoop ci setup [--write|--check] [--workflow PATH] [--shared-passes managed] [--format text|json]\nstoop ci setup --shared-passes managed --key-only --write --repository OWNER/REPO\nstoop ci verify --needs FILE [--plan-job ID] [--workflow PATH] [--matrix ID=FILE]... [--format text|json]\nstoop ci key    print a new STOOP_SECRET_KEY for a private project\nstoop ci token [--name NAME] | list | revoke ID    manage STOOP_TOKEN values for CI without OIDC");
            0
        }
        _ => {
            eprintln!("stoop ci: expected setup, verify, key or token (see stoop ci --help)");
            2
        }
    }
}

/// Print a new sealing key, for `stoop ci key | gh secret set STOOP_SECRET_KEY` or the same
/// with another provider's tool. A public project needs none.
fn key_cmd() -> i32 {
    use std::io::{IsTerminal, Write};
    let written = crate::seal::new_key().and_then(|key| {
        let mut stdout = std::io::stdout().lock();
        // A pipe gets the key alone: some tools store a trailing newline with it.
        let end = if stdout.is_terminal() { "\n" } else { "" };
        write!(stdout, "{key}{end}")
            .and_then(|()| stdout.flush())
            .map_err(|_| "cannot write the key".into())
    });
    match written {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("stoop ci key: {error}");
            1
        }
    }
}
