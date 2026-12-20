//! GitHub Actions setup and pre-runner planning share the same workflow inventory.
#[cfg(unix)]
mod discovery;
mod edit;
#[cfg(unix)]
mod history;
mod model;
#[cfg(unix)]
pub(crate) mod plan;
mod setup;
mod verify;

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

pub(crate) fn cmd(args: &[std::ffi::OsString]) -> i32 {
    match args.split_first() {
        Some((sub, rest)) if sub == "setup" => setup::cmd(rest),
        Some((sub, rest)) if sub == "verify" => verify::cmd(rest),
        Some((sub, _)) if sub == "--help" || sub == "-h" => {
            println!("stoop ci setup [--write|--check] [--workflow PATH] [--shared-passes managed] [--format text|json]\nstoop ci setup --shared-passes managed --key-only --write --repository OWNER/REPO\nstoop ci verify --needs FILE [--plan-job ID] [--workflow PATH] [--matrix ID=FILE]... [--format text|json]");
            0
        }
        _ => {
            eprintln!("stoop ci: expected setup or verify (see stoop ci --help)");
            2
        }
    }
}
