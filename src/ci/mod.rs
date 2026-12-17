//! GitHub Actions setup and pre-runner planning share the same workflow inventory.
mod edit;
#[cfg(unix)]
mod history;
mod model;
#[cfg(unix)]
pub(crate) mod plan;
mod setup;
mod verify;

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
