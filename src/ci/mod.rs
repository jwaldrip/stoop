//! GitHub Actions setup and pre-runner planning share the same workflow inventory.
mod edit;
#[cfg(unix)]
mod history;
mod model;
#[cfg(unix)]
pub(crate) mod plan;
mod setup;

pub(crate) fn cmd(args: &[std::ffi::OsString]) -> i32 {
    match args.split_first() {
        Some((sub, rest)) if sub == "setup" => setup::cmd(rest),
        Some((sub, _)) if sub == "--help" || sub == "-h" => {
            println!("stoop ci setup [--write|--check] [--workflow PATH] [--format text|json]");
            0
        }
        _ => {
            eprintln!("stoop ci: expected setup (see stoop ci setup --help)");
            2
        }
    }
}
