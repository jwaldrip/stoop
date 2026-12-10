//! Read-only diagnostics for runtime hook availability.

use super::{assets, runtimes, session};
use std::fs;

pub(crate) fn doctor() -> Vec<String> {
    let mut lines = Vec::new();
    match session::home_path() {
        Ok(home) => {
            lines.push(format!("runtime hook home: {}", home.display()));
            let mut installs = Vec::new();
            if let Ok(entries) = fs::read_dir(&home) {
                for entry in entries.flatten() {
                    if entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.starts_with("v1-"))
                    {
                        installs.push(entry.path());
                    }
                }
            }
            installs.sort_unstable();
            if installs.is_empty() {
                lines.push("runtime hook install: not installed".into());
            } else {
                for install in installs {
                    let state = if assets::verify(&install).is_ok() {
                        "verified"
                    } else {
                        "invalid"
                    };
                    lines.push(format!(
                        "runtime hook install: {} ({state})",
                        install.display()
                    ));
                }
            }
        }
        Err(reason) => lines.push(format!("runtime hook home unavailable: {reason}")),
    }
    let defaults: Vec<&str> = runtimes::all()
        .iter()
        .filter(|runtime| runtime.default_on)
        .map(|runtime| runtime.id)
        .collect();
    let opt_in: Vec<&str> = runtimes::all()
        .iter()
        .filter(|runtime| !runtime.default_on)
        .map(|runtime| runtime.id)
        .collect();
    lines.push(format!(
        "runtime hooks enabled by default: {}",
        if defaults.is_empty() {
            "none".to_owned()
        } else {
            defaults.join(", ")
        }
    ));
    lines.push(format!(
        "runtime hooks opt-in or unavailable: {}",
        opt_in.join(", ")
    ));
    let configured = std::env::var_os("STOOP_SHIMS");
    match runtimes::select(configured.as_deref(), true) {
        Ok(selected) => {
            let ids: Vec<&str> = selected.iter().map(|runtime| runtime.id).collect();
            lines.push(format!(
                "runtime hooks selected: {}",
                if ids.is_empty() {
                    "none".to_owned()
                } else {
                    ids.join(", ")
                }
            ));
        }
        Err(reason) => lines.push(format!("runtime hooks selected: none ({reason})")),
    }
    if !crate::overlay::available() {
        lines.push("runtime hooks are off when the overlay is unavailable; set STOOP_SHIM_DIAGNOSTIC=1 for diagnostics only".into());
    }
    lines
}
