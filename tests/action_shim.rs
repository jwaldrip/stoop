//! The CLI parser is the source of truth for the action's fallback option arity.

use std::collections::BTreeSet;
use std::process::Command;

fn quoted_options<'a>(source: &'a str, quote: char) -> BTreeSet<&'a str> {
    source
        .split(quote)
        .filter(|word| {
            word.starts_with("--")
                && word.len() > 2
                && word[2..]
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
        .collect()
}

#[test]
fn action_shim_value_options_match_cli_parser() {
    let cli_source = include_str!("../src/main.rs");
    let parser = cli_source
        .split_once("fn parse(args: ")
        .expect("find the CLI parser")
        .1
        .split_once("\n}\n")
        .expect("find the end of the CLI parser")
        .0;
    let candidates = quoted_options(parser, '"');
    assert!(!candidates.is_empty(), "no CLI options found");

    let mut cli_values = BTreeSet::new();
    for option in candidates {
        let output = Command::new(env!("CARGO_BIN_EXE_stoop"))
            .args(["run", option])
            .env_remove("STOOP_PASS_ENV")
            .output()
            .expect("run the CLI");
        let stderr = String::from_utf8(output.stderr).expect("CLI errors are UTF-8");
        let first = stderr.lines().next().unwrap_or("");
        assert!(
            !first.contains("unknown option"),
            "parser listed an unrecognized option: {option}"
        );
        if first == format!("stoop: {option} needs a value") {
            cli_values.insert(option);
        }
    }
    assert!(!cli_values.is_empty(), "no value-taking CLI options found");

    let shim_source = include_str!("../action/src/lib/shim-core.js");
    let shim_list = shim_source.split_once("const values = new Set([");
    let shim_list = shim_list
        .expect("find the shim value options")
        .1
        .split_once("]);")
        .expect("find the end of the shim value options")
        .0;
    let shim_values = quoted_options(shim_list, '\'');
    assert_eq!(
        shim_values, cli_values,
        "shim option arity differs from the CLI"
    );

    let posix_source = include_str!("../action/fallback/stoop");
    let posix_list = posix_source
        .lines()
        .find(|line| line.trim_start().starts_with("--key |"))
        .expect("find the POSIX shim value options");
    let posix_values: BTreeSet<_> = posix_list
        .trim()
        .trim_end_matches(')')
        .split('|')
        .map(str::trim)
        .collect();
    assert_eq!(
        posix_values, cli_values,
        "POSIX shim option arity differs from the CLI"
    );
}
