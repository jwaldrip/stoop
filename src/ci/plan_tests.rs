use super::*;

fn leg(name: &str) -> Leg {
    let value = json!({"shard": name});
    Leg {
        key: format!("job-{name}"),
        commands: vec![format!("sh-{name}")],
        unresolved: None,
        digest: Some(model::leg_digest(&value)),
        platform: Some("linux/x86_64".into()),
        name: name.into(),
        dimension: Some(value.to_string()),
        value,
        runner: "ubuntu-latest".into(),
        declared_runner_class: None,
        steps: vec![name.into()],
        identities: vec![None],
        directories: vec![String::new()],
        max_ages: vec![None],
        ignores: vec![Vec::new()],
        restore_safe: true,
        scripts: vec![None],
    }
}

#[test]
fn partial_matrix_plan_keeps_only_unproven_legs() {
    let entries = vec![Entry {
        id: "unit".into(),
        legs: vec![leg("one"), leg("two")],
        reason: None,
        gated: true,
        transport: "dynamic".into(),
        matrix: Some(json!({"include":[{"shard":"one"},{"shard":"two"}]})),
    }];
    let plan = select(&entries, |_, leg| {
        if leg.name == "two" {
            return Err("missing witness".into());
        }
        Ok(Proven {
            url: Some("https://github.com/example/project/actions/runs/10/job/20".into()),
            signed: None,
            managed_source: true,
            reused: Vec::new(),
            durations: vec![Some(100)],
            managed: Vec::new(),
        })
    });
    assert_eq!(plan.report["skip"], ",");
    assert_eq!(plan.report["jobs"][0]["legs"][0]["decision"], "skip");
    assert_eq!(plan.report["jobs"][0]["legs"][1]["decision"], "run");
    assert!(plan
        .outputs
        .contains("matrix-unit={\"include\":[{\"shard\":\"two\"}]}"));
}

/// A flag the planner parses but `wired` does not know keeps every leg on a runner.
#[test]
fn every_planner_flag_stays_wired() {
    let flags = "--format github --budget 300 --sparse-env WORKSPACE_SPARSE --runner custom=linux/x86_64 --neutral-setup unit --setup-input setup.sh";
    let run = format!("stoop plan --ci {flags}");
    let workflow = workflow::parse(
        ".github/workflows/ci.yml",
        &format!("on: push\njobs:\n  stoop-plan:\n    runs-on: ubuntu-latest\n    outputs:\n      skip: ${{{{ steps.plan.outputs.skip }}}}\n    steps:\n      - id: plan\n        shell: bash\n        run: {run}\n"),
    )
    .unwrap();
    let argv: Vec<String> = flags.split(' ').map(str::to_owned).collect();
    let args: Vec<OsString> = argv.iter().map(OsString::from).collect();
    assert!(options(&args).is_ok());
    assert!(wired(&workflow, &[], "stoop-plan", &argv));
}

#[test]
fn planner_mode_never_treats_unknown_or_disabled_as_enabled() {
    assert!(mode_allows_planning(
        false,
        Err(std::env::VarError::NotPresent)
    ));
    assert!(!mode_allows_planning(
        true,
        Err(std::env::VarError::NotPresent)
    ));
    assert!(mode_allows_planning(true, Ok("on".into())));
    assert!(!mode_allows_planning(true, Ok("off".into())));
    assert!(!mode_allows_planning(true, Ok("unexpected".into())));
}
