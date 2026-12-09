use super::*;

struct Tree {
    root: PathBuf,
}

impl Tree {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("stoop-s7-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn reset(&self) -> PathBuf {
        let suite = self.root.join("suite");
        let _ = fs::remove_dir_all(&suite);
        fs::create_dir_all(suite.join("tests")).unwrap();
        fs::create_dir_all(suite.join("unlisted")).unwrap();
        fs::create_dir_all(suite.join("policy")).unwrap();
        fs::write(self.root.join("outside"), "outside").unwrap();
        for path in [
            "tests/a.t",
            "tests/b.t",
            "tests/a.dat",
            "tests/b.dat",
            "tests/a.out",
            "tests/b.out",
            "shared",
            "output",
        ] {
            fs::write(suite.join(path), path).unwrap();
        }
        suite
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn input(path: impl Into<String>, id: impl Into<String>) -> Input {
    Input {
        path: path.into(),
        id: id.into(),
        oid: None,
        oid_basis: None,
    }
}

fn entry(root: &Path, path: &str, listed: bool) -> Input {
    input(
        path,
        identify(&from_key(root, path), !path.starts_with('/'), listed).unwrap(),
    )
}

fn proof(inputs: Vec<Input>) -> Proof {
    Proof {
        created: 1,
        duration_ms: None,
        argv: Vec::new(),
        cwd: None,
        scope: None,
        shell_identity: None,
        provenance: None,
        env: BTreeMap::new(),
        inputs,
        outputs: Vec::new(),
        removed: Vec::new(),
        ignore: Some(Vec::new()),
        allow_network: Some(false),
        view: None,
        priors: None,
        unplannable: Vec::new(),
        probes: BTreeMap::new(),
        env_excluded: Vec::new(),
        restore: None,
        env_learned: None,
        env_relevance: None,
    }
}

fn version(guard: &str, inputs: Vec<u32>, outputs: Vec<u32>) -> Version {
    Version {
        created: 1_000,
        exact: true,
        guard: guard.to_owned(),
        unit_env: None,
        runtime_hooks: None,
        inputs,
        outputs,
        misses: Vec::new(),
    }
}

fn view(table: Vec<Input>, units: Vec<(&str, Vec<Version>)>) -> View {
    View {
        whole: String::new(),
        disabled: None,
        table,
        units: units
            .into_iter()
            .map(|(name, versions)| (name.to_owned(), versions))
            .collect(),
        residue: Some((0, Vec::new())),
        whole_roster: vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()],
    }
}

fn cx<'a>(
    root: &'a Path,
    roster: &'a [String],
    proofs: &'a [Proof],
    env: &'a BTreeMap<String, String>,
    guard: String,
) -> Judged<'a> {
    Judged {
        root,
        suite: "oracle",
        roster,
        proofs,
        guard,
        unit_env: env,
        unit_env_digest: None,
        whole_hooks: Vec::new(),
        unit_hooks: Vec::new(),
        max_age: 0,
        now: 1_000,
        seed: None,
        group: None,
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d049bb133111eb);
        ((value ^ (value >> 31)) as usize) % bound
    }
}

// The first two cycles pin every verdict class. Later seeds randomize versions,
// roster history, proof state, and up to three independent filesystem mutations.
#[test]
fn optimized_judgment_matches_the_reference() {
    judgment_oracle(false);
}

#[test]
fn seeded_judgment_matches_an_unseeded_one() {
    judgment_oracle(true);
}

#[test]
fn reference_engine_refuses_legacy_and_network_enabled_proofs() {
    let tree = Tree::new("reference-options");
    let root = tree.reset();
    let table = vec![
        entry(&root, "tests/a.t", false),
        entry(&root, "tests/b.t", false),
    ];
    let roster = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
    let env = BTreeMap::new();
    for (ignore, network) in [(None, Some(false)), (Some(Vec::new()), Some(true))] {
        let mut whole = proof(table.clone());
        whole.ignore = ignore;
        whole.allow_network = network;
        let guard = whole_guard(&whole, None);
        let mut view = view(
            table.clone(),
            vec![
                ("tests/a.t", vec![version(&guard, vec![0], vec![])]),
                ("tests/b.t", vec![version(&guard, vec![1], vec![])]),
            ],
        );
        view.whole = whole.digest();
        let proofs = [whole];
        let judged = cx(&root, &roster, &proofs, &env, guard);
        let verdict = reference::judgment(&judged, &view);
        assert!(
            matches!(verdict.decision, Decision::Full(Some(ref reason)) if reason == "options changed"),
            "reference engine accepted incompatible options: {verdict:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn option_identity_precedes_socket_facts_in_both_engines() {
    let tree = Tree::new("options-before-sockets");
    let roster = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
    let env = BTreeMap::new();
    for root_matches in [false, true] {
        for (ignore, network, incompatible) in [
            (Some(Vec::new()), Some(false), false),
            (None, Some(false), true),
            (Some(Vec::new()), None, true),
            (Some(Vec::new()), Some(true), true),
        ] {
            let root = tree.reset();
            let table = vec![
                entry(&root, "tests/a.t", false),
                entry(&root, "tests/b.t", false),
            ];
            let socket_root = if root_matches {
                fs::canonicalize(&root)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned()
            } else {
                "/stoop-order-other-checkout".to_owned()
            };
            let mut inputs = table.clone();
            inputs.extend([
                input("/stoop-order-missing/s.sock", crate::input::SOCKET_ABSENT),
                input(socket_root, crate::input::SOCKET_ROOT),
            ]);
            let mut whole = proof(inputs);
            whole.ignore = ignore;
            whole.allow_network = network;
            let guard = whole_guard(&whole, None);
            let mut saved = view(
                table,
                vec![
                    ("tests/a.t", vec![version(&guard, vec![0], vec![])]),
                    ("tests/b.t", vec![version(&guard, vec![1], vec![])]),
                ],
            );
            saved.whole = whole.digest();
            let proofs = [whole];
            if root_matches {
                fs::write(root.join("tests/a.t"), "changed").unwrap();
            }
            let judged = cx(&root, &roster, &proofs, &env, guard);
            let optimized = judge(&judged, &saved);
            let reference = reference::judgment(&judged, &saved);
            for (engine, verdict) in [("optimized", &optimized), ("reference", &reference)] {
                if incompatible {
                    assert!(
                        matches!(&verdict.decision, Decision::Full(Some(reason)) if reason == "options changed"),
                        "{engine} engine decided a socket fact before option identity: {verdict:?}"
                    );
                    assert!(
                        !verdict.clean,
                        "{engine} engine armed the disagreement check for an option-incompatible proof"
                    );
                } else if root_matches {
                    assert!(
                        matches!(&verdict.decision, Decision::Full(Some(reason)) if reason.contains("whole command's socket proof")),
                        "{engine} engine did not refuse the whole-command socket proof: {verdict:?}"
                    );
                    assert!(!verdict.clean);
                } else {
                    assert!(
                        matches!(&verdict.decision, Decision::Full(Some(reason)) if reason.contains("socket proof belongs to another checkout")),
                        "{engine} engine did not refuse the relocated socket proof: {verdict:?}"
                    );
                    assert!(verdict.clean);
                }
            }
            assert_eq!(optimized, reference);
        }
    }
}

fn judgment_oracle(seeded: bool) {
    let seeds: usize = std::env::var("STOOP_ORACLE_SEEDS")
        .ok()
        .map(|s| s.parse().expect("STOOP_ORACLE_SEEDS must be an integer"))
        .unwrap_or(300);
    let tree = Tree::new(if seeded { "seed-oracle" } else { "oracle" });
    let roster = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
    let env = BTreeMap::new();
    let mut histogram = BTreeMap::<&str, usize>::new();
    for seed in 0..seeds {
        let mut rng = Rng(seed as u64);
        let scenario = seed % 16;
        let root = tree.reset();
        let outside = crate::pathutil::to_key(&root, &tree.root.join("outside"));
        let mut table = vec![
            entry(&root, "tests/a.t", false),
            entry(&root, "tests/b.t", false),
            entry(&root, "tests/a.dat", false),
            entry(&root, "tests/b.dat", false),
            entry(&root, "shared", false),
            entry(&root, "tests", false),
            entry(&root, "tests", true),
            entry(&root, "tests/ghost", false),
            entry(&root, &outside, false),
            entry(&root, "tests/a.out", false),
            entry(&root, "tests/b.out", false),
        ];
        let mut inputs = vec![
            table[0].clone(),
            table[1].clone(),
            table[2].clone(),
            table[3].clone(),
            table[4].clone(),
            table[6].clone(),
            table[8].clone(),
            entry(&root, "policy", false),
            entry(&root, "unlisted/flag", false),
        ];
        inputs.sort_by(|a, b| a.path.cmp(&b.path));
        let mut whole = proof(inputs);
        whole.outputs.push(entry(&root, "output", false));
        let guard = whole_guard(&whole, None);
        let mut a = version(&guard, vec![0, 2, 4, 5, 6, 7], vec![9]);
        let mut b = version(&guard, vec![1, 3, 4], vec![10]);
        if scenario == 15 {
            a.inputs.retain(|&index| index != 6);
        }
        a.exact = rng.next(2) == 0;
        b.exact = rng.next(2) == 0;
        let mut older_a = version(&guard, a.inputs.clone(), a.outputs.clone());
        older_a.created = if rng.next(2) == 0 { 100 } else { 1_000 };
        older_a.guard = "older environment".to_owned();
        older_a.exact = !a.exact;
        // Different recorded ids for the same path must still count as one reader per unit.
        table.push(input("shared", "f:old-version"));
        if seed >= 32 && rng.next(5) == 0 {
            older_a.guard = guard.clone();
            older_a.inputs.push(4);
        } else {
            older_a.inputs.push(11);
        }
        if scenario == 15 {
            // Keep this version stale without also marking the unit affected:
            // only a stale reader names an added regular file in a held listing.
            older_a.guard = "older environment".to_owned();
            table.push(input("tests/stale.flag", "f:old"));
            older_a.inputs.push(12);
        }
        let mut v = view(
            table,
            vec![("tests/a.t", vec![a, older_a]), ("tests/b.t", vec![b])],
        );
        if seed >= 32 && rng.next(3) == 0 {
            let mut extra = version(&guard, vec![1, 3, 4], vec![10]);
            extra.exact = rng.next(2) == 0;
            if rng.next(2) == 0 {
                extra.guard = "old environment".to_owned();
            }
            if rng.next(2) == 0 {
                extra.unit_env = Some("old overlay".to_owned());
            }
            v.units.get_mut("tests/b.t").unwrap().push(extra);
        }
        if seed >= 32 {
            let start = u32::try_from(v.table.len()).unwrap();
            v.table.push(input(&outside, "a"));
            v.table.push(input(
                crate::pathutil::to_key(&root, &tree.root.join("not-created")),
                "a",
            ));
            for versions in v.units.values_mut() {
                for version in versions {
                    for index in [start, start + 1] {
                        if scenario != 15 && rng.next(2) == 0 {
                            version.misses.push(index);
                        }
                    }
                }
            }
        }
        if scenario != 15 && seed >= 32 && rng.next(12) == 0 {
            v.residue = Some((1, vec!["residual".to_owned()]));
        }
        if scenario != 15 && rng.next(2) != 0 {
            v.units.insert(
                "tests/gone.t".to_owned(),
                vec![version(&guard, vec![4], Vec::new())],
            );
        }
        v.whole = whole.digest();
        let proofs = [whole];
        let mut judged = cx(&root, &roster, &proofs, &env, guard);
        match scenario {
            0 => {}
            1 => {
                fs::write(root.join("tests/a.t"), "changed a").unwrap();
                fs::write(root.join("tests/b.t"), "changed b").unwrap();
            }
            2 => {
                fs::write(root.join("tests/b.t"), "changed b").unwrap();
            }
            3 => {
                v.disabled = Some("disabled for oracle".to_owned());
            }
            4 => {
                judged.guard = "new environment".to_owned();
            }
            5 => {
                fs::write(root.join("shared"), "new shared").unwrap();
            }
            6 => {
                fs::write(root.join("output"), "new output").unwrap();
            }
            7 => {
                fs::write(root.join("tests/rogue"), "rogue").unwrap();
            }
            8 => {
                fs::write(root.join("unlisted/flag"), "appeared").unwrap();
            }
            9 => {
                let path = root.join("tests/a.t");
                fs::remove_file(&path).unwrap();
                #[cfg(unix)]
                if rng.next(2) != 0 {
                    std::os::unix::fs::symlink("b.t", &path).unwrap();
                } else {
                    fs::create_dir(&path).unwrap();
                }
                #[cfg(not(unix))]
                fs::create_dir(&path).unwrap();
            }
            10 => {
                if seed >= 32 && rng.next(2) == 0 {
                    fs::remove_file(tree.root.join("outside")).unwrap();
                } else {
                    fs::write(tree.root.join("outside"), "new outside").unwrap();
                }
            }
            11 => {
                fs::remove_file(root.join("tests/a.dat")).unwrap();
            }
            12 => {
                fs::write(root.join("tests/a.out"), "new unit output").unwrap();
            }
            13 => {
                v.units.get_mut("tests/a.t").unwrap()[0].guard = "old guard".to_owned();
            }
            14 => {
                judged.max_age = 20;
                v.units.get_mut("tests/a.t").unwrap()[0].created = 1;
            }
            _ => {
                fs::write(root.join("tests/stale.flag"), "appeared").unwrap();
            }
        }
        if seed >= 32 {
            let base_mutations = match scenario {
                0 | 3 | 4 | 13 | 14 => 0,
                1 => 2,
                _ => 1,
            };
            let extra = if scenario == 15 {
                0
            } else {
                rng.next(4 - base_mutations)
            };
            let mut operations = [0, 1, 2, 3, 4, 5, 6];
            for index in 0..extra {
                let choice = index + rng.next(operations.len() - index);
                operations.swap(index, choice);
                match operations[index] {
                    0 => fs::write(root.join("tests/b.dat"), "random edit").unwrap(),
                    1 => fs::write(root.join("unlisted/random"), "random flag").unwrap(),
                    2 => fs::write(root.join("tests/random"), "random listing entry").unwrap(),
                    3 => {
                        let path = root.join("tests/a.dat");
                        if path.exists() {
                            fs::remove_file(path).unwrap();
                        } else {
                            fs::write(path, "returned").unwrap();
                        }
                    }
                    4 => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            fs::set_permissions(
                                root.join("tests/b.t"),
                                fs::Permissions::from_mode(0o755),
                            )
                            .unwrap();
                        }
                        #[cfg(not(unix))]
                        fs::write(root.join("tests/b.out"), "random output").unwrap();
                    }
                    5 => {
                        let path = tree.root.join("outside");
                        if path.exists() {
                            fs::remove_file(path).unwrap();
                        } else {
                            fs::write(path, "returned").unwrap();
                        }
                    }
                    _ => fs::write(root.join("shared"), "random shared").unwrap(),
                }
            }
        }
        let actual = judge(&judged, &v);
        if seeded {
            let mut seen = Seen::default();
            crate::input::verify_seen(&root, &proofs[0].inputs, false, &mut seen);
            let mut older = proofs[0].inputs.clone();
            let changed = rng.next(older.len());
            older[changed].id = if older[changed].id.starts_with("dl:") {
                "dl:older".into()
            } else {
                "f:older".into()
            };
            crate::input::verify_seen(&root, &older, rng.next(2) == 0, &mut seen);
            let mut oldest = v.table.clone();
            let changed = rng.next(oldest.len());
            oldest[changed].id = if oldest[changed].id.starts_with("dl:") {
                "dl:oldest".into()
            } else {
                "f:oldest".into()
            };
            crate::input::verify_seen(&root, &oldest, rng.next(2) == 0, &mut seen);
            assert!(seen.len() > 0, "lookup must have sampled identities");
            let seeded_judged = judged.seeded(&seen);
            assert_eq!(
                judge(&seeded_judged, &v),
                actual,
                "seeded judgment differs on static tree at seed {seed}"
            );
            continue;
        }
        let expected = reference::judgment(&judged, &v);
        assert_eq!(
            format!("{actual:?}"),
            format!("{expected:?}"),
            "judgment seed {seed}"
        );
        assert_eq!(
            format!("{:?}", learn(&judged, &v)),
            format!("{:?}", reference::learning(&judged, &v)),
            "learn seed {seed}"
        );
        assert_eq!(
            format!("{:?}", holds(&judged, &v)),
            format!("{:?}", reference::holding(&judged, &v)),
            "holds seed {seed}"
        );
        for current in [false, true] {
            assert_eq!(
                format!("{:?}", learning_units(&judged, &v, current)),
                format!("{:?}", reference::units(&judged, &v, current)),
                "learning_units seed {seed}, versions_current={current}"
            );
        }
        let category = match &actual.decision {
            Decision::Skip(_) => "skip",
            Decision::Pass(_) => "pass",
            Decision::Subset(_) => "subset",
            Decision::Disabled(_) => "disabled",
            Decision::Legacy => "legacy",
            Decision::Full(Some(reason)) if reason.contains("environment changed since") => "env",
            Decision::Full(Some(reason)) if reason.contains("every unit reads it") => "global",
            Decision::Full(Some(reason)) if reason.starts_with("output ") => "output",
            Decision::Full(Some(reason)) if reason == "tests changed" => "listing",
            Decision::Full(Some(reason)) if reason.contains("appeared in an unlisted") => {
                "appeared"
            }
            Decision::Full(Some(reason)) if reason.contains("its type or its execute bit") => {
                "type"
            }
            Decision::Full(Some(reason)) if reason.contains("appeared outside the repository") => {
                "miss"
            }
            Decision::Full(Some(reason)) if reason.contains("outside the repository") => "outside",
            Decision::Full(Some(reason)) if reason.contains("stored proof reads it") => {
                "absent-reader"
            }
            Decision::Full(_) => "other-full",
        };
        *histogram.entry(category).or_default() += 1;
    }
    if seeded {
        println!("seeded judgment oracle seeds={seeds}");
        return;
    }
    println!("judgment oracle seeds={seeds} histogram={histogram:?}");
    if seeds >= 300 {
        for category in [
            "skip",
            "pass",
            "subset",
            "disabled",
            "env",
            "global",
            "output",
            "listing",
            "appeared",
            "type",
            "miss",
            "outside",
            "absent-reader",
        ] {
            if cfg!(windows) && category == "outside" {
                continue;
            }
            assert!(
                histogram.get(category).copied().unwrap_or(0) > 0,
                "oracle missed {category}: {histogram:?}"
            );
        }
    }
}

#[test]
fn an_appeared_miss_takes_the_full_form_before_any_subset() {
    let tree = Tree::new("appeared-miss-full");
    let root = tree.reset();
    let first = tree.root.join("a-tool");
    let last = tree.root.join("z-tool");
    fs::write(&first, "first").unwrap();
    fs::write(&last, "last").unwrap();
    let p = proof(Vec::new());
    let guard = whole_guard(&p, None);
    let mut a = version(&guard, vec![], vec![]);
    let mut b = version(&guard, vec![], vec![]);
    a.misses.push(1);
    b.misses.push(0);
    let mut v = view(
        vec![
            input(crate::pathutil::to_key(&root, &first), "a"),
            input(crate::pathutil::to_key(&root, &last), "a"),
        ],
        vec![("tests/a.t", vec![a]), ("tests/b.t", vec![b])],
    );
    v.whole = p.digest();
    let proofs = [p];
    let roster = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
    let env = BTreeMap::new();
    let c = cx(&root, &roster, &proofs, &env, guard);
    let outcome = judge(&c, &v);
    let expected = format!("{} appeared outside the repository", safe(&v.table[0].path));
    assert!(matches!(outcome.decision, Decision::Full(Some(reason)) if reason == expected));
}

#[test]
fn an_appeared_miss_invalidates_the_version_for_holds() {
    let tree = Tree::new("appeared-miss-holds");
    let root = tree.reset();
    let path = tree.root.join("created-later");
    let roster = vec!["tests/a.t".to_owned()];
    let env = BTreeMap::new();
    let mut saved = version("g", vec![], vec![]);
    saved.misses.push(0);
    let v = view(
        vec![input(crate::pathutil::to_key(&root, &path), "a")],
        vec![("tests/a.t", vec![saved])],
    );
    let c = cx(&root, &roster, &[], &env, "g".to_owned());
    assert!(holds(&c, &v));
    fs::write(&path, "appeared").unwrap();
    assert!(!holds(&c, &v));
    let known = Known::new(&c, &v);
    assert!(!known.valid[0][0]);
    let (reasons, changed) = version_reasons(&c, &v, &known.current, &v.units["tests/a.t"][0]);
    assert_eq!(
        reasons,
        [format!(
            "{} appeared outside the repository",
            safe(&v.table[0].path)
        )]
    );
    assert!(changed.is_empty());
    #[cfg(unix)]
    {
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(tree.root.join("absent-target"), &path).unwrap();
        assert!(!holds(&c, &v), "a dangling symlink still appeared");
    }
}

#[cfg(unix)]
#[test]
fn ignored_observations_are_excluded_and_dotdot_escapes_are_preserved() {
    use crate::trace::identity::{Observation, Seen as Observed};
    use crate::trace::{Touch, Trace};

    let root = Path::new("/stoop-unit-root");
    let ignored = PathBuf::from("/tmp/stoop-unit-ignored-missing");
    let escaped = "/stoop-unit-root/../stoop-unit-escaped-missing".to_owned();
    let mut trace = Trace::default();
    trace.touched.insert(ignored.clone(), Touch::default());
    trace.seen = Some(HashMap::from([(
        ignored,
        Observation {
            seen: Observed::Absent,
            route_physical: false,
            appeared: false,
        },
    )]));
    trace.dotdot_misses.push(escaped.clone());
    let ignore = Ignore::new(&[], None, &[]);
    assert_eq!(
        super::super::launch::misses(&trace, root, root, &ignore).unwrap(),
        [escaped]
    );
}

#[cfg(unix)]
#[test]
fn outside_miss_collection_stops_at_the_first_over_limit_entry() {
    use crate::trace::identity::{Observation, Seen as Observed};
    use crate::trace::{Touch, Trace};

    let root = Path::new("/stoop-unit-root");
    let base = format!("/stoop-unit-missing-parent-{}", std::process::id());
    let mut trace = Trace {
        seen: Some(HashMap::new()),
        ..Trace::default()
    };
    let ignore = Ignore::new(&[], None, &[]);
    for n in 0..=super::super::launch::MAX_MISSES {
        let path = PathBuf::from(format!("{base}/missing-{n}"));
        trace.touched.insert(path.clone(), Touch::default());
        trace.seen.as_mut().unwrap().insert(
            path,
            Observation {
                seen: Observed::Absent,
                route_physical: false,
                appeared: false,
            },
        );
        if n + 1 == super::super::launch::MAX_MISSES {
            assert_eq!(
                super::super::launch::misses(&trace, root, root, &ignore)
                    .unwrap()
                    .len(),
                super::super::launch::MAX_MISSES
            );
        }
    }
    assert_eq!(
        super::super::launch::misses(&trace, root, root, &ignore).unwrap_err(),
        "it looked for more than 1,024 missing paths outside the repository"
    );
}

#[test]
fn global_change_counts_a_path_once_per_unit_across_versions_and_ids() {
    let tree = Tree::new("global-count");
    let root = tree.reset();
    fs::write(root.join("a-only"), "new").unwrap();
    fs::write(root.join("common"), "new").unwrap();
    let table = vec![
        input("a-only", "f:old1"),
        input("a-only", "f:old2"),
        input("common", "f:old1"),
        input("common", "f:old2"),
    ];
    let v = view(
        table,
        vec![
            (
                "tests/a.t",
                vec![
                    version("g", vec![0, 2], vec![]),
                    version("g", vec![1, 3], vec![]),
                ],
            ),
            ("tests/b.t", vec![version("g", vec![2], vec![])]),
        ],
    );
    let roster = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
    let env = BTreeMap::new();
    let c = cx(&root, &roster, &[], &env, "g".to_owned());
    let p = proof(vec![input("a-only", "f:old"), input("common", "f:old")]);
    let mut known = Known::new(&c, &v);
    assert_eq!(
        global_change(&c, &v, &p, &mut known).as_deref(),
        Some("common")
    );
}

#[test]
fn global_change_names_the_first_changed_shared_path_in_byte_order() {
    let tree = Tree::new("global-order");
    let root = tree.reset();
    fs::write(root.join("z-last"), "new").unwrap();
    fs::write(root.join("a-first"), "new").unwrap();
    let table = vec![input("z-last", "f:old"), input("a-first", "f:old")];
    let v = view(
        table,
        vec![
            ("tests/a.t", vec![version("g", vec![0, 1], vec![])]),
            ("tests/b.t", vec![version("g", vec![0, 1], vec![])]),
        ],
    );
    let roster = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
    let env = BTreeMap::new();
    let c = cx(&root, &roster, &[], &env, "g".to_owned());
    let p = proof(vec![input("z-last", "f:old"), input("a-first", "f:old")]);
    let mut known = Known::new(&c, &v);
    assert_eq!(
        global_change(&c, &v, &p, &mut known).as_deref(),
        Some("a-first")
    );
}

#[test]
fn lost_names_outside_the_root_are_checked_on_disk() {
    let tree = Tree::new("outside-lost");
    let root = tree.reset();
    let outside = tree.root.join("external-dir");
    fs::create_dir(&outside).unwrap();
    let lost = outside.join("lost");
    fs::write(&lost, "content").unwrap();
    let listing = input(
        crate::pathutil::to_key(&root, &outside),
        identify(&outside, false, true).unwrap(),
    );
    let recorded = input(
        crate::pathutil::to_key(&root, &lost),
        identify(&lost, false, false).unwrap(),
    );
    let p = proof(vec![recorded]);
    let v = view(Vec::new(), Vec::new());
    fs::remove_file(lost).unwrap();
    let mut current = Current::default();
    current.extend(&root, &[&p.inputs[0]]);
    assert_eq!(current.known(&p.inputs[0].path, false), Some(None));
    let read_entries = BTreeSet::from([p.inputs[0].path.as_str()]);
    let state = ListingState {
        root: &root,
        view: &v,
        roster: &[],
        current: &current,
        read_entries: &read_entries,
    };
    let entries = listed(&outside);
    assert!(listing_holds(&state, &listing, entries.as_deref()));
}

#[test]
fn a_judgment_reads_each_key_once() {
    let tree = Tree::new("one-read");
    let root = tree.reset();
    let stored = entry(&root, "shared", false);
    let mut current = Current::default();
    current.extend(&root, &[&stored]);
    fs::write(root.join("shared"), "after sampling").unwrap();
    let v = view(Vec::new(), Vec::new());
    let env = BTreeMap::new();
    let c = cx(&root, &[], &[], &env, "g".to_owned());
    let p = proof(vec![stored.clone()]);
    let mut known = Known::with_current(&c, &v, current);
    assert!(
        uncovered_changes(&c, &v, &mut known, &p).is_empty(),
        "a known identity must not be read again"
    );

    let roster = vec!["tests/a.t".to_owned()];
    let v = view(
        vec![stored.clone()],
        vec![("tests/a.t", vec![version("g", vec![0], vec![])])],
    );
    let c = cx(&root, &roster, &[], &env, "g".to_owned());
    let mut known = Known::with_current(&c, &v, known.current);
    assert!(known.valid[0][0], "validity must use the first identity");

    let listing = entry(&root, "tests", true);
    let lost = entry(&root, "tests/a.dat", false);
    known.current.extend(&root, &[&listing, &lost]);
    let listing_proof = proof(vec![listing.clone(), lost.clone()]);
    fs::remove_file(root.join("tests/a.dat")).unwrap();
    assert!(
        listings_change(&c, &v, &mut known, &listing_proof, &[]).is_ok(),
        "a known listing must not be read again"
    );
    let read_entries = BTreeSet::from([lost.path.as_str()]);
    let state = ListingState {
        root: &root,
        view: &v,
        roster: &roster,
        current: &known.current,
        read_entries: &read_entries,
    };
    let entries = listed(&root.join("tests"));
    assert!(
        !listing_holds(&state, &listing, entries.as_deref()),
        "a known present input must not become a lost name"
    );

    let outside = tree.root.join("previously-absent");
    let outside_input = input(crate::pathutil::to_key(&root, &outside), "f:old");
    known.current.extend(&root, &[&outside_input]);
    assert_eq!(known.current.known(&outside_input.path, false), Some(None));
    fs::write(outside, "appeared").unwrap();
    known.current.extend(&root, &[&outside_input]);
    assert_eq!(
        known.current.known(&outside_input.path, false),
        Some(None),
        "a sampled None must not be treated as unread"
    );
}

#[test]
fn judgment_reads_override_the_seed_and_preserve_listing_modes_and_none() {
    let tree = Tree::new("seed-modes");
    let root = tree.reset();
    let mut seed = Seen::default();
    seed.insert("tests", false, Some("d".into()));
    seed.insert("tests", true, Some("dl:seed".into()));
    seed.insert("tests/missing", false, None);
    let mut current = Current::new(Some(&seed));
    current.entries.insert("tests", false, Some("local".into()));
    assert_eq!(current.known("tests", false), Some(Some("local")));
    assert_eq!(current.known("tests", true), Some(Some("dl:seed")));
    assert_eq!(current.known("tests/missing", false), Some(None));
    assert_eq!(current.known("tests/missing", true), None);
    let reads = crate::input::count_reads_under(&root);
    current.extend(&root, &[&input("tests/missing", "f:old")]);
    assert_eq!(reads.count(), 0, "a sampled None must not be read again");
}

#[test]
fn rvw_one_path_file_and_listing_versions_keep_separate_slots() {
    let tree = Tree::new("rvw-slots");
    let root = tree.reset();
    fs::remove_dir(root.join("policy")).unwrap();
    fs::write(root.join("policy"), "old bytes").unwrap();
    let file = entry(&root, "policy", false);
    fs::remove_file(root.join("policy")).unwrap();
    fs::create_dir(root.join("policy")).unwrap();
    let dir = entry(&root, "policy", false);
    let listing = entry(&root, "policy", true);
    let roster = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
    let env = BTreeMap::new();
    let judged = cx(&root, &roster, &[], &env, "g".into());
    let view = view(
        vec![file, dir, listing],
        vec![
            (
                "tests/a.t",
                vec![version("g", vec![0], vec![]), version("g", vec![1], vec![])],
            ),
            ("tests/b.t", vec![version("g", vec![2], vec![])]),
        ],
    );
    let known = Known::new(&judged, &view);
    assert_eq!(known.valid, [vec![false, true], vec![true]]);
    assert_eq!(reference::holding(&judged, &view), holds(&judged, &view));
}

#[test]
fn rvw_expired_reader_does_not_excuse_a_new_file() {
    let tree = Tree::new("rvw-age");
    let root = tree.reset();
    let mut stale = version("g", vec![0], vec![]);
    stale.created = 989;
    let mut edge = version("g", vec![1], vec![]);
    edge.created = 990;
    let view = view(
        vec![
            entry(&root, "tests/a.dat", false),
            entry(&root, "tests/b.dat", false),
        ],
        vec![("tests/a.t", vec![stale]), ("tests/b.t", vec![edge])],
    );
    let roster = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
    let env = BTreeMap::new();
    let mut judged = cx(&root, &roster, &[], &env, "g".into());
    judged.max_age = 10;
    let reads = covered_reads(&view, &Known::new(&judged, &view), &BTreeSet::new());
    assert_eq!(reads, BTreeSet::from(["tests/b.dat".to_owned()]));
}

#[test]
fn rvw_same_length_rewrite_is_visible_to_a_fresh_judgment() {
    let tree = Tree::new("rvw-rewrite");
    let root = tree.reset();
    fs::write(root.join("shared"), "good").unwrap();
    let before = entry(&root, "shared", false);
    let mut seed = Seen::default();
    assert_eq!(
        crate::input::verify_seen(&root, &[input("shared", "f:older")], false, &mut seed).len(),
        1
    );
    fs::write(root.join("shared"), "fail").unwrap();
    let mut fresh = Current::new(None);
    fresh.extend(&root, &[&before]);
    assert!(!fresh.holds(&before));
    let mut stale = Current::new(Some(&seed));
    stale.extend(&root, &[&before]);
    assert!(stale.holds(&before), "the seed represents earlier bytes");
}

#[test]
fn rvw_outside_mutation_is_checked_again_for_fresh_judgment() {
    let tree = Tree::new("rvw-fresh-outside");
    let root = tree.reset();
    let outside = crate::pathutil::to_key(&root, &tree.root.join("outside"));
    let table = vec![
        entry(&root, "tests/a.t", false),
        entry(&root, "tests/b.t", false),
        entry(&root, &outside, false),
    ];
    let mut whole = proof(table.clone());
    whole.inputs.sort_by(|a, b| a.path.cmp(&b.path));
    let guard = whole_guard(&whole, None);
    let digest = whole.digest();
    let proofs = [whole];
    let mut seed = Seen::default();
    assert_eq!(
        crate::input::verify_seen(&root, &[input(&outside, "f:older")], false, &mut seed).len(),
        1
    );
    let mut view = view(
        table,
        vec![
            ("tests/a.t", vec![version(&guard, vec![0, 2], vec![])]),
            ("tests/b.t", vec![version(&guard, vec![1], vec![])]),
        ],
    );
    view.whole = digest;
    fs::write(tree.root.join("outside"), "outsidE").unwrap();
    let roster = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
    let env = BTreeMap::new();
    let judged = cx(&root, &roster, &proofs, &env, guard);
    let fresh = judge(&judged, &view);
    assert_eq!(
        fresh,
        reference::judgment(&judged, &view),
        "fresh decision for outside key {outside:?}: {fresh:?}"
    );
    // Windows stores a drive path as /C:/..., which Path::is_absolute does not treat as absolute.
    // Keep that platform's existing reference behavior; the explicit outside reason applies on Unix.
    #[cfg(unix)]
    assert!(
        matches!(&fresh.decision, Decision::Full(Some(reason)) if reason.ends_with("changed outside the repository")),
        "fresh decision for outside key {outside:?}: {fresh:?}"
    );
    let old = judge(&judged.seeded(&seed), &view);
    assert!(
        matches!(&old.decision, Decision::Skip(_)),
        "seed predates the edit: {old:?}"
    );
    assert_ne!(
        fresh, old,
        "the fresh judgment must observe the outside edit"
    );
}

#[cfg(unix)]
#[test]
fn socket_facts_match_the_reference_for_skips_and_subsets() {
    let tree = Tree::new("socket-oracle");
    let root = tree.reset();
    let canonical = fs::canonicalize(&root).unwrap();
    let socket_dir = fs::canonicalize("/tmp")
        .unwrap()
        .join(format!("stoop-oracle-{}", std::process::id()));
    fs::create_dir_all(&socket_dir).unwrap();
    let socket = socket_dir.join("s");
    let table = vec![
        entry(&root, "tests/a.t", false),
        entry(&root, "tests/b.t", false),
        input(socket.to_str().unwrap(), crate::input::SOCKET_ABSENT),
        input(canonical.to_str().unwrap(), crate::input::SOCKET_ROOT),
    ];
    let mut whole = proof(table.clone());
    whole.inputs.sort_by(|a, b| a.path.cmp(&b.path));
    let guard = whole_guard(&whole, None);
    let digest = whole.digest();
    let proofs = [whole];
    let mut saved = view(
        table,
        vec![
            ("tests/a.t", vec![version(&guard, vec![0], vec![])]),
            ("tests/b.t", vec![version(&guard, vec![1, 2, 3], vec![])]),
        ],
    );
    saved.whole = digest;
    let roster = vec!["tests/a.t".to_owned(), "tests/b.t".to_owned()];
    let env = BTreeMap::new();
    let context = cx(&root, &roster, &proofs, &env, guard.clone());
    let initial = judge(&context, &saved);
    assert_eq!(initial, reference::judgment(&context, &saved));
    assert!(matches!(initial.decision, Decision::Skip(_)));
    let other = Tree::new("socket-oracle-relocated");
    let other_root = other.reset();
    let relocated = cx(&other_root, &roster, &proofs, &env, guard);
    let decision = judge(&relocated, &saved);
    assert_eq!(decision, reference::judgment(&relocated, &saved));
    assert!(
        matches!(decision.decision, Decision::Full(Some(reason)) if reason.contains("another checkout"))
    );
    fs::write(root.join("tests/a.t"), "changed").unwrap();
    let changed = judge(&context, &saved);
    assert_eq!(changed, reference::judgment(&context, &saved));
    assert!(
        matches!(changed.decision, Decision::Full(Some(reason)) if reason.contains("whole command's socket proof"))
    );
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    assert_eq!(
        judge(&context, &saved),
        reference::judgment(&context, &saved)
    );
    drop(listener);
    fs::remove_dir_all(socket_dir).unwrap();
}
