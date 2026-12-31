#[cfg(all(feature = "fault-injection", not(debug_assertions)))]
compile_error!("fault-injection is not available in release builds");

mod attest;
#[cfg_attr(not(unix), allow(dead_code))]
mod capture_guard;
#[cfg(unix)]
mod check;
mod ci;
mod ci_env;
mod env_relevance;
mod envopts;
mod gc;
mod gh;
#[allow(dead_code)]
mod gha;
#[allow(dead_code)]
mod gitprobe;
#[allow(dead_code)]
mod gittree;
#[cfg_attr(not(unix), allow(dead_code))]
mod guard_diag;
#[cfg(unix)]
mod hosted;
mod http;
mod ignore;
mod input;
#[allow(dead_code)]
mod job;
mod journal;
mod ledger;
// Capturing output is Unix-only; the rest is still compiled and tested everywhere.
#[cfg_attr(not(unix), allow(dead_code))]
mod log;
#[cfg(unix)]
mod login;
#[cfg(unix)]
mod mcp;
mod metrics;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod oid_attrs;
mod outputs;
#[cfg(unix)]
mod outputs_relay;
mod overlay;
#[cfg_attr(not(unix), allow(dead_code))]
mod pass;
mod pathutil;
#[allow(dead_code)]
mod plan;
mod proof;
#[cfg(unix)]
mod relay;
mod report;
mod run;
#[cfg_attr(not(unix), allow(dead_code))]
mod seal;
#[cfg_attr(not(unix), allow(dead_code))]
mod signed;
mod stepkey;
mod summary;
mod sync;
mod sys;
mod trace;
mod volatile;

use run::Opts;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

pub(crate) const RETIRED_RUNTIME_ENV: &str = "STOOP_SHIMS";

#[cfg(unix)]
type PanicGate = std::sync::Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

#[derive(Clone)]
enum PanicIntent {
    Refuse,
    Run,
    #[cfg(unix)]
    PublishingShell(Option<PanicGate>),
}

static PANIC_INTENT: std::sync::Mutex<PanicIntent> = std::sync::Mutex::new(PanicIntent::Refuse);

fn set_panic_intent(intent: PanicIntent) {
    *PANIC_INTENT
        .lock()
        .unwrap_or_else(|error| error.into_inner()) = intent;
}

fn panic_may_launch() -> bool {
    if crate::overlay::portable::active() {
        return false;
    }
    let intent = match PANIC_INTENT.try_lock() {
        Ok(intent) => intent.clone(),
        Err(_) => return false,
    };
    match intent {
        PanicIntent::Run => true,
        #[cfg(unix)]
        PanicIntent::PublishingShell(Some(gate)) => gate().is_ok(),
        #[cfg(unix)]
        PanicIntent::PublishingShell(None) => false,
        PanicIntent::Refuse => false,
    }
}

const HELP: &str = "\
stoop: run only what matters.

Wrap a command. If everything it read last time it passed is unchanged, it is
skipped. Otherwise it runs, and what it reads is recorded. No input lists.

USAGE
  stoop run [options] -- <command> [args...]    skip or run (the default)
  stoop explain [options] -- <command> [args...] say what would run and why
  stoop sh <script> [args...]                   shell mode for CI (see below)
  stoop ls [--store DIR] [--outputs-store DIR]  list recorded proofs and stores
  stoop stats [--json] [--store DIR]             show local savings and overhead
  stoop report [--dry-run] [--quiet]             report job totals when enabled
  stoop report ci --repo OWNER/REPO --run ID     build a local CI report (see report ci --help)
  stoop badge --svg FILE [--store DIR]          write a local 30-day badge
  stoop forget [--volatile] <key>               drop a proof or learned names
  stoop ci setup [--write|--check]              preview or apply GitHub Actions job gates
    --workflow PATH [--repository OWNER/REPO]   inspect a workflow and its Actions keys
    --matrix JOB=FILE                           inspect a supplied matrix without running its producer
    --optional-matrix JOB                       allow pruning only when no leg is required
    --shared-passes managed                     use encrypted storage on an admitted GitHub repo
    --key-only --write --repository OWNER/REPO  initialize its managed key without editing workflows
  stoop ci verify --needs FILE                 verify the plan and required job coverage
  stoop ci key                                 print a new STOOP_SECRET_KEY (private projects)
  stoop ci token [--name NAME]|list|revoke ID  manage STOOP_TOKEN values for CI without OIDC
  stoop login|logout [--host HOST]             share passes from this machine
  stoop pass record JOB/LEG... [--publish]      record a CI leg here and publish a signed pass
  stoop check keygen                            create a local signing key and print its public key
  stoop check run NAME [--publish]              run a pinned container on the committed tree
  stoop check plan NAME --trust BRANCH          verify a signed check before assigning a runner
  stoop plan --ci [--format github] select checks before runner allocation
  stoop plan [options]                          plan experimental job skips
  stoop gha lint [--config FILE] [--format text|json]  check workflow policy
  stoop mcp [--allow-run] [--root DIR]          serve stoop to AI agents (stoop mcp --help)
  stoop pull | prune [--sync git[:remote]]       fetch or expire shared proofs
  stoop relay start --managed                   connect to managed shared passes
  stoop relay start --url ORIGIN                connect to your shared pass service
  stoop relay flush|stop                        finish uploads or stop the relay
  stoop outputs list [--store DIR] [--outputs-store DIR]  list the output bundles a job can publish
  stoop outputs bundle DIGEST --into DIR         copy one verified output bundle into an empty directory
  stoop prune --outputs [--grace DUR]            remove unused local outputs
  stoop prune --local [--max-age DUR] [--max-size SIZE]  prune the local store
                          keeps unrecognized files and locked keys if still over size
                          uses pinned no-follow directories. A same-user rename of a
                          pinned directory may cause a recognized proof or stats file
                          to be deleted, or prune's lock directory, key lock or temp
                          file to be created there. Substituted links cannot redirect
                          operations into another inode.
  stoop summary                                 print job totals and summary
  stoop store attest --store DIR --scope SCOPE  attest the local store
  stoop store verify --store DIR --scope SCOPE  verify a store attestation
  stoop store pack --store DIR --into NEW_DIR [--outputs-store DIR] [--max-bytes N] [--min-seconds N]
                                                pack proofs and bundles for relay
  stoop store pack --key KEY --proof DIGEST --store DIR --into NEW_DIR [--outputs-store DIR] [--max-bytes N]
                                                pack one matching proof and its required bundles
  stoop store merge --store DIR --from DIR [--key KEY]
                                                merge a relay or one peer candidate

OPTIONS
  --key NAME        name the proof (default: derived from the command)
  --root DIR        repository root (default: nearest directory with .git)
  --store DIR       where proofs live (default: <root>/.stoop, or $STOOP_STORE)
  --restore PATH    capture and restore a declared output on a skip (repeatable)
  --no-outputs      disable automatic output and log capture; --restore still captures named paths
                    (STOOP_NO_OUTPUTS=1)
  --outputs-store DIR  where captured outputs live (default: <store>/outputs)
  --outputs        prune the local outputs store instead of remote proofs
  --grace DUR      spare recently modified outputs (default 1h; 0 = no grace)
  --env NAME        count this one variable even if unmentioned, including CI or STOOP_ names
  --identity-env NAME  partition proofs by this environment variable (repeatable)
  --enable-ci-env   include CI and STOOP_ variables under normal relevance rules
  --ignore-env NAME exempt a variable (unless also named by --env)
  --env-mention-ignore PATTERN  do not scan matching input files for variable names or dumps
  --no-learn-volatile  do not update the local volatility history
  --allow-network   the overlay does not track network access; the ptrace tracer refuses to record a command that uses it unless this is given
  --observer KIND   auto (the overlay, or the ptrace tracer where the overlay cannot start), overlay, or ptrace
  --max-size SIZE   local store size limit (default 256MiB)
  --max-age DUR     a proof stops counting after DUR (default 7d; 0 = never)
  --probe CMD       external state to verify: CMD's output must match for a skip
                    (repeatable; declares that a networked step is covered)
  --sync SPEC       share proofs through the git remote (see SHARING PROOFS)
  --sync-write      publish proofs to the remote (trusted runs only)
  --ignore PATTERN  paths whose reads do not count (also .stoopignore)
  --no-record       check and run, but never write a proof (untrusted jobs)
  --always          run without lookup or proof capture, and measure the command
  --caller-skips    count an explain decision when its caller skips on success
  --allow-id-token  allow names in STOOP_PASS_ENV; runs untraced and unrecorded
  --status-fd N    write launch and outcome JSON lines to descriptor N (Unix)
  --literal         treat legacy placeholders as ordinary text
  --quiet           print nothing about the decision

LEGACY PLACEHOLDERS
  On a miss, stoop removes quoted {changed:...} and $STOOP_CHANGED arguments
  and their owning options before running the full command. The hook variables
  are empty for that command. Legacy .stoop.toml unit settings emit a warning;
  declared option arities still guide placeholder removal.

ENVIRONMENT
  STOOP_FULL=1      never skip; still record
  STOOP_NO_RECORD=1 check proofs without recording or tracing a miss
  STOOP_LOOKUP_TIMEOUT=300s  Limit proof loading, hashing, sync fetch and probes
                    (0 disables). A timeout runs plainly without recording.
                    Output restore planning and sync import run outside this
                    deadline and may wait for store locks or an unresponsive filesystem.
  STOOP_STORE_STATE store restore state for the job summary
  STOOP_DROP_ON_FAILURE=1  drop a failed recording run's prior proofs
                    without it, failed forced runs with a matching proof still
                    drop their prior proofs; other failed runs retain them
  STOOP_OFF=1       do not trace or skip anything
                    (switches: empty, 0, false, no and off mean off; anything else is on)
  STOOP_SHIMS       removed; setting it prints a notice and has no effect
  STOOP_PASS_ENV    comma- or space-separated OIDC request variable names to pass;
                    requires --allow-id-token and disables proof use for the run
  STOOP_RESTORE     output paths to capture and restore, one per line
  STOOP_CAPTURE_ALLOW  paths whose outputs the secret guard does not check, one pattern per line
  STOOP_SECRET_ENV  extra variable names whose values must not be captured (comma- or space-separated)
  STOOP_OUTPUTS_STORE  default for --outputs-store
  STOOP_PASS_MODE      unset: share through the hosted service in GitHub Actions, GitLab,
                    CircleCI and Buildkite; on: use the relay at STOOP_PASS; off:
                    share nothing
  STOOP_SECRET_KEY     seals shared passes; a private project needs one
  STOOP_PASS           Unix socket of the job's pass relay
  STOOP_PASS_URL       a pass service you run; stoop starts the relay itself
  STOOP_JOB_TEMP       private job directory when RUNNER_TEMP is not set
  STOOP_PASS_TOKEN     job OIDC token for relay startup outside GitHub Actions
  STOOP_OUTPUTS_RELAY  socket of an outputs relay that supplies output bundles missing from the
                    outputs store; a missing or failing relay runs the command
  STOOP_LEARN_VOLATILE=0  same as --no-learn-volatile (empty, 0, false, no and off mean off)
  STOOP_KEY, STOOP_ROOT, STOOP_MAX_AGE  defaults for --key, --root, --max-age (a flag wins)
  STOOP_IDENTITY_ENV  identity environment names, one per line; values are not stored
  STOOP_ENV, STOOP_IGNORE_ENV, STOOP_ENV_MENTION_IGNORE, STOOP_IGNORE, STOOP_PROBE  add to --env,
                    --ignore-env, --env-mention-ignore, --ignore, --probe; one value per line,
                    flags first
  STOOP_ALLOW_ID_TOKEN, STOOP_QUIET, STOOP_LITERAL, STOOP_NO_OUTPUTS, STOOP_ENABLE_CI_ENV
                    switches for --allow-id-token, --quiet, --literal, --no-outputs,
                    --enable-ci-env
                    (these options take effect for run, explain and sh only; sh ignores STOOP_KEY)
  STOOP_REPORT=on   send job totals after checks; end defers to `stoop report`
                    defaults to end on github.com Actions, otherwise off; off disables it
  STOOP_REPORT_URL  report endpoint, HTTPS or HTTP to loopback only
  STOOP_HISTORY     GitLab, CircleCI, Buildkite and Bitbucket job reports on reports.stoop.build.
                    Unset: a job sharing through the hosted service reports privately;
                    off: send nothing; private or public: report whether or not it shares
                    (GitLab needs STOOP_REPORT_TOKEN; DO_NOT_TRACK=1 also stops it)
  STOOP_HISTORY_COMMANDS=1  include project-scoped command digests and timings in job reports
  STOOP_HISTORY_USD_MICROS_PER_MINUTE  runner price in microdollars per minute (0 to 10000000)
  STOOP_HISTORY_CIRCLECI_TOKEN, STOOP_HISTORY_BUILDKITE_TOKEN
                    optional read tokens for a job snapshot in private reports only
  DO_NOT_TRACK=1    disable reporting; setting or clearing it re-records proofs

  The reported project ID is an unsalted hash of the repository host, owner,
  and name. Anyone who can guess that identity can compute the same hash.
  It gives a job and its matching remote the same project ID.

GITHUB ACTIONS
  Put this at the top of a workflow and every `run:` step is wrapped:
    defaults:
      run:
        shell: stoop sh {0}
  The CI ledger, summary, and local prune are unavailable on Windows.
  Windows shells run normally without publishing job records.
  Ledger rows are trusted only as much as other steps in the same job.

SHARING PROOFS
  Use your pass service from GitHub Actions, GitLab CI, CircleCI or Buildkite.
  See https://stoop.build/docs/ci.html#shared-passes for setup and trust limits.

OPTIONAL GIT TRANSPORT
  --sync git[:REMOTE]  fetch proofs from the repository's git remote on a miss
                       (refs/stoop/<key>); no server to host. Or set STOOP_SYNC.
  --sync-write         publish proofs to it. Off by default: only trusted runs
                       (the default branch) should write. Or STOOP_SYNC_WRITE=1.
  stoop pull           fetch every published proof once, at the start of a job
  stoop prune          delete published proofs older than --max-age (needs write)
  Git sync does not transfer captured outputs or logs.

BLIND SPOTS
  The overlay observes the repository, not network traffic, the clock, or
  randomness. A networked step can be skipped unless a --probe names the
  external state it depends on. Proofs expire (--max-age), which bounds what
  the clock can hide. Output written inside the repository must still be in
  place for a skip unless stoop captured it and it is absent.
  List throwaway output in .stoopignore. On Unix, a non-terminal run captures its log;
  a skip replays it or runs again if it is unavailable. Logs are plaintext in the store.
  Environment names count when the command or its inputs name them, a runtime
  hook observes them, or they are implicit tool settings. CI and STOOP_ variables
  are omitted by default, including CI itself. Use --enable-ci-env or
  STOOP_ENABLE_CI_ENV=1 to apply normal relevance rules to them, or use --env NAME
  to count one variable. A tool can read an unnamed variable and cause a stale skip.
  --ignore-env NAME exempts one, unless --env also names it.
  --env-mention-ignore PATTERN skips input files that match it when scanning for names and
  environment dumps; the file is still an input, and the pattern set is part of the proof.
  STOOP_ENV_COUNT_ALL=1 counts unnamed variables subject to the CI environment policy;
  STOOP_ENV_SCAN_ALL is accepted but no longer changes the policy.
";

const DOCTOR_PROBE: &[u8] = b"stoop doctor probe\n";

/// Whether the probe left a proof made by the observer under test: the overlay binds a view,
/// and the ptrace tracer binds none and names itself.
fn doctor_recorded_probe(proofs: &[proof::Proof], observer: &str) -> bool {
    let expected = format!("f:{}", blake3::hash(DOCTOR_PROBE).to_hex());
    proofs.iter().any(|proof| {
        let observed = proof.provenance.as_ref().is_some_and(|provenance| {
            if observer == "ptrace" {
                proof.view.is_none() && provenance.is_current()
            } else {
                proof.view.is_some() && provenance.is_overlay_match()
            }
        });
        observed
            && proof
                .inputs
                .iter()
                .any(|input| input.path == "probe" && input.id == expected)
    })
}

fn doctor_failure(stderr: &str) -> String {
    for line in stderr.lines() {
        if let Some(reason) = line
            .strip_prefix("stoop: not traced (")
            .and_then(|text| text.strip_suffix("); running without a proof"))
            .or_else(|| line.strip_prefix("stoop: not recorded: "))
        {
            return reason.to_owned();
        }
    }
    "the probe did not produce an overlay proof with its content".to_owned()
}

#[cfg(any(test, target_os = "macos"))]
fn doctor_needs_privacy_hint(reason: &str) -> bool {
    let reason = reason.to_ascii_lowercase();
    reason.contains("mount exited")
        || reason.contains("mount_nfs")
        || reason.contains("overlay mount at")
        || reason.contains("network volumes")
        || reason.contains("operation not permitted")
        || reason.contains("permission denied")
}

struct DoctorScratch {
    path: PathBuf,
    cleanup: bool,
}

impl Drop for DoctorScratch {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn doctor_self_test(tier: Option<&str>) -> Result<(), String> {
    doctor_probe(tier, "overlay")
}

fn doctor_probe(tier: Option<&str>, observer: &str) -> Result<(), String> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_nanos();
    let path = std::env::temp_dir().join(format!("stoop-doctor-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&path).map_err(|error| error.to_string())?;
    let mut scratch = DoctorScratch {
        path,
        cleanup: true,
    };
    let root = scratch.path.join("checkout");
    let store = scratch.path.join("store");
    std::fs::create_dir(&root).map_err(|error| error.to_string())?;
    std::fs::write(root.join("probe"), DOCTOR_PROBE).map_err(|error| error.to_string())?;
    let mut command =
        std::process::Command::new(std::env::current_exe().map_err(|error| error.to_string())?);
    command
        .args(["run", "--observer", observer, "--root"])
        .arg(&root)
        .arg("--store")
        .arg(&store)
        .args(["--key", "doctor", "--"]);
    #[cfg(windows)]
    command.args(["cmd.exe", "/d", "/c", "type", "probe"]);
    #[cfg(not(windows))]
    command.args(["/bin/cat", "probe"]);
    for (name, _) in std::env::vars_os() {
        let text = name.to_string_lossy();
        if text.starts_with("STOOP_") || text.starts_with("GITHUB_") || text.starts_with("ACTIONS_")
        {
            command.env_remove(name);
        }
    }
    command
        .env("STOOP_REPORT", "off")
        .env("STOOP_LOOKUP_TIMEOUT", "30s")
        .stdin(std::process::Stdio::null())
        .current_dir(&root);
    if let Some(tier) = tier {
        command.env("STOOP_OVERLAY_TIERS", tier);
    }
    let output = command.output().map_err(|error| error.to_string())?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("teardown") || stderr.contains("unmount") {
        scratch.cleanup = false;
    }
    if !output.status.success() {
        return Err(format!(
            "{} (exit {})",
            doctor_failure(&stderr),
            output.status
        ));
    }
    let proofs = proof::Store::new(store)
        .load_checked("doctor")
        .map_err(|error| error.to_string())?;
    if !doctor_recorded_probe(&proofs, observer) {
        return Err(doctor_failure(&stderr));
    }
    Ok(())
}

/// Test the overlay on a temporary checkout without using existing proofs.
fn doctor_command(args: &[OsString]) -> i32 {
    if !args.is_empty() {
        eprintln!("stoop: doctor takes no arguments");
        return 2;
    }
    #[cfg(windows)]
    match overlay::launch_windows::build_number() {
        Ok(build) => println!("stoop: Windows build {build}"),
        Err(error) => {
            println!(
                "stoop: Windows build unavailable: {}",
                run::safe(&error.to_string())
            );
            return 1;
        }
    }
    if let Some(reason) = overlay::unavailable_reason() {
        println!("stoop: overlay unavailable: {}", run::safe(&reason));
        return 1;
    }
    #[cfg(target_os = "linux")]
    {
        let tiers = std::env::var("STOOP_OVERLAY_TIERS")
            .unwrap_or_else(|_| "fuse-userns,fuse-sudo,nfs-sudo,fuse-host".to_owned());
        let mut passed = false;
        for tier in tiers.split(',').map(str::trim) {
            match doctor_self_test(Some(tier)) {
                Ok(()) => {
                    println!("stoop: overlay {tier}: available (probe content recorded)");
                    passed = true;
                }
                Err(reason) => println!(
                    "stoop: overlay {}: unavailable ({})",
                    run::safe(tier),
                    run::safe(&reason)
                ),
            }
        }
        // The tracer answers where no overlay tier can start. It does not change the exit status,
        // which says whether the overlay works.
        if trace::supported() {
            match doctor_probe(None, "ptrace") {
                Ok(()) => println!("stoop: ptrace fallback: available (probe content recorded)"),
                Err(reason) => {
                    println!(
                        "stoop: ptrace fallback: unavailable ({})",
                        run::safe(&reason)
                    )
                }
            }
        }
        i32::from(!passed)
    }
    #[cfg(not(target_os = "linux"))]
    {
        match doctor_self_test(None) {
            Ok(()) => {
                println!("stoop: overlay: available (probe content recorded)");
                0
            }
            Err(reason) => {
                println!("stoop: overlay: unavailable ({})", run::safe(&reason));
                #[cfg(target_os = "macos")]
                if doctor_needs_privacy_hint(&reason) {
                    println!("stoop: if macOS refused the mount, allow this app Network Volumes access in Privacy & Security > Files and Folders");
                }
                1
            }
        }
    }
}

#[cfg(unix)]
static HISTORY_TOKENS: std::sync::OnceLock<[Option<String>; 2]> = std::sync::OnceLock::new();

fn main() {
    // Only Stoop's private report reader needs these, never a wrapped command or relay.
    let names = [
        "STOOP_HISTORY_CIRCLECI_TOKEN",
        "STOOP_HISTORY_BUILDKITE_TOKEN",
    ];
    #[cfg(unix)]
    let _ = HISTORY_TOKENS.set(names.map(run::env_str));
    for name in names {
        while std::env::var_os(name).is_some() {
            std::env::remove_var(name);
        }
    }
    #[cfg(target_os = "linux")]
    let _ = overlay::launch::startup_descriptors();
    #[cfg(target_os = "linux")]
    {
        let command = std::env::args_os().nth(1);
        if command.as_deref() == Some(std::ffi::OsStr::new("__fuse_guard")) {
            std::process::exit(overlay::launch_fuse_host::guard_main());
        }
        if command.as_deref() != Some(std::ffi::OsStr::new("__sandbox")) {
            if let Err(error) = overlay::launch_fuse_host::cleanup_stale() {
                eprintln!("stoop: cannot repair stale FUSE mounts: {error}");
            }
        }
    }
    #[cfg(target_os = "macos")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__overlay_guard")) {
        std::process::exit(overlay::launch_unix::guard_main(
            &std::env::args_os().skip(2).collect::<Vec<_>>(),
        ));
    }
    #[cfg(target_os = "macos")]
    overlay::launch_unix::repair_stale_at_startup();
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new("__overlay_windows_guard"))
    {
        std::process::exit(overlay::launch_windows::guard_main(
            &std::env::args_os().skip(2).collect::<Vec<_>>(),
        ));
    }
    let started = std::time::Instant::now();
    install_panic_hook();
    run::capture_id_token_env();
    run::capture_record_salt();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    // The MCP server runs commands through further stoop processes, which read it themselves.
    if args.first().is_none_or(|command| command != "mcp") {
        overlay::portable::capture_env();
    }
    #[cfg(feature = "fault-injection")]
    inject_before();
    std::process::exit(real_main(args, started));
}

fn real_main(mut args: Vec<OsString>, started: std::time::Instant) -> i32 {
    if args.first().map(OsString::as_os_str) != Some(OsStr::new("__sandbox"))
        && std::env::var_os(RETIRED_RUNTIME_ENV).is_some()
    {
        eprintln!("stoop: STOOP_SHIMS has been removed; runtime hooks are no longer used");
    }
    if let [cmd, subcommand, rest @ ..] = args.as_slice() {
        if cmd == "report" && subcommand == "ci" {
            return report::command(rest);
        }
    }
    metrics::observe_opt_out(&args);
    let Some(first) = args.first() else {
        print!("{HELP}");
        return 0;
    };
    let cmd = match first.to_str() {
        #[cfg(target_os = "linux")]
        Some("__sandbox") => return overlay::launch_linux::helper_main(),
        Some("-h") | Some("--help") | Some("help") => {
            print!("{HELP}");
            return 0;
        }
        Some("--version") | Some("-V") | Some("version") => {
            println!("stoop {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        Some(
            c @ ("run" | "explain" | "sh" | "ls" | "forget" | "pull" | "prune" | "plan" | "mcp"
            | "summary" | "store" | "stats" | "report" | "badge" | "gha" | "ci" | "doctor"
            | "relay" | "outputs" | "check" | "pass" | "login" | "logout"),
        ) => {
            let c = c.to_string();
            args.remove(0);
            c
        }
        _ => "run".to_string(),
    };
    if cmd == "relay" {
        #[cfg(unix)]
        return relay::command(&args);
        #[cfg(not(unix))]
        {
            eprintln!("stoop: relay is not available on this platform");
            return 2;
        }
    }
    if cmd == "doctor" {
        return doctor_command(&args);
    }
    if cmd == "stats" {
        return stats_command(&args);
    }
    if cmd == "report" {
        return metrics::report_command(&args);
    }
    if cmd == "badge" {
        return badge_command(&args);
    }
    if cmd == "store" {
        return store_command(&args);
    }
    if cmd == "outputs" {
        return outputs_command(&args);
    }
    if cmd == "summary" {
        if !args.is_empty() {
            eprintln!("stoop: summary takes no arguments");
            return 2;
        }
        #[cfg(windows)]
        {
            eprintln!("stoop: summary is not available on Windows");
            return 2;
        }
        #[cfg(not(windows))]
        {
            summary::print();
            return 0;
        }
    }
    if cmd == "gha" {
        return gha::lint::command(&args);
    }
    if cmd == "ci" {
        return ci::cmd(&args);
    }
    if cmd == "login" || cmd == "logout" {
        #[cfg(unix)]
        return if cmd == "login" {
            login::login_cmd(&args)
        } else {
            login::logout_cmd(&args)
        };
        #[cfg(not(unix))]
        {
            eprintln!("stoop: {cmd} requires Unix");
            return 2;
        }
    }
    if cmd == "pass" {
        #[cfg(unix)]
        return ci::pass_cmd(&args);
        #[cfg(not(unix))]
        {
            eprintln!("stoop: signed passes require Unix");
            return 2;
        }
    }
    if cmd == "check" {
        #[cfg(unix)]
        return check::command(&args);
        #[cfg(not(unix))]
        {
            eprintln!("stoop: container checks require Unix");
            return 2;
        }
    }
    #[cfg(unix)]
    if cmd == "plan" && args.first().is_some_and(|arg| arg == "--ci") {
        return ci::plan::cmd(&args[1..]);
    }
    if cmd == "prune" && prune_flag_requested(&args, "--shims") {
        eprintln!("stoop: prune --shims has been removed");
        return 2;
    }
    if cmd == "prune" && local_prune_requested(&args) {
        return local_prune(&args);
    }
    if cmd == "plan" {
        #[cfg(unix)]
        return plan::cmd(&args);
        #[cfg(windows)]
        {
            eprintln!("stoop: `stoop plan` is not available on Windows yet");
            return 2;
        }
    }
    if cmd == "mcp" {
        #[cfg(unix)]
        return mcp::cmd(&args);
        #[cfg(windows)]
        {
            eprintln!("stoop: `stoop mcp` is not available on Windows yet");
            return 2;
        }
    }
    let (mut o, rest) = match parse(&args) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("stoop: {}\n\n{HELP}", safe_workflow(&e));
            return 2;
        }
    };
    if o.caller_skips && cmd != "explain" {
        eprintln!("stoop: --caller-skips is for stoop explain only");
        return 2;
    }
    if o.no_metrics && cmd != "explain" {
        eprintln!("stoop: --no-metrics is for stoop explain only");
        return 2;
    }
    if o.status_fd.is_some() && cmd != "run" {
        eprintln!("stoop: --status-fd is for stoop run only");
        return 2;
    }
    if o.prune_outputs && cmd != "prune" {
        eprintln!("stoop: --outputs is for stoop prune only");
        return 2;
    }
    if o.grace.is_some() && (cmd != "prune" || !o.prune_outputs) {
        eprintln!("stoop: --grace requires stoop prune --outputs");
        return 2;
    }
    if envopts::applies_to(&cmd) {
        // The variables fold in before anything reads `o`, so a probe or ignore rule set by
        // variable is part of the proof exactly as the flag would be.
        if let Err(error) = envopts::apply(&mut o) {
            eprintln!("stoop: {error}");
            return 2;
        }
        match run::parse_pass_env(
            std::env::var_os("STOOP_PASS_ENV").as_deref(),
            o.allow_id_token,
        ) {
            Ok(names) => o.pass_env = names,
            Err(error) => {
                eprintln!("stoop: {error}");
                return 2;
            }
        }
    }
    if o.always {
        if !matches!(cmd.as_str(), "run" | "sh") {
            eprintln!("stoop: --always is for stoop run and stoop sh only");
            return 2;
        }
        if !o.restore.is_empty()
            || !o.probes.is_empty()
            || o.sync.is_some()
            || o.sync_write
            || o.quiet
        {
            eprintln!("stoop: --always cannot be combined with --restore, --probe, --sync, --sync-write or --quiet");
            return 2;
        }
    }
    match cmd.as_str() {
        "ls" => {
            let store = store_for(&o);
            for proof in store.list() {
                let dirs = proof
                    .dirs
                    .iter()
                    .map(|dir| format!("{dir:?}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let platforms = proof
                    .platforms
                    .iter()
                    .map(|platform| format!("{platform:?}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let ignored = proof
                    .ignored
                    .iter()
                    .map(|name| run::safe(name))
                    .collect::<Vec<_>>()
                    .join(", ");
                let ignores = if ignored.is_empty() {
                    String::new()
                } else {
                    format!("\tignores {ignored}")
                };
                let restore = proof.restore.map_or_else(String::new, |(entries, bytes)| {
                    format!("\trestore {entries} outputs {bytes} bytes")
                });
                let log = proof
                    .log
                    .map_or_else(String::new, |bytes| format!("\tlog {bytes} bytes"));
                let duration = proof
                    .duration_ms
                    .map(crate::metrics::format::fmt_duration)
                    .unwrap_or_else(|| "?".to_owned());
                println!(
                    "{}\t{} proofs\t{} inputs\tcreated {}\tdir {dirs}\tplatform {platforms}{ignores}{restore}{log}\ttook {duration}",
                    proof.key, proof.count, proof.inputs, proof.created
                );
            }
            for (key, n, created, steps) in jobs_for(&o).list() {
                println!("{key}\t{n} records\t{steps} steps\tcreated {created}");
            }
            match run::volatile_listing(&o) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                }
                Err(error) => eprintln!("{error}"),
            }
            let (root, proof_store, outputs, explicit) = match run::upkeep_paths(&o) {
                Ok(paths) => paths,
                Err(error) => {
                    eprintln!("stoop: {}", run::safe(&error));
                    return 1;
                }
            };
            match outputs::store_counts(&root, &proof_store, &outputs, explicit) {
                Ok(counts) => println!(
                    "outputs store {}: {} manifests, {} objects, {} bytes",
                    run::safe(&outputs.to_string_lossy()),
                    counts.manifests,
                    counts.objects,
                    counts.bytes
                ),
                Err(error) => {
                    eprintln!("stoop: {}", run::safe(&error));
                    return 1;
                }
            }
            0
        }
        "forget" => {
            let Some(key) = rest.first() else {
                eprintln!("stoop: forget needs a key");
                return 2;
            };
            // A proof is named by text. A word that is not UTF-8 names no proof, so none is removed.
            let Some(key) = proof_name(key) else {
                eprintln!(
                    "stoop: no proof named {}",
                    run::safe(&key.to_string_lossy())
                );
                return 1;
            };
            let key = key.as_str();
            if o.volatile_forget {
                return match run::forget_volatile(&o, &proof::sanitize(key)) {
                    Ok(true) => 0,
                    Ok(false) => {
                        eprintln!("stoop: nothing was learned under {key}");
                        1
                    }
                    Err(error) => {
                        eprintln!("{error}");
                        1
                    }
                };
            }
            let hook = run::forget_hook_records(&o, &proof::sanitize(key));
            if let Err(warning) = &hook {
                eprintln!("{warning}");
            }
            let result = if key.starts_with("job-") {
                jobs_for(&o).forget(&proof::sanitize(key))
            } else {
                store_for(&o).forget(&proof::sanitize(key))
            };
            match result {
                Ok(true) => 0,
                Ok(false) if matches!(hook, Ok(true)) => 0,
                Ok(false) => {
                    eprintln!("stoop: no proof named {key}");
                    1
                }
                Err(e) => {
                    eprintln!("stoop: {e}");
                    1
                }
            }
        }
        "pull" => match sync_for(&o) {
            Err(e) => {
                eprintln!("stoop: {e}");
                2
            }
            Ok(r) => {
                let result = match r.pull_all(&store_for(&o), &jobs_for(&o)) {
                    Ok(n) => {
                        if !o.quiet {
                            eprintln!("stoop: pulled {n} new proofs");
                        }
                        0
                    }
                    Err(e) => {
                        eprintln!("stoop: sync: could not pull proofs ({e}); continuing");
                        0
                    }
                };
                metrics::note(
                    &metrics::stats::store_path(&o),
                    metrics::measure::Measure::Overhead
                        .timed_contribution(metrics::elapsed_ms(started)),
                );
                result
            }
        },
        "prune" if o.prune_outputs => {
            let (root, proof_store, outputs, explicit) = match run::upkeep_paths(&o) {
                Ok(paths) => paths,
                Err(error) => {
                    eprintln!("stoop: {}", run::safe(&error));
                    return 1;
                }
            };
            match outputs::prune(
                &root,
                &proof_store,
                &outputs,
                explicit,
                o.grace.unwrap_or(3600),
            ) {
                Ok(result) => {
                    if !o.quiet {
                        eprintln!(
                            "stoop: removed {} manifests and {} objects from the outputs store",
                            result.manifests, result.objects
                        );
                    }
                    0
                }
                Err(error) => {
                    eprintln!("stoop: {}", run::safe(&error));
                    1
                }
            }
        }
        "prune" => match sync_for(&o) {
            Err(e) => {
                eprintln!("stoop: {e}");
                2
            }
            Ok(r) => {
                let age = o.max_age.unwrap_or(run::DEFAULT_MAX_AGE);
                match r.prune(age) {
                    Ok(n) => {
                        eprintln!("stoop: removed {n} expired proofs from the remote");
                        0
                    }
                    Err(e) => {
                        eprintln!("stoop: {e}");
                        1
                    }
                }
            }
        },
        "sh" => {
            let Some(script) = rest.first() else {
                eprintln!("stoop: sh needs a script path");
                return 2;
            };
            #[cfg(unix)]
            hosted::begin(true, o.quiet);
            let status = shell_mode(&mut o, script, &rest[1..], started);
            #[cfg(unix)]
            hosted::finish();
            status
        }
        c => {
            o.argv = rest;
            if c == "run" && check_invocation(&o.argv) {
                o.always = true;
                o.no_record = true;
            }
            if c == "run" || c == "explain" {
                match stepkey::runtime_identity(&o.identity_env) {
                    Ok(identity) => o.identity = identity,
                    Err(error) => o.identity_error = Some(error),
                }
            }
            if c == "run" {
                set_panic_intent(PanicIntent::Run);
            }
            // `explain` reads a relay the job already has; only a run starts one.
            #[cfg(unix)]
            if c == "run" || c == "explain" {
                hosted::begin(c == "run", o.quiet);
            }
            let status = match o.status_fd.take() {
                Some(fd) if c == "run" => report_run(o, fd, started),
                _ if c == "explain" => {
                    let store = metrics::stats::store_path(&o);
                    let no_metrics = o.no_metrics;
                    let outcome = run::run(o, true);
                    if !no_metrics {
                        metrics::note(
                            &store,
                            outcome
                                .measure
                                .timed_contribution(metrics::elapsed_ms(started)),
                        );
                    }
                    outcome.status
                }
                _ => run_and_record(o, true, started),
            };
            #[cfg(unix)]
            if c == "run" {
                hosted::finish();
            }
            status
        }
    }
}
fn safe_workflow(value: &str) -> String {
    let mut clean = String::new();
    for ch in value.chars() {
        if ch.is_control() {
            clean.push_str(&format!("\\u{{{:x}}}", ch as u32));
        } else {
            clean.push(ch);
        }
    }
    plan::output::escape(&clean)
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        // A panic with the log pipes still in place would write its message into them.
        #[cfg(unix)]
        log::tee::release_streams();
        let message = info
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
            .unwrap_or("unknown panic");
        let message = safe_workflow(message);
        match run::launch_state() {
            run::LaunchState::Idle => {
                eprintln!("stoop: internal error before a command was resolved: {message}; refusing to guess");
                std::process::exit(125);
            }
            run::LaunchState::Deciding { plain_argv } if !plain_argv.is_empty() => {
                let Some(plain_argv) = run::claim_panic_launch() else {
                    eprintln!("stoop: internal error before the command started: {message}; launch owned by another thread or already finished");
                    #[cfg(feature = "fault-injection")]
                    run::inject_lookup_panic_observed(true);
                    loop {
                        std::thread::park();
                    }
                };
                #[cfg(feature = "fault-injection")]
                run::inject_lookup_panic_observed(false);
                if !panic_may_launch() {
                    eprintln!("stoop: internal error before the command started: {message}; refusing to launch without a safe intent and journal");
                    std::process::exit(125);
                }
                announce_status_launch();
                eprintln!("stoop: internal error before the command started: {message}; running it plainly");
                let mut command = std::process::Command::new(&plain_argv[0]);
                command.args(&plain_argv[1..]);
                command.envs(run::maintenance_env());
                #[cfg(unix)]
                {
                    use std::os::unix::process::CommandExt;
                    let error = command.exec();
                    eprintln!(
                        "stoop: cannot run command: {}",
                        safe_workflow(&error.to_string())
                    );
                    std::process::exit(127);
                }
                #[cfg(not(unix))]
                {
                    let status = command.status().map(sys::exit_code).unwrap_or(127);
                    std::process::exit(status);
                }
            }
            run::LaunchState::Deciding { .. } => {
                eprintln!("stoop: internal error before a command was resolved: {message}; refusing to guess");
                std::process::exit(125);
            }
            run::LaunchState::Running { key } => {
                let key = safe_workflow(&key);
                let detail = format!(
                    "internal error while {key} was running: {message}; command state is unknown"
                );
                eprintln!("stoop: {detail}");
                if run::env_switch("GITHUB_ACTIONS", true) {
                    eprintln!("::error title=stoop::{detail}; re-run the failed job; when using the stoop action, a re-run uses check mode");
                }
                std::process::exit(125);
            }
            run::LaunchState::Finished { status } => {
                eprintln!("stoop: internal error after the command finished: {message}; keeping its exit status {status}");
                std::process::exit(status);
            }
        }
    }));
}

#[cfg(unix)]
fn block_job_locked(state: &journal::JobState, reason: &str) -> Result<(), String> {
    #[cfg(feature = "fault-injection")]
    if reason == "OIDC request credentials passed"
        && std::env::var_os("STOOP_TEST_BLOCK_FAIL").is_some()
    {
        return Err("injected marker failure".into());
    }
    state.block_locked(reason.as_bytes())
}

fn run_and_record(o: Opts, enable_hooks: bool, started: std::time::Instant) -> i32 {
    let cwd = std::env::current_dir().unwrap_or_default();
    let root = run::root_for(&o, &cwd);
    let store = run::store_for(&o, &cwd, &root);
    let argv = o.argv.clone();
    let quiet = o.quiet;
    let always = o.always && !run::env_switch("STOOP_OFF", true);
    #[cfg(unix)]
    let shell = o.shell_key;
    let outcome = if enable_hooks {
        run::run_observed(o)
    } else {
        run::run_outcome(o, false)
    };
    #[cfg(feature = "fault-injection")]
    inject_after();
    #[cfg(unix)]
    if shell && !quiet && outcome.status == 0 && run::env_switch("GITHUB_ACTIONS", true) {
        ci::plan::receipt(&outcome);
    }
    let contribution = metrics::settle(&outcome, started, quiet);
    ledger::append(&outcome, &argv, &root, &cwd, started, contribution.as_ref());
    if always {
        metrics::note_job(contribution);
    } else {
        metrics::note(&store, contribution);
    }
    outcome.status
}

#[cfg(feature = "fault-injection")]
fn inject_before() {
    match std::env::var("STOOP_TEST_PANIC").as_deref() {
        Ok("idle") => panic!("injected idle panic"),
        Ok("during-command") => {
            std::thread::spawn(move || loop {
                if matches!(run::launch_state(), run::LaunchState::Running { .. }) {
                    panic!("injected during panic");
                }
                std::thread::yield_now();
            });
        }
        _ => {}
    }
}

#[cfg(feature = "fault-injection")]
fn inject_after() {
    if std::env::var("STOOP_TEST_PANIC").as_deref() == Ok("after") {
        panic!("injected after panic");
    }
}

fn stats_command(args: &[OsString]) -> i32 {
    let mut options = Opts::default();
    let mut json = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--json") if !json => json = true,
            Some("--store") if options.store.is_none() => {
                let Some(path) = args.next() else {
                    eprintln!("stoop: --store needs a value");
                    return 2;
                };
                options.store = Some(PathBuf::from(path));
            }
            _ => {
                eprintln!(
                    "stoop: unknown stats option {}",
                    run::safe(&arg.to_string_lossy())
                );
                return 2;
            }
        }
    }
    metrics::stats::print(&metrics::stats::store_path(&options), json);
    0
}

fn badge_command(args: &[OsString]) -> i32 {
    let mut options = Opts::default();
    let mut output: Option<PathBuf> = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--svg") if output.is_none() => {
                let Some(path) = args
                    .next()
                    .filter(|path| path.to_str().is_none_or(|value| !value.starts_with("--")))
                else {
                    eprintln!("stoop: --svg needs a file");
                    return 2;
                };
                output = Some(PathBuf::from(path));
            }
            Some("--store") if options.store.is_none() => {
                let Some(path) = args
                    .next()
                    .filter(|path| path.to_str().is_none_or(|value| !value.starts_with("--")))
                else {
                    eprintln!("stoop: --store needs a value");
                    return 2;
                };
                options.store = Some(PathBuf::from(path));
            }
            _ => {
                eprintln!(
                    "stoop: unknown badge option {}",
                    run::safe(&arg.to_string_lossy())
                );
                return 2;
            }
        }
    }
    let Some(output) = output else {
        eprintln!("stoop: badge needs --svg FILE");
        return 2;
    };
    let counters = match metrics::stats::last_30_days(&metrics::stats::store_path(&options)) {
        Ok(counters) => counters,
        Err(error) => {
            eprintln!(
                "stoop: cannot read local stats: {}",
                run::safe(&error.to_string())
            );
            return 1;
        }
    };
    let svg = match metrics::badge::render_local(counters) {
        Ok(svg) => svg,
        Err(error) => {
            eprintln!("stoop: cannot render badge: {error}");
            return 1;
        }
    };
    match std::fs::write(output, svg) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!(
                "stoop: cannot write badge: {}",
                run::safe(&error.to_string())
            );
            1
        }
    }
}

fn parse_whole_u64(value: &std::ffi::OsStr) -> Option<u64> {
    let text = value.to_str()?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn store_command(args: &[OsString]) -> i32 {
    const USAGE: &str = "stoop: store needs attest, verify, pack or merge";
    let Some(action) = args.first().and_then(|arg| arg.to_str()) else {
        eprintln!("{USAGE}");
        return 2;
    };
    if !matches!(action, "attest" | "verify" | "pack" | "merge") {
        eprintln!("{USAGE}");
        return 2;
    }
    let mut options = Opts::default();
    let mut scope = None;
    let mut into: Option<PathBuf> = None;
    let mut from: Option<PathBuf> = None;
    let mut min_seconds: Option<u64> = None;
    let mut max_bytes: Option<u64> = None;
    let mut key: Option<String> = None;
    let mut proof: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        let flag = args[i].to_str().unwrap_or("");
        let allowed = match flag {
            "--store" => true,
            "--scope" => matches!(action, "attest" | "verify"),
            "--key" => matches!(action, "pack" | "merge"),
            "--into" | "--min-seconds" | "--max-bytes" | "--outputs-store" | "--proof" => {
                action == "pack"
            }
            "--from" => action == "merge",
            _ => false,
        };
        if !allowed {
            eprintln!("stoop: unknown store option {}", safe_workflow(flag));
            return 2;
        }
        i += 1;
        let Some(value) = args.get(i) else {
            eprintln!("stoop: {flag} needs a value");
            return 2;
        };
        let duplicate = match flag {
            "--store" => options.store.replace(PathBuf::from(value)).is_some(),
            "--into" => into.replace(PathBuf::from(value)).is_some(),
            "--from" => from.replace(PathBuf::from(value)).is_some(),
            "--outputs-store" => options
                .outputs_store
                .replace(PathBuf::from(value))
                .is_some(),
            "--min-seconds" => match parse_whole_u64(value) {
                Some(seconds) => {
                    if seconds.checked_mul(1000).is_none() {
                        eprintln!("stoop: --min-seconds is too large");
                        return 2;
                    }
                    min_seconds.replace(seconds).is_some()
                }
                None => {
                    eprintln!("stoop: --min-seconds needs a whole number");
                    return 2;
                }
            },
            "--max-bytes" => match parse_whole_u64(value) {
                Some(bytes) => max_bytes.replace(bytes).is_some(),
                None => {
                    eprintln!("stoop: --max-bytes needs a whole number");
                    return 2;
                }
            },
            "--key" => {
                let Some(value) = value.to_str() else {
                    eprintln!("stoop: --key needs a UTF-8 value");
                    return 2;
                };
                if value.is_empty() {
                    eprintln!("stoop: --key must not be empty");
                    return 2;
                }
                key.replace(value.to_owned()).is_some()
            }
            "--proof" => {
                let Some(value) = value.to_str() else {
                    eprintln!("stoop: --proof needs a UTF-8 value");
                    return 2;
                };
                if !proof::is_proof_digest(value) {
                    eprintln!("stoop: --proof needs a proof digest");
                    return 2;
                }
                proof.replace(value.to_owned()).is_some()
            }
            _ => {
                let Some(value) = value.to_str() else {
                    eprintln!("stoop: --scope needs a UTF-8 value");
                    return 2;
                };
                scope.replace(value).is_some()
            }
        };
        if duplicate {
            eprintln!("stoop: {flag} given twice");
            return 2;
        }
        i += 1;
    }
    if action == "pack" && key.is_some() != proof.is_some() {
        eprintln!("stoop: --key and --proof must be used together");
        return 2;
    }
    if matches!(action, "pack" | "merge") {
        return relay_store_command(
            action,
            options,
            into,
            from,
            min_seconds.unwrap_or(0),
            max_bytes,
            key,
            proof,
        );
    }
    let Some(scope) = scope else {
        eprintln!("stoop: --scope is required");
        return 2;
    };
    // Preserve the selected path rather than canonicalizing it: the attestation
    // code must see and refuse a symlink at the store root.
    let cwd = std::env::current_dir().unwrap_or_default();
    let root = run::root_for(&options, &cwd);
    let selected = options
        .store
        .or_else(|| run::env_str("STOOP_STORE").map(PathBuf::from))
        .unwrap_or_else(|| root.join(".stoop"));
    let store = if selected.is_absolute() {
        selected
    } else {
        cwd.join(selected)
    };
    // Remove trailing separators and dot components without resolving symlinks.
    let store: PathBuf = store.components().collect();
    if action == "attest" {
        match attest::attest_store(&store, scope) {
            Ok(digest) => println!("stoop: store attested ({})", safe_workflow(&digest)),
            Err(reason) => println!("stoop: store not attested: {}", safe_workflow(&reason)),
        }
        0
    } else {
        match attest::verify_store(&store, scope) {
            Ok(verified) => {
                let origin = match (&verified.run_id, &verified.run_attempt, &verified.sha) {
                    (Some(run), attempt, sha) => format!(
                        " (run {}{}{})",
                        safe_workflow(run),
                        attempt
                            .as_ref()
                            .map(|attempt| format!(" attempt {}", safe_workflow(attempt)))
                            .unwrap_or_default(),
                        sha.as_ref()
                            .map(|sha| {
                                let short: String = sha.chars().take(12).collect();
                                format!(", commit {}", safe_workflow(&short))
                            })
                            .unwrap_or_default()
                    ),
                    _ => String::new(),
                };
                println!(
                    "stoop: store verified: recorded by {} on {} at {}{}",
                    safe_workflow(&verified.event),
                    safe_workflow(&verified.git_ref),
                    safe_workflow(&verified.issued_at),
                    origin
                );
                0
            }
            Err(reason) => {
                println!("stoop: store not trusted: {}", safe_workflow(&reason));
                1
            }
        }
    }
}

/// One line of counts for the proofs the path guard refused, by how each proof held the name and
/// the class of rule that named it. It never names a file: see `guard_diag`.
#[cfg(unix)]
fn report_guard_counts(counts: &guard_diag::Counts) {
    if !counts.is_empty() {
        println!("stoop: guard path refusals: {}", counts.render());
    }
}

/// `stoop store pack|merge`: the proofs a job hands to jobs on other refs, and the proofs it takes
/// from them. `pack` writes only into a directory that does not exist yet. It also copies the log
/// and output bundles the packed proofs name, from the outputs store the proofs were recorded with,
/// while proofs and bundles together stay within `max_bytes`.
#[allow(clippy::too_many_arguments)]
fn relay_store_command(
    action: &str,
    options: Opts,
    into: Option<PathBuf>,
    from: Option<PathBuf>,
    min_seconds: u64,
    max_bytes: Option<u64>,
    key: Option<String>,
    proof: Option<String>,
) -> i32 {
    #[cfg(unix)]
    let bundle_stores = (action == "pack").then(|| run::bundle_paths(&options));
    let cwd = std::env::current_dir().unwrap_or_default();
    let root = run::root_for(&options, &cwd);
    let selected = options
        .store
        .or_else(|| run::env_str("STOOP_STORE").map(PathBuf::from))
        .unwrap_or_else(|| root.join(".stoop"));
    let store_path = if selected.is_absolute() {
        selected
    } else {
        cwd.join(selected)
    };
    let store_path: PathBuf = store_path.components().collect();
    let store = proof::Store::new(store_path);
    if action == "pack" {
        let Some(into) = into else {
            eprintln!("stoop: store pack needs --into DIR");
            return 2;
        };
        match std::fs::symlink_metadata(&into) {
            Ok(_) => {
                eprintln!(
                    "stoop: {} already exists",
                    run::safe(&into.to_string_lossy())
                );
                return 2;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                eprintln!(
                    "stoop: cannot pack proofs: {}",
                    run::safe(&error.to_string())
                );
                return 1;
            }
        }
        #[cfg(unix)]
        {
            let guard = match capture_guard::Guard::from_process_env() {
                Ok(guard) => std::sync::Arc::new(guard),
                Err(error) => {
                    eprintln!("stoop: cannot pack proofs: {}", run::safe(&error));
                    return 1;
                }
            };
            let target = proof::Store::new(into.clone());
            let min_ms = min_seconds * 1000;
            if let (Some(key), Some(digest)) = (key.as_deref(), proof.as_deref()) {
                return match store.select_proof_for_relay(&target, key, digest, min_ms, &guard) {
                    Ok((kept, None)) => {
                        let _ = std::fs::remove_dir_all(&into);
                        println!(
                            "stoop: packed {} proofs under {} commands; left out {} shorter than {min_seconds} s and {} the secret guard refused ({} path, {} text)",
                            kept.proofs,
                            kept.keys,
                            kept.short,
                            kept.secret,
                            kept.secret_path,
                            kept.secret_text
                        );
                        report_guard_counts(&kept.path_counts);
                        0
                    }
                    Ok((kept, Some(selected_proof))) => {
                        let _ = std::fs::remove_file(into.join(".gitignore"));
                        let used = match proof_bytes(&into.join("proofs")) {
                            Ok(used) => used,
                            Err(error) => {
                                let _ = std::fs::remove_dir_all(&into);
                                eprintln!("stoop: cannot pack proofs: {}", run::safe(&error));
                                return 1;
                            }
                        };
                        if let Some(max) = max_bytes {
                            if used > max {
                                let _ = std::fs::remove_dir_all(&into);
                                eprintln!("stoop: cannot pack proofs: payload exceeds --max-bytes");
                                return 1;
                            }
                        }
                        match pack_selected_relay_bundles(
                            bundle_stores,
                            key,
                            &selected_proof,
                            &into,
                            max_bytes,
                            used,
                        ) {
                            Ok(packed) => {
                                if packed.left_out > 0
                                    || max_bytes.is_some_and(|max| {
                                        used.checked_add(packed.bytes)
                                            .is_none_or(|total| total > max)
                                    })
                                {
                                    let _ = std::fs::remove_dir_all(&into);
                                    eprintln!(
                                        "stoop: cannot pack proofs: named bundle did not fit"
                                    );
                                    return 1;
                                }
                                println!(
                                    "stoop: packed {} proofs under {} commands; left out {} shorter than {min_seconds} s and {} the secret guard refused ({} path, {} text)",
                                    kept.proofs,
                                    kept.keys,
                                    kept.short,
                                    kept.secret,
                                    kept.secret_path,
                                    kept.secret_text
                                );
                                report_guard_counts(&kept.path_counts);
                                if packed.bundles > 0 {
                                    println!(
                                        "stoop: packed {} bundles ({} bytes); left out {}",
                                        packed.bundles, packed.bytes, packed.left_out
                                    );
                                }
                                0
                            }
                            Err(reason) => {
                                let _ = std::fs::remove_dir_all(&into);
                                eprintln!("stoop: cannot pack proofs: {}", run::safe(&reason));
                                1
                            }
                        }
                    }
                    Err(error) => {
                        let _ = std::fs::remove_dir_all(&into);
                        eprintln!(
                            "stoop: cannot pack proofs: {}",
                            run::safe(&error.to_string())
                        );
                        1
                    }
                };
            }
            return match store.select_for_relay(&target, min_ms, &guard) {
                Ok(kept) => {
                    println!(
                        "stoop: packed {} proofs under {} commands; left out {} shorter than {min_seconds} s and {} the secret guard refused ({} path, {} text)",
                        kept.proofs,
                        kept.keys,
                        kept.short,
                        kept.secret,
                        kept.secret_path,
                        kept.secret_text
                    );
                    report_guard_counts(&kept.path_counts);
                    // A payload is proofs and bundles. The ignore file a store keeps for itself is
                    // no part of it, and the consumer refuses an entry it does not know.
                    let _ = std::fs::remove_file(into.join(".gitignore"));
                    if !kept.contents.is_empty() {
                        pack_relay_bundles(bundle_stores, &kept.contents, &into, max_bytes);
                    }
                    0
                }
                Err(error) => {
                    let _ = std::fs::remove_dir_all(&into);
                    eprintln!(
                        "stoop: cannot pack proofs: {}",
                        run::safe(&error.to_string())
                    );
                    1
                }
            };
        }
        #[cfg(not(unix))]
        {
            let _ = (into, min_seconds, max_bytes, key, proof);
            eprintln!("stoop: store pack needs Linux or macOS");
            return 1;
        }
    }
    let Some(from) = from else {
        eprintln!("stoop: store merge needs --from DIR");
        return 2;
    };
    let merged = match key {
        Some(key) => store.merge_peer(&from, &key),
        None => store.merge_relay(&from),
    };
    match merged {
        Ok(merged) => {
            println!(
                "stoop: merged {} new proofs under {} commands; refused {}",
                merged.proofs, merged.keys, merged.refused
            );
            0
        }
        Err(error) => {
            eprintln!(
                "stoop: cannot merge proofs: {}",
                run::safe(&error.to_string())
            );
            1
        }
    }
}

/// Copies the bundles the packed proofs name into the payload. Proofs without their bundles are
/// still worth sharing, so a failure here is reported and is not an error.
#[cfg(unix)]
fn pack_relay_bundles(
    stores: Option<Result<(PathBuf, PathBuf, PathBuf, bool), String>>,
    contents: &std::collections::BTreeSet<String>,
    into: &std::path::Path,
    max_bytes: Option<u64>,
) {
    let packed = stores
        .unwrap_or_else(|| Err("the stores were not resolved".into()))
        .and_then(|(root, proof_store, outputs, explicit)| {
            let used = proof_bytes(&into.join("proofs"))?;
            let budget = max_bytes.map_or(u64::MAX, |max| max.saturating_sub(used));
            outputs::pack_bundles(
                &root,
                &proof_store,
                &outputs,
                explicit,
                contents,
                into,
                budget,
            )
        });
    match packed {
        Ok(packed) => println!(
            "stoop: packed {} bundles ({} bytes); left out {}",
            packed.bundles, packed.bytes, packed.left_out
        ),
        Err(reason) => println!("stoop: no bundles packed: {}", run::safe(&reason)),
    }
}

/// Copies every bundle the single selected proof names, failing on any missing, invalid or
/// over-budget dependency.
#[cfg(unix)]
fn pack_selected_relay_bundles(
    stores: Option<Result<(PathBuf, PathBuf, PathBuf, bool), String>>,
    key: &str,
    proof: &proof::Proof,
    into: &std::path::Path,
    max_bytes: Option<u64>,
    used: u64,
) -> Result<outputs::PackedBundles, String> {
    let (root, proof_store, outputs, explicit) =
        stores.unwrap_or_else(|| Err("the stores were not resolved".into()))?;
    let budget = match max_bytes {
        Some(max) => max
            .checked_sub(used)
            .ok_or_else(|| "payload exceeds --max-bytes".to_owned())?,
        None => u64::MAX,
    };
    outputs::pack_selected_bundles(
        &root,
        &proof_store,
        &outputs,
        explicit,
        (key, proof),
        into,
        budget,
    )
}

/// The size of the proof files in a directory.
#[cfg(unix)]
fn proof_bytes(directory: &std::path::Path) -> Result<u64, String> {
    let mut total = 0u64;
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(format!("cannot read {}: {error}", directory.display())),
    };
    for entry in entries {
        let entry =
            entry.map_err(|error| format!("cannot read {}: {error}", directory.display()))?;
        let metadata = std::fs::symlink_metadata(entry.path())
            .map_err(|error| format!("cannot inspect {}: {error}", entry.path().display()))?;
        if metadata.file_type().is_file() {
            total = total
                .checked_add(metadata.len())
                .ok_or_else(|| "packed proof size overflow".to_owned())?;
        }
    }
    Ok(total)
}

/// `stoop outputs list|bundle`: what a CI integration publishes to its own storage. Both read
/// the proof store and outputs store the run used. `bundle` writes only into the directory it is
/// given, and verifies every file it copies.
fn outputs_command(args: &[OsString]) -> i32 {
    let Some(action) = args.first().and_then(|arg| arg.to_str()) else {
        eprintln!("stoop: outputs needs list or bundle");
        return 2;
    };
    if action != "list" && action != "bundle" {
        eprintln!("stoop: outputs needs list or bundle");
        return 2;
    }
    let mut options = Opts::default();
    let mut into: Option<PathBuf> = None;
    let mut content: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        let flag = args[i].to_str().unwrap_or("");
        if matches!(flag, "--store" | "--root" | "--outputs-store" | "--into") {
            if flag == "--into" && action != "bundle" {
                eprintln!("stoop: --into is for stoop outputs bundle only");
                return 2;
            }
            i += 1;
            let Some(value) = args.get(i) else {
                eprintln!("stoop: {flag} needs a value");
                return 2;
            };
            let slot = match flag {
                "--store" => &mut options.store,
                "--root" => &mut options.root,
                "--outputs-store" => &mut options.outputs_store,
                _ => &mut into,
            };
            if slot.replace(PathBuf::from(value)).is_some() {
                eprintln!("stoop: {flag} given twice");
                return 2;
            }
        } else if flag.starts_with("--") || action != "bundle" || content.is_some() {
            eprintln!("stoop: unknown outputs option {}", safe_workflow(flag));
            return 2;
        } else {
            content = Some(flag.strip_prefix("o-").unwrap_or(flag).to_owned());
        }
        i += 1;
    }
    let (root, proof_store, outputs, explicit) = match run::bundle_paths(&options) {
        Ok(paths) => paths,
        Err(error) => {
            eprintln!("stoop: {}", run::safe(&error));
            return 1;
        }
    };
    if action == "list" {
        return match outputs::list_bundles(&root, &proof_store, &outputs, explicit) {
            Ok(bundles) => {
                for bundle in bundles {
                    println!("{}\t{}\t{}", bundle.content, bundle.objects, bundle.bytes);
                }
                0
            }
            Err(error) => {
                eprintln!("stoop: {}", run::safe(&error));
                1
            }
        };
    }
    let (Some(content), Some(into)) = (content, into) else {
        eprintln!("stoop: outputs bundle needs a content digest and --into DIR");
        return 2;
    };
    match outputs::export_bundle(&root, &proof_store, &outputs, explicit, &content, &into) {
        Ok(bundle) => {
            println!(
                "stoop: bundled {} ({} objects, {} bytes)",
                bundle.content, bundle.objects, bundle.bytes
            );
            0
        }
        Err(error) => {
            eprintln!("stoop: {}", run::safe(&error));
            1
        }
    }
}

fn local_prune_requested(args: &[OsString]) -> bool {
    prune_flag_requested(args, "--local")
}

fn prune_flag_requested(args: &[OsString], requested: &str) -> bool {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == requested {
            return true;
        }
        let Some(flag) = arg.to_str() else {
            break;
        };
        if flag == "--" || !flag.starts_with("--") {
            break;
        }
        if matches!(
            flag,
            "--key"
                | "--root"
                | "--store"
                | "--restore"
                | "--outputs-store"
                | "--grace"
                | "--env"
                | "--ignore"
                | "--ignore-env"
                | "--env-mention-ignore"
                | "--max-age"
                | "--max-size"
                | "--probe"
                | "--sync"
                | "--status-fd"
        ) {
            let _ = args.next();
        }
    }
    false
}

#[cfg(windows)]
fn local_prune(_args: &[OsString]) -> i32 {
    eprintln!("stoop: prune --local is not available on Windows");
    2
}

#[cfg(not(windows))]
fn local_prune(args: &[OsString]) -> i32 {
    let mut options = Opts::default();
    let mut max_size = None;
    let mut local = false;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].to_str().unwrap_or("");
        if flag == "--local" {
            if local {
                eprintln!("stoop: --local given twice");
                return 2;
            }
            local = true;
            i += 1;
            continue;
        }
        if flag == "--quiet" {
            options.quiet = true;
            i += 1;
            continue;
        }
        if !matches!(flag, "--store" | "--root" | "--max-age" | "--max-size") {
            eprintln!("stoop: unknown local prune option {}", safe_workflow(flag));
            return 2;
        }
        i += 1;
        let Some(value) = args.get(i) else {
            eprintln!("stoop: {flag} needs a value");
            return 2;
        };
        match flag {
            "--store" => options.store = Some(PathBuf::from(value)),
            "--root" => options.root = Some(PathBuf::from(value)),
            "--max-age" | "--max-size" => {
                let parsed = value
                    .to_str()
                    .ok_or_else(|| format!("{flag} needs a UTF-8 value"))
                    .and_then(|value| {
                        if flag == "--max-age" {
                            run::parse_age(value)
                        } else {
                            gc::parse_size(value)
                        }
                    });
                match parsed {
                    Ok(value) if flag == "--max-age" => options.max_age = Some(value),
                    Ok(value) => max_size = Some(value),
                    Err(error) => {
                        eprintln!("stoop: {}", safe_workflow(&error));
                        return 2;
                    }
                }
            }
            _ => unreachable!(),
        }
        i += 1;
    }
    if !local {
        eprintln!("stoop: prune requires --local");
        return 2;
    }
    let cwd = std::env::current_dir().unwrap_or_default();
    let root = run::root_for(&options, &cwd);
    let selected = options
        .store
        .or_else(|| run::env_str("STOOP_STORE").map(PathBuf::from))
        .unwrap_or_else(|| root.join(".stoop"));
    let store = if selected.is_absolute() {
        selected
    } else {
        cwd.join(selected)
    };
    gc::prune(&store, options.max_age, max_size, &root);
    0
}

fn sync_for(o: &Opts) -> Result<sync::Remote, String> {
    if std::env::var("STOOP_PASS_SEALED").as_deref() == Ok("1") {
        return Err("git sync is disabled for managed shared passes".into());
    }
    let cwd = std::env::current_dir().unwrap_or_default();
    let root = run::root_for(o, &cwd);
    let spec = o
        .sync
        .clone()
        .or_else(|| run::env_str("STOOP_SYNC"))
        .ok_or("no remote configured: pass --sync git[:remote] or set STOOP_SYNC")?;
    let write = o.sync_write || run::env_flag("STOOP_SYNC_WRITE");
    sync::Remote::from_spec(&spec, &root, write)
}

fn store_for(o: &Opts) -> proof::Store {
    let cwd = std::env::current_dir().unwrap_or_default();
    let root = run::root_for(o, &cwd);
    proof::Store::new(run::store_for(o, &cwd, &root))
}

fn jobs_for(o: &Opts) -> job::JobStore {
    let cwd = std::env::current_dir().unwrap_or_default();
    let root = run::root_for(o, &cwd);
    job::JobStore::new(run::store_for(o, &cwd, &root))
}

// Only the check planner can decide whether this work is reusable. An outer
// recorder cannot observe the protected branch, the keyring or the guest.
fn check_invocation(argv: &[OsString]) -> bool {
    matches!(argv, [exe, verb, ..] if verb == "check"
        && std::path::Path::new(exe).file_name() == Some(OsStr::new("stoop")))
}

fn parse(args: &[OsString]) -> Result<(Opts, Vec<OsString>), String> {
    let mut o = Opts::default();
    let mut i = 0;
    while i < args.len() {
        // A word that is not UTF-8 is an ordinary word, unless it begins with "-": that marks an
        // option, which stoop refuses as an unknown option.
        let Some(a) = args[i].to_str() else {
            if args[i].as_encoded_bytes().starts_with(b"-") {
                return Err(format!(
                    "unknown option {}",
                    run::safe(&args[i].to_string_lossy())
                ));
            }
            break;
        };
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with("--") {
            break;
        }
        let mut val = |name: &str| -> Result<String, String> {
            i += 1;
            let raw = args.get(i).ok_or_else(|| format!("{name} needs a value"))?;
            raw.to_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{name} needs a UTF-8 value"))
        };
        match a {
            "--key" => o.key = Some(val("--key")?),
            "--root" => o.root = Some(PathBuf::from(val("--root")?)),
            "--store" => o.store = Some(PathBuf::from(val("--store")?)),
            "--restore" => {
                i += 1;
                let raw = args.get(i).ok_or("--restore needs a value")?;
                let value = raw.to_str().ok_or_else(|| {
                    format!(
                        "--restore {}: is not valid UTF-8",
                        run::safe(&raw.to_string_lossy())
                    )
                })?;
                o.restore.push(value.to_owned());
            }
            "--outputs-store" => o.outputs_store = Some(PathBuf::from(val("--outputs-store")?)),
            "--outputs" => o.prune_outputs = true,
            "--no-outputs" => o.no_outputs = true,
            "--grace" => o.grace = Some(run::parse_age(&val("--grace")?)?),
            "--env" => o.env.push(val("--env")?),
            "--identity-env" => o.identity_env.push(val("--identity-env")?),
            "--enable-ci-env" => o.enable_ci_env = true,
            "--ignore" => o.ignore.push(val("--ignore")?),
            "--no-record" => o.no_record = true,
            "--always" => {
                o.always = true;
                o.no_record = true;
            }
            "--allow-id-token" => o.allow_id_token = true,
            "--literal" => o.literal = true,
            "--observer" => {
                o.observer = match val("--observer")?.as_str() {
                    "auto" => run::Observer::Auto,
                    "overlay" => run::Observer::Overlay,
                    "ptrace" => run::Observer::Ptrace,
                    _ => return Err("--observer must be auto, overlay or ptrace".into()),
                };
            }
            "--allow-network" => o.allow_network = true,
            "--ignore-env" => o.ignore_env.push(val("--ignore-env")?),
            "--env-mention-ignore" => o.env_mention_ignore.push(val("--env-mention-ignore")?),
            "--no-learn-volatile" => o.no_learn_volatile = true,
            "--volatile" => o.volatile_forget = true,
            "--units" => return Err("--units was removed with unit mode".into()),
            "--caller-skips" => o.caller_skips = true,
            "--no-metrics" => o.no_metrics = true,
            "--max-age" => o.max_age = Some(run::parse_age(&val("--max-age")?)?),
            "--probe" => o.probes.push(val("--probe")?),
            "--sync" => o.sync = Some(val("--sync")?),
            "--sync-write" => o.sync_write = true,
            "--quiet" => o.quiet = true,
            "--status-fd" => {
                o.status_fd = Some(
                    val("--status-fd")?
                        .parse()
                        .map_err(|_| "--status-fd needs a descriptor number".to_string())?,
                )
            }
            _ => return Err(format!("unknown option {a}")),
        }
        i += 1;
    }
    Ok((o, args[i..].to_vec()))
}

/// `stoop sh {0}`: GitHub Actions hands over a script file for each `run:` step.
/// The file's name changes every time, so the key comes from its contents, and
/// the file itself is not an input.
fn shell_mode(o: &mut Opts, script: &OsStr, rest: &[OsString], started: std::time::Instant) -> i32 {
    #[cfg(unix)]
    let _receipt = ledger::begin_command();
    let body = match std::fs::read(script) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "stoop: cannot read {}: {e}",
                run::safe(&script.to_string_lossy())
            );
            return 2;
        }
    };
    let cwd = std::env::current_dir().unwrap_or_default();
    let root = run::root_for(o, &cwd);
    let matrix = match stepkey::runtime_identity(&o.identity_env) {
        Ok(matrix) => matrix,
        Err(error) => {
            o.identity_error = Some(error);
            None
        }
    };
    let shell_cwd = pathutil::cwd_key(&root, &cwd);
    let body_hash = blake3::hash(&body);
    if o.identity_error.is_none() {
        o.key = Some(stepkey::sh_key_from_hash(
            &body_hash,
            &shell_cwd,
            rest,
            matrix.as_deref(),
        ));
        o.shell_identity = Some(stepkey::ShellIdentity::new(
            &body_hash,
            shell_cwd,
            rest,
            matrix.clone(),
        ));
        o.shell_key = true;
    } else {
        o.key = None;
    }
    o.transient.push(script.to_string_lossy().into_owned());
    o.transient
        .push(pathutil::to_key(&root, std::path::Path::new(script)));
    o.mention = String::from_utf8_lossy(&body).into_owned();
    if gha::lint::calls_check(&o.mention) {
        o.always = true;
        o.no_record = true;
    }
    let mut argv: Vec<OsString> = vec![sys::bash()];
    argv.extend(
        ["--noprofile", "--norc", "-eo", "pipefail", "--"]
            .into_iter()
            .map(OsString::from),
    );
    argv.push(script.to_os_string());
    argv.extend(rest.iter().cloned());
    o.argv = argv;
    if o.identity_error.is_some() {
        set_panic_intent(PanicIntent::Run);
        return run_and_record(std::mem::take(o), false, started);
    }
    #[cfg(unix)]
    if !script_unchanged(script, &body) {
        eprintln!("stoop: shell script changed before launch; running without a proof");
        set_panic_intent(PanicIntent::Run);
        return run::plain(&o.argv, &o.pass_env);
    }
    let remote = if o.always { None } else { sync_for(o).ok() };
    let publishing = run::env_switch("GITHUB_ACTIONS", true)
        && !o.no_record
        && !run::env_switch("STOOP_NO_RECORD", true)
        && !run::env_switch("STOOP_OFF", true)
        && remote.as_ref().is_some_and(|remote| remote.write);
    if !publishing {
        set_panic_intent(PanicIntent::Run);
        return run_and_record(std::mem::take(o), false, started);
    }
    #[cfg(not(unix))]
    {
        eprintln!("stoop: job records are not published from Windows");
        set_panic_intent(PanicIntent::Run);
        run_and_record(std::mem::take(o), false, started)
    }
    #[cfg(unix)]
    {
        shell_publishing(
            o,
            &root,
            matrix.as_deref(),
            remote.as_ref(),
            script,
            &body,
            started,
        )
    }
}

#[cfg(unix)]
fn script_unchanged(script: &OsStr, mut expected: &[u8]) -> bool {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let Ok(mut file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(script)
    else {
        return false;
    };
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return false;
    }
    let mut buffer = [0u8; 8192];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return expected.is_empty(),
            Ok(count) if count <= expected.len() && buffer[..count] == expected[..count] => {
                expected = &expected[count..];
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            _ => return false,
        }
    }
}

#[cfg(unix)]
fn shell_publishing(
    o: &mut Opts,
    root: &std::path::Path,
    matrix: Option<&str>,
    remote: Option<&sync::Remote>,
    script: &OsStr,
    body: &[u8],
    started: std::time::Instant,
) -> i32 {
    set_panic_intent(PanicIntent::PublishingShell(None));
    let state = match journal::JobState::open() {
        Ok(state) => state,
        Err(error) => {
            eprintln!("stoop: cannot open job state: {}", safe_workflow(&error));
            return 2;
        }
    };
    let panic_state = std::sync::Arc::clone(&state);
    set_panic_intent(PanicIntent::PublishingShell(Some(std::sync::Arc::new(
        move || panic_state.try_block(b"internal error before command launch"),
    ))));
    let plain_state = std::sync::Arc::clone(&state);
    if !run::install_plain_guard(std::sync::Arc::new(move || {
        plain_state.block(b"unrecorded plain command")
    })) {
        eprintln!("stoop: cannot install job journal guard");
        return 2;
    }
    let lock = match state.lock() {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("stoop: cannot lock job journal: {}", safe_workflow(&error));
            return 2;
        }
    };
    let admitted = (|| -> Result<Option<String>, String> {
        if state.blocked()? {
            state.block_locked(b"job record already blocked")?;
            return Ok(None);
        }
        let reason = if !o.pass_env.is_empty() {
            Some("OIDC request credentials passed")
        } else if !crate::overlay::available() {
            Some("tracing is unavailable")
        } else {
            None
        };
        if let Some(reason) = reason {
            block_job_locked(&state, reason)?;
            warn_job_record(reason);
            return Ok(None);
        }
        let mut journal = match journal::Journal::open_in(root, matrix, &state) {
            Ok(Some(journal)) => journal,
            Ok(None) => {
                block_job_locked(&state, "job journal unavailable")?;
                return Ok(None);
            }
            Err(error) => {
                block_job_locked(&state, "job journal unavailable")?;
                warn_job_record(&error);
                return Ok(None);
            }
        };
        if journal.claim().is_some() {
            block_job_locked(&state, "overlapping job commands")?;
            warn_job_record("overlapping job commands");
            return Ok(None);
        }
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let claim = format!("{}-{stamp}", std::process::id());
        journal.set_claim(Some(claim.clone()));
        if let Err(error) = journal.before(o.key.as_deref().unwrap_or_default()) {
            block_job_locked(&state, "cannot save job journal")?;
            warn_job_record(&error);
            return Ok(None);
        }
        if !journal.eligible() {
            block_job_locked(&state, "job step does not match workflow")?;
            return Ok(None);
        }
        Ok(Some(claim))
    })();
    drop(lock);
    let claim = match admitted {
        Ok(claim) => claim,
        Err(error) => {
            eprintln!("stoop: cannot block job journal: {}", safe_workflow(&error));
            return 2;
        }
    };
    if !script_unchanged(script, body) {
        let reason = "job script changed before launch";
        if let Err(error) = state.block(reason.as_bytes()) {
            eprintln!("stoop: cannot block job journal: {}", safe_workflow(&error));
            return 2;
        }
        warn_job_record(reason);
        o.no_record = true;
        let cwd = std::env::current_dir().unwrap_or_default();
        let started = std::time::Instant::now();
        let status = run::plain(&o.argv, &o.pass_env);
        if matches!(run::launch_state(), run::LaunchState::Finished { .. }) {
            let outcome = run::Outcome {
                status,
                key: o.key.clone().unwrap_or_default(),
                how: run::How::Unrecorded(reason.into()),
                measure: Default::default(),
                report: run::Report {
                    decision: Some(run::Decision::Plain),
                    record: false,
                    full: run::env_switch("STOOP_FULL", true)
                        || run::env_switch("STOOP_SHADOW", true),
                    command_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
                    reason: reason.into(),
                    reason_code: "other",
                    ..run::Report::default()
                },
            };
            ledger::append(&outcome, &o.argv, root, &cwd, started, None);
        }
        return status;
    }
    let Some(claim) = claim else {
        return run_and_record(std::mem::take(o), false, started);
    };
    let proofs = store_for(o);
    let metric_store = proofs.path().to_path_buf();
    let jobs = jobs_for(o);
    o.defer_push = true;
    let cwd = std::env::current_dir().unwrap_or_default();
    let argv = o.argv.clone();
    let quiet = o.quiet;
    let outcome = run::run_outcome(std::mem::take(o), false);
    #[cfg(feature = "fault-injection")]
    inject_after();
    let contribution = metrics::settle(&outcome, started, quiet);
    ledger::append(&outcome, &argv, root, &cwd, started, contribution.as_ref());
    let finished = (|| -> Result<(), String> {
        let _lock = state.lock()?;
        if state.blocked()? {
            state.block_locked(b"job record already blocked")?;
            return Ok(());
        }
        let mut journal = match journal::Journal::reload_in(&state) {
            Ok(Some(journal)) => journal,
            Ok(None) => {
                block_job_locked(&state, "job journal disappeared")?;
                return Ok(());
            }
            Err(error) => {
                block_job_locked(&state, "cannot reload job journal")?;
                warn_job_record(&error);
                return Ok(());
            }
        };
        if journal.claim() != Some(claim.as_str()) || outcome.report.decision.is_none() {
            block_job_locked(&state, "job command was not journaled")?;
            return Ok(());
        }
        if let Err(error) = journal.after(&outcome, &jobs, &proofs, remote) {
            block_job_locked(&state, "cannot finish job journal")?;
            warn_job_record(&error);
        }
        Ok(())
    })();
    if let Err(error) = finished {
        warn_job_record(&error);
    }
    metrics::note(&metric_store, contribution);
    outcome.status
}

#[cfg(unix)]
fn warn_job_record(error: &str) {
    let message = plan::output::escape(&format!("stoop: job record not written: {error}"));
    eprintln!("{message}");
    if std::env::var_os("GITHUB_ACTIONS").is_some() {
        eprintln!("::warning::{message}");
    }
}

/// Refuses a `--status-fd` that cannot carry a report, before anything runs. Descriptors 0 to 2 are
/// the standard streams, and stdout is the protocol stream, so a report there would corrupt it. A
/// descriptor that is not open cannot be written, and closing it would abort the process.
#[cfg(unix)]
fn check_status_fd(fd: i32) -> Result<(), String> {
    if fd < 3 {
        return Err(format!(
            "--status-fd {fd} must be 3 or higher: 0, 1 and 2 are the standard streams"
        ));
    }
    // SAFETY: F_GETFD reads a descriptor's flags and changes nothing.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(format!(
            "--status-fd {fd} is not open: {}",
            std::io::Error::last_os_error()
        ));
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || flags & libc::O_ACCMODE == libc::O_RDONLY {
        return Err(format!("--status-fd {fd} is not writable"));
    }
    Ok(())
}

/// The MCP server hands a descriptor to its child, which Windows cannot do the same way.
#[cfg(windows)]
fn check_status_fd(_fd: i32) -> Result<(), String> {
    Err("--status-fd is not available on Windows".to_string())
}

/// Keeps the MCP server's status descriptor from every child: close-on-exec, set before any
/// child exists in this process.
#[cfg(unix)]
fn take_status_fd(fd: i32) -> Result<(), String> {
    // SAFETY: fcntl changes only this process's descriptor flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(format!(
            "--status-fd {fd}: cannot set close-on-exec: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn take_status_fd(_fd: i32) -> Result<(), String> {
    Ok(())
}
// A launch record is committed before any command can be started, including panic fallback.
// Failed delivery stops launch; a missing status stream is always an unknown outcome.
#[cfg(unix)]
static STATUS_LAUNCH: std::sync::Mutex<Option<(i32, bool)>> = std::sync::Mutex::new(None);

#[cfg(unix)]
fn announce_status_launch() {
    let mut state = STATUS_LAUNCH.lock().unwrap_or_else(|e| e.into_inner());
    let Some((fd, announced)) = state.as_mut() else {
        return;
    };
    if *announced {
        return;
    }
    let line = b"{\"event\":\"launched\"}\n";
    loop {
        // SAFETY: the descriptor belongs to this process until the final report closes it.
        let written = unsafe { libc::write(*fd, line.as_ptr().cast(), line.len()) };
        if written == line.len() as isize {
            *announced = true;
            return;
        }
        if written < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
        {
            continue;
        }
        drop(state);
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr().lock(),
            "stoop: cannot write launch status; refusing to start the command"
        );
        std::process::exit(2);
    }
}

#[cfg(windows)]
fn announce_status_launch() {}
#[cfg(unix)]
fn status_launch_announced() -> bool {
    STATUS_LAUNCH
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|(_, announced)| *announced)
}

#[cfg(windows)]
fn status_launch_announced() -> bool {
    false
}

/// `stoop run` for the MCP server. The decision goes to the status descriptor as one JSON line.
/// The command's stdout and stderr stay its own, and nothing parses them for a decision.
fn report_run(o: Opts, fd: i32, started: std::time::Instant) -> i32 {
    let always = o.always && !run::env_switch("STOOP_OFF", true);
    if let Err(error) = check_status_fd(fd) {
        eprintln!("stoop: {error}");
        return 2;
    }
    if let Err(error) = take_status_fd(fd) {
        eprintln!("stoop: {error}");
        return 2;
    }
    #[cfg(unix)]
    {
        *STATUS_LAUNCH.lock().unwrap_or_else(|e| e.into_inner()) = Some((fd, false));
    }
    if !o.literal {
        if let Err(error) = run::hook::parse(&o.argv) {
            eprintln!("stoop: {}", safe_workflow(&error));
            emit_decision(
                fd,
                serde_json::json!({"event":"result", "decision":"refused", "how":"refused", "key":null, "traced":null, "exit":2, "started":false, "reason":"invalid hook syntax; see stderr", "retry_safe":true}),
            );
            return 2;
        }
    }
    // Enabled sharing checks admission before reading hook records, including a missing socket.
    #[cfg(unix)]
    let precheck_hook = !always
        && std::env::var("STOOP_PASS_MODE").as_deref() != Ok("on")
        && pass::Client::configured().is_none();
    #[cfg(not(unix))]
    let precheck_hook = !always;
    if let Some(error) = precheck_hook.then(|| run::hook_refusal(&o)).flatten() {
        eprintln!("stoop: {error}");
        emit_decision(
            fd,
            serde_json::json!({"event":"result", "decision": "error", "how": "refused", "key": null, "traced": null, "exit": 2, "started": false, "reason": "hook refused; see stderr", "retry_safe": false}),
        );
        return 2;
    }
    let metric_store = metrics::stats::store_path(&o);
    let quiet = o.quiet;
    let outcome = run::run_observed(o);
    let contribution = metrics::settle(&outcome, started, quiet);
    let (decision, how, traced) = match &outcome.how {
        run::How::Skipped { .. } => ("skipped", "skipped", true),
        run::How::Recorded { .. } => ("ran", "recorded", true),
        run::How::Unrecorded(_) => ("ran", "unrecorded", true),
        run::How::Failed => ("ran", "failed", true),
        run::How::Untraced => ("ran", "untraced", false),
    };
    let started_command = status_launch_announced();
    let (decision, how) = if !started_command && decision == "ran" {
        ("error", "refused")
    } else {
        (decision, how)
    };
    let mut status = serde_json::json!({"event": "result", "decision": decision, "how": how, "key": outcome.key, "traced": traced, "exit": outcome.status, "started": started_command});
    if decision == "error" {
        status["reason"] = serde_json::json!("command refused before launch; see stderr");
        status["traced"] = serde_json::Value::Null;
    }
    if let run::How::Skipped {
        restored: Some(restored),
        ..
    } = &outcome.how
    {
        status["restored"] = serde_json::json!(restored);
    }
    emit_decision(fd, status);
    if always {
        metrics::note_job(contribution);
    } else {
        metrics::note(&metric_store, contribution);
    }
    outcome.status
}

/// Writes the decision line and closes the descriptor, which ends the server's read.
#[cfg(unix)]
fn emit_decision(fd: i32, value: serde_json::Value) {
    use std::io::Write;
    use std::os::unix::io::FromRawFd;
    // SAFETY: the MCP server handed this descriptor over for the decision alone. The file takes
    // ownership and closes it.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    if writeln!(file, "{value}").is_err() {
        let _ = writeln!(
            std::io::stderr().lock(),
            "stoop: cannot write status result; outcome is unknown"
        );
    }
}

#[cfg(windows)]
fn emit_decision(_fd: i32, _value: serde_json::Value) {}

/// The name of a proof is text. A name that is not UTF-8 names no proof, so none is removed.
fn proof_name(key: &OsStr) -> Option<String> {
    key.to_str().map(str::to_owned)
}

#[cfg(all(test, unix))]
mod forget_name_tests {
    use super::proof_name;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn a_non_utf8_proof_name_names_no_proof() {
        assert_eq!(proof_name(OsStr::new("cat-1")), Some("cat-1".to_string()));
        assert_eq!(proof_name(OsStr::from_bytes(b"\xff")), None);
    }
}

#[cfg(test)]
mod doctor_tests {
    use super::*;

    #[test]
    fn doctor_requires_an_overlay_proof_with_probe_content() {
        let mut proof: proof::Proof = serde_json::from_value(serde_json::json!({
            "created": 1, "argv": ["cat", "probe"], "env": {}, "view": "view",
            "provenance": trace::Provenance::overlay(),
            "inputs": [{"path": "probe", "id": format!("f:{}", blake3::hash(DOCTOR_PROBE).to_hex())}]
        })).unwrap();
        assert!(doctor_recorded_probe(&[proof.clone()], "overlay"));
        assert!(!doctor_recorded_probe(&[proof.clone()], "ptrace"));
        proof.inputs[0].id = "d".into();
        assert!(!doctor_recorded_probe(&[proof.clone()], "overlay"));
        proof.inputs[0].id = format!("f:{}", blake3::hash(b"wrong").to_hex());
        assert!(!doctor_recorded_probe(&[proof.clone()], "overlay"));
        proof.inputs[0].id = format!("f:{}", blake3::hash(DOCTOR_PROBE).to_hex());
        proof.view = None;
        assert!(!doctor_recorded_probe(&[proof.clone()], "overlay"));
        proof.view = Some("view".into());
        proof.provenance.as_mut().unwrap().version = 1;
        assert!(!doctor_recorded_probe(&[proof], "overlay"));
        assert!(!doctor_recorded_probe(&[], "overlay"));
    }

    #[test]
    fn doctor_requires_a_tracer_proof_for_the_fallback_probe() {
        let proof: proof::Proof = serde_json::from_value(serde_json::json!({
            "created": 1, "argv": ["cat", "probe"], "env": {},
            "provenance": trace::Provenance::current(),
            "inputs": [{"path": "probe", "id": format!("f:{}", blake3::hash(DOCTOR_PROBE).to_hex())}]
        })).unwrap();
        // The tracer only exists on Linux x86_64 and aarch64; elsewhere no proof is current.
        assert_eq!(
            doctor_recorded_probe(std::slice::from_ref(&proof), "ptrace"),
            trace::supported()
        );
        assert!(!doctor_recorded_probe(&[proof], "overlay"));
    }

    #[test]
    fn doctor_reports_startup_and_recording_failures() {
        assert_eq!(
            doctor_failure("stoop: run doctor: no proof yet\nstoop: not traced (overlay could not start: fuse-userns: denied); running without a proof\n"),
            "overlay could not start: fuse-userns: denied"
        );
        assert_eq!(
            doctor_failure("stoop: not recorded: mount teardown failed\n"),
            "mount teardown failed"
        );
        assert_eq!(
            doctor_failure("stoop: recorded 0 inputs\n"),
            "the probe did not produce an overlay proof with its content"
        );
        assert_eq!(doctor_command(&[OsString::from("extra")]), 2);
    }

    #[test]
    fn doctor_points_to_privacy_settings_when_mounts_are_refused() {
        assert!(doctor_needs_privacy_hint("mount exited with status 1"));
        assert!(doctor_needs_privacy_hint(
            "Operation not permitted (os error 1)"
        ));
        assert!(doctor_needs_privacy_hint("macOS denied Network Volumes"));
        assert!(!doctor_needs_privacy_hint(
            "another process is working in the checkout, and a mount over that folder would hide it"
        ));
    }
}

#[cfg(test)]
mod help_tests {
    use super::HELP;

    #[test]
    fn the_help_names_relevance_and_the_conservative_fallback() {
        let text = HELP.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(text.contains("STOOP_ENV_COUNT_ALL=1"), "{text}");
        assert!(text.contains("STOOP_ENV_SCAN_ALL is accepted"), "{text}");
        assert!(text.contains("--env NAME"), "{text}");
        assert!(text.contains("--enable-ci-env"), "{text}");
    }
}

#[cfg(test)]
mod ci_env_option_tests {
    use super::*;

    #[test]
    fn flag_enables_ci_environment_without_consuming_the_command() {
        let args = ["--enable-ci-env", "--", "echo", "hello"].map(OsString::from);
        let (opts, command) = parse(&args).unwrap();
        assert!(opts.enable_ci_env);
        assert_eq!(command, [OsString::from("echo"), OsString::from("hello")]);
        let (opts, _) = parse(&[OsString::from("echo")]).unwrap();
        assert!(!opts.enable_ci_env);
    }
}

#[cfg(test)]
mod workflow_reason_tests {
    #[test]
    fn store_reason_cannot_issue_workflow_commands() {
        let reason = "bad\n::error::x\n##[error]x\u{1b}";
        let line = format!("stoop: store not trusted: {}", super::safe_workflow(reason));
        assert_eq!(line.lines().count(), 1, "{line:?}");
        assert!(!line.contains("::error::x"), "{line:?}");
        assert!(!line.contains("##[error]x"), "{line:?}");
        assert!(!line.contains('\u{1b}'), "{line:?}");
    }

    #[test]
    fn removed_runtime_hooks_emit_one_notice_without_changing_version() {
        const CHILD: &str = "STOOP_TEST_REMOVED_RUNTIME_HOOKS";
        const NOTICE: &str =
            "stoop: STOOP_SHIMS has been removed; runtime hooks are no longer used";
        if std::env::var_os(CHILD).is_some() {
            assert_eq!(
                super::real_main(vec!["--version".into()], std::time::Instant::now()),
                0
            );
            return;
        }

        let run = |value: Option<&str>| {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "workflow_reason_tests::removed_runtime_hooks_emit_one_notice_without_changing_version",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("STOOP_SHIM_HOME", "relative")
                .env("STOOP_SHIM_DIAGNOSTIC", "1")
                .env_remove("STOOP_SHIMS");
            if let Some(value) = value {
                command.env("STOOP_SHIMS", value);
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            output
        };
        let baseline = run(None);
        let version = format!("stoop {}", env!("CARGO_PKG_VERSION"));
        assert!(String::from_utf8_lossy(&baseline.stdout).contains(&version));
        assert!(!String::from_utf8_lossy(&baseline.stderr).contains(NOTICE));
        for value in ["", "off", "node"] {
            let output = run(Some(value));
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert_eq!(stderr.matches(NOTICE).count(), 1, "{value:?}: {stderr}");
            assert_eq!(
                stderr.replace(&format!("{NOTICE}\n"), ""),
                String::from_utf8_lossy(&baseline.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains(&version));
        }
    }
}

#[cfg(test)]
mod prune_option_tests {
    use super::*;

    #[test]
    fn removed_shim_prune_exits_two_with_a_notice() {
        const CHILD: &str = "STOOP_TEST_REMOVED_SHIM_PRUNE";
        const NOTICE: &str = "stoop: prune --shims has been removed";
        if let Some(mode) = std::env::var_os(CHILD) {
            let mut args = vec!["prune".into(), "--shims".into()];
            if mode == "quiet" {
                args.push("--quiet".into());
            }
            assert_eq!(real_main(args, std::time::Instant::now()), 2);
            return;
        }
        let home =
            std::env::temp_dir().join(format!("stoop-removed-shim-prune-{}", std::process::id()));
        for mode in ["normal", "quiet"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "prune_option_tests::removed_shim_prune_exits_two_with_a_notice",
                    "--nocapture",
                ])
                .env(CHILD, mode)
                .env("STOOP_SHIM_HOME", &home)
                .env_remove("STOOP_SHIMS")
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{mode}: {stderr}");
            assert_eq!(stderr.matches(NOTICE).count(), 1, "{mode}: {stderr}");
        }
        assert!(!home.exists());
    }

    #[test]
    fn local_is_a_flag_not_an_option_operand() {
        let words = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(!local_prune_requested(&words(&["--store", "--local"])));
        assert!(!local_prune_requested(&words(&["--root", "--local"])));
        assert!(!local_prune_requested(&words(&["--", "--local"])));
        assert!(local_prune_requested(&words(&[
            "--store", "--local", "--local"
        ])));
    }
}

#[cfg(all(test, windows))]
mod windows_ci_tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    fn isolated(name: &str, mode: &str) -> Option<PathBuf> {
        const CHILD: &str = "STOOP_TEST_WINDOWS_CI_CHILD";
        if std::env::var_os(CHILD).is_some() {
            return None;
        }
        let dir = std::env::temp_dir().join(format!("stoop-win-ci-{}-{mode}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("sentinel"), "keep").unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_TEMP", &dir)
            .env("GITHUB_STEP_SUMMARY", dir.join("summary"))
            .env("STOOP_STORE", &dir)
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!dir.join("summary").exists());
        assert!(!dir.join("stoop").exists());
        assert_eq!(fs::read_to_string(dir.join("sentinel")).unwrap(), "keep");
        Some(dir)
    }

    #[test]
    fn summary_refuses_without_opening_files() {
        if let Some(dir) = isolated(
            "windows_ci_tests::summary_refuses_without_opening_files",
            "summary",
        ) {
            fs::remove_dir_all(dir).unwrap();
            return;
        }
        assert_eq!(
            real_main(vec!["summary".into()], std::time::Instant::now()),
            2
        );
    }

    #[test]
    fn local_prune_refuses_without_deleting() {
        if let Some(dir) = isolated(
            "windows_ci_tests::local_prune_refuses_without_deleting",
            "prune",
        ) {
            fs::remove_dir_all(dir).unwrap();
            return;
        }
        assert_eq!(
            real_main(
                vec![
                    "prune".into(),
                    "--local".into(),
                    "--max-size".into(),
                    "0".into()
                ],
                std::time::Instant::now()
            ),
            2
        );
    }
}
