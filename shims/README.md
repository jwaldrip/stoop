# Runtime shims

Runtime shims add observations to a recording tracer. An observed environment name can make a proof more restrictive. A damaged event stream or a file read missing from the trace refuses the recording. Hook events never create file inputs and never make a proof less restrictive.

Linux x86-64 and arm64 use ptrace. macOS uses DTrace only with `STOOP_MACOS_TRACE=dtrace`. Windows and macOS without DTrace run untraced. `STOOP_SHIM_DIAGNOSTIC=1` can report hook observations on an untraced host, but it never records a proof. `--no-record` does not inject hooks.

No real runtime is enabled by default until its correctness, transparency and performance gates pass. On macOS, fail-closed handling of writes through aliases to the install folder is also a prerequisite for enabling any runtime by default. That work is tracked in [issue #227](https://github.com/jwaldrip/stoop/issues/227).

On Linux, a traced `recvmsg` or `recvmmsg` may receive file descriptors. Stoop can keep a runtime-hook proof after such a call only when every file and directory in the install is on ext4 and every hook file has an intact read lease through post-run verification. The lease cannot be acquired while a writable descriptor exists; a later write-open or truncate breaks it. The check uses the filesystem type and magic of each pinned descriptor. Layered filesystems such as overlay and FUSE filesystems, including bindfs, are refused for this case; an unknown filesystem is refused too. Kernel bind mounts of ext4 remain ext4. A broken lease refuses the proof even when no descriptor was received. The separate ancestor-directory swap boundary is tracked in [issue #247](https://github.com/jwaldrip/stoop/issues/247).

## Controls

- `STOOP_SHIMS` selects the default set when unset, `1`, `on` or `default`; `0`, `off`, `false` or `no` disables hooks. A comma-separated list selects runtime IDs, and `default` in a list expands to the default set. An invalid value disables hooks for the run and produces one warning.
- `STOOP_SHIM_HOME` overrides the per-user installation and run directory.
- `STOOP_SHIM_DIAGNOSTIC=1` runs supported hooks for an untraced diagnostic.
- Debug builds provide `STOOP_SHIMS=fake` as a reference emitter, not an automatically injected runtime. On Unix, call `shims/protocol/emit.sh` directly. The Windows diagnostic uses a Rust test emitter. The launch supplies `STOOP_SHIM_EVENTS` and `STOOP_SHIM_RUN` to the child. `STOOP_SHIM_KEEP_EVENTS=1` retains debug event files for inspection. `STOOP_SHIM_FAULT` and the fault-injection-only `STOOP_TEST_TRACE_DROP` are test controls.
- `stoop prune --shims` removes installs not referenced by live or uncertain runs. Installs are otherwise retained because a surviving process may still use one.

Explicit mentions of `STOOP_SHIM*` controls count toward environment relevance. `--ignore-env NAME` overrides a hook observation or explicit mention; `--env NAME` forces that same name to count even when it is also ignored. Event files contain names, never environment values.

## Adding a runtime

1. Register the runtime in `src/shim/runtimes/` with deterministic assets and a plan that chains any user-provided settings. Keep `default_on` false until all gates pass. Compile-time or compiler-wrapper injection is allowed only when the wrapped subcommand is classified with certainty from argv as test-like. Never inject into build, install, release, publish, run or pack subcommands. The injected compilation's output must never be a recorded or restorable output. If the subcommand cannot be classified, do not inject.
   Declare the runtime module in `src/shim/runtimes/mod.rs` and replace its `stub!` entry with the module's `RUNTIME`.

   Prefer runtime environment injection over PATH shims so absolute executable paths and child processes are covered. Preserve displaced values in `STOOP_SHIM_ORIG_<VAR>` when the hook must replace a variable. The installed assets are read-only; the per-launch event folder is private and excluded from proof inputs.
2. When loaded but unable to record, issue a beacon before the program receives any further observation, then preserve the program's behavior. When neither the record nor the beacon can be made, raise instead of returning from the hooked operation, and stop the program at startup. On Unix the events directory must be owned by the effective user with mode `0700`; on Windows it must exist.
3. Preserve arguments, output, return values, errors and the user's existing runtime configuration. Write value observations before returning them, suppress the hook's own I/O and avoid writing in the install folder. Start a separate event file after a fork or in a worker. The existing Node and Python hooks do not yet implement this beacon and write-ahead contract and remain opt-in.
4. Add `tests/shim_<id>.rs` using `tests/common/shim.rs`. Cover root, child and grandchild loading; observed file and dynamic environment reads; enumeration versus a normal spawn; a deliberately dropped tracer read; a hook bypass that the tracer still sees; transparent output; inert entry points; fork behavior where applicable; and a representative tool that still skips. Exercise each supported host and runtime version. Required capabilities must fail the test instead of being silently skipped.
5. Add a path-filtered `.github/workflows/shim-<id>.yml` using the template below. Include an artifact-rebuild comparison when compiled shim assets are committed.
6. Measure under the recording tracer against `STOOP_SHIMS=0`: the median startup cost for 50 trivial processes, and the throughput ratio for 10,000 distinct file reads. Startup may add at most 20 ms for Node, Bun, Python, Ruby, Perl, PHP, Lua and R, or 150 ms for JVM and BEAM. The throughput ratio must be at most 1.15. Core session setup has a 5 ms median budget. A runtime over budget remains opt-in.

`ShimFixture::new`, `write`, `run`, `explain` and `events` provide a local root, proof store and shim home. `require(id, program)` fails for a missing program when `STOOP_REQUIRE_SHIM_<ID>` is set, otherwise it reports a skip. `tracer()` fails for unavailable DTrace when `STOOP_REQUIRE_DTRACE` is set. `events` uses the debug-only event retention control.

## Event protocol v2

An instance writes `<events>/<pid>-<instance>.ndjson`, with at least 64 random instance bits in hex. Create it exclusively for append with close-on-exec and no symlink following, mode `0600`, and verify its identity. Each JSON object is one line of at most 65,536 bytes. The first write is `hello` with `v:2`, `seq:0`, the run token, runtime and process identities, and a `sync` flag. Remaining sequence numbers are contiguous and written in order. The reader also accepts v1 during the transition.

Send `env` for get, has, enum, set or unset; `file` for open, stat, lstat, access, readlink, readdir or realpath; `spawn` for a process; `cap` when the 65,536-file reporting limit is reached; and `lost` or `fault` when evidence is incomplete. Encode non-UTF-8 names and paths as hexadecimal `namex` or `px`. File paths are absolute and resolved lexically at call time, with `ok` indicating success. A synchronous emitter may end without `bye`; an asynchronous emitter requires `bye`. When present, `bye` must be the last record. Deduplicate events per instance. At 4,096 distinct environment names, report lost evidence.

A loaded hook that cannot record makes a stat-family lookup for `.stoop-hook-beacon-<runtime>-<kind>` in its entry file's directory. The kinds are `controls`, `declined`, `start` and `lost`. The lookup needs neither a writable events directory nor run controls. The tracer records it and collection refuses the proof. If the lookup itself cannot be issued, the hook must stop or raise instead of returning an unrecorded observation.

The reader refuses empty streams, malformed or truncated records, invalid headers, missing or duplicate sequence numbers, records after `bye`, unknown event kinds or operations, `lost`, `fault`, missing asynchronous `bye`, unexpected directory entries, and reader limit violations. A synchronous stream without `bye`, `cap` and extra fields in known records are permitted. The reader limits are 100,000 files, 64 MiB per file and 512 MiB total. Completed streams must reside on a supported local filesystem. `protocol/good.ndjson` and `protocol/bad-*.ndjson` are reference vectors.

## Workflow template

This example is for a Node runtime slice. Replace `node`, versions and setup action for another runtime. Omit the Windows job only when the runtime has no Windows diagnostic support. Keep every shared path in the filter. The commands are unwrapped because these tests launch a tracer; wrapping them would nest tracers.

```yaml
name: Shim node
on:
  pull_request:
    paths: &shim_node_paths
      - 'shims/node/**'
      - 'src/shim/**'
      - 'src/trace/**'
      - 'src/run.rs'
      - 'src/env_relevance.rs'
      - 'src/ignore.rs'
      - 'src/units/attribution.rs'
      - 'tests/shim_node.rs'
      - 'tests/common/**'
      - 'Cargo.toml'
      - 'Cargo.lock'
      - '.github/workflows/shim-node.yml'
  push:
    branches: [main]
    paths: *shim_node_paths
permissions:
  contents: read
jobs:
  linux:
    strategy:
      fail-fast: false
      matrix:
        runner: [ubuntu-latest, ubuntu-24.04-arm]
        node: ['18', '26']
    runs-on: ${{ matrix.runner }}
    env:
      STOOP_REQUIRE_SHIM_NODE: '1'
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: Swatinem/rust-cache@v2
      - uses: actions/setup-node@v4
        with:
          node-version: ${{ matrix.node }}
      - name: Runtime integration
        # stoop: unwrapped -- these tests start stoop's tracer, which cannot run under another tracer
        run: cargo test --features fault-injection --test shim_node -- --nocapture
  macos:
    runs-on: macos-latest
    env:
      STOOP_REQUIRE_SHIM_NODE: '1'
      STOOP_MACOS_TRACE: dtrace
      STOOP_REQUIRE_DTRACE: '1'
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: Swatinem/rust-cache@v2
      - uses: actions/setup-node@v4
        with:
          node-version: '26'
      - name: DTrace integration
        # stoop: unwrapped -- these tests start stoop's tracer, which cannot run under another tracer
        run: cargo test --features fault-injection --test shim_node -- --nocapture --test-threads=1
  windows:
    runs-on: windows-latest
    env:
      STOOP_REQUIRE_SHIM_NODE: '1'
      STOOP_SHIM_DIAGNOSTIC: '1'
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: Swatinem/rust-cache@v2
      - uses: actions/setup-node@v4
        with:
          node-version: '26'
      - name: Untraced diagnostic
        # stoop: unwrapped -- Windows has no recording tracer for a surrounding stoop run
        run: cargo test --features fault-injection --test shim_node -- --nocapture
  budget:
    runs-on: ubuntu-latest
    env:
      STOOP_REQUIRE_SHIM_NODE: '1'
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: Swatinem/rust-cache@v2
      - uses: actions/setup-node@v4
        with:
          node-version: '26'
      - name: Runtime budget
        # stoop: unwrapped -- these tests start stoop's tracer, which cannot run under another tracer
        run: cargo test --release --test shim_node -- --ignored --nocapture
```

For a slice with committed compiled assets, add an artifact-rebuild job that regenerates them with the documented toolchain and fails if the resulting bytes differ from the committed files.
