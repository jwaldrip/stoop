# Overlay versus ptrace on GitHub-hosted Linux

Probe branch only. Do not merge. Measured commit: `e6848bec586164430f05d1fd7e937272a0fdf82e`. [Workflow run 48394240346](https://github.com/jwaldrip/stoop/actions/runs/48394240346) completed successfully on 2026-12-09.

## Verdicts

- **View-hash portability:** Cross-runner reuse failed on the fresh arm64 runner, but succeeded on the fresh x86_64 runner whose numeric root identities matched. The copied and re-cloned cases missed on both architectures. Each miss printed `stoop: run reuse-overlay: provenance changed`; all six ptrace controls skipped. The current view hash can prevent reuse, but this sample does not establish a miss on every fresh runner.
- **Input coverage:** Literal path-set inclusion failed for all four workloads on both architectures. Each architecture had 103 Cargo, 15 npm, 18 pytest and 20 make paths in ptrace inputs absent from overlay inputs. All but one per Cargo run were absent descendants of an overlay-recorded absent ancestor. The remaining Cargo path, `target/.rustc_info.json`, appeared in overlay priors with the same hash and in outputs, not inputs. This comparison alone does not establish whether those alternate records preserve reuse semantics.
- **Overhead:** In these single corpus runs, overlay took 2.98x to 25.74x native wall time across the four workloads. npm was 5.02x ptrace on x86_64 and 3.69x on arm64. The 20,000-file walk took 19.42x native on x86_64 and 34.93x on arm64. See the timing table for each result and the sampling limits.
- **Stock NFS:** Both runner images reported `nfs-common` as `not-installed`, had no `mount.nfs`, mounted all three observed roots through raw `mount(2)`, and recorded an `overlay-nfs` proof.
- **GitHub output hazard:** A literal `$GITHUB_OUTPUT` write reran because that environment variable changed. When the variable name was assembled dynamically, overlay recorded and then skipped the step; the replayed step output was empty. Ptrace refused to record the output write and executed both times.
- **Blob IDs:** For the same tracked file, ptrace recorded its Git blob ID and overlay recorded `oid: null` on both architectures.
- **Planner:** A local, attested job-record fixture planned the ptrace proof as `proved` and `skip`. It planned the genuine overlay proof as `proof-platform` and `run`, with `step 2: recorder too old: re-record`. The version check fired first; this run did not independently reach the tracer-name check.

## Method and limits

All measurements ran in GitHub Actions on `ubuntu-24.04` x86_64 and `ubuntu-24.04-arm`. The probe used the debug-profile `stoop` binary built from the measured commit. Corpus times include the command and any observer startup, recording and proof-writing overhead. Each workload ran once per mode, in native, ptrace, overlay order; these figures are not a distribution or a controlled benchmark of cache-order effects.

Cargo rebuilt stoop after `cargo clean -p stoop`, with dependency artifacts warm. The npm fixture used Jest 29.7.0 and ran `npm ci --offline` from a warmed npm cache, followed by Jest in-band. Pytest used the repository trial project generator and pinned pytest, with 12 modules and 36 passing cases; it did not run the trial driver's full scenario sequence. Make compiled and ran a C program with a tracked header dependency. The 20,000-file walk used `stat`, `open` and `read` on each small file.

The corpus runner prepended `~/.cargo/bin` and `~/.npm/bin` to PATH and used setup-python, selecting the checkout, `~/.cargo`, `~/.npm`, `~/.rustup` and `/opt/hostedtoolcache` as overlay roots. Comparisons normalize relative proof paths to the checkout and compare distinct path presence within those roots. They exclude paths outside the roots, including `/proc`, `/sys` and `/dev`, and compare inputs rather than priors or outputs. The `--allow-network` option was supplied to both observers; Cargo and npm were run offline after setup.

Every corpus observer run wrote a proof with the expected `ptrace-seccomp` or `overlay-nfs` provenance and executed a workload completion marker. The proof artifacts contain the workload input canaries. Each startup sample used a fresh key and wrote a proof; p95 is the nearest-rank 19th observation of 20.

## Corpus wall time and overhead

| Runner | Workload | Native s | Ptrace s | Overlay s | Overlay / native | Overlay / ptrace |
|---|---|---:|---:|---:|---:|---:|
| x86_64 | Cargo build | 16.421 | 84.754 | 48.869 | 2.98x | 0.58x |
| x86_64 | npm ci + Jest | 2.269 | 10.940 | 54.909 | 24.20x | 5.02x |
| x86_64 | pytest | 0.415 | 6.628 | 4.271 | 10.29x | 0.64x |
| x86_64 | make | 0.064 | 4.022 | 0.315 | 4.88x | 0.08x |
| arm64 | Cargo build | 21.540 | 109.033 | 81.731 | 3.79x | 0.75x |
| arm64 | npm ci + Jest | 2.172 | 15.156 | 55.894 | 25.74x | 3.69x |
| arm64 | pytest | 0.465 | 7.387 | 6.482 | 13.93x | 0.88x |
| arm64 | make | 0.064 | 6.241 | 0.465 | 7.24x | 0.07x |

| Runner | Metadata walk native s | Metadata walk overlay s | Overlay / native |
|---|---:|---:|---:|
| x86_64 | 0.715 | 13.891 | 19.42x |
| arm64 | 0.415 | 14.505 | 34.93x |

| Runner | Observer | Samples | Median s | p95 s |
|---|---|---:|---:|---:|
| x86_64 | ptrace | 20 | 0.214380 | 0.214480 |
| x86_64 | overlay | 20 | 0.314528 | 0.314668 |
| arm64 | ptrace | 20 | 0.264675 | 0.314933 |
| arm64 | overlay | 20 | 0.364784 | 0.364953 |

## Differential input paths

| Runner | Workload | Ptrace paths in roots | Overlay paths in roots | Ptrace-only paths | Overlay-only paths |
|---|---|---:|---:|---:|---:|
| x86_64 | Cargo build | 1187 | 1418 | 103 | 334 |
| x86_64 | npm ci + Jest | 347 | 788 | 15 | 456 |
| x86_64 | pytest | 570 | 603 | 18 | 51 |
| x86_64 | make | 43 | 37 | 20 | 14 |
| arm64 | Cargo build | 1178 | 1409 | 103 | 334 |
| arm64 | npm ci + Jest | 347 | 788 | 15 | 456 |
| arm64 | pytest | 570 | 603 | 18 | 51 |
| arm64 | make | 43 | 37 | 20 | 14 |

For both architectures, all 15 npm, 18 pytest and 20 make ptrace-only paths were recorded by ptrace as absent, and overlay recorded an absent ancestor. Cargo had 102 such absent descendants plus `target/.rustc_info.json`. The latter was a ptrace input; overlay saved the identical pre-write hash as a prior and the post-write hash as an output. An absent parent or a prior is not the same entry in the input set, so these remain literal path mismatches in the table.

The appendix lists up to 30 paths on each side for each workload and architecture. Complete lists and the underlying proof JSON are in the `overlay-probe-ubuntu-24.04` and `overlay-probe-ubuntu-24.04-arm` workflow artifacts, in each artifact's `results.json` and `stores/` directory.

## Cross-runner proof reuse

A seed job recorded both observers and verified each skipped on the same runner. Six separate fresh-runner jobs then downloaded those stores. The moved case copied the checkout into runner temp; the re-cloned case cloned the original local checkout back to the original path, restored its origin URL and checked out the measured commit. A statically linked command read the same tracked input in every case. The probe removed `STOOP_`, `GIT_`, `CARGO_` and `RUSTUP_` variables from the command environment and fixed PATH so changes in build-action environment did not masquerade as reuse failures.

| Runner | Scenario | Ptrace | Overlay | Overlay seed view | Overlay latest view |
|---|---|---|---|---|---|
| x86_64 | fresh | skip | skip | `1ea55051d97e` | `1ea55051d97e` |
| x86_64 | moved | skip | `provenance changed` | `1ea55051d97e` | `b09fb951e3a9` |
| x86_64 | recloned | skip | `provenance changed` | `1ea55051d97e` | `215b105286d0` |
| arm64 | fresh | skip | `provenance changed` | `67a98c0e4591` | `d7734d498ef2` |
| arm64 | moved | skip | `provenance changed` | `67a98c0e4591` | `c650e040c47f` |
| arm64 | recloned | skip | `provenance changed` | `67a98c0e4591` | `f42e748a8d74` |

View hashes in the table are the first 12 hexadecimal characters. For every overlay miss, the exact first diagnostic was `stoop: run reuse-overlay: provenance changed`. The x86_64 fresh seed and reader had identical root paths, device numbers and inode numbers. The arm64 fresh seed checkout was `(device 66305, inode 6565175)` and its reader checkout was `(device 2049, inode 6084828)`. Root identities for every case are in the `reuse-<runner>-<scenario>/reuse.json` artifacts.

At this revision `overlay_view` hashes each canonical root path and its device and inode, plus the hidden store path. The copied cases changed both the checkout path and hidden store path as well as identities. Dropping device and inode IDs is already decided; this measurement does not prove that change alone will make moved-checkout reuse work, and it does not test a revised hash.

## Stock NFS

| Runner | `nfs-common` | `mount.nfs` | Raw NFS mounts | Recorded observer |
|---|---|---|---:|---|
| x86_64 | not-installed | absent | 3 | overlay-nfs |
| arm64 | not-installed | absent | 3 | overlay-nfs |

The stock jobs did not install `nfs-common`. Each normal command executed, the overlay reported `stoop: mounted NFS with mount(2)` for each selected root, and its proof carried `overlay-nfs` provenance. No raw-mount error occurred in these runs.

## GitHub file-command outputs

| Runner | Case | First step output | Second step output | Body executions |
|---|---|---|---|---:|
| x86_64 | Overlay, direct variable | `seen` | `seen` | 2 |
| x86_64 | Overlay, dynamically assembled variable | `seen` | `(empty)` | 1 |
| x86_64 | Ptrace, direct variable | `seen` | `seen` | 2 |
| arm64 | Overlay, direct variable | `seen` | `seen` | 2 |
| arm64 | Overlay, dynamically assembled variable | `seen` | `(empty)` | 1 |
| arm64 | Ptrace, direct variable | `seen` | `seen` | 2 |

The direct overlay replay printed ``env `GITHUB_OUTPUT` changed`` and executed again. The dynamic case formed the variable name from `GITHUB` and `_OUTPUT`, recorded an overlay proof, then printed `stoop: skip` on replay; GitHub supplied an empty second-step output. Ptrace printed `stoop: not recorded: it wrote a GitHub Actions file command` on both attempts. These were real step outputs and runner-local witness files, not writes to a shared system of record.

## Blob IDs and planner

| Runner | Observer | Tracked input OID | Planner decision | Planner detail |
|---|---|---|---|---|
| x86_64 | ptrace | `sha1:cc06b730665e661fdbd472293db3398ff77da08e` | proved, skip | repository inputs match; outside inputs and environment are assumed |
| x86_64 | overlay | `null` | proof-platform, run | step 2: recorder too old: re-record |
| arm64 | ptrace | `sha1:cc06b730665e661fdbd472293db3398ff77da08e` | proved, skip | repository inputs match; outside inputs and environment are assumed |
| arm64 | overlay | `null` | proof-platform, run | step 2: recorder too old: re-record |

The OID test used a separate clean local Git fixture and compared ptrace's OID to `git rev-parse HEAD:tracked.txt`. The planner test adapted the repository's existing real-record fixture to run the overlay observer. Its Git remote, action API and OIDC token service were local test fixtures. It verified overlay provenance and a view hash, and retained the original ptrace positive control. The overlay proof used recorder version 1; the planner requires at least version 15. The actual refusal occurred at that version gate before the later tracer-name gate.

## Path samples

Paths below are the first 30 sorted paths in each set, or all paths when the set has fewer than 30. Absolute paths reflect the runner. See the workflow artifacts for every path and its proof identity.

### x86_64

#### Cargo build

Ptrace-only inputs (103 total):

- `/home/runner/work/stoop/stoop/.cargo/config`
- `/home/runner/work/stoop/stoop/.cargo/config.toml`
- `/home/runner/work/stoop/stoop/src/env_relevance/mod.rs`
- `/home/runner/work/stoop/stoop/src/gc/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/actions/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/context/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/expr/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/lint/shell/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/matrix/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/resolve/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/workflow/mod.rs`
- `/home/runner/work/stoop/stoop/src/gitprobe/mod.rs`
- `/home/runner/work/stoop/stoop/src/gittree/mod.rs`
- `/home/runner/work/stoop/stoop/src/http/mod.rs`
- `/home/runner/work/stoop/stoop/src/ignore/mod.rs`
- `/home/runner/work/stoop/stoop/src/input/mod.rs`
- `/home/runner/work/stoop/stoop/src/job/mod.rs`
- `/home/runner/work/stoop/stoop/src/journal/mod.rs`
- `/home/runner/work/stoop/stoop/src/ledger/mod.rs`
- `/home/runner/work/stoop/stoop/src/mcp/content/mod.rs`
- `/home/runner/work/stoop/stoop/src/mcp/exec/mod.rs`
- `/home/runner/work/stoop/stoop/src/mcp/scope/mod.rs`
- `/home/runner/work/stoop/stoop/src/mcp/server/mod.rs`
- `/home/runner/work/stoop/stoop/src/mcp/tools/mod.rs`
- `/home/runner/work/stoop/stoop/src/mcp/wire/mod.rs`
- `/home/runner/work/stoop/stoop/src/metrics/badge/mod.rs`
- `/home/runner/work/stoop/stoop/src/metrics/exclusion/mod.rs`
- `/home/runner/work/stoop/stoop/src/metrics/format/mod.rs`
- `/home/runner/work/stoop/stoop/src/metrics/identity/mod.rs`
- `/home/runner/work/stoop/stoop/src/metrics/job/mod.rs`

Overlay-only inputs (334 total):

- `/home/runner/.cargo/.global-cache`
- `/home/runner/.cargo/.package-cache`
- `/home/runner/.cargo/.package-cache-mutate`
- `/home/runner/.cargo/bin`
- `/home/runner/.cargo/registry/cache`
- `/home/runner/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f`
- `/home/runner/.cargo/registry/index`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/2`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/3`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/3/s`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/3/t`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ad`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ad/le`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ah`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ah/o-`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ar`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ar/ra`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/bl`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/bl/ak`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/cf`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/cf/g-`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/co`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/co/ns`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/cp`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/cp/uf`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/cr`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/cr/c3`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/en`

#### npm ci + Jest

Ptrace-only inputs (15 total):

- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/.bin/node`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/.bin/sh`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/.bin/watchman`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/jest-environment-`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/jest-environment-/home/runner/work/stoop/stoop/.probe-overlay-fixtures/npm/node_modules/jest-environment-node/build`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/jest-sequencer-`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/jest-sequencer-/home/runner/work/stoop/stoop/.probe-overlay-fixtures/npm/node_modules/@jest/test-sequencer/build`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/npm/tests/__snapshots__/sum.test.js.snap`
- `/home/runner/work/stoop/stoop/node_modules/.bin/node`
- `/home/runner/work/stoop/stoop/node_modules/.bin/sh`
- `/home/runner/work/stoop/stoop/node_modules/.bin/watchman`
- `/home/runner/work/stoop/stoop/node_modules/jest-environment-`
- `/home/runner/work/stoop/stoop/node_modules/jest-environment-/home/runner/work/stoop/stoop/.probe-overlay-fixtures/npm/node_modules/jest-environment-node/build`
- `/home/runner/work/stoop/stoop/node_modules/jest-sequencer-`
- `/home/runner/work/stoop/stoop/node_modules/jest-sequencer-/home/runner/work/stoop/stoop/.probe-overlay-fixtures/npm/node_modules/@jest/test-sequencer/build`

Overlay-only inputs (456 total):

- `/home/runner/.cargo`
- `/home/runner/.cargo/bin`
- `/home/runner/.npm/_cacache`
- `/home/runner/.npm/_cacache/content-v2`
- `/home/runner/.npm/_cacache/content-v2/sha512`
- `/home/runner/.npm/_cacache/content-v2/sha512/00`
- `/home/runner/.npm/_cacache/content-v2/sha512/00/6f`
- `/home/runner/.npm/_cacache/content-v2/sha512/01`
- `/home/runner/.npm/_cacache/content-v2/sha512/01/56`
- `/home/runner/.npm/_cacache/content-v2/sha512/01/dc`
- `/home/runner/.npm/_cacache/content-v2/sha512/04`
- `/home/runner/.npm/_cacache/content-v2/sha512/04/b2`
- `/home/runner/.npm/_cacache/content-v2/sha512/05`
- `/home/runner/.npm/_cacache/content-v2/sha512/05/27`
- `/home/runner/.npm/_cacache/content-v2/sha512/06`
- `/home/runner/.npm/_cacache/content-v2/sha512/06/ba`
- `/home/runner/.npm/_cacache/content-v2/sha512/06/bb`
- `/home/runner/.npm/_cacache/content-v2/sha512/07`
- `/home/runner/.npm/_cacache/content-v2/sha512/07/81`
- `/home/runner/.npm/_cacache/content-v2/sha512/08`
- `/home/runner/.npm/_cacache/content-v2/sha512/08/a2`
- `/home/runner/.npm/_cacache/content-v2/sha512/0a`
- `/home/runner/.npm/_cacache/content-v2/sha512/0a/65`
- `/home/runner/.npm/_cacache/content-v2/sha512/0b`
- `/home/runner/.npm/_cacache/content-v2/sha512/0b/1c`
- `/home/runner/.npm/_cacache/content-v2/sha512/0b/5b`
- `/home/runner/.npm/_cacache/content-v2/sha512/0c`
- `/home/runner/.npm/_cacache/content-v2/sha512/0c/0a`
- `/home/runner/.npm/_cacache/content-v2/sha512/0c/e4`
- `/home/runner/.npm/_cacache/content-v2/sha512/0d`

#### pytest

Ptrace-only inputs (18 total):

- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/src/__pycache__/__init__.cpython-312.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/src/__pycache__/common.cpython-312.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/src/__pycache__/only07.cpython-312.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/src/__pycache__/only08.cpython-312.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/src/__pycache__/partial.cpython-312.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/__pycache__/conftest.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_00/__pycache__/test_00.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_01/__pycache__/test_01.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_02/__pycache__/test_02.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_03/__pycache__/test_03.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_04/__pycache__/test_04.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_05/__pycache__/test_05.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_06/__pycache__/test_06.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_07/__pycache__/test_07.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_08/__pycache__/test_08.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_09/__pycache__/test_09.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_10/__pycache__/test_10.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_11/__pycache__/test_11.cpython-312-pytest-8.3.5.pyc`

Overlay-only inputs (51 total):

- `/home/runner/.cargo`
- `/home/runner/.npm`
- `/home/runner/.rustup`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/src/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_00/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_01/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_02/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_03/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_04/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_05/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_06/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_07/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_08/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_09/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_10/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_11/__pycache__`
- `/opt/hostedtoolcache`
- `/opt/hostedtoolcache/Python`
- `/opt/hostedtoolcache/Python/3.12.16`
- `/opt/hostedtoolcache/Python/3.12.16/x64`
- `/opt/hostedtoolcache/Python/3.12.16/x64/bin`
- `/opt/hostedtoolcache/Python/3.12.16/x64/lib/python3.12/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/x64/lib/python3.12/collections/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/x64/lib/python3.12/email/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/x64/lib/python3.12/encodings/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/x64/lib/python3.12/importlib/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/x64/lib/python3.12/importlib/metadata/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/x64/lib/python3.12/importlib/resources/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/x64/lib/python3.12/json/__pycache__`

#### make

Ptrace-only inputs (20 total):

- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/floatn-common.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/floatn.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/libc-header-start.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/long-double.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/stdio_lim.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/time64.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/timesize.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/FILE.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/__FILE.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/__fpos64_t.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/__fpos_t.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/__mbstate_t.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/cookie_io_functions_t.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/struct_FILE.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/typesizes.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/wordsize.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/gnu/stubs-64.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/gnu/stubs.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/sys/cdefs.h`

Overlay-only inputs (14 total):

- `/home/runner/.cargo`
- `/home/runner/.cargo/bin`
- `/home/runner/.npm`
- `/home/runner/.npm/bin`
- `/home/runner/.rustup`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/gnu`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/sys`
- `/opt/hostedtoolcache`
- `/opt/hostedtoolcache/Python`
- `/opt/hostedtoolcache/Python/3.12.16`
- `/opt/hostedtoolcache/Python/3.12.16/x64`
- `/opt/hostedtoolcache/Python/3.12.16/x64/bin`


### arm64

#### Cargo build

Ptrace-only inputs (103 total):

- `/home/runner/work/stoop/stoop/.cargo/config`
- `/home/runner/work/stoop/stoop/.cargo/config.toml`
- `/home/runner/work/stoop/stoop/src/env_relevance/mod.rs`
- `/home/runner/work/stoop/stoop/src/gc/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/actions/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/context/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/expr/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/lint/shell/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/matrix/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/resolve/mod.rs`
- `/home/runner/work/stoop/stoop/src/gha/workflow/mod.rs`
- `/home/runner/work/stoop/stoop/src/gitprobe/mod.rs`
- `/home/runner/work/stoop/stoop/src/gittree/mod.rs`
- `/home/runner/work/stoop/stoop/src/http/mod.rs`
- `/home/runner/work/stoop/stoop/src/ignore/mod.rs`
- `/home/runner/work/stoop/stoop/src/input/mod.rs`
- `/home/runner/work/stoop/stoop/src/job/mod.rs`
- `/home/runner/work/stoop/stoop/src/journal/mod.rs`
- `/home/runner/work/stoop/stoop/src/ledger/mod.rs`
- `/home/runner/work/stoop/stoop/src/mcp/content/mod.rs`
- `/home/runner/work/stoop/stoop/src/mcp/exec/mod.rs`
- `/home/runner/work/stoop/stoop/src/mcp/scope/mod.rs`
- `/home/runner/work/stoop/stoop/src/mcp/server/mod.rs`
- `/home/runner/work/stoop/stoop/src/mcp/tools/mod.rs`
- `/home/runner/work/stoop/stoop/src/mcp/wire/mod.rs`
- `/home/runner/work/stoop/stoop/src/metrics/badge/mod.rs`
- `/home/runner/work/stoop/stoop/src/metrics/exclusion/mod.rs`
- `/home/runner/work/stoop/stoop/src/metrics/format/mod.rs`
- `/home/runner/work/stoop/stoop/src/metrics/identity/mod.rs`
- `/home/runner/work/stoop/stoop/src/metrics/job/mod.rs`

Overlay-only inputs (334 total):

- `/home/runner/.cargo/.global-cache`
- `/home/runner/.cargo/.package-cache`
- `/home/runner/.cargo/.package-cache-mutate`
- `/home/runner/.cargo/bin`
- `/home/runner/.cargo/registry/cache`
- `/home/runner/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f`
- `/home/runner/.cargo/registry/index`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/2`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/3`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/3/s`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/3/t`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ad`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ad/le`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ah`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ah/o-`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ar`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ar/ra`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/bl`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/bl/ak`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/cf`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/cf/g-`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/co`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/co/ns`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/cp`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/cp/uf`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/cr`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/cr/c3`
- `/home/runner/.cargo/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/en`

#### npm ci + Jest

Ptrace-only inputs (15 total):

- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/.bin/node`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/.bin/sh`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/.bin/watchman`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/jest-environment-`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/jest-environment-/home/runner/work/stoop/stoop/.probe-overlay-fixtures/npm/node_modules/jest-environment-node/build`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/jest-sequencer-`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/node_modules/jest-sequencer-/home/runner/work/stoop/stoop/.probe-overlay-fixtures/npm/node_modules/@jest/test-sequencer/build`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/npm/tests/__snapshots__/sum.test.js.snap`
- `/home/runner/work/stoop/stoop/node_modules/.bin/node`
- `/home/runner/work/stoop/stoop/node_modules/.bin/sh`
- `/home/runner/work/stoop/stoop/node_modules/.bin/watchman`
- `/home/runner/work/stoop/stoop/node_modules/jest-environment-`
- `/home/runner/work/stoop/stoop/node_modules/jest-environment-/home/runner/work/stoop/stoop/.probe-overlay-fixtures/npm/node_modules/jest-environment-node/build`
- `/home/runner/work/stoop/stoop/node_modules/jest-sequencer-`
- `/home/runner/work/stoop/stoop/node_modules/jest-sequencer-/home/runner/work/stoop/stoop/.probe-overlay-fixtures/npm/node_modules/@jest/test-sequencer/build`

Overlay-only inputs (456 total):

- `/home/runner/.cargo`
- `/home/runner/.cargo/bin`
- `/home/runner/.npm/_cacache`
- `/home/runner/.npm/_cacache/content-v2`
- `/home/runner/.npm/_cacache/content-v2/sha512`
- `/home/runner/.npm/_cacache/content-v2/sha512/00`
- `/home/runner/.npm/_cacache/content-v2/sha512/00/6f`
- `/home/runner/.npm/_cacache/content-v2/sha512/01`
- `/home/runner/.npm/_cacache/content-v2/sha512/01/56`
- `/home/runner/.npm/_cacache/content-v2/sha512/01/dc`
- `/home/runner/.npm/_cacache/content-v2/sha512/04`
- `/home/runner/.npm/_cacache/content-v2/sha512/04/b2`
- `/home/runner/.npm/_cacache/content-v2/sha512/05`
- `/home/runner/.npm/_cacache/content-v2/sha512/05/27`
- `/home/runner/.npm/_cacache/content-v2/sha512/06`
- `/home/runner/.npm/_cacache/content-v2/sha512/06/ba`
- `/home/runner/.npm/_cacache/content-v2/sha512/06/bb`
- `/home/runner/.npm/_cacache/content-v2/sha512/07`
- `/home/runner/.npm/_cacache/content-v2/sha512/07/81`
- `/home/runner/.npm/_cacache/content-v2/sha512/08`
- `/home/runner/.npm/_cacache/content-v2/sha512/08/a2`
- `/home/runner/.npm/_cacache/content-v2/sha512/0a`
- `/home/runner/.npm/_cacache/content-v2/sha512/0a/65`
- `/home/runner/.npm/_cacache/content-v2/sha512/0b`
- `/home/runner/.npm/_cacache/content-v2/sha512/0b/1c`
- `/home/runner/.npm/_cacache/content-v2/sha512/0b/5b`
- `/home/runner/.npm/_cacache/content-v2/sha512/0c`
- `/home/runner/.npm/_cacache/content-v2/sha512/0c/0a`
- `/home/runner/.npm/_cacache/content-v2/sha512/0c/e4`
- `/home/runner/.npm/_cacache/content-v2/sha512/0d`

#### pytest

Ptrace-only inputs (18 total):

- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/src/__pycache__/__init__.cpython-312.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/src/__pycache__/common.cpython-312.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/src/__pycache__/only07.cpython-312.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/src/__pycache__/only08.cpython-312.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/src/__pycache__/partial.cpython-312.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/__pycache__/conftest.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_00/__pycache__/test_00.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_01/__pycache__/test_01.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_02/__pycache__/test_02.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_03/__pycache__/test_03.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_04/__pycache__/test_04.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_05/__pycache__/test_05.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_06/__pycache__/test_06.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_07/__pycache__/test_07.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_08/__pycache__/test_08.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_09/__pycache__/test_09.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_10/__pycache__/test_10.cpython-312-pytest-8.3.5.pyc`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_11/__pycache__/test_11.cpython-312-pytest-8.3.5.pyc`

Overlay-only inputs (51 total):

- `/home/runner/.cargo`
- `/home/runner/.npm`
- `/home/runner/.rustup`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/src/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_00/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_01/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_02/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_03/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_04/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_05/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_06/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_07/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_08/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_09/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_10/__pycache__`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/pytest/tests/group_11/__pycache__`
- `/opt/hostedtoolcache`
- `/opt/hostedtoolcache/Python`
- `/opt/hostedtoolcache/Python/3.12.16`
- `/opt/hostedtoolcache/Python/3.12.16/arm64`
- `/opt/hostedtoolcache/Python/3.12.16/arm64/bin`
- `/opt/hostedtoolcache/Python/3.12.16/arm64/lib/python3.12/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/arm64/lib/python3.12/collections/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/arm64/lib/python3.12/email/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/arm64/lib/python3.12/encodings/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/arm64/lib/python3.12/importlib/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/arm64/lib/python3.12/importlib/metadata/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/arm64/lib/python3.12/importlib/resources/__pycache__`
- `/opt/hostedtoolcache/Python/3.12.16/arm64/lib/python3.12/json/__pycache__`

#### make

Ptrace-only inputs (20 total):

- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/floatn-common.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/floatn.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/libc-header-start.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/long-double.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/stdio_lim.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/time64.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/timesize.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/FILE.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/__FILE.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/__fpos64_t.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/__fpos_t.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/__mbstate_t.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/cookie_io_functions_t.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/types/struct_FILE.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/typesizes.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits/wordsize.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/gnu/stubs-lp64.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/gnu/stubs.h`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/sys/cdefs.h`

Overlay-only inputs (14 total):

- `/home/runner/.cargo`
- `/home/runner/.cargo/bin`
- `/home/runner/.npm`
- `/home/runner/.npm/bin`
- `/home/runner/.rustup`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/bits`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/gnu`
- `/home/runner/work/stoop/stoop/.probe-overlay-fixtures/make/include/sys`
- `/opt/hostedtoolcache`
- `/opt/hostedtoolcache/Python`
- `/opt/hostedtoolcache/Python/3.12.16`
- `/opt/hostedtoolcache/Python/3.12.16/arm64`
- `/opt/hostedtoolcache/Python/3.12.16/arm64/bin`

