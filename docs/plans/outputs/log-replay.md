# Recorded log replay

## Decisions

1. On Unix, an eligible successful traced run captures stdout and stderr when neither is a terminal and outputs are enabled. Capture does not depend on the output store being available. Hooked runs, terminal runs, Windows and runs opted out with `--no-outputs` or `STOOP_NO_OUTPUTS=1` capture no log. Named `--restore` roots can still be captured when automatic outputs are disabled.
2. The log is a required output for a capturing run. A skip reads and verifies it, then replays it. A missing, evicted, unreachable or refused log makes the command run again. An empty log needs no stored object or fetch.
3. A log is a separate compressed object, never part of a file-output bundle. Identical output sets with different logs share one bundle. Compression does not provide confidentiality: logs are plaintext in the outputs store and shared caches.
4. Retain the first 1 MiB and last 3 MiB. Replay prints `stoop: N bytes of the log left out here` for the omitted middle, including under `--quiet`.
5. Reject a log containing a NUL byte or either `::add-mask::` or `##[add-mask]` anywhere, case-insensitively. The full captured-file secret guard checks retained bytes for secret-named environment values and common credential shapes. `STOOP_CAPTURE_ALLOW` can exempt `stoop:log` from that guard. Refusal says `stoop: log not stored: REASON`; a capturing run then reruns. A child holding a stream open beyond the two-second drain or a reader closing early also prevents storage.
6. Replay sends chunks to the real stdout and stderr in recorded order. The order between separate pipes is approximate; a shared pipe preserves the observed combined order. The notice `stoop: replaying the log recorded 3d ago` precedes replay unless `--quiet` is set.
7. Replayed logs are untrusted. Neutralize leading-whitespace-trimmed `::` commands as `: :` and every `##[` as `# #[`. Remove control characters and escape sequences except SGR color. Annotations and groups from the original run are not recreated.
8. Capture replaces both command descriptors with pipes. They were already non-terminals, so `isatty` is unchanged, but a file or `/dev/null` destination now looks like a pipe. `STOOP_DEBUG` lines emitted during capture are recorded too. If stoop is killed while the command runs, the platform helpers it started keep a pipe that nobody reads, so what they say after that is lost; they still unmount (the macOS killed-run test covers it).
9. The GitHub Action uses the existing outputs relay without new inputs. Each skipped step with a non-empty log adds one fetch, and each recorded job step with a non-empty log adds one small cache entry. Latency and storage costs are not measured yet. Shared passes carry no logs yet; a capturing run refuses a pass whose log it cannot obtain. Git sync carries proofs, not logs.
10. `stoop ls` reports `log N bytes`; `stoop outputs list` lists a non-empty log as a row with its content digest, one object and stored size. Logs use the outputs store and its pruning and relay mechanisms.
11. A proof with a non-empty log is unplannable: `step N: its log is replayed on a skip, which a planned job skip cannot do`. With default capture the experimental planner can plan proofs recorded with `--no-outputs` or steps that print nothing, subject to its other checks. Plan-skips remain off by default and the existing warning remains. A possible alternative is for the plan job to write each skipped job's recording run link to `$GITHUB_STEP_SUMMARY`; that alternative is not built.

## Proof

Unit tests drive the lookup against real stored proofs and logs. `tests/log_replay_e2e.rs` runs the real binary: a missing log runs the command and the next run replays; each stream goes to its own descriptor; `--quiet` keeps only the replay; runner commands are made inert; secrets, `::add-mask::` and binary output are not stored, and `STOOP_CAPTURE_ALLOW=stoop:log` keeps one; a terminal records none and a later run does not skip on it; a deleted or altered object runs the command and records again; the opt-out neither keeps nor replays; one bundle serves two logs. `tests/outputs_relay_e2e.rs` covers the relay supplying the log, a cache without it, and a failing relay. `.github/workflows/outputs-e2e.yml` proves the same through the real Actions cache, including evicting the log's entry. Tests about another mechanism opt out with `STOOP_NO_OUTPUTS=1`; those about what a skip prints assert the replayed bytes.

## Corrections to the initial design

- C1: Capture must surround the overlay launch because platform helpers inherit stoop's descriptors before starting the command. Helpers can hold those descriptors, so draining is bounded.
- C2: The Actions runner recognizes `::` after leading whitespace but recognizes legacy `##[` anywhere in a line. Both forms need neutralizing.
- C3: Terminal escape sequences remain a concern even when replay enters a pipe. Carriage return can split a line before a `::` command, so replay removes it. The settled rule retains SGR color, superseding the earlier proposal to remove all color.
- C4: Replaying a mask command after neutralizing it would fail to register the mask and could expose a later value. Refuse the entire log if either add-mask spelling occurs anywhere.
- C5: Shared passes do not carry logs; a capturing run must obtain the log elsewhere or refuse the pass.
- C6: An empty log needs neither an object nor a fetch, and does not make a step unplannable.
- C7: The MCP run tool already sets `STOOP_NO_OUTPUTS=1`; it neither records nor replays logs.

## Migration

Proofs from before this feature, from terminal runs, and from opted-out runs have no log. A capturing run cannot skip on them, so the first CI run after upgrading reruns each step. A log refused by the guard or capture limits causes each later run requiring it to execute again. Older readers may still skip old-format proofs without replaying a log; proof version remains unchanged. A copied or moved checkout cannot replay a log either: its outputs store is bound to the proof store it was made for, so it runs each time while logs are on. `--no-outputs` keeps the portable skip.

## Risks

In order of the planner's assessment: the macOS helper lifetime may exhaust the drain and prevent skips; Actions fetch latency and per-log cache saves are unmeasured; existing tests need updates because piped output now replays; strict log requirements can cause repeated runs or eliminate skips when storage is unavailable; the secret guard cannot identify every secret in plaintext logs; runner parsing and future command syntax can affect neutralization; commands observe pipes rather than their original non-terminal destination; a panic during capture must restore the descriptors; and older binaries can skip without replay. SGR color remains supported under the settled replay rule.

## Slices

The shared log and proof contracts come first. Tee capture, safe replay, storage, planner handling and documentation can then proceed independently. Integrate recording and lookup/replay wiring next, followed by new and existing tests and real Actions cache proof. Shared-pass log transport follows the lookup work. The integration owner verifies the combined paths and Linux and macOS CI.

`docs/overlay-flip-plan.md` and `docs/plans/overlay-observer/s3-flip.md` are historical records and are not edited for this decision.
