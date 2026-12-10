# Final observer comparison

The final recorded ptrace-to-overlay comparison ran in [matrix run 48557061470](https://github.com/jwaldrip/stoop/actions/runs/48557061470) at `a5da1aafd5278a52d29d7bded9496d9f254a4226`. The Linux corpus and lifted-sandbox jobs ran on x86-64 and ARM64. Each architecture has 32 compared rows with zero dominance violations and four nested rows that could not be compared.

The [targeted G1 run 48542624125](https://github.com/jwaldrip/stoop/actions/runs/48542624125) separately confirmed the cold npm cache case. Its matrix driver was at `5f0a0fd6be6c96fdf0d1bc6b9f91e0085bfb3b86` and its binary came from `16ddb2943f97271fa947c87e598392ae8d3cdbc1`; it is not a run of the later matrix tree.

## Archive

The [overlay-dominance-final artifact](https://github.com/jwaldrip/stoop/actions/runs/48571679208/artifacts/16417553913) contains both runs' artifacts, job logs, the historical gate verdict and a manifest. The archive job is [48571679208](https://github.com/jwaldrip/stoop/actions/runs/48571679208), job `149241092778`. GitHub retains it for 90 days, until 2027-03-10. The release asset is the intended durable copy.

`overlay-dominance-final.tar.gz` SHA-256: `5e26c573c205d0d9dc0745d4bcd740be0d40fbab2cdaef2d0f15a36a0742f048`.

## Comparison rows

Counts are tracer inputs compared under the observed root, not a measure of coverage. A zero in the violation column applies to that row only.

| Row | x86-64 compared | x86-64 violations | ARM64 compared | ARM64 violations |
| --- | ---: | ---: | ---: | ---: |
| cargo / auto / 1 | 267 | 0 | 274 | 0 |
| cargo / nfs-sudo / 1 | 267 | 0 | 274 | 0 |
| npm / auto / 1 | 54 | 0 | 54 | 0 |
| npm / nfs-sudo / 1 | 54 | 0 | 54 | 0 |
| pytest / auto / 1 | 74 | 0 | 74 | 0 |
| pytest / nfs-sudo / 1 | 74 | 0 | 74 | 0 |
| make / auto / 1 | 42 | 0 | 42 | 0 |
| make / nfs-sudo / 1 | 42 | 0 | 42 | 0 |
| walk / auto / 1 | 20202 | 0 | 20202 | 0 |
| walk / nfs-sudo / 1 | 20202 | 0 | 20202 | 0 |
| dir-rename / auto / 1 | 1 | 0 | 1 | 0 |
| dir-rename / nfs-sudo / 1 | 1 | 0 | 1 | 0 |
| rmdir-nonempty / auto / 1 | 1 | 0 | 1 | 0 |
| rmdir-nonempty / nfs-sudo / 1 | 1 | 0 | 1 | 0 |
| git-tracked / auto / 1 | 2 | 0 | 2 | 0 |
| git-tracked / nfs-sudo / 1 | 2 | 0 | 2 | 0 |
| git-untracked-file / auto / 1 | 1 | 0 | 1 | 0 |
| git-untracked-file / nfs-sudo / 1 | 1 | 0 | 1 | 0 |
| git-untracked-dir / auto / 1 | 1 | 0 | 1 | 0 |
| git-untracked-dir / nfs-sudo / 1 | 1 | 0 | 1 | 0 |
| git-listing / auto / 1 | 2 | 0 | 2 | 0 |
| git-listing / nfs-sudo / 1 | 2 | 0 | 2 | 0 |
| git-head / auto / 1 | 2 | 0 | 2 | 0 |
| git-head / nfs-sudo / 1 | 2 | 0 | 2 | 0 |
| sandbox lifted / cargo | 267 | 0 | 274 | 0 |
| sandbox lifted / npm | 54 | 0 | 54 | 0 |
| sandbox lifted / pytest | 74 | 0 | 74 | 0 |
| sandbox lifted / make | 42 | 0 | 42 | 0 |
| sandbox lifted / walk | 20202 | 0 | 20202 | 0 |
| sandbox lifted / dir-rename | 1 | 0 | 1 | 0 |
| sandbox lifted / rmdir-nonempty | 1 | 0 | 1 | 0 |
| sandbox lifted / npm-cache-in-checkout | 2638 | 0 | 2638 | 0 |
| nested / auto | not compared | not measured | not compared | not measured |
| nested / nfs-sudo | not compared | not measured | not compared | not measured |
| nested_overlay / auto | not compared | not measured | not compared | not measured |
| nested_overlay / nfs-sudo | not compared | not measured | not compared | not measured |

The nested ptrace observer refused because it traced another process. The nested-overlay ptrace observer refused because it connected to the overlay's local control socket. Neither refusal is a passing comparison.

The npm tracer comparisons used `--allow-network` after DNS traffic was observed; the overlay does not track network responses. Both observers began with independent copies of the same npm package cache and empty temporary directories. The G1 run recorded the tracer's two `node:internal` leaf absences as held by the overlay's `node:internal` absent ancestor.

The full run also reported three slim overlay reuse checks without proofs and Windows 2025 failures that were fixed later in PR #334. Its report job used report-only mode; the stored `gate.py` verdict is not a passing full gate.
