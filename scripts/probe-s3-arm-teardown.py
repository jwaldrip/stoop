#!/usr/bin/env python3
"""Probe-only: instrument the historical helper and select the existing Jest workload."""

import argparse
import difflib
import importlib.util
from pathlib import Path
import sys


OLD = '''    let mut failed = false;
    for (root, _) in req.roots.iter().rev() {
        let path = cstring(root)?;
        if unsafe { libc::umount2(path.as_ptr(), libc::MNT_FORCE) } != 0 {
            failed = true;
        }
    }
'''
NEW = '''    let mut failed = false;
    for (index, (root, export)) in req.roots.iter().enumerate().rev() {
        let path = cstring(root)?;
        if unsafe { libc::umount2(path.as_ptr(), libc::MNT_FORCE) } != 0 {
            let error = io::Error::last_os_error();
            eprintln!(
                "STOOP_DIAGNOSTIC umount2 root_index={index} export={export} role={} errno={:?} error={error}",
                if index == 0 { "checkout" } else { "tool-root" },
                error.raw_os_error()
            );
            failed = true;
        }
    }
'''


def patch(path):
    original = path.read_text(encoding="utf-8")
    if original.count(OLD) != 1:
        raise SystemExit("reference teardown did not match exactly; refusing diagnostic patch")
    modified = original.replace(OLD, NEW, 1)
    path.write_text(modified, encoding="utf-8")
    print("".join(difflib.unified_diff(original.splitlines(keepends=True),
                                       modified.splitlines(keepends=True),
                                       fromfile="45032cc8/launch_linux.rs",
                                       tofile="diagnostic/launch_linux.rs")), flush=True)


def run(candidate, diagnostic, reference, output):
    source = Path(__file__).with_name("overlay-fuse-measure.py")
    spec = importlib.util.spec_from_file_location("overlay_fuse_measure", source)
    measure = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(measure)
    # Each case gets the benchmark's own new fixture, store and offline npm cache.
    # The imported worker, runner, classifier and assertions are unchanged.
    measure.CASES = [
        ("fuse-sudo-reference-original", "fuse-sudo", "instrumented-release", "cached"),
        ("fuse-sudo-standard-release", "fuse-sudo", "standard-release", "cached"),
    ] + [
        (f"fuse-sudo-diagnostic-{n:02d}", "fuse-sudo", "before-release", "cached")
        for n in range(1, 9)
    ]
    measure.workloads = lambda case_id, profile: ("jest",)
    print("DIAGNOSTIC ONLY: before-release is the patched 45032cc8 binary; "
          "instrumented-release is the unmodified 45032cc8 control; "
          "standard-release is the candidate control. This is not a release comparison.",
          flush=True)
    sys.argv = [str(source), str(candidate), "--before-stoop", str(diagnostic),
                "--instrumented-stoop", str(reference), "--output-dir", str(output)]
    measure.main()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    patch_parser = sub.add_parser("patch")
    patch_parser.add_argument("source", type=Path)
    run_parser = sub.add_parser("run")
    run_parser.add_argument("candidate", type=Path)
    run_parser.add_argument("diagnostic", type=Path)
    run_parser.add_argument("reference", type=Path)
    run_parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.action == "patch":
        patch(args.source)
    else:
        run(args.candidate, args.diagnostic, args.reference, args.output)


if __name__ == "__main__":
    main()
