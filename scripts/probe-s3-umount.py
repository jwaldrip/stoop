#!/usr/bin/env python3
"""Probe only (not part of the product): explain a failed umount2 in the 45032cc8 helper, then loop
the benchmark's fuse-sudo Jest invocation to catch it.

  probe-s3-umount.py patch SOURCE.rs
      Patch a copy of the baseline's src/overlay/launch_linux.rs so a failed umount2 logs its errno,
      mounts, processes and timing (STOOP_DIAGNOSTIC lines). The success path is unchanged.
  probe-s3-umount.py loop --diag BIN --candidate BIN --seconds N [--mode jest|walk] --out DIR
      Alternate fresh fuse-sudo cases of the patched baseline and the candidate until time is up,
      reusing scripts/overlay-fuse-measure.py's fixtures, environment and runner.
"""
import argparse
import csv
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path


OLD_LOOP = '''    let mut failed = false;
    for (root, _) in req.roots.iter().rev() {
        let path = cstring(root)?;
        if unsafe { libc::umount2(path.as_ptr(), libc::MNT_FORCE) } != 0 {
            failed = true;
        }
    }
'''
NEW_LOOP = '''    let umount_started = std::time::Instant::now();
    let mut failed = false;
{HOLD}    for (index, (root, _)) in req.roots.iter().enumerate().rev() {
        let path = cstring(root)?;
        if unsafe { libc::umount2(path.as_ptr(), libc::MNT_FORCE) } != 0 {
            let error = io::Error::last_os_error();
            diagnose_umount_failure(index, root, &error, &req, helper_started, init_exited, stopped, umount_started);
            failed = true;
        }
    }
'''
HOLD = '''    let _lab_hold = if req.env.iter().any(|(key, _)| key == b"STOOP_LAB_HOLD") {
        req.roots.last().map(|(root, _)| {
            let path = CString::new(root.clone()).unwrap();
            unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) }
        })
    } else {
        None
    };
'''
START_ANCHOR = '''fn helper(control: &mut UnixStream) -> io::Result<()> {
    let mut length = [0u8; 8];
'''
START_NEW = '''fn helper(control: &mut UnixStream) -> io::Result<()> {
    let helper_started = std::time::Instant::now();
    let mut length = [0u8; 8];
'''
# after the wait loop: record when init exited; after S: record stop time
FINISHED_OLD = '''    if req.fuse {
        writeln!(control, "finished")?;
        let mut response = [0];
        control.read_exact(&mut response)?;
        if response != *b"S" {
            return Err(io::Error::other("FUSE observer did not stop"));
        }
    }
'''
FINISHED_NEW = '''    let init_exited = std::time::Instant::now();
    if req.fuse {
        writeln!(control, "finished")?;
        let mut response = [0];
        control.read_exact(&mut response)?;
        if response != *b"S" {
            return Err(io::Error::other("FUSE observer did not stop"));
        }
    }
    let stopped = std::time::Instant::now();
'''
FUNCTION = r'''
fn diag_read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn diagnose_umount_failure(
    index: usize,
    root: &[u8],
    error: &io::Error,
    req: &Request,
    helper_started: std::time::Instant,
    init_exited: std::time::Instant,
    stopped: std::time::Instant,
    umount_started: std::time::Instant,
) {
    use std::os::unix::ffi::OsStrExt;
    let now = std::time::Instant::now();
    let root_path = std::path::Path::new(std::ffi::OsStr::from_bytes(root));
    eprintln!(
        "STOOP_DIAGNOSTIC umount2 index={index} of={} root={} errno={:?} error={error} fuse={} userns={}",
        req.roots.len(),
        root_path.display(),
        error.raw_os_error(),
        req.fuse,
        req.userns
    );
    eprintln!(
        "STOOP_DIAGNOSTIC timeline init_exit_at={}ms stopped_at={}ms umount_started_at={}ms failed_at={}ms (since helper start)",
        init_exited.duration_since(helper_started).as_millis(),
        stopped.duration_since(helper_started).as_millis(),
        umount_started.duration_since(helper_started).as_millis(),
        now.duration_since(helper_started).as_millis()
    );
    for (i, (other, export)) in req.roots.iter().enumerate() {
        eprintln!(
            "STOOP_DIAGNOSTIC root i={i} path={} export={export}",
            std::path::Path::new(std::ffi::OsStr::from_bytes(other)).display()
        );
    }
    eprintln!("STOOP_DIAGNOSTIC kernel {}", diag_read("/proc/sys/kernel/osrelease").trim());
    eprintln!("STOOP_DIAGNOSTIC loadavg {}", diag_read("/proc/loadavg").trim());
    for pressure in ["cpu", "io", "memory"] {
        for line in diag_read(&format!("/proc/pressure/{pressure}")).lines() {
            eprintln!("STOOP_DIAGNOSTIC pressure {pressure} {line}");
        }
    }
    // The init child mounted its own /proc over ours, so mount a fresh proc for this pid namespace.
    let dir = format!("/tmp/stoop-diag-proc-{}", std::process::id());
    let _ = std::fs::create_dir_all(&dir);
    let source = std::ffi::CString::new("proc").unwrap();
    let target = std::ffi::CString::new(dir.clone()).unwrap();
    let rc = unsafe {
        libc::mount(source.as_ptr(), target.as_ptr(), source.as_ptr(), 0, std::ptr::null())
    };
    if rc != 0 {
        eprintln!("STOOP_DIAGNOSTIC cannot mount diagnostic proc: {}", io::Error::last_os_error());
    } else {
        let me = std::process::id();
        let mountinfo = diag_read(&format!("{dir}/{me}/mountinfo"));
        let mut fuse_ids: Vec<String> = Vec::new();
        let mut fuse_devs: Vec<String> = Vec::new();
        for line in mountinfo.lines() {
            eprintln!("STOOP_DIAGNOSTIC mountinfo {line}");
            let fields: Vec<&str> = line.split(' ').collect();
            if line.contains(" - fuse") && fields.len() > 3 {
                fuse_ids.push(fields[0].to_string());
                if let Some((major, minor)) = fields[2].split_once(':') {
                    if let (Ok(major), Ok(minor)) = (major.parse::<u32>(), minor.parse::<u32>()) {
                        fuse_devs.push(format!("{major:02x}:{minor:02x}"));
                    }
                }
            }
        }
        eprintln!("STOOP_DIAGNOSTIC fuse mount ids={fuse_ids:?} devs={fuse_devs:?}");
        let my_ns = std::fs::read_link(format!("{dir}/{me}/ns/mnt")).ok();
        let mut listed = 0;
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(pid) = name.to_str().and_then(|text| text.parse::<u32>().ok()) else {
                    continue;
                };
                let base = format!("{dir}/{pid}");
                let status = diag_read(&format!("{base}/status"));
                let field = |key: &str| {
                    status
                        .lines()
                        .find(|line| line.starts_with(key))
                        .map(|line| line[key.len()..].trim().to_string())
                        .unwrap_or_default()
                };
                let mnt_ns = std::fs::read_link(format!("{base}/ns/mnt")).ok();
                let same = mnt_ns.is_some() && mnt_ns == my_ns;
                let mut holds: Vec<String> = Vec::new();
                // Descriptors on a stoop FUSE mount, matched by mount id (fdinfo mnt_id).
                if let Ok(fds) = std::fs::read_dir(format!("{base}/fd")) {
                    for fd in fds.flatten() {
                        let number = fd.file_name().to_string_lossy().to_string();
                        let info = diag_read(&format!("{base}/fdinfo/{number}"));
                        let mnt_id = info
                            .lines()
                            .find_map(|line| line.strip_prefix("mnt_id:"))
                            .map(|text| text.trim().to_string());
                        if let Some(id) = mnt_id {
                            if fuse_ids.contains(&id) {
                                let target = std::fs::read_link(fd.path())
                                    .map(|path| path.display().to_string())
                                    .unwrap_or_default();
                                holds.push(format!("fd{number}(mnt_id={id})={target}"));
                            }
                        }
                    }
                }
                // Mappings on a stoop FUSE device (executables, libraries, mapped files).
                let maps = diag_read(&format!("{base}/maps"));
                let mut mapped = 0;
                let mut first_mapped = String::new();
                for line in maps.lines() {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 5 && fuse_devs.iter().any(|dev| dev == parts[3]) {
                        mapped += 1;
                        if first_mapped.is_empty() {
                            first_mapped = parts.get(5).copied().unwrap_or("").to_string();
                        }
                    }
                }
                if mapped > 0 {
                    holds.push(format!("maps={mapped} first={first_mapped}"));
                }
                for kind in ["cwd", "root", "exe"] {
                    if let Ok(link) = std::fs::read_link(format!("{base}/{kind}")) {
                        if same && link.starts_with(root_path) {
                            holds.push(format!("{kind}={}", link.display()));
                        }
                    }
                }
                let summary = format!(
                    "STOOP_DIAGNOSTIC proc pid={pid} ppid={} name={} state={} nspid={} same_mnt_ns={same} mnt_ns={:?} threads={}",
                    field("PPid:"),
                    field("Name:"),
                    field("State:"),
                    field("NSpid:"),
                    mnt_ns.as_ref().map(|path| path.display().to_string()).unwrap_or_default(),
                    field("Threads:")
                );
                if !holds.is_empty() {
                    eprintln!("{summary} HOLDS={holds:?}");
                } else if listed < 400 {
                    eprintln!("{summary}");
                }
                listed += 1;
            }
        }
        eprintln!("STOOP_DIAGNOSTIC processes listed={listed}");
    }
    for attempt in 1..=20 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        let retry = std::ffi::CString::new(root)
            .ok()
            .map(|path| unsafe { libc::umount2(path.as_ptr(), libc::MNT_FORCE) });
        let after = io::Error::last_os_error().raw_os_error();
        if retry == Some(0) || attempt == 1 || attempt == 5 || attempt == 20 {
            eprintln!(
                "STOOP_DIAGNOSTIC retry attempt={attempt} after={}ms result={retry:?} errno_if_failed={after:?}",
                attempt * 100
            );
        }
        if retry == Some(0) {
            break;
        }
    }
    if rc == 0 {
        let _ = unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) };
        let _ = std::fs::remove_dir(&dir);
    }
}
'''
ANCHOR = '''fn cstring(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))
}
'''



def patch(path):
    text = path.read_text(encoding="utf-8")
    for needle in (OLD_LOOP, ANCHOR, START_ANCHOR, FINISHED_OLD):
        if text.count(needle) != 1:
            raise SystemExit("reference text did not match exactly: " + needle[:60])
    text = text.replace(OLD_LOOP, NEW_LOOP.replace("{HOLD}", ""), 1)
    text = text.replace(START_ANCHOR, START_NEW, 1)
    text = text.replace(FINISHED_OLD, FINISHED_NEW, 1)
    text = text.replace(ANCHOR, ANCHOR + FUNCTION, 1)
    path.write_text(text, encoding="utf-8")
    print("patched", path, flush=True)


def load_measure():
    source = Path(__file__).with_name("overlay-fuse-measure.py")
    spec = importlib.util.spec_from_file_location("overlay_fuse_measure", source)
    measure = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(measure)
    return measure


def loop(args):
    measure = load_measure()
    temp_root = Path(os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()).resolve(strict=True)
    out = Path(args.out).resolve()
    (out / "failures").mkdir(parents=True)
    scratch = Path(tempfile.mkdtemp(prefix="stoop-overlay-measure-", dir=temp_root)).resolve()
    env = measure.clean_environment(scratch)
    worker = scratch / "workload.py"
    worker.write_text(measure.WORKER, encoding="utf-8")
    seed, warmed_cache = scratch / "seed", scratch / "npm-cache"
    npm = shutil.which("npm")
    error = measure.prepare_jest(seed, warmed_cache, npm, env, out / "npm-warm.log", 900)
    if error:
        raise SystemExit("jest fixture: " + error)
    binaries = [("baseline-diag", Path(args.diag)), ("candidate", Path(args.candidate))]
    if args.first == "candidate":
        binaries.reverse()
    tally = {label: {"ok": 0, "bad": 0} for label, _ in binaries}
    started = time.monotonic()
    rows = csv.writer((out / "trials.csv").open("w", newline=""))
    rows.writerow(["label", "trial", "workload", "invocation", "exit_code", "elapsed_seconds", "bad"])
    trial = 0
    while time.monotonic() - started < args.seconds:
        trial += 1
        for label, binary in binaries:
            case_id = f"fuse-sudo-{label}-t{trial:04d}"
            cache = scratch / "tier-caches" / case_id
            failed = None
            workloads = (["walk"] if args.mode == "walk" else []) + ["jest"]
            for workload in workloads:
                fixture = scratch / case_id / workload
                store = scratch / "stores" / case_id / workload
                if workload == "walk":
                    measure.make_walk(fixture)
                else:
                    measure.make_jest(fixture, seed, cache, warmed_cache)
                for invocation in (1, 2) if workload == "walk" else (1,):
                    run_env = dict(env, STOOP_OVERLAY_TIERS="fuse-sudo")
                    if workload == "jest":
                        run_env["npm_config_cache"] = str(cache)
                    command = [str(binary), "run", "--root", str(fixture), "--store", str(store),
                               "--observer", "overlay", "--key", workload, "--",
                               sys.executable, "-u", str(worker), workload]
                    if workload == "jest":
                        command.append(npm)
                    log = out / f"{case_id}-{workload}-{invocation}.log"
                    result = measure.run_to_log(command, cwd=fixture, env=run_env, log=log, timeout=900)
                    text = log.read_text(encoding="utf-8", errors="replace")
                    bad = ("not recorded" in text or "STOOP_DIAGNOSTIC" in text
                           or result["exit_code"] != 0)
                    rows.writerow([label, trial, workload, invocation, result["exit_code"],
                                   result["elapsed_seconds"], int(bad)])
                    if bad:
                        failed = (workload, invocation, log)
                        print(f"::group::FAILED {label} trial {trial} {workload}/{invocation} "
                              f"exit={result['exit_code']}", flush=True)
                        print(text[-30000:], flush=True)
                        print("::endgroup::", flush=True)
                        shutil.copy2(log, out / "failures" / log.name)
                        break
                    log.unlink(missing_ok=True)
                if failed:
                    break
            tally[label]["bad" if failed else "ok"] += 1
            shutil.rmtree(scratch / case_id, ignore_errors=True)
            shutil.rmtree(scratch / "stores" / case_id, ignore_errors=True)
            shutil.rmtree(cache, ignore_errors=True)
        if trial % 10 == 0:
            print(f"after {trial} trials ({time.monotonic() - started:.0f}s): {json.dumps(tally)}", flush=True)
    summary = f"mode={args.mode} trials={trial} {json.dumps(tally)}"
    print("PROBE_SUMMARY " + summary, flush=True)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as handle:
            handle.write(f"PROBE_SUMMARY {summary}\n")
    shutil.rmtree(scratch, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    patch_parser = sub.add_parser("patch")
    patch_parser.add_argument("source", type=Path)
    loop_parser = sub.add_parser("loop")
    loop_parser.add_argument("--diag", required=True)
    loop_parser.add_argument("--candidate", required=True)
    loop_parser.add_argument("--seconds", type=int, required=True)
    loop_parser.add_argument("--mode", choices=("jest", "walk"), default="jest")
    loop_parser.add_argument("--first", choices=("baseline", "candidate"), default="baseline")
    loop_parser.add_argument("--out", required=True)
    args = parser.parse_args()
    if args.action == "patch":
        patch(args.source)
    else:
        loop(args)


if __name__ == "__main__":
    main()
