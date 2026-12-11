// Reports whether the detached sidecar from this job's first step is still alive when the job ends,
// then stops it. Runs for every use of the action and does nothing without saved state.
const pid = Number(process.env.STATE_sidecar_pid ?? 0);
if (pid > 0) {
  let alive = false;
  try {
    process.kill(pid, 0);
    alive = true;
  } catch {
    alive = false;
  }
  console.log(`SPIKE ${JSON.stringify({phase: 'sidecar-post', os: process.platform, arch: process.arch, pid, aliveAtPost: alive})}`);
  if (alive) {
    try {
      process.kill(pid);
    } catch {
      // already gone
    }
  }
}
