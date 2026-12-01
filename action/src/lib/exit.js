/** Waits for already queued output before terminating a GitHub Action step. */
function drain(stream) {
  return new Promise((resolve) => {
    if (stream.destroyed || stream.writableEnded) return resolve();
    const done = () => {
      stream.removeListener('error', done);
      resolve();
    };
    stream.once('error', done);
    try {
      stream.write('', done);
    } catch {
      done();
    }
  });
}

/** A finished step must not stay alive for a dangling cache socket. */
export async function exitAfterDrain(code) {
  await Promise.all([drain(process.stdout), drain(process.stderr)]);
  process.exit(code);
}
