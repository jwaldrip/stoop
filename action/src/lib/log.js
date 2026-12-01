/** @param {unknown} error */
export function describe(error) {
  return error instanceof Error ? error.message : String(error);
}

/** Makes untrusted output one line and prevents it from becoming a workflow command. */
export function safe(value) {
  return String(value).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ').replace(/::/g, ': :').replace(/##\[/g, '#%23[');
}

/** Emits a `stoop` warning annotation. */
export function warn(coreApi, message) {
  coreApi.warning(safe(message), {title: 'stoop'});
}

/** Writes each captured command stream as one safe line. */
export function echo(output) {
  if (output?.stdout) process.stdout.write(`${safe(output.stdout)}\n`);
  if (output?.stderr) process.stderr.write(`${safe(output.stderr)}\n`);
}
