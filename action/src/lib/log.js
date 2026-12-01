/**
 * @param {unknown} error
 * @returns {string}
 */
export function describe(error) {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Emits a `stoop` warning annotation.
 * @param {{warning: (message: string, properties?: object) => void}} coreApi
 * @param {string} message
 */
export function warn(coreApi, message) {
  coreApi.warning(message, {title: 'stoop'});
}

/**
 * Writes a command's captured output into the step log.
 * @param {{stdout?: string, stderr?: string} | undefined} output
 */
export function echo(output) {
  if (output?.stdout) process.stdout.write(output.stdout);
  if (output?.stderr) process.stderr.write(output.stderr);
}
