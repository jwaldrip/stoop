export function resolve(specifier, context, nextResolve) {
  void process.env['GITHUB_' + 'LOADER_PROBE'];
  return nextResolve(specifier, context);
}
