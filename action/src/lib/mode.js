import {validScope} from './key.js';

/**
 * @param {string} input
 * @param {string} scope
 * @returns {{mode: 'on'|'shadow'|'off', warning?: string}}
 */
export function resolveMode(input, scope) {
  const invalid = (reason) => ({
    mode: 'off',
    warning: `invalid mode "${input}": ${reason}; stoop is off for this job`,
  });
  if (input.trim() === '') return {mode: 'on'};

  const valid = new Set(['on', 'shadow', 'off']);
  const overrides = new Map();
  let defaultMode;
  for (const raw of input.split(',')) {
    const entry = raw.trim();
    if (!entry) return invalid('empty entry');
    const parts = entry.split('=');
    if (parts.length === 1) {
      if (!valid.has(entry)) return invalid(`unknown mode "${entry}"`);
      if (defaultMode !== undefined) return invalid('more than one default');
      defaultMode = entry;
      continue;
    }
    if (parts.length !== 2) return invalid(`malformed entry "${entry}"`);
    const name = parts[0].trim();
    const value = parts[1].trim();
    if (!validScope(name)) {
      return invalid(`invalid scope "${name}"`);
    }
    if (!valid.has(value)) return invalid(`unknown mode "${value}"`);
    if (overrides.has(name)) return invalid(`duplicate scope "${name}"`);
    overrides.set(name, value);
  }
  return {mode: overrides.get(scope) ?? defaultMode ?? 'on'};
}
