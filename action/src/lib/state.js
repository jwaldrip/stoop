/** @param {any} core @param {object} state */
export function saveState(core, state) {
  core.saveState('stoop', JSON.stringify(state));
}

/** @param {any} core */
export function loadState(core) {
  const value = core.getState('stoop');
  return value ? JSON.parse(value) : undefined;
}
