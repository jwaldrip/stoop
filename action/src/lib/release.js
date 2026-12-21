const targets = {
  Linux: {X64: 'x86_64-unknown-linux-musl', ARM64: 'aarch64-unknown-linux-musl'},
  macOS: {X64: 'x86_64-apple-darwin', ARM64: 'aarch64-apple-darwin'},
};

/** @param {string | undefined} os @param {string | undefined} arch */
export function targetFor(os, arch) {
  return targets[os]?.[arch];
}

export function releaseGeneration(manifest) {
  if (!Object.hasOwn(manifest, 'cacheGeneration')) return undefined;
  const generation = manifest.cacheGeneration;
  if (typeof generation !== 'string' || !/^g[0-9a-f]{16}$/.test(generation)) {
    throw new Error('invalid release cache generation');
  }
  return generation;
}

/** @param {unknown} manifest @param {string | undefined} target */
export function validateRelease(manifest, target) {
  if (!manifest || typeof manifest !== 'object' || manifest.v !== 1) throw new Error('invalid release manifest');
  if (manifest.version === null) throw new Error('pin a release');
  if (typeof manifest.version !== 'string' || !/^\d+\.\d+\.\d+$/.test(manifest.version)) {
    throw new Error('invalid release version');
  }
  if (!target) throw new Error('unsupported runner');
  const digest = manifest.assets?.[target];
  if (typeof digest !== 'string' || !/^[a-f0-9]{64}$/.test(digest)) throw new Error('missing release digest');
  return {version: manifest.version, digest, cacheGeneration: releaseGeneration(manifest)};
}
