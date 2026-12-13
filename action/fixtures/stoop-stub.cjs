const fs = require('node:fs');
const path = require('node:path');
const args = process.argv.slice(2);
if (process.env.STUB_LOG) fs.appendFileSync(process.env.STUB_LOG, JSON.stringify(args) + '\n');
if (process.env.STUB_ENV_LOG) {
  const credentials = ['ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_URL', 'ACTIONS_RUNTIME_TOKEN']
    .filter((name) => process.env[name] !== undefined);
  fs.appendFileSync(process.env.STUB_ENV_LOG, JSON.stringify({args, credentials}) + '\n');
}
if (args[0] === '--version') {
  if (process.env.STUB_VERSION_FAIL) process.exit(3);
  console.log(process.env.STUB_VERSION || 'stoop 0.4.0-test');
} else if (args[0] === '--help' || args[0] === '-h' || args[0] === 'help') {
  if (process.env.STUB_HELP_FAIL) process.exit(2);
  if (process.env.STUB_LEGACY_BINARY) {
    console.log('stoop: run only what matters.\n  stoop store pack --store DIR --into NEW_DIR\n');
  } else {
    console.log('stoop: run only what matters.\n  stoop store pack --key KEY --proof DIGEST\n');
  }
} else if (args[0] === 'summary') {
  if (process.env.STUB_SUMMARY_MARKER) {
    fs.writeFileSync(process.env.STUB_SUMMARY_MARKER, 'summary ran');
    fs.writeFileSync(`${process.env.STUB_SUMMARY_MARKER}.env`, JSON.stringify({store: process.env.STOOP_STORE}));
  }
  console.log(`stoop: totals ${JSON.stringify({failed: Number(process.env.STUB_FAILED || 0)})}`);
} else if (args[0] === 'store' && args[1] === 'verify') {
  const stagedStore = args.includes('--store') ? args[args.indexOf('--store') + 1] : '';
  const scope = args.includes('--scope') ? args[args.indexOf('--scope') + 1] : '';
  if (process.env.STUB_VERIFY_PROBE) {
    fs.writeFileSync(process.env.STUB_VERIFY_PROBE, JSON.stringify({
      stagedStore, stagedContents: fs.readFileSync(path.join(stagedStore, 'proof'), 'utf8'),
      finalExists: fs.existsSync(process.env.STUB_FINAL_STORE),
    }));
  }
  if (process.env.STUB_VERIFY_HOLD) {
    fs.writeFileSync(process.env.STUB_VERIFY_HOLD, 'started');
    setTimeout(() => process.exit(0), 60000);
    return;
  }
  if (process.env.STUB_VERIFY_REQUIRE_ATTEST) {
    const attestFile = path.join(stagedStore, 'attest-v1.json');
    if (!fs.existsSync(attestFile)) {
      console.log('stoop: store not trusted: missing attestation');
      process.exit(1);
    }
    try {
      const parsed = JSON.parse(fs.readFileSync(attestFile, 'utf8'));
      if (parsed && typeof parsed.scope === 'string' && parsed.scope !== scope) {
        console.log('stoop: store not trusted: scope mismatch');
        process.exit(1);
      }
    } catch {
      // Non-JSON attestation fixture passes presence check unless scope check failed.
    }
  }
  console.log(process.env.STUB_VERIFY_OUTPUT || 'stoop: store verification fixture');
  process.exit(Number(process.env.STUB_VERIFY_CODE || 0));
} else if (args[0] === 'store' && args[1] === 'pack') {
  const hasKey = args.includes('--key');
  const hasProof = args.includes('--proof');
  if (process.env.STUB_LEGACY_BINARY && (hasKey || hasProof)) {
    console.error('stoop: unknown store option --key');
    process.exit(2);
  }
  if (process.env.STUB_PACK_EXIT) {
    if (process.env.STUB_PACK_ERROR) console.error(process.env.STUB_PACK_ERROR);
    process.exit(Number(process.env.STUB_PACK_EXIT));
  }
  const into = args[args.indexOf('--into') + 1];
  const minSeconds = args.includes('--min-seconds') ? args[args.indexOf('--min-seconds') + 1] : '0';
  if (hasKey || hasProof) {
    const keyVal = hasKey ? args[args.indexOf('--key') + 1] : '';
    const proofVal = hasProof ? args[args.indexOf('--proof') + 1] : '';
    const guard = process.env.STUB_PACK_GUARD || '';
    const keyMismatch = process.env.STUB_PACK_KEY && process.env.STUB_PACK_KEY !== keyVal;
    const proofMismatch = process.env.STUB_PACK_PROOF && process.env.STUB_PACK_PROOF !== proofVal;
    const count = (guard || keyMismatch || proofMismatch) ? 0 : Number(process.env.STUB_PACK_PROOFS ?? 1);
    if (count > 0) {
      fs.mkdirSync(path.join(into, 'proofs'), {recursive: true});
      const safeName = keyVal.replace(/[^A-Za-z0-9._-]/g, '_');
      const restoreContent = process.env.STUB_PACK_RESTORE_CONTENT || '';
      const logObject = process.env.STUB_PACK_LOG_OBJECT || '';
      const proofs = [];
      for (let index = 0; index < count; index += 1) {
        const entry = {digest: proofVal};
        if (restoreContent) entry.restore = {content: restoreContent};
        if (logObject) entry.log = {object: logObject};
        proofs.push(entry);
      }
      fs.writeFileSync(path.join(into, 'proofs', `${safeName}.json`), JSON.stringify({v: 1, key: keyVal, proofs}));
    } else {
      fs.mkdirSync(into, {recursive: true});
    }
    const bundles = count > 0 && args.includes('--outputs-store') && !process.env.STUB_PACK_OMIT_BUNDLE
      ? Number(process.env.STUB_PACK_BUNDLES || 0)
      : 0;
    const leftOut = Number(process.env.STUB_PACK_LEFT_OUT || 0);
    for (let index = 0; index < bundles; index += 1) {
      const hex = process.env.STUB_PACK_BUNDLE_HEX || String(index + 1).repeat(64);
      const directory = path.join(into, 'bundles', hex, 'objects');
      fs.mkdirSync(directory, {recursive: true});
      fs.writeFileSync(path.join(directory, 'member'), 'x'.repeat(Number(process.env.STUB_PACK_BUNDLE_BYTES || 8)));
    }
    if (guard === 'path') {
      console.log(`stoop: packed 0 proofs under 0 commands; left out 0 shorter than ${minSeconds} s and 1 the secret guard refused (1 path, 0 text)`);
    } else if (guard === 'text') {
      console.log(`stoop: packed 0 proofs under 0 commands; left out 0 shorter than ${minSeconds} s and 1 the secret guard refused (0 path, 1 text)`);
    } else if (guard === 'both') {
      console.log(`stoop: packed 0 proofs under 0 commands; left out 0 shorter than ${minSeconds} s and 1 the secret guard refused (1 path, 1 text)`);
    } else if (guard === 'secret') {
      console.log(`stoop: packed 0 proofs under 0 commands; left out 0 shorter than ${minSeconds} s and 1 the secret guard refused (0 path, 0 text)`);
    } else {
      console.log(`stoop: packed ${count} proofs under ${count > 0 ? 1 : 0} commands; left out 0 shorter than ${minSeconds} s and 0 the secret guard refused (0 path, 0 text)`);
    }
    if (process.env.STUB_PACK_GUARD_COUNTS) {
      console.log(`stoop: guard path refusals: ${process.env.STUB_PACK_GUARD_COUNTS}`);
    }
    if (process.env.STUB_PACK_NO_BUNDLES) {
      console.log('stoop: no bundles packed: missing outputs store');
    } else if (bundles > 0 || leftOut > 0) {
      console.log(`stoop: packed ${bundles} bundles (${bundles * 8} bytes); left out ${leftOut}`);
    }
  } else {
    const count = Number(process.env.STUB_PACK_PROOFS || 0);
    if (count > 0) {
      fs.mkdirSync(path.join(into, 'proofs'), {recursive: true});
      for (let index = 0; index < count; index += 1) {
        fs.writeFileSync(path.join(into, 'proofs', `key${index}.json`), `proof ${index} ${process.env.STUB_PACK_SALT || ''}`);
      }
    } else {
      fs.mkdirSync(into, {recursive: true});
    }
    // `store pack` also writes the bundles the packed proofs name when it is given an outputs store.
    const bundles = count > 0 && args.includes('--outputs-store') ? Number(process.env.STUB_PACK_BUNDLES || 0) : 0;
    for (let index = 0; index < bundles; index += 1) {
      const directory = path.join(into, 'bundles', String(index + 1).repeat(64), 'objects');
      fs.mkdirSync(directory, {recursive: true});
      fs.writeFileSync(path.join(directory, 'member'), `bundle ${index}`);
    }
    console.log(`stoop: packed ${count} proofs under ${count} commands; left out 0 shorter than ${minSeconds} s and 0 the secret guard refused`);
    if (bundles > 0) console.log(`stoop: packed ${bundles} bundles (${bundles * 8} bytes); left out 0`);
  }
} else if (args[0] === 'store' && args[1] === 'merge') {
  const from = args[args.indexOf('--from') + 1];
  fs.appendFileSync(process.env.STUB_MERGE_LOG || path.join(require('node:os').tmpdir(), 'stub-merge.log'), `${from}\n`);
  if (process.env.STUB_MERGE_FAIL) process.exit(1);
  const store = args[args.indexOf('--store') + 1];
  let added = Number(process.env.STUB_MERGE_COUNT || 0);
  if (process.env.STUB_MERGE_FROM_PAYLOAD) {
    added = 0;
    const fromProofs = path.join(from, 'proofs');
    const dstProofs = path.join(store, 'proofs');
    fs.mkdirSync(dstProofs, {recursive: true});
    if (fs.existsSync(fromProofs)) {
      for (const name of fs.readdirSync(fromProofs)) {
        const srcBytes = fs.readFileSync(path.join(fromProofs, name));
        const dstFile = path.join(dstProofs, name);
        if (!fs.existsSync(dstFile) || !fs.readFileSync(dstFile).equals(srcBytes)) {
          fs.writeFileSync(dstFile, srcBytes);
          added += 1;
        }
      }
    }
  } else if (added > 0) {
    fs.mkdirSync(path.join(store, 'proofs'), {recursive: true});
    fs.writeFileSync(path.join(store, 'proofs', 'merged.json'), 'merged proof');
  }
  console.log(`stoop: merged ${added} new proofs under ${added} commands; refused 0`);
} else if (args[0] === 'store' && args[1] === 'attest') {
  const target = args.includes('--store') ? args[args.indexOf('--store') + 1] : process.env.STOOP_STORE;
  const scope = args.includes('--scope') ? args[args.indexOf('--scope') + 1] : '';
  const body = process.env.STUB_ATTEST_JSON ? JSON.stringify({scope, token: 'attested'}) : 'new attestation';
  fs.writeFileSync(path.join(target, 'attest-v1.json'), body);
  if (process.env.STUB_ATTEST_SIZE) {
    fs.truncateSync(path.join(target, 'attest-v1.json'), Number(process.env.STUB_ATTEST_SIZE));
  }
  console.log('stoop: store attested');
} else if (args[0] === 'prune') {
  if (args[1] === '--local' && process.env.STUB_LOCAL_PRUNE_FAIL) process.exit(1);
  console.log('stoop: pruned fixture');
} else if (args[0] === 'outputs' && args[1] === 'list') {
  if (process.env.STUB_OUTPUTS_LIST) process.stdout.write(`${process.env.STUB_OUTPUTS_LIST}\n`);
  process.exit(Number(process.env.STUB_OUTPUTS_LIST_CODE || 0));
} else if (args[0] === 'outputs' && args[1] === 'bundle') {
  const into = args[args.indexOf('--into') + 1];
  if (process.env.STUB_BUNDLE_FAIL) {
    console.error('stoop: bundle fixture failure');
    process.exit(1);
  }
  fs.mkdirSync(path.join(into, 'objects'), {recursive: true});
  fs.writeFileSync(path.join(into, 'objects', 'member'), args[2]);
  console.log(`stoop: bundled ${args[2]}`);
}
