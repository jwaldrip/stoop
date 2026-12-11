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
} else if (args[0] === 'summary') {
  if (process.env.STUB_SUMMARY_MARKER) {
    fs.writeFileSync(process.env.STUB_SUMMARY_MARKER, 'summary ran');
    fs.writeFileSync(`${process.env.STUB_SUMMARY_MARKER}.env`, JSON.stringify({store: process.env.STOOP_STORE}));
  }
  console.log(`stoop: totals ${JSON.stringify({failed: Number(process.env.STUB_FAILED || 0)})}`);
} else if (args[0] === 'store' && args[1] === 'verify') {
  if (process.env.STUB_VERIFY_PROBE) {
    const stagedStore = args[args.indexOf('--store') + 1];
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
  console.log(process.env.STUB_VERIFY_OUTPUT || 'stoop: store verification fixture');
  process.exit(Number(process.env.STUB_VERIFY_CODE || 0));
} else if (args[0] === 'store' && args[1] === 'attest') {
  fs.writeFileSync(path.join(process.env.STOOP_STORE, 'attest-v1.json'), 'new attestation');
  if (process.env.STUB_ATTEST_SIZE) {
    fs.truncateSync(path.join(process.env.STOOP_STORE, 'attest-v1.json'), Number(process.env.STUB_ATTEST_SIZE));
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
