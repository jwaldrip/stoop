const fs = require('node:fs');
const { promisify } = require('node:util');
const { pathToFileURL } = require('node:url');
const path = require('node:path');

async function main() {
  fs.readFileSync('sync-read.txt');
  fs.closeSync(fs.openSync('sync-open.txt', 'r+'));
  fs.statSync('sync-stat.txt');
  fs.lstatSync('sync-lstat.txt');
  if (fs.statSync('sync-missing.txt', { throwIfNoEntry: false }) !== undefined) throw new Error('unexpected stat');
  fs.accessSync('sync-access.txt');
  fs.existsSync('sync-exists.txt');
  fs.readdirSync('sync-directory');
  fs.opendirSync('sync-opendir').closeSync();
  fs.realpathSync.native('sync-realpath.txt');
  fs.copyFileSync('sync-copy.txt', 'copy-output.txt');
  await promisify(fs.readFile)('callback-read.txt');
  const descriptor = await promisify(fs.open)('callback-open.txt', 'r');
  fs.closeSync(descriptor);
  await promisify(fs.stat)('callback-stat.txt');
  await promisify(fs.access)('callback-access.txt');
  if (!await promisify(fs.exists)('callback-exists.txt')) throw new Error('missing exists fixture');
  await fs.promises.readFile(pathToFileURL(path.resolve('promise-read.txt')));
  try {
    if (await fs.promises.stat('promise-missing.txt', { throwIfNoEntry: false }) !== undefined) throw new Error('unexpected promise stat');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  const handle = await fs.promises.open('promise-open.txt', 'r');
  await handle.close();
  await fs.promises.readdir('promise-directory');
  await fs.promises.copyFile('promise-copy.txt', 'promise-copy-output.txt');
  await new Promise((resolve, reject) => {
    const stream = fs.createReadStream('stream-read.txt');
    stream.on('error', reject);
    stream.on('data', () => {});
    stream.on('end', resolve);
  });
  fs.closeSync(fs.openSync('write-only.txt', 'w'));
  console.log('API_PROBE=ok');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
