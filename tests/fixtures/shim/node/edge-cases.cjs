const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

async function main() {
  switch (process.argv[2]) {
    case 'uint8': {
      const bytes = Buffer.from('XXinput.txtYY');
      const view = new Uint8Array(bytes.buffer, bytes.byteOffset + 2, 9);
      console.log(fs.readFileSync(view, 'utf8'));
      break;
    }
    case 'symlink':
      console.log(fs.readFileSync('link/../payload.txt', 'utf8'));
      break;
    case 'readfile-user-open': {
      const original = fs.openSync;
      let nested = false;
      fs.openSync = function (...args) {
        if (!nested) {
          nested = true;
          void process.env['GITHUB_' + 'READFILE_NESTED'];
          fs.readFileSync('other.txt');
        }
        return Reflect.apply(original, this, args);
      };
      console.log(fs.readFileSync('input.txt').toString('utf8'));
      break;
    }
    case 'path-monkey': {
      const original = path.isAbsolute;
      let calls = 0;
      path.isAbsolute = function (...args) { calls++; return original(...args); };
      try { console.log(fs.readFileSync('input.txt', 'utf8') + ':calls=' + calls); }
      finally { path.isAbsolute = original; }
      break;
    }
    case 'reflect-monkey': {
      const original = Reflect.apply;
      let calls = 0;
      Reflect.apply = function (...args) { calls++; return original(...args); };
      try { console.log(fs.readFileSync('input.txt', 'utf8') + ':calls=' + calls); }
      finally { Reflect.apply = original; }
      break;
    }
    case 'url-instanceof': {
      let calls = 0;
      Object.defineProperty(URL, Symbol.hasInstance, { configurable: true, value() { calls++; return false; } });
      try { console.log(fs.readFileSync('input.txt', 'utf8') + ':calls=' + calls); }
      finally { delete URL[Symbol.hasInstance]; }
      break;
    }
    case 'url': {
      const first = pathToFileURL(path.resolve('input.txt')).pathname;
      const second = pathToFileURL(path.resolve('other.txt')).pathname;
      let reads = 0;
      class ChangingURL extends URL { get pathname() { return ++reads === 1 ? first : second; } }
      const value = fs.readFileSync(new ChangingURL(pathToFileURL(path.resolve('input.txt'))), 'utf8');
      console.log(value + ':' + reads);
      break;
    }
    case 'stream-custom': {
      const Original = fs.ReadStream;
      fs.ReadStream = class extends Original {
        constructor(...args) {
          super(...args);
          Object.defineProperty(this, 'emit', { value: this.emit, writable: false, configurable: false });
        }
      };
      await new Promise((resolve, reject) => {
        const stream = fs.createReadStream('input.txt');
        stream.on('data', () => {});
        stream.on('end', resolve);
        stream.on('error', reject);
      });
      console.log('stream=ok');
      break;
    }
    case 'stream-chdir': {
      process.chdir('first');
      const stream = fs.createReadStream('input.txt');
      process.chdir('../second');
      await new Promise((resolve, reject) => {
        stream.on('data', () => {});
        stream.on('end', resolve);
        stream.on('error', reject);
      });
      console.log('stream=ok');
      break;
    }
    case 'promise-then': {
      const then = Promise.prototype.then;
      Promise.prototype.then = function () { throw new Error('custom then'); };
      let promise;
      try { promise = fs.promises.readFile('input.txt', 'utf8'); }
      finally { Promise.prototype.then = then; }
      console.log(await promise);
      break;
    }
    case 'promise-species': {
      const descriptor = Object.getOwnPropertyDescriptor(Promise, Symbol.species);
      let speciesReads = 0;
      Object.defineProperty(Promise, Symbol.species, { configurable: true, get() { speciesReads++; return Promise; } });
      let promise;
      try { promise = fs.promises.stat('input.txt'); }
      finally { Object.defineProperty(Promise, Symbol.species, descriptor); }
      console.log('stat=' + (await promise).isFile() + ':species=' + speciesReads);
      break;
    }
    case 'callback-overload':
      await new Promise((resolve, reject) => {
        fs.open('input.txt', 'r', (error, fd) => {
          if (error) return reject(error);
          fs.closeSync(fd);
          resolve();
        }, undefined);
      });
      break;
    case 'flags-write': {
      const options = { get flag() { return 'w'; } };
      try { fs.readFileSync('write-only.txt', options); } catch (_) {}
      break;
    }
    case 'flags-empty':
      console.log(await fs.promises.readFile('input.txt', { encoding: 'utf8', flag: '' }));
      break;
    case 'aborted': {
      const controller = new AbortController();
      controller.abort();
      try { await fs.promises.readFile('aborted.txt', { signal: controller.signal }); } catch (_) {}
      break;
    }
    default:
      throw new Error('unknown fixture case');
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
