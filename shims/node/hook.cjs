'use strict';

// The preload must never prevent the host program from starting.
(function installStoopHook() {
  if (Number(process.versions.node.split('.')[0]) < 18) return;

  let fs;
  let write;
  let fd;
  let seq = 0;
  let active = false;
  let inside = 0;
  const patches = [];

  function emit(record) {
    record.seq = seq;
    const line = JSON.stringify(record) + '\n';
    const bytes = Buffer.byteLength(line);
    if (bytes > 65536) throw new Error('runtime hook event exceeds the line limit');
    const written = write(fd, line);
    if (written !== bytes) throw new Error('runtime hook event write was incomplete');
    seq++;
  }

  function fail() {
    if (!active) return;
    try {
      emit({ t: 'fault', why: 'node hook failed' });
    } catch (_) {
      // A partial record is itself an integrity failure. If no bytes could be
      // written, an unexpected entry makes a failed stream visible to the reader.
      try {
        const marker = fs.openSync(fsPath.join(eventDir, process.pid + '-node-lost'), 'wx', 0o600);
        fs.closeSync(marker);
      } catch (_) {}
    }
    active = false;
  }

  function guarded(fn) {
    if (!active || inside) return;
    inside++;
    try { fn(); } catch (_) { fail(); } finally { inside--; }
  }

  function patch(object, name, value) {
    const descriptor = Object.getOwnPropertyDescriptor(object, name);
    Object.defineProperty(object, name, { ...descriptor, value });
    patches.push([object, name, descriptor]);
  }

  function copyFunctionProperties(wrapper, original, custom) {
    for (const key of Reflect.ownKeys(original)) {
      if (key === 'arguments' || key === 'caller') continue;
      const descriptor = Object.getOwnPropertyDescriptor(original, key);
      if (custom && Object.prototype.hasOwnProperty.call(custom, key)) {
        descriptor.value = custom[key];
      }
      try { Object.defineProperty(wrapper, key, descriptor); } catch (_) {}
    }
    return wrapper;
  }

  let eventDir;
  let fsPath;
  try {
    const originalEnv = process.env;
    eventDir = originalEnv.STOOP_SHIM_EVENTS;
    const token = originalEnv.STOOP_SHIM_RUN;
    if (!eventDir || !token) return;

    fs = require('node:fs');
    fsPath = require('node:path');
    const { URL, fileURLToPath } = require('node:url');
    const { randomBytes } = require('node:crypto');
    const { promisify, types: { isProxy } } = require('node:util');
    const arrayIsArray = Array.isArray;
    const arrayPrototype = Array.prototype;
    const getPrototypeOf = Object.getPrototypeOf;
    const getDescriptor = Object.getOwnPropertyDescriptor;
    const ownKeys = Reflect.ownKeys;
    const stringFromIndex = String;
    const metadata = fs.lstatSync(eventDir);
    if (!metadata.isDirectory()) return;
    if (process.platform !== 'win32' &&
        ((metadata.mode & 0o7777) !== 0o700 || metadata.uid !== process.geteuid())) return;

    const inst = randomBytes(16).toString('hex');
    fd = fs.openSync(fsPath.join(eventDir, process.pid + '-' + inst + '.ndjson'), 'ax', 0o600);
    write = fs.writeSync;
    active = true;
    emit({
      t: 'hello', v: 1, run: token, rt: 'node', rtv: process.versions.node,
      pid: process.pid, ppid: process.ppid, inst, sync: true,
    });
    if (originalEnv.STOOP_SHIM_FAULT === 'node') {
      emit({ t: 'fault', why: 'injected node hook failure' });
      active = false;
      return;
    }

    const names = new Set();
    const envEvents = new Set();
    const fileEvents = new Map();
    const spawns = new Set();
    let fileCapped = false;
    let spawnDepth = 0;
    let shellDepth = 0;

    function envEvent(op, name) {
      if (spawnDepth || (name !== undefined && typeof name !== 'string')) return;
      guarded(() => {
        if (name !== undefined) {
          if (!name || name.includes('\0') || name.includes('=')) return;
          const reserved = process.platform === 'win32' ? name.toUpperCase() : name;
          if (reserved.startsWith('STOOP_SHIM')) return;
        }
        if (name !== undefined && !names.has(name)) {
          if (names.size >= 4096) {
            emit({ t: 'lost', why: 'too many environment names' });
            active = false;
            return;
          }
          names.add(name);
        }
        const key = op + '\0' + (name === undefined ? '' : name);
        if (envEvents.has(key)) return;
        envEvents.add(key);
        const event = { t: 'env', op };
        if (name !== undefined) event.name = name;
        emit(event);
      });
    }

    // Construct an absolute path before the asynchronous operation starts,
    // since the caller can change cwd before its callback runs.
    function absolutePath(value) {
      try {
        if (Buffer.isBuffer(value)) {
          const text = value.toString('utf8');
          if (Buffer.from(text).equals(value)) value = text;
          else if (process.platform !== 'win32') {
            const cwd = Buffer.from(process.cwd());
            const joined = value[0] === 47 ? value : Buffer.concat([cwd, Buffer.from('/'), value]);
            const segments = [];
            let start = 0;
            for (let i = 0; i <= joined.length; i++) {
              if (i !== joined.length && joined[i] !== 47) continue;
              const part = joined.subarray(start, i);
              start = i + 1;
              if (!part.length || (part.length === 1 && part[0] === 46)) continue;
              if (part.length === 2 && part[0] === 46 && part[1] === 46) segments.pop();
              else segments.push(part);
            }
            const parts = [Buffer.from('/')];
            for (let i = 0; i < segments.length; i++) {
              if (i) parts.push(Buffer.from('/'));
              parts.push(segments[i]);
            }
            const path = Buffer.concat(parts);
            return path.includes(0) ? null : { px: path.toString('hex') };
          } else return null;
        }
        if (value instanceof URL) value = fileURLToPath(value);
        if (typeof value !== 'string' || value.includes('\0')) return null;
        return { p: fsPath.resolve(value) };
      } catch (_) {
        return null;
      }
    }

    function fileEvent(op, path, ok) {
      if (!path || fileCapped) return;
      guarded(() => {
        const key = op + '\0' + (path.p === undefined ? 'x' + path.px : path.p);
        const previous = fileEvents.get(key);
        // A later success must upgrade a failed lookup, especially outside root.
        if (previous === true || (previous === false && !ok)) return;
        if (previous === undefined && fileEvents.size >= 65536) {
          emit({ t: 'cap', what: 'file' });
          fileCapped = true;
          return;
        }
        fileEvents.set(key, ok);
        emit({ t: 'file', op, ...path, ok: Boolean(ok) });
      });
    }

    function isReadFlag(flag) {
      if (flag === undefined) return true;
      if (typeof flag === 'string') return flag === 'r' || flag === 'r+' || flag === 'rs' ||
        flag === 'rs+' || flag === 'sr' || flag === 'sr+';
      if (typeof flag === 'number') {
        const c = fs.constants;
        return !(flag & (c.O_CREAT | c.O_TRUNC | c.O_APPEND)) &&
          (flag & (c.O_WRONLY | c.O_RDWR)) !== c.O_WRONLY;
      }
      // An unusual argument is left to Node's own validation.
      return true;
    }

    function optionFlag(options) {
      if (!options || typeof options !== 'object') return undefined;
      try {
        const descriptor = Object.getOwnPropertyDescriptor(options, 'flag');
        return descriptor && Object.prototype.hasOwnProperty.call(descriptor, 'value')
          ? descriptor.value : undefined;
      } catch (_) {
        return undefined;
      }
    }

    function trackedPath(args, flags) {
      if (inside) return null;
      if (flags === 'open' && !isReadFlag(args[1])) return null;
      if (flags === 'options' && !isReadFlag(optionFlag(args[1]))) return null;
      return absolutePath(args[0]);
    }

    function wrapSync(original, op, flags, exists) {
      function wrapped(...args) {
        const path = trackedPath(args, flags);
        try {
          const result = Reflect.apply(original, this, args);
          fileEvent(op, path, exists ? Boolean(result) : !((op === 'stat' || op === 'lstat') && result === undefined));
          return result;
        } catch (error) {
          fileEvent(op, path, false);
          throw error;
        }
      }
      const custom = {};
      if (typeof original.native === 'function') custom.native = wrapSync(original.native, op, flags, exists);
      return copyFunctionProperties(wrapped, original, custom);
    }

    function wrapPromise(original, op, flags, exists) {
      function wrapped(...args) {
        const path = trackedPath(args, flags);
        let result;
        try { result = Reflect.apply(original, this, args); }
        catch (error) { fileEvent(op, path, false); throw error; }
        return result.then(
          value => { fileEvent(op, path, exists ? Boolean(value) : !((op === 'stat' || op === 'lstat') && value === undefined)); return value; },
          error => { fileEvent(op, path, false); throw error; },
        );
      }
      return copyFunctionProperties(wrapped, original);
    }

    function wrapCallback(original, op, flags, exists) {
      function wrapped(...args) {
        const path = trackedPath(args, flags);
        const last = args.length - 1;
        if (typeof args[last] === 'function') {
          const callback = args[last];
          args[last] = function (...values) {
            fileEvent(op, path, exists ? Boolean(values[0]) : values[0] == null);
            return Reflect.apply(callback, this, values);
          };
        }
        try { return Reflect.apply(original, this, args); }
        catch (error) { fileEvent(op, path, false); throw error; }
      }
      const custom = {};
      if (typeof original.native === 'function') custom.native = wrapCallback(original.native, op, flags, exists);
      if (typeof original[promisify.custom] === 'function') {
        custom[promisify.custom] = wrapPromise(original[promisify.custom], op, flags, exists);
      }
      return copyFunctionProperties(wrapped, original, custom);
    }

    function wrapReadStream(original) {
      function wrapped(...args) {
        const path = trackedPath(args, 'options');
        let stream;
        try { stream = Reflect.apply(original, this, args); }
        catch (error) { fileEvent('open', path, false); throw error; }
        if (!path || !stream || typeof stream.emit !== 'function') return stream;
        const originalEmit = stream.emit;
        function emitStream(type, ...values) {
          if (type === 'open' || type === 'error') {
            fileEvent('open', path, type === 'open');
            if (stream.emit === emitStream) delete stream.emit;
          }
          return Reflect.apply(originalEmit, this, [type, ...values]);
        }
        stream.emit = copyFunctionProperties(emitStream, originalEmit);
        return stream;
      }
      return copyFunctionProperties(wrapped, original);
    }

    const operations = [
      ['readFile', 'open', 'options'], ['open', 'open', 'open'],
      ['stat', 'stat'], ['lstat', 'lstat'], ['access', 'access'],
      ['exists', 'access', null, true], ['readdir', 'readdir'],
      ['opendir', 'readdir'], ['readlink', 'readlink'], ['realpath', 'realpath'],
      ['copyFile', 'open'], ['cp', 'open'],
    ];

    inside++;
    for (const [name, op, flags, exists] of operations) {
      if (typeof fs[name] === 'function') patch(fs, name, wrapCallback(fs[name], op, flags, exists));
      const syncName = name + 'Sync';
      if (typeof fs[syncName] === 'function') patch(fs, syncName, wrapSync(fs[syncName], op, flags, exists));
      if (typeof fs.promises[name] === 'function') patch(fs.promises, name, wrapPromise(fs.promises[name], op, flags));
    }
    if (typeof fs.createReadStream === 'function') patch(fs, 'createReadStream', wrapReadStream(fs.createReadStream));

    // Only suppress runtime forwarding when no user-provided getter can run
    // inside the synchronous spawn call. Complex arguments retain every read.
    function plainInheritedSpawn(name, args) {
      if ((name !== 'spawn' && name !== 'spawnSync') ||
          typeof args[0] !== 'string' || args.length > 2) return false;
      if (args.length === 1) return true;
      const list = args[1];
      if (!arrayIsArray(list) || isProxy(list) || getPrototypeOf(list) !== arrayPrototype) return false;
      const length = getDescriptor(list, 'length').value;
      if (length > 4096 || ownKeys(list).length !== length + 1) return false;
      for (let i = 0; i < length; i++) {
        const entry = getDescriptor(list, stringFromIndex(i));
        if (!entry || !getDescriptor(entry, 'value') || typeof entry.value !== 'string') return false;
      }
      return true;
    }

    const child = require('node:child_process');
    for (const name of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']) {
      const original = child[name];
      if (typeof original !== 'function') continue;
      function wrapped(...args) {
        const shell = name === 'exec' || name === 'execSync';
        const executable = shell || shellDepth ? '<shell>' : (typeof args[0] === 'string' ? args[0] : '');
        const suppress = plainInheritedSpawn(name, args);
        if (suppress) spawnDepth++;
        if (shell) shellDepth++;
        try { return Reflect.apply(original, this, args); }
        finally {
          if (suppress) spawnDepth--;
          if (shell) shellDepth--;
          guarded(() => {
            if (!spawns.has(executable)) {
              spawns.add(executable);
              emit({ t: 'spawn', exe: executable });
            }
          });
        }
      }
      patch(child, name, copyFunctionProperties(wrapped, original));
    }

    const proxy = new Proxy(originalEnv, {
      get(target, key, receiver) {
        const result = Reflect.get(target, key, receiver);
        envEvent('get', key);
        return result;
      },
      has(target, key) {
        const result = Reflect.has(target, key);
        envEvent('has', key);
        return result;
      },
      getOwnPropertyDescriptor(target, key) {
        const result = Reflect.getOwnPropertyDescriptor(target, key);
        envEvent('has', key);
        return result;
      },
      ownKeys(target) {
        const result = Reflect.ownKeys(target);
        envEvent('enum');
        return result;
      },
      set(target, key, value) {
        const result = Reflect.set(target, key, value, target);
        envEvent('set', key);
        return result;
      },
      deleteProperty(target, key) {
        const result = Reflect.deleteProperty(target, key);
        envEvent('unset', key);
        return result;
      },
    });
    patch(process, 'env', proxy);
    require('node:module').syncBuiltinESMExports();
    inside--;
  } catch (_) {
    // Undo a partial installation before allowing the application to continue.
    for (let i = patches.length - 1; i >= 0; i--) {
      try { Object.defineProperty(patches[i][0], patches[i][1], patches[i][2]); } catch (_) {}
    }
    fail();
  }
}());
