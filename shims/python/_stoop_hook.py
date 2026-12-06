"""Synchronous, additive runtime observations for CPython 3.8 and newer."""

import builtins
import functools
import io
import json
import os
import stat
import sys
import threading

# Originals are also used for the hook's own I/O, which must never report itself.
_open = os.open
_write = os.write
_close = os.close
_stat = os.stat
_readlink = os.readlink
_getpid = os.getpid
_getppid = os.getppid
_urandom = os.urandom
_get = os._Environ.__getitem__
_contains = os._Environ.__contains__
_iter = os._Environ.__iter__
_MAX_LINE = 65536


def _private_directory(path):
    try:
        info = _stat(path, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode):
            return False
        if os.name != 'nt':
            return info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700
        return True
    except (OSError, ValueError, TypeError):
        return False


def _encoded(value, field):
    """Use hex for OS strings that cannot be represented as UTF-8."""
    if isinstance(value, bytes):
        raw = value
        try:
            return {field: raw.decode('utf-8')}
        except UnicodeDecodeError:
            return {field + 'x': raw.hex()}
    if not isinstance(value, str):
        return None
    try:
        value.encode('utf-8')
        return {field: value}
    except UnicodeEncodeError:
        try:
            return {field + 'x': os.fsencode(value).hex()}
        except (UnicodeError, ValueError):
            return None


def _spawn_environment(op, local):
    # subprocess builds an exec environment from a supplied os.environ mapping.
    # That copying is not user enumeration. Do not suppress arbitrary user code.
    try:
        frame = sys._getframe(2)
        iterating = False
        while frame is not None:
            module = frame.f_globals.get('__name__', '')
            if module in ('_collections_abc', 'collections.abc') and frame.f_code.co_name == '__iter__':
                iterating = True
            if module == 'subprocess' and frame.f_code.co_name == '_execute_child':
                if os.name == 'nt':
                    position = (id(frame), frame.f_lasti)
                    if op == 'enum':
                        local.windows_env_copy = position
                    elif getattr(local, 'windows_env_copy', None) == position:
                        return True
                return op == 'enum' or iterating
            if module not in (__name__, 'os', '_collections_abc', 'collections.abc'):
                return False
            frame = frame.f_back
    except (AttributeError, ValueError):
        pass
    return False


class _Writer:
    def __init__(self, directory, token):
        self.directory = directory
        self.token = token
        self.enabled = False
        self.fd = None
        self._reset()
        self._new_stream()

    def _reset(self):
        self.lock = threading.RLock()
        self.local = threading.local()
        self.names = set()
        self.files = set()
        self.spawns = set()
        self.capped = False
        self.seq = 0
        self.pid = _getpid()

    def _new_stream(self):
        instance = _urandom(8).hex()
        filename = '%s-%s.ndjson' % (self.pid, instance)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND
        flags |= getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_BINARY', 0)
        self.fd = _open(os.path.join(self.directory, filename), flags, 0o600)
        self.enabled = True
        self._line({'t': 'hello', 'v': 1, 'run': self.token, 'rt': 'python',
                    'rtv': sys.version.split()[0], 'pid': self.pid,
                    'ppid': _getppid(), 'inst': instance, 'sync': True})

    def _line(self, event):
        event['seq'] = self.seq
        encoded = (json.dumps(event, ensure_ascii=True, separators=(',', ':')) + '\n').encode('ascii')
        if len(encoded) > _MAX_LINE:
            if event.get('t') == 'lost':
                raise ValueError('event too long')
            self._line({'t': 'lost', 'why': 'event exceeds protocol limit'})
            self.enabled = False
            return
        if _write(self.fd, encoded) != len(encoded):
            raise OSError('short event write')
        self.seq += 1

    def _fail(self, why):
        try:
            if self.fd is not None and self.enabled:
                self._line({'t': 'fault', 'why': why})
        except BaseException:
            pass
        self.enabled = False

    def after_fork(self):
        old_fd = self.fd
        self.fd = None
        self.enabled = False
        self._reset()
        self.local.busy = True
        try:
            if old_fd is not None:
                _close(old_fd)
            self._new_stream()
        except BaseException:
            self._fail('cannot reopen after fork')
        finally:
            self.local.busy = False

    def emit(self, kind, op=None, value=None, ok=None):
        if not self.enabled or getattr(self.local, 'busy', False):
            return
        self.local.busy = True
        try:
            # Also covers a fork made without Python's at-fork handlers.
            if self.pid != _getpid():
                self.after_fork()
                self.local.busy = True
            if not self.enabled:
                return
            with self.lock:
                if kind == 'env':
                    if _spawn_environment(op, self.local):
                        return
                    event = {'t': 'env', 'op': op}
                    if op != 'enum':
                        encoded = _encoded(value, 'name')
                        if encoded is None:
                            return
                        key = next(iter(encoded.items()))
                        if key not in self.names and len(self.names) >= 4096:
                            self._line({'t': 'lost', 'why': 'too many environment names'})
                            self.enabled = False
                            return
                        self.names.add(key)
                        event.update(encoded)
                        key = ('env', op, key)
                    else:
                        key = ('env', 'enum')
                    if key in self.spawns:
                        return
                    self.spawns.add(key)
                elif kind == 'file':
                    if self.capped:
                        return
                    path = _absolute(value[0], value[1])
                    if path is None:
                        return
                    encoded = _encoded(path, 'p')
                    if encoded is None:
                        return
                    # A failure followed by a success must not hide the read.
                    key = (op, next(iter(encoded.items())), ok)
                    if key in self.files:
                        return
                    if len(self.files) >= 65536:
                        self._line({'t': 'cap', 'what': 'file'})
                        self.capped = True
                        return
                    self.files.add(key)
                    event = {'t': 'file', 'op': op, 'ok': ok}
                    event.update(encoded)
                else:
                    executable = value if isinstance(value, str) else os.fsdecode(value) if isinstance(value, bytes) else op
                    # Surrogates are diagnostic only and must not damage JSON.
                    executable = executable.encode('utf-8', 'backslashreplace').decode('utf-8')
                    key = ('spawn', executable)
                    if key in self.spawns:
                        return
                    self.spawns.add(key)
                    event = {'t': 'spawn', 'exe': executable}
                self._line(event)
        except BaseException:
            self._fail('event emission failed')
        finally:
            self.local.busy = False


def _fd_path(fd):
    try:
        if sys.platform.startswith('linux'):
            return _readlink('/proc/self/fd/%d' % fd)
        if sys.platform == 'darwin':
            import fcntl
            return os.fsdecode(fcntl.fcntl(fd, 50, bytes(1024)).split(b'\0', 1)[0])
    except (OSError, ValueError, TypeError):
        pass
    return None

def _absolute(path, dir_fd=None):
    if path is None:
        path = '.'
    if isinstance(path, int):
        path = _fd_path(path)
        if path is None:
            return None
    if not isinstance(path, (str, bytes)):
        return None
    if os.path.isabs(path):
        return path
    if dir_fd is None:
        base = os.getcwd()
    else:
        base = _fd_path(dir_fd)
        if base is None or not os.path.isabs(base):
            return None
    if isinstance(path, bytes):
        base = os.fsencode(base)
    return os.path.join(base, path)


def _capture(writer, function):
    if getattr(writer.local, 'busy', False):
        return None
    writer.local.busy = True
    try:
        return function()
    except BaseException:
        return None
    finally:
        writer.local.busy = False


def _from_base(path, base):
    if not isinstance(path, (str, bytes)):
        return None
    if os.path.isabs(path):
        return path
    if base is None or not os.path.isabs(base):
        return None
    return os.path.join(os.fsencode(base) if isinstance(path, bytes) else base, path)


def _call_base(writer, dir_fd):
    return _capture(writer, lambda: os.getcwd() if dir_fd is None else _fd_path(dir_fd))


def _call_path(writer, path, dir_fd):
    return _capture(writer, lambda: _absolute(path, dir_fd))


def _read_open(mode, flags):
    if isinstance(flags, int):
        if flags & (os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            return False
        return flags & (os.O_WRONLY | os.O_RDWR) != os.O_WRONLY
    if isinstance(mode, str):
        return not any(character in mode for character in 'wax')
    return False


def _remove_wrapper_frame(exc):
    # A bare re-raise respects this traceback, so ordinary Python exceptions
    # retain the same frames they would have without the wrapper.
    try:
        traceback = exc.__traceback__
        if traceback is not None:
            BaseException.__setattr__(exc, '__traceback__', traceback.tb_next)
    except BaseException:
        pass


class _PathArgument(os.PathLike):
    """Capture the path at the original call's normal conversion point."""

    def __init__(self, original, writer, dir_fd):
        self.original = original
        self.writer = writer
        self.dir_fd = dir_fd
        self.path = None
        self.base = None

    def __fspath__(self):
        try:
            self.path = os.fspath(self.original)
        except BaseException as exc:
            _remove_wrapper_frame(exc)
            raise
        self.base = _call_base(self.writer, self.dir_fd)
        return self.path


def _file_wrapper(writer, original, op):
    @functools.wraps(original)
    def wrapped(*args, **kwargs):
        if not writer.enabled:
            try:
                return original(*args, **kwargs)
            except BaseException as exc:
                _remove_wrapper_frame(exc)
                raise
        has_path = bool(args) or 'path' in kwargs
        path = args[0] if args else kwargs.get('path')
        dir_fd = kwargs.get('dir_fd')
        proxy = None
        if has_path and not isinstance(path, (str, bytes, int)) and isinstance(path, os.PathLike):
            proxy = _PathArgument(path, writer, dir_fd)
            if args:
                args = (proxy,) + args[1:]
            else:
                kwargs['path'] = proxy
        resolved = _call_path(writer, path, dir_fd) if has_path and path is not None and proxy is None else None
        try:
            result = original(*args, **kwargs)
        except BaseException as exc:
            event_path = _capture(writer, lambda: _from_base(proxy.path, proxy.base)) if proxy is not None else resolved
            if event_path is not None:
                writer.emit('file', op, (event_path, None), False)
            _remove_wrapper_frame(exc)
            raise
        event_path = _capture(writer, lambda: _from_base(proxy.path, proxy.base)) if proxy is not None else resolved
        if event_path is not None:
            success = bool(result) if op == 'access' else True
            writer.emit('file', op, (event_path, None), success)
        return result
    return wrapped


def _audit_wrapper(writer, original):
    # Audit callbacks run before the call and do not report its outcome. Hold
    # matching events until the wrapped operation returns or raises.
    @functools.wraps(original)
    def wrapped(*args, **kwargs):
        if not writer.enabled:
            try:
                return original(*args, **kwargs)
            except BaseException as exc:
                _remove_wrapper_frame(exc)
                raise
        old = getattr(writer.local, 'pending', None)
        pending = []
        writer.local.pending = (pending, kwargs.get('dir_fd'))
        try:
            result = original(*args, **kwargs)
        except BaseException as exc:
            writer.local.pending = old
            for op, path in pending:
                writer.emit('file', op, (path, None), False)
            _remove_wrapper_frame(exc)
            raise
        writer.local.pending = old
        for op, path in pending:
            writer.emit('file', op, (path, None), True)
        return result
    return wrapped


def install():
    directory = os.environ.get('STOOP_SHIM_EVENTS')
    token = os.environ.get('STOOP_SHIM_RUN')
    if not directory or not token or not _private_directory(directory):
        return
    writer = None
    try:
        writer = _Writer(directory, token)
        if os.environ.get('STOOP_SHIM_FAULT') == 'python':
            writer._fail('injected python hook failure')
            return

        @functools.wraps(_get)
        def get(self, key):
            try:
                result = _get(self, key)
            except BaseException as exc:
                writer.emit('env', 'get', key)
                _remove_wrapper_frame(exc)
                raise
            writer.emit('env', 'get', key)
            return result

        @functools.wraps(_contains)
        def contains(self, key):
            try:
                result = _contains(self, key)
            except BaseException as exc:
                writer.emit('env', 'has', key)
                _remove_wrapper_frame(exc)
                raise
            writer.emit('env', 'has', key)
            return result

        @functools.wraps(_iter)
        def iterate(self):
            result = _iter(self)
            writer.emit('env', 'enum')
            return result

        def audit(event, args):
            if not writer.enabled or getattr(writer.local, 'busy', False):
                return
            try:
                if event == 'open' and len(args) >= 3 and _read_open(args[1], args[2]):
                    op, path = 'open', args[0]
                    if isinstance(path, int):
                        return
                elif event in ('os.listdir', 'os.scandir'):
                    op, path = 'readdir', args[0] if args else None
                elif event in ('subprocess.Popen', 'os.posix_spawn', 'os.exec', 'os.spawn', 'os.system'):
                    exe = args[0] if args and event != 'os.system' else event
                    writer.emit('spawn', event, exe)
                    return
                else:
                    return
                pending = getattr(writer.local, 'pending', None)
                event_path = _call_path(writer, path, pending[1] if pending else None)
                if event_path is None:
                    return
                if pending is None:
                    # C-level open audit events have no completion callback. A
                    # conservative possible success can only add a refusal.
                    writer.emit('file', op, (event_path, None), True)
                else:
                    pending[0].append((op, event_path))
            except BaseException:
                writer._fail('audit callback failed')

        os._Environ.__getitem__ = get
        os._Environ.__contains__ = contains
        os._Environ.__iter__ = iterate
        for name in ('stat', 'lstat', 'access', 'readlink'):
            if hasattr(os, name):
                setattr(os, name, _file_wrapper(writer, getattr(os, name), name))
        for module, name in ((builtins, 'open'), (io, 'open'), (os, 'open'),
                             (os, 'listdir'), (os, 'scandir')):
            setattr(module, name, _audit_wrapper(writer, getattr(module, name)))
        if hasattr(os, 'register_at_fork'):
            os.register_at_fork(after_in_child=writer.after_fork)
        sys.addaudithook(audit)
    except BaseException:
        if writer is not None:
            writer._fail('hook initialization failed')
