"""Synchronous, additive runtime observations for CPython 3.8 and newer."""

import _thread
import builtins
import io
import os
import stat
import sys

# Originals are also used for the hook's own I/O, which must never report itself.
_open = os.open
_write = os.write
_close = os.close
_stat = os.stat
_readlink = os.readlink
_getpid = os.getpid
_getppid = os.getppid
_urandom = os.urandom
_fstat = os.fstat
_getcwd = os.getcwd
_fsencode = os.fsencode
_fsdecode = os.fsdecode
_isabs = os.path.isabs
_join = os.path.join
_rename = os.rename
_repr = os._Environ.__repr__
_len = os._Environ.__len__
if os.name == 'nt':
    import nt as _nt
    _fullpath = _nt._getfullpathname
_get = os._Environ.__getitem__
_contains = os._Environ.__contains__
_iter = os._Environ.__iter__
_MAX_LINE = 65536


def _quote(value):
    result = ['"']
    for char in value:
        code = ord(char)
        if char in ('"', '\\'):
            result.append('\\' + char)
        elif code < 32 or code > 126:
            if code > 0xffff:
                code -= 0x10000
                result.append('\\u%04x\\u%04x' % (0xd800 + (code >> 10), 0xdc00 + (code & 1023)))
            else:
                result.append('\\u%04x' % code)
        else:
            result.append(char)
    result.append('"')
    return ''.join(result)


def _json_line(event):
    def value(item):
        if isinstance(item, str):
            return _quote(item)
        if item is True:
            return 'true'
        if item is False:
            return 'false'
        return str(item)
    return ('{' + ','.join(_quote(key) + ':' + value(item)
                           for key, item in event.items()) + '}\n').encode('ascii')


def _decorate(wrapped, original):
    for name in ('__name__', '__qualname__', '__doc__', '__module__'):
        try:
            setattr(wrapped, name, getattr(original, name))
        except (AttributeError, TypeError):
            pass
    wrapped.__wrapped__ = original
    return wrapped


def _wraps(original):
    return lambda wrapped: _decorate(wrapped, original)


class _Native:
    """A callable without the descriptor behavior of a Python function."""

    def __init__(self, original, callback, module):
        self.original = original
        self.callback = callback
        self.__wrapped__ = original
        self.__name__ = original.__name__
        self.__qualname__ = original.__qualname__
        self.__module__ = module
        self.__doc__ = original.__doc__
        self.__text_signature__ = getattr(original, '__text_signature__', None)

    def __call__(self, *args, **kwargs):
        try:
            return self.callback(*args, **kwargs)
        except BaseException as exc:
            _remove_wrapper_frame(exc)
            raise

    def __repr__(self):
        return repr(self.original)

    def __reduce__(self):
        return self.__name__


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
    """Encode the actual OS bytes when they are not UTF-8."""
    if isinstance(value, str) and os.name == 'nt':
        return {field: value}
    try:
        raw = value if isinstance(value, bytes) else _fsencode(value)
        try:
            return {field: raw.decode('utf-8')}
        except UnicodeDecodeError:
            return {field + 'x': raw.hex()}
    except (TypeError, UnicodeError, ValueError):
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
            if module == 'subprocess' and frame.f_code.co_name in ('_execute_child', '_posix_spawn'):
                position = (id(frame), frame.f_lasti)
                if op == 'enum':
                    local.environment_copy = position
                elif getattr(local, 'environment_copy', None) == position:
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
        self.path = None
        self.identity = None
        self._reset()
        self._new_stream()

    def _reset(self):
        self.lock = _thread.RLock()
        self.local = _thread._local()
        self.names = set()
        self.files = set()
        self.spawns = set()
        self.capped = False
        self.seq = 0
        self.pid = _getpid()

    def _owned(self):
        try:
            info = _fstat(self.fd)
            return (info.st_dev, info.st_ino) == self.identity
        except (OSError, TypeError):
            return False

    def _new_stream(self):
        instance = _urandom(8).hex()
        filename = '%s-%s.ndjson' % (self.pid, instance)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND
        flags |= getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_BINARY', 0)
        self.path = _join(self.directory, filename)
        self.local.internal_open = self.path
        try:
            self.fd = _open(self.path, flags, 0o600)
        finally:
            self.local.internal_open = None
        info = _fstat(self.fd)
        self.identity = (info.st_dev, info.st_ino)
        self.seq = 0
        self.enabled = True
        self._line({'t': 'hello', 'v': 1, 'run': self.token, 'rt': 'python',
                    'rtv': sys.version.split()[0], 'pid': self.pid,
                    'ppid': _getppid(), 'inst': instance, 'sync': True})

    def _line(self, event):
        if not self._owned():
            # The application may have closed and reused our descriptor.
            # Never write to, or close, its replacement.
            self.fd = None
            self._new_stream()
        event['seq'] = self.seq
        encoded = _json_line(event)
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
        recorded = False
        try:
            if self.fd is not None and self.enabled and self._owned():
                self._line({'t': 'fault', 'why': why})
                recorded = True
        except Exception:
            pass
        if not recorded:
            try:
                if self.path:
                    _rename(self.path, self.path + '.fault')
            except Exception:
                pass
        self.enabled = False

    def after_fork(self):
        if self.pid == _getpid():
            return
        old_fd = self.fd
        owned = self._owned()
        self.fd = None
        self.enabled = False
        self._reset()
        self.local.busy = True
        try:
            if old_fd is not None and owned:
                _close(old_fd)
            self._new_stream()
        except Exception:
            self._fail('cannot reopen after fork')
        finally:
            self.local.busy = False

    def _drain(self):
        pending = getattr(self.local, 'reentrant_env', None) or ()
        lost = getattr(self.local, 'reentrant_lost', False)
        self.local.reentrant_env = None
        self.local.reentrant_lost = False
        self.local.busy = False
        for pending_op, pending_value in pending:
            self.emit('env', pending_op, pending_value, _queued=True)
        if lost and self.enabled:
            with self.lock:
                self._fail('reentrant file observation')

    def emit(self, kind, op=None, value=None, ok=None, _queued=False):
        if not self.enabled:
            return
        if getattr(self.local, 'busy', False):
            pending = getattr(self.local, 'reentrant_env', None)
            if kind == 'env' and pending is not None:
                pending.append((op, value))
            return
        self.local.busy = True
        self.local.reentrant_env = []
        try:
            if self.pid != _getpid():
                self.after_fork()
                self.local.busy = True
                self.local.reentrant_env = []
            if not self.enabled:
                return
            # Frame inspection can run application audit hooks. Never hold the
            # writer lock while those callbacks execute.
            if kind == 'env' and not _queued and _spawn_environment(op, self.local):
                return
            with self.lock:
                if kind == 'env':
                    event = {'t': 'env', 'op': op}
                    if op != 'enum':
                        if not isinstance(value, (str, bytes)) or not value:
                            return
                        if (b'=' in value or b'\0' in value) if isinstance(value, bytes) else ('=' in value or '\0' in value):
                            return
                        encoded = _encoded(value, 'name')
                        if encoded is None:
                            return
                        name = next(iter(encoded.items()))
                        if name not in self.names and len(self.names) >= 4096:
                            self._line({'t': 'lost', 'why': 'too many environment names'})
                            self.enabled = False
                            return
                        event.update(encoded)
                        key = ('env', op, name)
                    else:
                        name = None
                        key = ('env', 'enum')
                    if key in self.spawns:
                        return
                    self._line(event)
                    if name is not None:
                        self.names.add(name)
                    self.spawns.add(key)
                elif kind == 'file':
                    if self.capped:
                        return
                    path = _absolute(value[0], value[1])
                    if path is None or (b'\0' in path if isinstance(path, bytes) else '\0' in path):
                        return
                    encoded = _encoded(path, 'p')
                    if encoded is None:
                        return
                    key = (op, next(iter(encoded.items())), ok)
                    if key in self.files:
                        return
                    if len(self.files) >= 65536:
                        self._line({'t': 'cap', 'what': 'file'})
                        self.capped = True
                        return
                    self._line(dict({'t': 'file', 'op': op, 'ok': ok}, **encoded))
                    self.files.add(key)
                else:
                    executable = value if isinstance(value, str) else _fsdecode(value) if isinstance(value, bytes) else op
                    executable = executable.encode('utf-8', 'backslashreplace').decode('utf-8')
                    key = ('spawn', executable)
                    if key in self.spawns:
                        return
                    self._line({'t': 'spawn', 'exe': executable})
                    self.spawns.add(key)
        except (KeyboardInterrupt, SystemExit):
            self._fail('event emission interrupted')
            raise
        except Exception:
            self._fail('event emission failed')
        finally:
            self._drain()


def _fd_path(fd):
    try:
        if sys.platform.startswith('linux'):
            return _readlink('/proc/self/fd/%d' % fd)
        if sys.platform == 'darwin':
            module = sys.modules.get('fcntl')
            function = getattr(module, 'fcntl', None) if module is not None else None
            if isinstance(function, type(_open)) and getattr(function, '__module__', None) == 'fcntl':
                return _fsdecode(function(fd, 50, bytes(1024)).split(b'\0', 1)[0])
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
    if os.name == 'nt':
        if dir_fd is not None:
            return None
        return _fullpath(path)
    if _isabs(path):
        return path
    if dir_fd is None:
        base = _getcwd()
    else:
        base = _fd_path(dir_fd)
        if base is None or not _isabs(base):
            return None
    if isinstance(path, bytes):
        base = _fsencode(base)
    return _join(base, path)


def _capture(writer, function):
    if getattr(writer.local, 'busy', False):
        return None
    writer.local.busy = True
    writer.local.reentrant_env = []
    try:
        return function()
    except Exception:
        return None
    finally:
        writer._drain()


def _from_base(path, base):
    if not isinstance(path, (str, bytes)):
        return None
    if os.name == 'nt':
        return _fullpath(path)
    if _isabs(path):
        return path
    if base is None or not _isabs(base):
        return None
    return _join(_fsencode(base) if isinstance(path, bytes) else base, path)


def _call_base(writer, dir_fd):
    return _capture(writer, lambda: _getcwd() if dir_fd is None else _fd_path(dir_fd))


def _call_path(writer, path, dir_fd):
    return _capture(writer, lambda: _absolute(path, dir_fd))


def _read_open(mode, flags):
    if isinstance(flags, int):
        if flags & (os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            return False
        temporary = getattr(os, 'O_TMPFILE', 0)
        if temporary and flags & temporary == temporary:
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
    except Exception:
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
    # Native functions do not bind an implicit self when stored on a class.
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
        if has_path and not isinstance(path, (str, bytes, int)) and isinstance(path, os.PathLike) and not hasattr(type(path), '__index__'):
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
    return _Native(original, wrapped, 'os')


def _audit_wrapper(writer, original, module_name, audit_name):
    # Match only the audit for this operation. Nested file calls are reported
    # independently rather than inheriting this call's result or dir_fd.
    def wrapped(*args, **kwargs):
        if not writer.enabled:
            try:
                return original(*args, **kwargs)
            except BaseException as exc:
                _remove_wrapper_frame(exc)
                raise
        old = getattr(writer.local, 'pending', None)
        pending = []
        token = args[0] if args else kwargs.get('file', kwargs.get('path'))
        proxy = None
        if token is not None and not isinstance(token, (str, bytes, int)) and isinstance(token, os.PathLike) and not hasattr(type(token), '__index__'):
            proxy = _PathArgument(token, writer, kwargs.get('dir_fd'))
            if args:
                args = (proxy,) + args[1:]
            elif 'file' in kwargs:
                kwargs['file'] = proxy
            else:
                kwargs['path'] = proxy
        opener = (kwargs.get('opener') if 'opener' in kwargs else args[7] if len(args) > 7 else None) if audit_name == 'open' and module_name == 'io' else None
        writer.local.pending = (pending, kwargs.get('dir_fd'), proxy if proxy else token, audit_name, opener)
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
    return _Native(original, wrapped, module_name)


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

        @_wraps(_get)
        def get(self, key):
            try:
                result = _get(self, key)
            except BaseException as exc:
                writer.emit('env', 'get', key)
                _remove_wrapper_frame(exc)
                raise
            writer.emit('env', 'get', key)
            return result

        @_wraps(_contains)
        def contains(self, key):
            try:
                result = _contains(self, key)
            except BaseException as exc:
                writer.emit('env', 'has', key)
                _remove_wrapper_frame(exc)
                raise
            writer.emit('env', 'has', key)
            return result

        @_wraps(_iter)
        def iterate(self):
            result = _iter(self)
            writer.emit('env', 'enum')
            return result

        @_wraps(_repr)
        def representation(self):
            result = _repr(self)
            writer.emit('env', 'enum')
            return result

        @_wraps(_len)
        def length(self):
            result = _len(self)
            writer.emit('env', 'enum')
            return result

        def audit(event, args):
            if event == 'stoop.hook.probe' and args and args[0] is probe_marker:
                probe_marker.append(True)
                return
            if not writer.enabled:
                return
            if getattr(writer.local, 'busy', False):
                internal = getattr(writer.local, 'internal_open', None)
                if event in ('open', 'os.listdir', 'os.scandir') and not (
                        event == 'open' and args and internal is not None and args[0] == internal):
                    writer.local.reentrant_lost = True
                return
            try:
                if event == 'open' and len(args) >= 3 and _read_open(args[1], args[2]):
                    op, path = 'open', args[0]
                    if isinstance(path, int):
                        return
                elif event in ('os.listdir', 'os.scandir'):
                    op, path = 'readdir', args[0] if args else None
                elif event in ('subprocess.Popen', 'os.posix_spawn', 'os.exec', 'os.spawn', 'os.system'):
                    exe = args[1] if event == 'os.spawn' and len(args) > 1 else args[0] if args and event != 'os.system' else event
                    writer.emit('spawn', event, exe)
                    return
                else:
                    return
                pending = getattr(writer.local, 'pending', None)
                expected = pending[2] if pending else None
                if isinstance(expected, _PathArgument):
                    expected = expected.path
                paired = pending is not None and event == pending[3] and path is expected
                if paired and pending[4] is not None:
                    return
                event_path = _call_path(writer, path, pending[1] if paired else None)
                if event_path is None:
                    return
                if paired:
                    pending[0].append((op, event_path))
                else:
                    # Native audit events lack a completion callback. Possible
                    # success can refuse a proof but never weaken one.
                    writer.emit('file', op, (event_path, None), True)
            except Exception:
                writer._fail('audit callback failed')

        os._Environ.__getitem__ = get
        os._Environ.__contains__ = contains
        os._Environ.__iter__ = iterate
        os._Environ.__repr__ = representation
        os._Environ.__len__ = length
        for name in ('stat', 'lstat', 'access', 'readlink'):
            if hasattr(os, name):
                original = getattr(os, name)
                wrapped = _file_wrapper(writer, original, name)
                for capability in ('supports_fd', 'supports_dir_fd', 'supports_follow_symlinks', 'supports_effective_ids'):
                    functions = getattr(os, capability, ())
                    if original in functions:
                        functions.remove(original)
                        functions.add(wrapped)
                setattr(os, name, wrapped)
        original_open = builtins.open
        wrapped_open = _audit_wrapper(writer, original_open, 'io', 'open')
        builtins.open = wrapped_open
        io.open = wrapped_open
        for name, audit_name in (('open', 'open'), ('listdir', 'os.listdir'), ('scandir', 'os.scandir')):
            original = getattr(os, name)
            wrapped = _audit_wrapper(writer, original, 'os', audit_name)
            for capability in ('supports_fd', 'supports_dir_fd', 'supports_follow_symlinks', 'supports_effective_ids'):
                functions = getattr(os, capability, ())
                if original in functions:
                    functions.remove(original)
                    functions.add(wrapped)
            setattr(os, name, wrapped)
        if hasattr(os, 'register_at_fork'):
            os.register_at_fork(after_in_child=writer.after_fork)
        marker = []
        probe_marker = marker
        sys.addaudithook(audit)
        sys.audit('stoop.hook.probe', marker)
        if not marker:
            writer._fail('audit hook declined')
    except Exception:
        if writer is not None:
            writer._fail('hook initialization failed')
        else:
            raise
