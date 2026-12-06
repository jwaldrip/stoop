# This file must parse on Python 2.7. Do not import the hook on unsupported VMs.
import sys

_archive = getattr(globals().get('__loader__'), 'archive', None)
if (sys.version_info >= (3, 8) and
        getattr(getattr(sys, 'implementation', None), 'name', '') == 'cpython'):
    _private = False
    try:
        import os as _os
        _events = _os.environ.get('STOOP_SHIM_EVENTS')
        _token = _os.environ.get('STOOP_SHIM_RUN')
        if _events and _token:
            _info = _os.stat(_events, follow_symlinks=False)
            _private = (_info.st_mode & 0o170000) == 0o040000
            if _os.name != 'nt':
                _private = (_private and _info.st_uid == _os.geteuid() and
                            (_info.st_mode & 0o7777) == 0o700)
            if _private:
                import _stoop_hook
                _stoop_hook.install()
    except BaseException:
        # If import failed before the emitter existed, leave evidence when the
        # validated launch directory and core-generated token permit it.
        try:
            if _private and len(_token) == 32 and all(c in '0123456789abcdef' for c in _token):
                _instance = _os.urandom(8).hex()
                _pid = _os.getpid()
                _file = _os.path.join(_events, '%s-%s.ndjson' % (_pid, _instance))
                _flags = _os.O_WRONLY | _os.O_CREAT | _os.O_EXCL | _os.O_APPEND
                _flags |= getattr(_os, 'O_CLOEXEC', 0) | getattr(_os, 'O_BINARY', 0)
                _fd = _os.open(_file, _flags, 0o600)
                try:
                    _hello = ('{"t":"hello","v":1,"run":"%s","rt":"python",'
                              '"rtv":"%s","pid":%s,"ppid":%s,"inst":"%s",'
                              '"sync":true,"seq":0}\n') % (
                                  _token, sys.version.split()[0], _pid,
                                  _os.getppid(), _instance)
                    _os.write(_fd, _hello.encode('ascii'))
                    _os.write(_fd, b'{"t":"fault","why":"hook import failed","seq":1}\n')
                finally:
                    _os.close(_fd)
        except BaseException:
            pass

# The child still inherits PYTHONPATH; only this interpreter's search path changes.
if _archive is not None:
    sys.path[:] = [entry for entry in sys.path if entry != _archive]

# site imports only the first sitecustomize. Execute the next one with its normal
# module name, and leave its exceptions to site's own exception handling.
if sys.version_info >= (3, 5):
    from importlib.machinery import PathFinder
    from importlib.util import module_from_spec
    _spec = PathFinder.find_spec('sitecustomize', sys.path)
    if _spec is not None and _spec.loader is not None:
        _module = module_from_spec(_spec)
        sys.modules['sitecustomize'] = _module
        _spec.loader.exec_module(_module)
else:
    import imp
    try:
        _file, _name, _description = imp.find_module('sitecustomize', sys.path)
    except ImportError:
        pass
    else:
        try:
            imp.load_module('sitecustomize', _file, _name, _description)
        finally:
            if _file is not None:
                _file.close()
