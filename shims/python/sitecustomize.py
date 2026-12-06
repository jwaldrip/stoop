# This file must parse on Python 2.7. Do not import the hook on unsupported VMs.
import sys

_archive = getattr(globals().get('__loader__'), 'archive', None)
if (sys.version_info >= (3, 8) and
        getattr(getattr(sys, 'implementation', None), 'name', '') == 'cpython'):
    try:
        import _stoop_hook
        _stoop_hook.install()
    except BaseException:
        # An instrumentation failure must not prevent the interpreter starting.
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
