import importlib.util
import importlib.machinery
import sys

class UserLoader:
    def create_module(self, spec):
        return None

    def exec_module(self, module):
        import os
        os.environ.get('GITHUB_META_SITE_PROBE')
        module.VALUE = 'finder sitecustomize loaded'

class UserFinder:
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'sitecustomize':
            if any(entry.endswith('stoop.zip') for entry in sys.path if isinstance(entry, str)):
                return None
            return importlib.util.spec_from_loader(fullname, UserLoader())
        return None

# Let PathFinder load the shim first, then select the finder after ZIP removal.
sys.meta_path.insert(sys.meta_path.index(importlib.machinery.PathFinder), UserFinder())
import site
site.main()
import sitecustomize
print(sitecustomize.VALUE)
