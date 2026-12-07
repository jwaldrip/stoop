import builtins
import os
import shutil

for name in ('supports_fd', 'supports_dir_fd', 'supports_follow_symlinks', 'supports_effective_ids'):
    functions = getattr(os, name)
    print(name, ','.join(sorted(function.__name__ for function in functions)))
    print('stat member', os.stat in functions)
print('rmtree fd safety', shutil.rmtree.avoids_symlink_attacks)

class BoundAPI:
    stat = os.stat
    open = builtins.open

api = BoundAPI()
assert api.stat('sample.txt').st_size == 6
with api.open('sample.txt') as stream:
    assert stream.read() == 'sample'

os.makedirs('keep', exist_ok=True)
os.makedirs('tree', exist_ok=True)
with builtins.open('keep/sentinel', 'w') as stream:
    stream.write('safe')
if os.name != 'nt':
    os.symlink('../keep', 'tree/link')
shutil.rmtree('tree')
with builtins.open('keep/sentinel') as stream:
    assert stream.read() == 'safe'
print('bound calls and rmtree succeeded')
