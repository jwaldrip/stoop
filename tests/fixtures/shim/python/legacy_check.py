from __future__ import print_function

import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

root = tempfile.mkdtemp(prefix='stoop-python-legacy-')
try:
    archive = os.path.join(root, 'stoop.zip')
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_STORED) as bundle:
        for name in ('sitecustomize.py', '_stoop_hook.py'):
            bundle.write(os.path.join('shims', 'python', name), name)
    user = os.path.join(root, 'user')
    events = os.path.join(root, 'events')
    os.mkdir(user)
    os.mkdir(events, 0o700)
    site_source = ("import os\n"
                   "_file = 'file-sentinel'\n"
                   "_archive = 'archive-sentinel'\n"
                   "_name = 'name-sentinel'\n"
                   "_description = 'description-sentinel'\n"
                   "_self = 'self-sentinel'\n"
                   "_module = 'module-sentinel'\n"
                   "os.environ['USER_SITE_CHAINED'] = 'yes'\n")
    with open(os.path.join(user, 'sitecustomize.py'), 'w') as site:
        site.write(site_source)
    user_zip = os.path.join(root, 'user.zip')
    with zipfile.ZipFile(user_zip, 'w', compression=zipfile.ZIP_STORED) as bundle:
        bundle.writestr('sitecustomize.py', site_source)
    with open(os.path.join(root, 'main.py'), 'w') as program:
        program.write("from __future__ import print_function\nimport os, sys\n"
                      "print(os.environ['USER_SITE_CHAINED'])\n"
                      "print('_stoop_hook' in sys.modules)\n"
                      "import sitecustomize\n"
                      "print(sitecustomize._file, sitecustomize._archive, "
                      "sitecustomize._name, sitecustomize._description, "
                      "sitecustomize._self, sitecustomize._module)\n")

    def run(path, hooked):
        env = dict(os.environ)
        for key in ('PYTHONPATH', 'STOOP_SHIM_EVENTS', 'STOOP_SHIM_RUN', 'STOOP_SHIM_FAULT'):
            env.pop(key, None)
        env['PYTHONPATH'] = path
        if hooked:
            env['STOOP_SHIM_EVENTS'] = events
            env['STOOP_SHIM_RUN'] = 'legacy-test'
        process = subprocess.Popen([sys.executable, 'main.py'], cwd=root, env=env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = process.communicate()
        return process.returncode, out, err

    for user_path in (user, user_zip):
        baseline = run(user_path, False)
        hooked = run(archive + os.pathsep + user_path, True)
        assert baseline == hooked, (user_path, baseline, hooked)
        assert hooked == (
            0,
            b'yes\nFalse\nfile-sentinel archive-sentinel name-sentinel '
            b'description-sentinel self-sentinel module-sentinel\n',
            b''
        ), hooked
        assert not os.listdir(events), os.listdir(events)
    print('legacy Python %s startup is inert and chains directory and ZIP sitecustomize' %
          sys.version.split()[0])
finally:
    shutil.rmtree(root)
