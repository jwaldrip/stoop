import os
import subprocess
import sys

assert hasattr(os, 'posix_spawn') and subprocess._USE_POSIX_SPAWN
spawned = []
def audit(event, args):
    if event == 'os.posix_spawn':
        spawned.append(event)
sys.addaudithook(audit)
with open('parent-pid.txt', 'w') as stream:
    stream.write(str(os.getpid()))
subprocess.run([sys.executable, '-c', 'pass'], env=os.environ, close_fds=False, check=True)
assert spawned == ['os.posix_spawn']
print('native posix_spawn succeeded')
