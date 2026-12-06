import os

def before_hook_callback():
    os.environ.get('GITHUB_FORK_EARLY')

os.register_at_fork(after_in_child=before_hook_callback)
import site
site.main()
pid = os.fork()
if pid == 0:
    os.environ.get('GITHUB_FORK_LATE')
    with open('child-pid.txt', 'w') as stream:
        stream.write(str(os.getpid()))
    os._exit(0)
_, status = os.waitpid(pid, 0)
assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
print('fork child succeeded')
