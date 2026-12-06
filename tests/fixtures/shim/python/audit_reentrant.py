import os
import sys
import threading

active = [False]


def audit(event, args):
    if event == 'sys._getframe' and not active[0]:
        active[0] = True
        try:
            os.getenv('GITHUB_REENTRANT')
            worker = threading.Thread(target=lambda: os.getenv('GITHUB_WORKER'))
            worker.start()
            worker.join(2)
            assert not worker.is_alive(), 'audit callback deadlocked'
        finally:
            active[0] = False


sys.addaudithook(audit)
os.getenv('GITHUB_PRIMARY')
print('audit callback finished')
