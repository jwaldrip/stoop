import os
import sys

with open('audit-child-pid.txt', 'w') as stream:
    stream.write(str(os.getpid()))
rejected = []

def reject_addaudithook(event, args):
    if event == 'sys.addaudithook':
        rejected.append(True)
        raise RuntimeError('audit policy rejects new hooks')

sys.addaudithook(reject_addaudithook)
import site
site.main()
with open('audit-denied-count.txt', 'w') as stream:
    stream.write(str(len(rejected)))
print('program still runs')
