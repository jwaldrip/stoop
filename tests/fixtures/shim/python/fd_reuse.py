import os

directory = os.environ['STOOP_SHIM_EVENTS']
event_files = []
with os.scandir(directory) as entries:
    for entry in entries:
        if entry.name.endswith('.ndjson'):
            info = entry.stat()
            event_files.append((info.st_dev, info.st_ino))

old_fd = None
for fd in range(3, 1024):
    try:
        info = os.fstat(fd)
    except OSError:
        continue
    if (info.st_dev, info.st_ino) in event_files:
        old_fd = fd
        break
if old_fd is not None:
    os.close(old_fd)
else:
    old_fd = os.open('fd-probe.txt', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.close(old_fd)
    os.environ.get('GITHUB_BEFORE_DESCRIPTOR_REUSE')

fd = os.open('fd-capture.txt', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
if old_fd is not None and fd != old_fd:
    os.dup2(fd, old_fd)
    os.close(fd)
    fd = old_fd
os.environ.get('GITHUB_DESCRIPTOR_REUSE_PROBE')
os.write(fd, b'user bytes\n')
os.close(fd)
with open('fd-capture.txt', 'rb') as stream:
    assert stream.read() == b'user bytes\n'
print('file descriptor contains only user bytes')
