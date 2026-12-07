import io
import os
import sys

if sys.platform == 'darwin':
    import fcntl

class NestedPath:
    def __fspath__(self):
        with io.FileIO('nested.txt', 'rb') as stream:
            assert stream.read() == b'nested'
        return 'outer-missing.txt'

fd = os.open('sub', os.O_RDONLY)
try:
    try:
        os.open(NestedPath(), os.O_RDONLY, dir_fd=fd)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError('outer open unexpectedly succeeded')
finally:
    os.close(fd)
print('nested open succeeded, outer open failed')
