import os

class IndexOnly:
    def __init__(self, fd):
        self.fd = fd

    def __index__(self):
        print('index-only')
        return self.fd

class IndexAndPath:
    def __init__(self, fd):
        self.fd = fd

    def __index__(self):
        print('both-index')
        return self.fd

    def __fspath__(self):
        print('both-fspath')
        return 'alternate-fspath.txt'

if os.stat in os.supports_fd:
    first = os.open('index-only.txt', os.O_RDONLY)
    second = os.open('chosen-index.txt', os.O_RDONLY)
    try:
        print('index size', os.stat(IndexOnly(first)).st_size)
        print('both size', os.stat(IndexAndPath(second)).st_size)
    finally:
        os.close(first)
        os.close(second)
else:
    print('fd-stat unsupported')
