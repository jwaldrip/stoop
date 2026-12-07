import os
import sys

_fd = os.open(os.environ['STOOP_PYTEST_TMPFILE_PROBE'], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
_tmpfile = getattr(os, 'O_TMPFILE', 0)


def _audit(event, args):
    if (event == 'open' and _tmpfile and len(args) >= 3 and
            isinstance(args[2], int) and args[2] & _tmpfile == _tmpfile):
        os.write(_fd, b'O_TMPFILE\n')


sys.addaudithook(_audit)
