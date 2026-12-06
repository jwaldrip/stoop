import os

names = ('STOOP_INVALID=NAME', 'STOOP_INVALID\0NAME', '')
for name in names:
    for operation in (lambda: os.environ.get(name), lambda: name in os.environ):
        try:
            operation()
        except Exception as exc:
            print(type(exc).__name__)
        else:
            print('returned')

if hasattr(os, 'environb'):
    for name in (b'STOOP_INVALID=BYTE', b'STOOP_INVALID\0BYTE', b''):
        try:
            os.environb.get(name)
        except Exception as exc:
            print(type(exc).__name__)
        else:
            print('returned')

for operation in (lambda: open('invalid\0path'),
                  lambda: os.stat('invalid\0path'),
                  lambda: os.open('invalid\0path', os.O_RDONLY)):
    try:
        operation()
    except Exception as exc:
        print(type(exc).__name__)
    else:
        raise AssertionError('NUL path was accepted')
