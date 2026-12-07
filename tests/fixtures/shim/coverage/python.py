import ctypes
import mmap
import os
import subprocess
import sys

role = sys.argv[1] if len(sys.argv) > 1 else 'root'
native = ctypes.CDLL(os.path.abspath('coverage-native.so'))
native.coverage_read.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t]
native.coverage_read.restype = ctypes.c_ssize_t
native.coverage_map_path.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t]
native.coverage_map_path.restype = ctypes.c_ssize_t
native.coverage_list.argtypes = [ctypes.c_char_p]
native.coverage_list.restype = ctypes.c_int


def read(path, expected):
    with open(path, 'rb') as stream:
        assert stream.read() == expected


def native_read(function, path, expected):
    buf = ctypes.create_string_buffer(128)
    length = function(os.fsencode(path), buf, len(buf))
    assert length >= 0 and buf.raw[:length] == expected


if role == 'root' and os.environ.get('COVERAGE_UNDECLARED') == '1':
    native_read(native.coverage_read, 'data/undeclared-early.txt', b'undeclared-early')

read('data/active-%s.txt' % role, ('active-' + role).encode())
read('data/' + role + '.txt', role.encode())
assert os.environ['COVERAGE_' + 'PROBE'] == 'present'

if role == 'root':
    native_read(native.coverage_read, 'data/root.txt', b'root')
    assert os.listdir('data/list-repeat') == ['member']
    assert os.listdir('data/list-repeat') == ['member']
    assert native.coverage_list(os.fsencode('data/list-native')) == 0
    assert os.listdir('data/list-mixed') == ['member']
    assert native.coverage_list(os.fsencode('data/list-mixed')) == 0
    assert os.listdir('data/list-cross') == ['member']
    assert os.listdir('data/listing') == ['member']
    try:
        os.stat('data/missing.txt')
    except FileNotFoundError:
        pass
    else:
        raise AssertionError('missing stat succeeded')
    with open('data/map-api.txt', 'rb') as stream:
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
            assert mapped[:] == b'api-map'
    native_read(native.coverage_read, 'data/native.txt', b'native')
    native_read(native.coverage_map_path, 'data/map-native.txt', b'native-map')
    subprocess.run([sys.executable, __file__, 'child'], check=True)
    subprocess.run(['/bin/sh', '-c', 'exec "$1" "$2" grandchild',
                    'coverage', sys.executable, __file__], check=True)
    subprocess.run(['/bin/sh', '-c', 'exec "$1" "$2"',
                    'coverage', './coverage-native', 'data/raw-child.txt'], check=True)
    if os.environ.get('COVERAGE_UNDECLARED') == '1':
        native_read(native.coverage_read, 'data/undeclared.txt', b'undeclared')
if role == 'child':
    assert native.coverage_list(os.fsencode('data/list-cross')) == 0
print('coverage %s ok' % role)
