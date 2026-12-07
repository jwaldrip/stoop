import os

def actual_file(_path, flags):
    return os.open('actual.txt', flags)

with open('fictional.txt', opener=actual_file) as stream:
    assert stream.read() == 'actual'
print('custom opener succeeded')
