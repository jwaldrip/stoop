import ctypes
import os
import struct
import sys
import threading

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
SECCOMP, MKDIRAT = {"x86_64": (317, 258), "aarch64": (277, 34)}[os.uname().machine]
RET_ALLOW, RET_ERRNO, RET_USER_NOTIF = 0x7FFF0000, 0x00050000, 0x7FC00000
NOTIF_RECV, NOTIF_SEND = 0xC0502100, 0xC0182101


class Fprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def program(action):
    code = b"".join(
        struct.pack("=HBBI", *ins)
        for ins in [(0x20, 0, 0, 0), (0x15, 0, 1, MKDIRAT), (0x06, 0, 0, action), (0x06, 0, 0, RET_ALLOW)]
    )
    buffer = ctypes.create_string_buffer(code, len(code))
    return Fprog(4, ctypes.cast(buffer, ctypes.c_void_p)), buffer


def serve(listener):
    request = ctypes.create_string_buffer(80)
    if libc.ioctl(listener, ctypes.c_ulong(NOTIF_RECV), request) != 0:
        return
    (notification,) = struct.unpack_from("=Q", request.raw, 0)
    response = ctypes.create_string_buffer(struct.pack("=QqiI", notification, 0, 0, 1), 24)
    libc.ioctl(listener, ctypes.c_ulong(NOTIF_SEND), response)


mode = sys.argv[1]
keep = None
if mode in ("listener", "listener-highbits"):
    fprog, keep = program(RET_USER_NOTIF)
    high = (1 << 32) if mode == "listener-highbits" else 0
    listener = libc.syscall(
        ctypes.c_long(SECCOMP), ctypes.c_ulong(1 | high), ctypes.c_ulong(8 | high), ctypes.byref(fprog)
    )
    print("LISTENER=%d" % listener, flush=True)
    if listener >= 0:
        threading.Thread(target=serve, args=(listener,), daemon=True).start()
elif mode == "prctl":
    fprog, keep = program(RET_USER_NOTIF)
    print("PRCTL=%d" % libc.prctl(22, 2, ctypes.byref(fprog), 0, 0), flush=True)
elif mode == "probe":
    probe = libc.syscall(ctypes.c_long(SECCOMP), ctypes.c_ulong(1), ctypes.c_ulong(8), None)
    print("PROBE=%d ERRNO=%d" % (probe, ctypes.get_errno()), flush=True)
elif mode == "errno":
    fprog, keep = program(RET_ERRNO | 1)
    print(
        "SECCOMP=%d" % libc.syscall(ctypes.c_long(SECCOMP), ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.byref(fprog)),
        flush=True,
    )
result = libc.syscall(ctypes.c_long(MKDIRAT), ctypes.c_int(-100), b"hidden-dir", ctypes.c_int(0o700))
error = ctypes.get_errno()
print("MKDIRAT=%d ERRNO=%d EXISTS=%d" % (result, error if result else 0, os.path.isdir("hidden-dir")), flush=True)
