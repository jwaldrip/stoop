#define _GNU_SOURCE
#ifdef __linux__
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>

typedef int (*mount_fn)(const char *, const char *, const char *, unsigned long,
                        const void *);

int mount(const char *source, const char *target, const char *type,
          unsigned long flags, const void *data) {
  mount_fn real_mount = (mount_fn)dlsym(RTLD_NEXT, "mount");
  if (!real_mount) {
    errno = ENOSYS;
    return -1;
  }
  int result = real_mount(source, target, type, flags, data);
  int saved_errno = errno;
  if (type && strcmp(type, "nfs") == 0) {
    fprintf(stderr, "RAW_NFS_MOUNT result=%d errno=%d error=%s target=%s\n",
            result, result ? saved_errno : 0,
            result ? strerror(saved_errno) : "none", target);
  }
  errno = saved_errno;
  return result;
}
#endif
