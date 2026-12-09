#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char path[16384] __attribute__((aligned(16384))) = "/dev/null";

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const char *p = path;
    if (strcmp(argv[1], "warm") == 0) {
        if (*(volatile const char *)path != '/') return 3;
    } else if (strcmp(argv[1], "invalid") == 0) {
        p = (const char *)(uintptr_t)8;
    } else if (strcmp(argv[1], "cold") != 0) {
        return 4;
    }
    printf("CONTROL mode=%s pid=%d ptr=%p\n", argv[1], getpid(), (const void *)p);
    fflush(stdout);
    errno = 0;
    int fd = open(p, O_RDONLY);
    int error = errno;
    if (fd >= 0) close(fd);
    printf("CONTROL_RESULT mode=%s pid=%d fd=%d errno=%d\n", argv[1], getpid(), fd, error);
    if (strcmp(argv[1], "invalid") == 0) return fd == -1 && error == EFAULT ? 0 : 5;
    return fd >= 0 ? 0 : 6;
}
