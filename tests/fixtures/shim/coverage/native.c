#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <sched.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

ssize_t coverage_read(const char *path, void *buffer, size_t size) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t result = read(fd, buffer, size);
    close(fd);
    return result;
}

ssize_t coverage_map_path(const char *path, void *buffer, size_t size) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) || st.st_size <= 0 || (size_t)st.st_size > size) {
        close(fd);
        return -1;
    }
    size_t length = (size_t)st.st_size;
    void *mapped = mmap(NULL, length, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mapped == MAP_FAILED) return -1;
    memcpy(buffer, mapped, length);
    munmap(mapped, length);
    return (ssize_t)length;
}

/* Use syscalls directly so the runtime hook does not see this directory read. */
int coverage_list(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return -1;
    char buffer[4096];
    long count;
    do {
        count = syscall(SYS_getdents64, fd, buffer, sizeof(buffer));
    } while (count > 0);
    int closed = close(fd);
    return count == 0 && closed == 0 ? 0 : -1;
}

#ifndef COVERAGE_SHARED
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--untraced")) {
        long child = syscall(SYS_clone, (unsigned long)(SIGCHLD | CLONE_UNTRACED), 0, 0, 0, 0);
        if (child < 0) return 5;
        if (child == 0) _exit(0);
        int status = 0;
        if (waitpid((pid_t)child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 6;
        puts("coverage untraced child ok");
        return 0;
    }
    if (argc != 2) return 2;
    int fd = (int)syscall(SYS_openat, AT_FDCWD, argv[1], O_RDONLY, 0);
    if (fd < 0) return 3;
    char buffer[128];
    ssize_t count = read(fd, buffer, sizeof(buffer));
    close(fd);
    if (count != 9 || memcmp(buffer, "raw-child", 9)) return 4;
    puts("coverage native child ok");
    return 0;
}
#endif
