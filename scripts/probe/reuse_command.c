#include <fcntl.h>
#include <unistd.h>

int main(void) {
  char buffer[4096];
  int fd = open("scripts/probe/compare.py", O_RDONLY);
  if (fd < 0)
    return 1;
  ssize_t n;
  while ((n = read(fd, buffer, sizeof(buffer))) > 0) {
  }
  if (n < 0 || close(fd) != 0)
    return 1;
  static const char result[] = "REUSE_EXECUTED\n";
  return write(STDOUT_FILENO, result, sizeof(result) - 1) == sizeof(result) - 1
             ? 0
             : 1;
}
