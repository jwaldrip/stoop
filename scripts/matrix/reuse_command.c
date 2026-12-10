#include <stdio.h>

int main(void) {
  char buffer[256];
  FILE *input = fopen("input.txt", "rb");
  if (input == NULL)
    return 1;
  while (fread(buffer, 1, sizeof(buffer), input) != 0) {
  }
  int failed = ferror(input);
  if (fclose(input) != 0)
    failed = 1;
  if (failed)
    return 1;
  return puts("REUSE_EXECUTED") < 0;
}
