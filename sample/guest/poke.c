/* poke <pid> <addr>: write one int3 into another process through /proc/<pid>/mem, like a debugger. */
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
int main(int c, char **v) { char b[64]; if (c < 3) return 1; snprintf(b, 64, "/proc/%s/mem", v[1]); int f = open(b, O_RDWR);
    if (pwrite(f, "\xcc", 1, strtoul(v[2], 0, 16)) != 1) { perror("poke"); return 1; } puts("READY poke"); return 0; }
