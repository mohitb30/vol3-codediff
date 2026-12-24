/* libdemo.so: small functions that the sample tampers with. Nothing here is real. */
#include <string.h>
__attribute__((noinline)) int demo_check(const char *s) { return strcmp(s, "correct horse") == 0; }
__attribute__((noinline)) int demo_status(int x) { int r = 0; for (int i = 0; i < x; i++) r += i * 3; return r; }
__attribute__((noinline)) int demo_send(const void *b, int n) { const char *p = b; int c = 0; while (n--) c = c * 31 + *p++; return c; }
__attribute__((noinline)) int demo_count(int a, int b) { return a * 7 + b; }
