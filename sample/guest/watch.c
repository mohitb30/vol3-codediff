/* libwatch.so: functions that only the uprobes touch, so the other cases keep their own page state. */
__attribute__((noinline)) int watch_login(const char *u) { int n = 0; while (*u++) n++; return n; }
__attribute__((noinline)) int watch_send(const char *b, int n) { int c = 0; while (n--) c = c * 31 + *b++; return c; }
