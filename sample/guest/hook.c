/* libhook.so: file-backed targets for the inline-hook and GOT-hook cases. */
__attribute__((noinline)) int hook_status(int x) { return x + 1000000; }
__attribute__((noinline)) unsigned hook_sleep(unsigned s) { (void)s; return 0; }
