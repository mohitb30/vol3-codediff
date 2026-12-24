/* victim <case>: each case changes only this process's own memory, then waits. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/mman.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
int demo_check(const char *), demo_status(int), demo_send(const void *, int), demo_count(int, int);
int watch_login(const char *), watch_send(const char *, int); int hook_status(int); unsigned hook_sleep(unsigned);
static void put(void *at, const void *b, size_t n) {           /* write code, then restore r-x */
    uintptr_t p = (uintptr_t)at & ~4095UL; size_t l = ((uintptr_t)at + n - p + 4095) & ~4095UL;
    if (mprotect((void *)p, l, 7)) { perror("mprotect"); exit(1); }
    memcpy(at, b, n);
    mprotect((void *)p, l, 5);
}
static void jump(void *at, void *to) {                          /* mov rax, imm64; jmp rax */
    uint8_t c[12] = {0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xe0}; memcpy(c + 2, &to, 8); put(at, c, 12);
}
static void **got; static const char *want;
static int find_got(struct dl_phdr_info *i, size_t s, void *d) { (void)s; (void)d;
    if (i->dlpi_name[0]) return 0;                              /* main program only */
    const char *str = 0; ElfW(Sym) *sym = 0; ElfW(Rela) *r = 0, *r2 = 0; size_t n = 0, n2 = 0;
    for (int k = 0; k < i->dlpi_phnum; k++) if (i->dlpi_phdr[k].p_type == PT_DYNAMIC)
        for (ElfW(Dyn) *y = (void *)(i->dlpi_addr + i->dlpi_phdr[k].p_vaddr); y->d_tag; y++) {
            if (y->d_tag == DT_STRTAB) str = (void *)y->d_un.d_ptr; if (y->d_tag == DT_SYMTAB) sym = (void *)y->d_un.d_ptr;
            if (y->d_tag == DT_JMPREL) r = (void *)y->d_un.d_ptr; if (y->d_tag == DT_PLTRELSZ) n = y->d_un.d_val / sizeof *r;
            if (y->d_tag == DT_RELA) r2 = (void *)y->d_un.d_ptr; if (y->d_tag == DT_RELASZ) n2 = y->d_un.d_val / sizeof *r; }
    for (size_t k = 0; k < n; k++) if (!strcmp(str + sym[ELF64_R_SYM(r[k].r_info)].st_name, want)) got = (void *)(i->dlpi_addr + r[k].r_offset);
    for (size_t k = 0; k < n2 && !got; k++) if (ELF64_R_SYM(r2[k].r_info) && !strcmp(str + sym[ELF64_R_SYM(r2[k].r_info)].st_name, want)) got = (void *)(i->dlpi_addr + r2[k].r_offset);
    return 1; }
int main(int c, char **v) {
    const char *m = c > 1 ? v[1] : "clean";
    volatile int x = demo_status(9) + demo_check("x") + demo_send("abc", 3) + demo_count(1, 2) + watch_login("me") + watch_send("abc", 3) + (int)(getenv("HOME") != 0);
    if (!strcmp(m, "anon")) {                                   /* inline hook into anonymous memory */
        uint8_t *t = mmap(0, 4096, 7, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); memcpy(t, "\xb8\x2a\0\0\0\xc3", 6); mprotect(t, 4096, 5);
        jump(dlsym(RTLD_DEFAULT, "demo_status"), t); x = demo_status(9);
    } else if (!strcmp(m, "file")) {                            /* inline hook into another library: no anonymous code at all */
        jump(dlsym(RTLD_DEFAULT, "demo_status"), dlsym(RTLD_DEFAULT, "hook_status")); x = demo_status(9);
    } else if (!strcmp(m, "stub")) {                            /* a check that now always succeeds */
        put(dlsym(RTLD_DEFAULT, "demo_check"), "\xb8\x01\0\0\0\xc3", 6); x = demo_check("wrong");
    } else if (!strcmp(m, "libc")) {                            /* patch libc text: getenv returns NULL */
        put(dlsym(RTLD_DEFAULT, "getenv"), "\x31\xc0\xc3", 3); x = getenv("HOME") == 0;
    } else if (!strcmp(m, "procmem")) {                         /* write through /proc/self/mem: protection never changes */
        int f = open("/proc/self/mem", O_RDWR); uintptr_t a = (uintptr_t)dlsym(RTLD_DEFAULT, "demo_count");
        if (pwrite(f, "\xb8\x07\0\0\0\xc3", 6, a) != 6) perror("procmem"); close(f); x = demo_count(1, 2);
    } else if (!strcmp(m, "got")) {                             /* data only: no code page changes */
        want = "usleep"; dl_iterate_phdr(find_got, 0); uintptr_t p = (uintptr_t)got & ~4095UL;
        if (!got) { puts("no got"); return 1; } mprotect((void *)p, 4096, 3); *got = dlsym(RTLD_DEFAULT, "hook_sleep");
    } else if (!strcmp(m, "forked")) {                          /* parent patches, child inherits */
        put(dlsym(RTLD_DEFAULT, "demo_send"), "\x31\xc0\xc3", 3); x = demo_send("abc", 3); if (fork()) x++;
    }
    hook_sleep(x); hook_status(x); if (!strcmp(m, "got")) usleep(1);
    printf("READY %s pid=%d status=%p check=%p send=%p count=%p\n", m, getpid(), dlsym(RTLD_DEFAULT, "demo_status"), dlsym(RTLD_DEFAULT, "demo_check"), dlsym(RTLD_DEFAULT, "demo_send"), dlsym(RTLD_DEFAULT, "demo_count")); fflush(stdout);
    for (;;) pause(); }
