/* bpfup <lib> <offset>: attach a do-nothing BPF program to a uprobe through perf, then wait. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>
int main(int c, char **v) { if (c < 3) return 1;
    struct bpf_insn p[] = {{.code = 0xb7, .dst_reg = 0, .imm = 0}, {.code = 0x95}}; char log[4096] = "";
    union bpf_attr a; memset(&a, 0, sizeof a); a.prog_type = BPF_PROG_TYPE_KPROBE; a.insns = (unsigned long)p; a.insn_cnt = 2;
    a.license = (unsigned long)"GPL"; a.log_buf = (unsigned long)log; a.log_size = sizeof log; a.log_level = 1; strcpy(a.prog_name, "peek_prog");
    int pf = syscall(SYS_bpf, BPF_PROG_LOAD, &a, sizeof a); if (pf < 0) { perror("prog"); puts(log); return 1; }
    int type = 0; FILE *f = fopen("/sys/bus/event_source/devices/uprobe/type", "r"); if (!f || fscanf(f, "%d", &type) != 1) { puts("no uprobe pmu"); return 1; }
    struct perf_event_attr e; memset(&e, 0, sizeof e); e.size = sizeof e; e.type = type; e.config1 = (unsigned long)v[1]; e.config2 = strtoul(v[2], 0, 0);
    int fd = syscall(SYS_perf_event_open, &e, -1, 0, -1, 8); if (fd < 0) { perror("perf"); return 1; }
    if (ioctl(fd, PERF_EVENT_IOC_SET_BPF, pf) || ioctl(fd, PERF_EVENT_IOC_ENABLE, 0)) { perror("attach"); return 1; }
    printf("READY bpfup pid=%d prog=peek_prog\n", getpid()); fflush(stdout); for (;;) pause(); }
