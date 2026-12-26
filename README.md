# vol3-codediff: is this process still running the code on its label?

Three Volatility 3 plugins for Linux that find program code changed in memory, and explain each change in one line.
Entry to the 2026 Volatility Plugin Contest by Mohit Babel.

| Plugin | What it shows |
|---|---|
| `linux.codediff.CodeDiff` | Every place where a process executes something other than the file it mapped: inline hooks (followed to where they lead), functions that now "always return 1", debugger breakpoints, kernel uprobes |
| `linux.codediff.Uprobes` | Every uprobe registered in the kernel: file, function, owner (trace event, `perf_event_open()`, BPF link or unknown) and eBPF program |
| `linux.codediff.GotHooks` | GOT/PLT slots that do not lead to the function they are named after |

```
$ vol -p plugins -s sample/isf -f sample/images/codediff-6.12.elf linux.codediff.CodeDiff
PID  Kind        File              Function     Explanation
139  HOOK        /lib/libdemo.so   demo_status  mov, jmp to 0x7f035dcbd000 (anonymous memory r-x) -> always returns 42
140  HOOK        /lib/libdemo.so   demo_status  mov, jmp to 0x7f8fcab2e0f9 (/lib/libhook.so!hook_status)
141  STUB        /lib/libdemo.so   demo_check   always returns 1
142  STUB        /lib/libc.so.6    getenv       always returns 0
146  BREAKPOINT  /lib/libdemo.so   demo_count   int3 with no uprobe behind it: a debugger or injector
138  UPROBE      /lib/libwatch.so  watch_send   kernel uprobe: perf_event_open(), eBPF program peek_prog [id 1]
```
(shortened; the plugin also prints address, file offset, size, and the bytes and instructions before and after)

## Why

Userland rootkits, credential stealers and in-memory patchers change code that is already mapped from a normal file:
they overwrite the start of `getenv`, `pam_authenticate` or `SSL_write`, then put the page back to `r-x`. The path,
the protection and the module list all still look right.

The kernel gives us the answer for free. A file mapped into a process shares its pages with the **page cache**. The moment
anyone writes to a private code page, the kernel gives that process its own copy. So a code page whose physical address
is not the page cache's is a changed page, and the cached page is the original to compare it with. No hash
database, no disk image, and nothing in the process itself is trusted.

## What it adds to Volatility 3

I ran `linux.malware.malfind --show-all-dirty-pages` (Volatility 3 2.28.2) and CodeDiff on the same images. Every image
holds the same eight tampered processes, plus two uprobes that affect every process mapping the library:

| Debian kernel | Patched file pages found by malfind | By CodeDiff | Uprobes found by malfind | By CodeDiff |
|---|---|---|---|---|
| 5.10 | 8 of 8 | 8 of 8 | 0 of 2 | 2 of 2 |
| 6.1 | 8 of 8 | 8 of 8 | 0 of 2 | 2 of 2 |
| 6.12 | **0 of 8** | 8 of 8 | 0 of 2 | 2 of 2 |

Two separate reasons, both visible in the page table entries of the samples:

* **Newer kernels moved the dirty bit.** Since the shadow stack work, x86-64 stores "dirty" for a write-protected page in a
  software bit (`_PAGE_SAVED_DIRTY`, bit 58). A page that was patched and returned to `r-x` has bit 6 clear and bit 58 set.
  `Intel.is_dirty()` reads bit 6 only, so malfind's "executable and dirty" rule finds nothing. This is worth fixing in the
  framework whatever happens to this entry.
* **Uprobes install a clean page.** The kernel swaps in a new page holding the `int3` without marking it dirty. It
  also does so if the page was already patched, which wipes the evidence malfind relies on.

CodeDiff uses neither bit. It compares physical addresses and then content.

Volatility 3 had no uprobe support at all. eBPF tools that read passwords or TLS plaintext attach to `libpam` or `libssl` with
uprobes, and so do honest profilers; `Uprobes` shows which functions are being watched and by which program.

The idea of finding modified image pages is not new on Windows: Frank Block's `imgmalfind` and PTE work do it there. I
know of no Linux equivalent for Volatility 3.

## Use

```
git clone <this repository>
pip install volatility3 capstone        # capstone is optional: without it, no disassembly
cd sample/images && xz -dk *.xz && sha256sum -c SHA256SUMS && cd ../..

vol -p plugins -s <isf dir> -f <image> linux.codediff.CodeDiff [--pid N] [--dump] [--all] [--reference DIR]
vol -p plugins -s <isf dir> -f <image> linux.codediff.Uprobes
vol -p plugins -s <isf dir> -f <image> linux.codediff.GotHooks [--pid N]
```

* `--dump` writes each changed page and its original.
* `--all` also lists private code pages whose content is original again: something wrote there and undid it.
* `--reference DIR` takes a directory of known-good files, such as an unpacked container image. It supplies originals that were not
  cached, and it checks the page cache itself, so a file changed only in memory for *every* process (as Dirty Pipe did) shows up as `CACHE`.

### Reading the result

| Kind | Meaning |
|---|---|
| `HOOK` | Starts with a jump or call elsewhere. The target is named and followed through up to five trampolines |
| `STUB` | Returns immediately, with the value it returns |
| `UPROBE` | An `int3` the kernel put there, with its owner |
| `BREAKPOINT` | An `int3` the kernel knows nothing about |
| `NOPS`, `CHANGED` | Removed or other modified code, with disassembly |
| `CACHE` | The page cache differs from `--reference` |
| `NO-ORIGINAL`, `SWAPPED` | A private copy exists but the original, or the copy, is not in the image |

A finding is a fact about memory, not proof of malice: debuggers, live patching tools and profilers change code too.

## How it was tested

* **Known answers.** `sample/guest` is a small Debian guest. Each `victim` process changes only its own memory and prints what it did
  and where. The tests compare the plugins with that log on three kernels (5.10, 6.1, 6.12): right process, address, function and
  kind, and nothing else reported. `python3 -m pytest -q tests` runs 53 checks.
* **False alarms.** On an untouched Debian 13 server (systemd, nginx, redis, rsyslog, cron, D-Bus, Python, Perl; kernel 6.12, ext4
  disk) the plugins compared 13,526 resident code pages of 61 files in 17 processes, and 73,226 GOT slots. They reported nothing.

## Limits

* x86 and x86-64. 32-bit programs are handled in the code but the samples do not contain one.
* Page cache folios of more than one page are handled following the kernel source; the samples only contain single pages.
* If a clean page was evicted from the page cache, only `--reference` can supply the original.
* Function names come from `.dynsym`, and from `.symtab` if it happens to be cached. Internal functions show as an offset.
* GotHooks skips a slot when no mapped library's symbol table defines the name. It does not check function pointers stored elsewhere.
* Code generated at run time (JIT) lives in anonymous memory and is out of scope; malfind covers it.

## About

Built with Claude (Anthropic), which wrote the code, tests and most of this text. License: Volatility Software License 1.0
(`LICENSE.txt`), the license of Volatility 3. Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement. The samples contain only the guest built from `sample/guest`.
