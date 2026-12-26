# This file is Copyright 2026 Mohit Babel and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.
#
"""Userland code integrity for Linux memory images.

Three plugins that share one idea: the kernel keeps its own, clean copy of every mapped
program file (the page cache), so anything a process executes can be compared with it.

* CodeDiff: executable file pages that no longer match the page cache, explained.
* Uprobes:  every uprobe registered in the kernel and who consumes it.
* GotHooks: GOT/PLT slots that do not lead to the function they are named after.
"""

import logging
import os
import re
import struct
from typing import Dict, Iterator, List, NamedTuple, Optional, Set, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux import pslist

try:
    import capstone
except ImportError:
    capstone = None

vollog = logging.getLogger(__name__)

PAGE = 0x1000
PAGE_MAPPING_ANON = 1
UNREADABLE = (exceptions.InvalidAddressException, exceptions.LayerException)


class Symbol(NamedTuple):
    value: int
    size: int
    kind: int  # ELF STT_*
    name: str


class Hook(NamedTuple):
    kind: str
    text: str
    target: Optional[int]


class FileImage:
    """One mapped file as the page cache holds it."""

    def __init__(self, context, kernel_name: str, inode, path: str) -> None:
        self.context = context
        self.kernel = context.modules[kernel_name]
        self.path = path
        self.inode_offset = int(inode.vol.offset)
        self.size = int(inode.i_size)
        layer = context.layers[self.kernel.layer_name]
        self.phys = context.layers[layer.config.get("memory_layer", layer.name)]
        self._elf: Optional["ElfFile"] = None
        self.pages: Dict[int, int] = {}
        try:
            self._index(inode)
        except (exceptions.VolatilityException, AttributeError) as excp:
            vollog.debug(f"Page cache of {path} is only partly readable: {excp}")

    def _order(self, page) -> int:
        """Order of the folio that starts at this page (0 for a single page)."""
        if "PG_head" not in page.pageflags_enum:
            return 0
        flags = int(getattr(page.flags, "f", page.flags))
        if not flags & (1 << page.pageflags_enum["PG_head"]):
            return 0
        kernel = self.kernel
        if kernel.has_type("folio"):
            folio = kernel.object("folio", offset=page.vol.offset, absolute=True)
            if folio.has_member("_flags_1") and not folio.has_member("_folio_order"):
                word = folio.member("_flags_1")
                return int(getattr(word, "f", word)) & 0xFF
            if folio.has_member("_folio_order"):
                return int(folio.member("_folio_order"))
        second = page.vol.offset + kernel.get_type("page").size
        page_two = kernel.object("page", offset=second, absolute=True)
        if page_two.has_member("compound_order"):
            return int(page_two.compound_order)
        return 0

    def _index(self, inode) -> None:
        for page in inode.get_pages():
            if page.mapping != inode.i_mapping:
                continue
            index, paddr, order = int(page.index), page.to_paddr(), self._order(page)
            if order > 12:
                order = 0
            for step in range(1 << order):
                self.pages.setdefault(index + step, paddr + step * PAGE)

    def page(self, index: int) -> Optional[bytes]:
        paddr = self.pages.get(index)
        if paddr is None or not self.phys.is_valid(paddr, PAGE):
            return None
        return self.phys.read(paddr, PAGE)

    def read(self, offset: int, length: int) -> Optional[bytes]:
        """File content, or None if any part of it is not in the page cache."""
        if offset < 0 or length < 0 or length > 64 << 20:
            return None
        out = bytearray()
        while length:
            data = self.page(offset // PAGE)
            if data is None:
                return None
            start = offset % PAGE
            piece = data[start : start + length]
            out += piece
            offset += len(piece)
            length -= len(piece)
        return bytes(out)

    @property
    def elf(self) -> "ElfFile":
        if self._elf is None:
            self._elf = ElfFile(self)
        return self._elf


class ElfFile:
    """The few ELF facts needed here, read from cached file content only."""

    PT_LOAD, PT_DYNAMIC = 1, 2
    FUNCTIONS = (2, 10)  # STT_FUNC, STT_GNU_IFUNC
    IFUNC = 10

    def __init__(self, image: FileImage) -> None:
        self.image = image
        self.bits = 0
        self.loads: List[Tuple[int, int, int, int]] = []  # offset, vaddr, filesz, memsz
        self.symbols: List[Symbol] = []
        self.by_name: Dict[str, List[Symbol]] = {}
        self.slots: List[Tuple[int, str]] = []  # vaddr of the GOT slot, symbol name
        self._functions: List[Symbol] = []
        try:
            self._parse()
        except (struct.error, ValueError, IndexError) as excp:
            vollog.debug(f"Could not parse {image.path} as ELF: {excp}")

    def _parse(self) -> None:
        head = self.image.read(0, 64)
        if not head or head[:4] != b"\x7fELF" or head[5] != 1:
            return
        self.bits = 64 if head[4] == 2 else 32
        if self.bits == 64:
            phoff, shoff = struct.unpack_from("<QQ", head, 32)
            phsize, phnum, shsize, shnum = struct.unpack_from("<HHHH", head, 54)
        else:
            phoff, shoff = struct.unpack_from("<II", head, 28)
            phsize, phnum, shsize, shnum = struct.unpack_from("<HHHH", head, 42)
        table = self.image.read(phoff, phsize * phnum) or b""
        dynamic = None
        for pos in range(0, len(table), phsize or 1):
            if self.bits == 64:
                kind, _, off, vaddr, _, filesz, memsz = struct.unpack_from(
                    "<IIQQQQQ", table, pos
                )
            else:
                kind, off, vaddr, _, filesz, memsz = struct.unpack_from(
                    "<IIIIII", table, pos
                )
            if kind == self.PT_LOAD:
                self.loads.append((off, vaddr, filesz, memsz))
            elif kind == self.PT_DYNAMIC:
                dynamic = (off, filesz)
        seen: Set[Symbol] = set()
        if dynamic:
            self._parse_dynamic(*dynamic, seen)
        self._parse_symtab(shoff, shsize, shnum, seen)
        self.symbols.sort()
        self._functions = [
            s for s in self.symbols if s.kind in self.FUNCTIONS and s.value
        ]
        for symbol in self.symbols:
            if symbol.value:
                self.by_name.setdefault(symbol.name, []).append(symbol)

    def offset_of(self, vaddr: int) -> Optional[int]:
        for off, start, filesz, _ in self.loads:
            if start <= vaddr < start + filesz:
                return vaddr - start + off
        return None

    def vaddr_of(self, offset: int) -> Optional[int]:
        for off, start, filesz, _ in self.loads:
            if off <= offset < off + filesz:
                return offset - off + start
        return None

    def _at(self, vaddr: Optional[int], length: int) -> Optional[bytes]:
        offset = self.offset_of(vaddr) if vaddr is not None else None
        return None if offset is None else self.image.read(offset, length)

    def _parse_dynamic(self, offset: int, length: int, seen: Set[Symbol]) -> None:
        data = self.image.read(offset, length)
        if not data:
            return
        fmt = "<qQ" if self.bits == 64 else "<iI"
        tags: Dict[int, int] = {}
        for tag, value in struct.iter_unpack(
            fmt, data[: len(data) // struct.calcsize(fmt) * struct.calcsize(fmt)]
        ):
            if tag == 0:
                break
            tags.setdefault(tag, value)
        symtab, strtab, strsz = tags.get(6), tags.get(5), tags.get(10)
        if symtab is None or strtab is None or not strsz:
            return
        strings = self._at(strtab, strsz)
        count = self._symbol_count(tags, symtab, strtab)
        size = 24 if self.bits == 64 else 16
        raw = self._at(symtab, count * size) if count else None
        if not strings or not raw:
            return
        table = list(self._symbols(raw, strings, seen))

        # Relocations that fill GOT slots with function addresses
        word = 8 if self.bits == 64 else 4
        rela = tags.get(20, 7) == 7
        for address, bytes_, with_addend in (
            (tags.get(23), tags.get(2, 0), rela),
            (tags.get(7), tags.get(8, 0), True),
            (tags.get(17), tags.get(18, 0), False),
        ):
            blob = self._at(address, bytes_) if address is not None and bytes_ else None
            if not blob:
                continue
            step = word * (3 if with_addend else 2)
            for pos in range(0, len(blob) - step + 1, step):
                where, info = struct.unpack_from(
                    "<QQ" if word == 8 else "<II", blob, pos
                )
                kind = info & (0xFFFFFFFF if word == 8 else 0xFF)
                index = info >> (32 if word == 8 else 8)
                if kind in (6, 7) and 0 < index < len(table):  # GLOB_DAT, JUMP_SLOT
                    if table[index].name and table[index].kind != 1:  # not STT_OBJECT
                        self.slots.append((where, table[index].name))

    def _symbol_count(self, tags: Dict[int, int], symtab: int, strtab: int) -> int:
        word = 8 if self.bits == 64 else 4
        header = self._at(tags.get(4), 8)  # DT_HASH
        if header:
            return struct.unpack("<II", header)[1]
        gnu = tags.get(0x6FFFFEF5)  # DT_GNU_HASH
        header = self._at(gnu, 16)
        if header and gnu is not None:
            buckets, first, bloom, _ = struct.unpack("<IIII", header)
            base = gnu + 16 + bloom * word
            raw = self._at(base, buckets * 4)
            if raw:
                last = max(struct.unpack(f"<{buckets}I", raw), default=0)
                if last < first:
                    return first
                chain = base + buckets * 4 - first * 4
                for index in range(last, last + 100000):
                    value = self._at(chain + index * 4, 4)
                    if not value:
                        break
                    if struct.unpack("<I", value)[0] & 1:
                        return index + 1
        if strtab > symtab:  # the usual layout: string table right behind the symbols
            return (strtab - symtab) // (24 if self.bits == 64 else 16)
        return 0

    def _symbols(self, raw: bytes, strings: bytes, seen: Set) -> Iterator[Symbol]:
        fmt = "<IBBHQQ" if self.bits == 64 else "<IIIBBH"
        size = struct.calcsize(fmt)
        for pos in range(0, len(raw) - size + 1, size):
            if self.bits == 64:
                name, info, _, _, value, length = struct.unpack_from(fmt, raw, pos)
            else:
                name, value, length, info, _, _ = struct.unpack_from(fmt, raw, pos)
            text = strings[name : strings.find(b"\0", name)] if name else b""
            symbol = Symbol(value, length, info & 15, text.decode("utf-8", "replace"))
            if text and symbol not in seen:
                seen.add(symbol)
                self.symbols.append(symbol)
            yield symbol

    def _parse_symtab(self, shoff: int, size: int, count: int, seen: Set) -> None:
        """.symtab is not mapped by programs, but a debugger or package tool may have cached it."""
        raw = self.image.read(shoff, size * count) if shoff and size else None
        if not raw:
            return
        sections = []
        for pos in range(0, len(raw), size):
            if self.bits == 64:
                _, kind, _, _, off, length, link = struct.unpack_from(
                    "<IIQQQQI", raw, pos
                )
            else:
                _, kind, _, _, off, length, link = struct.unpack_from(
                    "<IIIIIII", raw, pos
                )
            sections.append((kind, off, length, link))
        for kind, off, length, link in sections:
            if kind == 2 and link < len(sections):  # SHT_SYMTAB
                table = self.image.read(off, length)
                strings = self.image.read(*sections[link][1:3])
                if table and strings:
                    for _ in self._symbols(table, strings, seen):
                        pass

    def function_at(self, vaddr: int) -> Optional[Symbol]:
        """The function that contains, or most closely precedes, an address."""
        best = None
        for symbol in self._functions:
            if symbol.value > vaddr:
                break
            if symbol.size and vaddr >= symbol.value + symbol.size:
                continue
            best = symbol
        return best

    def name_at(self, offset: int) -> str:
        vaddr = self.vaddr_of(offset)
        symbol = self.function_at(vaddr) if vaddr is not None else None
        if symbol is None or vaddr is None:
            return ""
        delta = vaddr - symbol.value
        return symbol.name + (f"+{delta:#x}" if delta else "")


def decode_hook(code: bytes, address: int, bits: int, read_pointer) -> Optional[Hook]:
    """Recognise the instruction sequences that inline hooks and neutralised functions use.

    Written without a disassembler so the verdict does not depend on capstone being installed.
    """
    skip = 4 if code[:4] in (b"\xf3\x0f\x1e\xfa", b"\xf3\x0f\x1e\xfb") else 0
    body, at = code[skip:], address + skip
    mask = (1 << bits) - 1
    if not body:
        return None

    def rel32(pos: int) -> int:
        return struct.unpack_from("<i", body, pos)[0]

    # Neutralised functions: they return at once, with or without a constant
    value = None
    for pattern, fixed in (
        (rb"\xc3", None),
        (rb"(?:\x48)?[\x31\x33]\xc0\xc3", 0),
        (rb"\xb8(....)\xc3", "imm"),
        (rb"\x48\xc7\xc0(....)\xc3", "imm"),
        (rb"\x6a(.)\x58\xc3", "imm8"),
    ):
        match = re.match(pattern, body, re.S)
        if match:
            if fixed == "imm":
                value = struct.unpack("<i", match.group(1))[0]
            elif fixed == "imm8":
                value = struct.unpack("<b", match.group(1))[0]
            else:
                value = fixed
            text = "returns at once" if value is None else f"always returns {value}"
            return Hook("STUB", text, None)
    if len(body) >= 5 and body[0] == 0xE9:
        return Hook("HOOK", "jmp", (at + 5 + rel32(1)) & mask)
    if len(body) >= 5 and body[0] == 0xE8:
        return Hook("HOOK", "call", (at + 5 + rel32(1)) & mask)
    if len(body) >= 2 and body[0] == 0xEB:
        return Hook(
            "HOOK", "short jmp", (at + 2 + struct.unpack_from("<b", body, 1)[0]) & mask
        )
    if len(body) >= 6 and body[0] == 0xFF and body[1] in (0x25, 0x15):
        slot = (at + 6 + rel32(2) if bits == 64 else rel32(2)) & mask
        return Hook("HOOK", f"jmp [{slot:#x}]", read_pointer(slot))
    if bits == 64:
        match = re.match(
            rb"([\x48\x49])([\xb8-\xbf])(.{8})(\x41?)(?:\xff([\xe0-\xe7\xd0-\xd7])|([\x50-\x57])\xc3)",
            body,
            re.S,
        )
        if match:
            target = struct.unpack("<Q", match.group(3))[0]
            how = "mov, push, ret" if match.group(6) else "mov, jmp"
            return Hook("HOOK", how, target)
        match = re.match(rb"\x68(....)\xc7\x44\x24\x04(....)\xc3", body, re.S)
        if match:
            low, high = (struct.unpack("<I", g)[0] for g in match.groups())
            return Hook("HOOK", "push, mov, ret", high << 32 | low)
    else:
        match = re.match(rb"[\xb8-\xbf](....)\xff[\xe0-\xe7\xd0-\xd7]", body, re.S)
        if match:
            return Hook("HOOK", "mov, jmp", struct.unpack("<I", match.group(1))[0])
    match = re.match(rb"\x68(....)\xc3", body, re.S)
    if match:
        return Hook("HOOK", "push, ret", struct.unpack("<i", match.group(1))[0] & mask)
    return None


class ProcessView:
    """One process's mappings, with the files behind them."""

    def __init__(self, analysis: "Analysis", task) -> None:
        self.analysis = analysis
        self.task = task
        self.pid = int(task.pid)
        self.name = utility.array_to_string(task.comm)
        self.layer = analysis.context.layers[task.add_process_layer()]
        self.vmas = []
        for vma in task.mm.get_vma_iter():
            try:
                image = analysis.image_for(vma, task) if vma.vm_file else None
                self.vmas.append(
                    (int(vma.vm_start), int(vma.vm_end), vma.get_protection(),
                     int(vma.vm_pgoff), image, vma)
                )  # fmt: skip
            except exceptions.InvalidAddressException:
                continue
        self.vmas.sort(key=lambda item: item[0])

    def find(self, address: int):
        for entry in self.vmas:
            if entry[0] <= address < entry[1]:
                return entry
        return None

    def read(self, address: int, length: int) -> bytes:
        try:
            return self.layer.read(address, length)
        except UNREADABLE:
            return b""

    def pointer(self, address: int, bits: int = 64) -> Optional[int]:
        raw = self.read(address, bits // 8)
        return int.from_bytes(raw, "little") if raw else None

    def describe(self, address: Optional[int]) -> str:
        """Say what an address belongs to, the way an analyst would write it down."""
        if address is None:
            return "unreadable"
        entry = self.find(address)
        if entry is None:
            return f"{address:#x} (unmapped)"
        start, _, protection, pgoff, image, vma = entry
        if image is None:
            name = vma.get_name(self.analysis.context, self.task) or "Anonymous Mapping"
            label = "anonymous memory" if name == "Anonymous Mapping" else name
            return f"{address:#x} ({label} {protection})"
        offset = address - start + pgoff * PAGE
        symbol = image.elf.name_at(offset)
        return f"{address:#x} ({image.path}{'!' + symbol if symbol else f'+{offset:#x}'})"

    def follow(self, target: Optional[int], bits: int) -> str:
        """Describe a hook target, following further jumps so trampolines are seen through."""
        parts, seen = [], set()
        while target is not None and target not in seen and len(parts) < 5:
            seen.add(target)
            parts.append(self.describe(target))
            code = self.read(target, 24)
            hook = decode_hook(code, target, bits, lambda a: self.pointer(a, bits))
            if hook is None:
                break
            if hook.kind == "STUB":
                parts.append(hook.text)
                break
            if hook.text.startswith("call"):
                break
            target = hook.target
        return " -> ".join(parts) if parts else "unreadable"


class Consumer(NamedTuple):
    kind: str
    detail: str
    programs: str


class Uprobe(NamedTuple):
    inode_offset: int
    path: str
    offset: int
    consumers: List[Consumer]


class Analysis:
    """Caches shared by the three plugins."""

    def __init__(self, context, kernel_name: str) -> None:
        self.context = context
        self.kernel_name = kernel_name
        self.kernel = context.modules[kernel_name]
        self.images: Dict[int, FileImage] = {}
        self._uprobes: Optional[Dict[Tuple[int, int], Uprobe]] = None

    def image_for(self, vma, task) -> Optional[FileImage]:
        inode = vma.vm_file.get_inode()
        key = int(inode.vol.offset)
        if key not in self.images:
            path = vma.get_name(self.context, task) or ""
            if not inode.is_reg:
                return None
            self.images[key] = FileImage(self.context, self.kernel_name, inode, path)
        return self.images[key]

    def views(self, pids: Optional[List[int]]) -> Iterator[ProcessView]:
        pid_filter = pslist.PsList.create_pid_filter(pids or None)
        for task in pslist.PsList.list_tasks(self.context, self.kernel_name, pid_filter):
            try:
                if task.mm and task.mm.is_readable() and task.add_process_layer():
                    yield ProcessView(self, task)
            except (exceptions.InvalidAddressException, AttributeError) as excp:
                vollog.debug(f"Skipping a task: {excp}")

    def is_anonymous(self, paddr: int) -> Optional[bool]:
        """Whether a physical page is anonymous memory, from its struct page."""
        try:
            kernel = self.kernel
            size = kernel.get_type("page").size
            sample = kernel.object("page", offset=self._vmemmap(), absolute=True)
            page = kernel.object(
                "page", offset=int(sample.vol.offset) + (paddr // PAGE) * size, absolute=True
            )  # fmt: skip
            if page.has_member("compound_head"):
                head = int(page.compound_head)
                if head & 1:
                    page = kernel.object("page", offset=head - 1, absolute=True)
            return bool(int(page.mapping) & PAGE_MAPPING_ANON)
        except (exceptions.VolatilityException, AttributeError):
            return None

    def _vmemmap(self) -> int:
        if self.kernel.has_symbol("vmemmap_base"):
            return int(self.kernel.object_from_symbol("vmemmap_base"))
        return 0xFFFFEA0000000000

    # -- uprobes ---------------------------------------------------------------------------

    @property
    def uprobes(self) -> Dict[Tuple[int, int], Uprobe]:
        if self._uprobes is None:
            self._uprobes = {}
            for uprobe in self._walk_uprobes():
                self._uprobes[(uprobe.inode_offset, uprobe.offset)] = uprobe
        return self._uprobes

    def _walk_uprobes(self) -> Iterator[Uprobe]:
        kernel = self.kernel
        if not (kernel.has_symbol("uprobes_tree") and kernel.has_type("uprobe")):
            vollog.info("This kernel (or its symbol table) has no uprobes")
            return
        shift = kernel.get_type("uprobe").relative_child_offset("rb_node")
        for node in kernel.object_from_symbol("uprobes_tree").get_nodes():
            try:
                uprobe = kernel.object("uprobe", offset=int(node) - shift, absolute=True)
                inode = uprobe.inode.dereference()
                consumers = [self._consumer(c) for c in self._consumers(uprobe)]
                yield Uprobe(
                    int(inode.vol.offset),
                    self._inode_path(inode),
                    int(uprobe.offset),
                    consumers,
                )
            except exceptions.InvalidAddressException as excp:
                vollog.debug(f"Unreadable uprobe: {excp}")

    def _consumers(self, uprobe) -> Iterator:
        if uprobe.consumers.vol.type_name.endswith("list_head"):  # kernels >= 6.12
            name = uprobe.vol.type_name.split("!")[0] + "!uprobe_consumer"
            yield from uprobe.consumers.to_list(name, "cons_node")
            return
        pointer, seen = uprobe.consumers, set()
        while pointer and pointer.is_readable() and int(pointer) not in seen:
            seen.add(int(pointer))
            yield pointer.dereference()
            pointer = pointer.next

    def _symbol(self, address: int) -> str:
        for match in self.context.symbol_space.get_symbols_by_location(
            address - self.kernel.offset, table_name=self.kernel.symbol_table_name
        ):
            return match.split("!")[-1]
        return ""

    def _consumer(self, consumer) -> Consumer:
        kernel, where = self.kernel, int(consumer.vol.offset)
        handler = int(consumer.handler or 0) or int(consumer.ret_handler or 0)
        symbol = self._symbol(handler)
        if symbol in ("uprobe_dispatcher", "uretprobe_dispatcher"):
            shift = kernel.get_type("trace_uprobe").relative_child_offset("consumer")
            probe = kernel.object("trace_uprobe", offset=where - shift, absolute=True)
            call = self._event_call(probe)
            group, event = self._event_name(call)
            kind = "perf" if event.startswith("DUMMY") or not event else "trace event"
            label = f"{group}:{event}" if kind == "trace event" else "perf_event_open()"
            if int(consumer.ret_handler or 0) and not int(consumer.handler or 0):
                label += " (return probe)"
            return Consumer(kind, label, ", ".join(self._programs(call)))
        if symbol.startswith("uprobe_multi_link"):
            shift = kernel.get_type("bpf_uprobe").relative_child_offset("consumer")
            item = kernel.object("bpf_uprobe", offset=where - shift, absolute=True)
            program = item.link.link.prog
            return Consumer("bpf link", "uprobe_multi", self._program_name(program))
        owner = symbol or f"{handler:#x}"
        return Consumer("unknown", f"handler {owner} is not a tracing subsystem", "")

    def _event_call(self, probe):
        trace_probe = probe.tp
        if trace_probe.has_member("event"):  # kernels >= 5.4
            return trace_probe.event.member("call")
        return trace_probe.member("call")

    def _event_name(self, call) -> Tuple[str, str]:
        group = event = ""
        try:
            group = utility.pointer_to_string(call.member("class").system, 64)
        except (exceptions.VolatilityException, AttributeError):
            pass
        try:
            event = utility.pointer_to_string(call.name, 64)
        except (exceptions.VolatilityException, AttributeError):
            pass
        return group, event

    def _programs(self, call) -> List[str]:
        names: List[str] = []
        try:
            array = call.prog_array
            if not (array and array.is_readable()):
                return names
            items = array.dereference().items
            base, step = int(items.vol.offset), items.vol.subtype.size
            for index in range(64):
                item = self.kernel.object(
                    "bpf_prog_array_item", offset=base + index * step, absolute=True
                )
                if not item.prog:
                    break
                name = self._program_name(item.prog)
                if name:
                    names.append(name)
        except (exceptions.VolatilityException, AttributeError) as excp:
            vollog.debug(f"Could not read a prog_array: {excp}")
        return names

    @staticmethod
    def _program_name(program) -> str:
        try:
            aux = program.aux
            return f"{aux.get_name() or '(unnamed)'} [id {int(aux.id)}]"
        except (exceptions.VolatilityException, AttributeError):
            return ""

    def _inode_path(self, inode) -> str:
        image = self.images.get(int(inode.vol.offset))
        if image and image.path:
            return image.path
        try:
            shift = self.kernel.get_type("dentry").relative_child_offset("d_u")
            first = int(inode.i_dentry.first)
            if first:
                dentry = self.kernel.object("dentry", offset=first - shift, absolute=True)
                return dentry.path()
        except (exceptions.VolatilityException, AttributeError):
            pass
        return f"inode {int(inode.i_ino)}"

    def probed_image(self, uprobe: Uprobe) -> Optional[FileImage]:
        if uprobe.inode_offset not in self.images:
            inode = self.kernel.object("inode", offset=uprobe.inode_offset, absolute=True)
            self.images[uprobe.inode_offset] = FileImage(
                self.context, self.kernel_name, inode, uprobe.path
            )
        return self.images[uprobe.inode_offset]


def base_requirements() -> List[interfaces.configuration.RequirementInterface]:
    return [
        requirements.ModuleRequirement(
            name="kernel", description="Linux kernel", architectures=["Intel32", "Intel64"]
        ),
        requirements.VersionRequirement(
            name="pslist", component=pslist.PsList, version=(4, 0, 0)
        ),
    ]


def pid_requirement() -> interfaces.configuration.RequirementInterface:
    return requirements.ListRequirement(
        name="pid", description="Filter on specific process IDs", element_type=int, optional=True
    )  # fmt: skip


class CodeDiff(interfaces.plugins.PluginInterface):
    """Finds and explains program code that was changed in memory (inline hooks, neutralised functions, breakpoints, uprobes)."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    MAX_GAP = 8  # equal bytes that may sit inside one patch
    SHOWN = 16

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return base_requirements() + [
            pid_requirement(),
            requirements.StringRequirement(
                name="reference",
                description="Directory with known-good copies of files (for example an unpacked root file system). "
                "Used when a page is not cached, and to check the page cache itself",
                optional=True,
                default=None,
            ),
            requirements.BooleanRequirement(
                name="all",
                description="Also list private code pages whose content is unchanged",
                optional=True,
                default=False,
            ),
            requirements.BooleanRequirement(
                name="dump",
                description="Write every changed page, and its original, to files",
                optional=True,
                default=False,
            ),
        ]

    # -- originals -------------------------------------------------------------------------

    def _reference_page(self, image: FileImage, index: int) -> Optional[bytes]:
        root = self.config.get("reference")
        if not root:
            return None
        root = os.path.realpath(root)
        path = os.path.realpath(os.path.join(root, image.path.lstrip("/")))
        if not path.startswith(root + os.sep) or not os.path.isfile(path):
            return None
        with open(path, "rb") as handle:
            handle.seek(index * PAGE)
            return handle.read(PAGE).ljust(PAGE, b"\0")

    # -- comparing -------------------------------------------------------------------------

    @classmethod
    def runs(cls, old: bytes, new: bytes) -> List[Tuple[int, int]]:
        """Changed byte ranges, with small gaps of equal bytes closed."""
        out: List[List[int]] = []
        for pos, (a, b) in enumerate(zip(old, new)):
            if a != b:
                if out and pos - out[-1][1] <= cls.MAX_GAP:
                    out[-1][1] = pos + 1
                else:
                    out.append([pos, pos + 1])
        return [(a, b) for a, b in out]

    @staticmethod
    def _disassemble(code: bytes, address: int, bits: int, limit: int) -> str:
        if capstone is None or not code:
            return ""
        engine = capstone.Cs(
            capstone.CS_ARCH_X86, capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32
        )
        out = []
        for ins in engine.disasm(code, address):
            if ins.address - address >= limit or len(out) == 4:
                break
            out.append(f"{ins.mnemonic} {ins.op_str}".strip())
        return "; ".join(out)

    def _start_of_patch(self, view, image, page, index, first) -> int:
        """Move back to the start of the instruction, or function, the change belongs to."""
        offset = index * PAGE + first
        vaddr = image.elf.vaddr_of(offset)
        symbol = image.elf.function_at(vaddr) if vaddr is not None else None
        if symbol is None or vaddr is None:
            return first
        back = vaddr - symbol.value
        if back == 0 or back > first:
            return first
        if capstone is None:
            return first - back if back <= 6 else first
        engine = capstone.Cs(
            capstone.CS_ARCH_X86,
            capstone.CS_MODE_64 if image.elf.bits == 64 else capstone.CS_MODE_32,
        )
        for start, size, _, _ in engine.disasm_lite(page[first - back :], 0):
            if start + size > back:
                return first - back + start
        return first

    def _explain(self, view: ProcessView, image, address, offset, new, old, length):
        """Returns (kind, explanation) for one changed range."""
        bits = image.elf.bits or 64
        for pos in range(length):
            probe = self.analysis.uprobes.get((image.inode_offset, offset + pos))
            if probe and new[pos : pos + 1] == b"\xcc":
                owners = "; ".join(
                    c.detail + (f", eBPF program {c.programs}" if c.programs else "")
                    for c in probe.consumers
                )
                return "UPROBE", f"kernel uprobe: {owners or 'no consumer left'}"
        if new[:1] == b"\xcc" and old[:1] != b"\xcc" and length == 1:
            return "BREAKPOINT", "int3 with no uprobe behind it: a debugger or injector"
        hook = decode_hook(new, address, bits, lambda a: view.pointer(a, bits))
        if hook and hook.kind == "STUB":
            return "STUB", hook.text
        if hook:
            return "HOOK", f"{hook.text} to {view.follow(hook.target, bits)}"
        if new[:length].strip(b"\x90") == b"":
            return "NOPS", f"{length} bytes replaced with nop"
        return "CHANGED", self._disassemble(new, address, bits, length)

    def _pages(self, view: ProcessView) -> Iterator[Tuple]:
        """Private copies of executable file pages: (vma entry, address, index, new page, old page, note)."""
        phys = None
        for entry in view.vmas:
            start, end, protection, pgoff, image, vma = entry
            if "x" not in protection or image is None or int(vma.vm_flags) & 8:
                continue
            phys = image.phys
            for address in range(start, end, PAGE):
                index = pgoff + (address - start) // PAGE
                if index * PAGE >= image.size:
                    break
                try:
                    paddr = view.layer._translate(address)[0]
                except exceptions.SwappedInvalidAddressException:
                    yield entry, address, index, None, None, "swapped out"
                    continue
                except exceptions.InvalidAddressException:
                    continue
                cached = image.pages.get(index)
                if paddr == cached:
                    reference = self._reference_page(image, index)
                    if reference is not None:
                        page = phys.read(paddr, PAGE)
                        if page != reference:
                            yield entry, address, index, page, reference, "cache differs from reference"
                    continue
                if not phys.is_valid(paddr, PAGE):
                    continue
                page = phys.read(paddr, PAGE)
                old = image.page(index)
                if old is None:
                    if self.analysis.is_anonymous(paddr) is False:
                        continue
                    old = self._reference_page(image, index)
                yield entry, address, index, page, old, ""

    def _dump(self, view, image, address, new, old) -> None:
        base = os.path.basename(image.path) or "file"
        for label, data in (("memory", new), ("original", old)):
            if data:
                name = f"codediff.{view.pid}.{base}.{address:#x}.{label}.bin"
                with self.open(name) as handle:
                    handle.write(data)

    def _rows(self, view: ProcessView) -> Iterator[Tuple]:
        for entry, address, index, new, old, note in self._pages(view):
            image = entry[4]
            symbol = image.elf.name_at(index * PAGE)
            if new is None:
                yield (view, image, address, index * PAGE, 0, "SWAPPED", "",
                       "private copy of a code page is in swap: it was written to", "", "")  # fmt: skip
                continue
            if self.config.get("dump") and (old is None or new != old):
                self._dump(view, image, address, new, old)
            if old is None:
                yield (view, image, address, index * PAGE, 0, "NO-ORIGINAL", symbol,
                       "private copy of a code page; original not cached (use --reference)", "", "")  # fmt: skip
                continue
            changes = self.runs(old, new)
            if not changes and self.config.get("all"):
                yield (view, image, address, index * PAGE, 0, "UNCHANGED", symbol,
                       "private copy with original content: a change was undone, or only written over", "", "")  # fmt: skip
            for first, last in changes:
                first = min(
                    first, self._start_of_patch(view, image, new, index, first)
                )
                length = last - first
                at, offset = address + first, index * PAGE + first
                # code may run into the next page
                after = view.read(address + PAGE, 32)
                code = new[first:] + after
                kind, text = self._explain(
                    view, image, at, offset, code[: max(length, 24)], old[first:], length
                )
                if note:
                    kind, text = "CACHE", f"{note}: {text}"
                bits = image.elf.bits or 64
                before = self._disassemble(old[first : first + 32], at, bits, length)
                shown = min(length, self.SHOWN)
                yield (view, image, at, offset, length, kind, image.elf.name_at(offset), text,
                       new[first : first + shown].hex(" "),
                       old[first : first + shown].hex(" ") + (f"  {before}" if before else ""))  # fmt: skip

    def _generator(self):
        self.analysis = Analysis(self.context, self.config["kernel"])
        for view in self.analysis.views(self.config.get("pid")):
            for row in self._rows(view):
                _, image, address, offset, length, kind, symbol, text, new, old = row
                yield 0, (
                    view.pid,
                    view.name,
                    kind,
                    image.path,
                    symbol or renderers.NotAvailableValue(),
                    format_hints.Hex(address),
                    format_hints.Hex(offset),
                    length,
                    text or renderers.NotAvailableValue(),
                    new or renderers.NotAvailableValue(),
                    old or renderers.NotAvailableValue(),
                )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Kind", str),
                ("File", str),
                ("Function", str),
                ("Address", format_hints.Hex),
                ("FileOffset", format_hints.Hex),
                ("Size", int),
                ("Explanation", str),
                ("Now", str),
                ("Original", str),
            ],
            self._generator(),
        )


class Uprobes(interfaces.plugins.PluginInterface):
    """Lists every uprobe registered in the kernel, its consumers and their eBPF programs."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return base_requirements()

    def _generator(self):
        analysis = Analysis(self.context, self.config["kernel"])
        mapped: Dict[int, List[int]] = {}
        for view in analysis.views(None):
            for inode in {e[4].inode_offset for e in view.vmas if e[4] and "x" in e[2]}:
                mapped.setdefault(inode, []).append(view.pid)
        blank = renderers.NotAvailableValue()
        for uprobe in sorted(analysis.uprobes.values(), key=lambda u: (u.path, u.offset)):
            image = analysis.probed_image(uprobe)
            symbol = image.elf.name_at(uprobe.offset) if image else ""
            pids = ", ".join(str(p) for p in mapped.get(uprobe.inode_offset, []))
            for consumer in uprobe.consumers or [Consumer("none", "", "")]:
                yield 0, (
                    uprobe.path,
                    format_hints.Hex(uprobe.offset),
                    symbol or blank,
                    consumer.kind,
                    consumer.detail or blank,
                    consumer.programs or blank,
                    pids or blank,
                )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("File", str),
                ("FileOffset", format_hints.Hex),
                ("Function", str),
                ("Consumer", str),
                ("Detail", str),
                ("Programs", str),
                ("MappedBy", str),
            ],
            self._generator(),
        )


class GotHooks(interfaces.plugins.PluginInterface):
    """Finds GOT/PLT slots that do not lead to the function they are named after."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return base_requirements() + [pid_requirement()]

    @staticmethod
    def _modules(view: ProcessView) -> Dict[int, Tuple[FileImage, int]]:
        """Mapped ELF files: inode -> (image, load bias)."""
        modules: Dict[int, Tuple[FileImage, int]] = {}
        for start, _, _, pgoff, image, _ in view.vmas:
            if image is None or image.inode_offset in modules or not image.elf.loads:
                continue
            vaddr = image.elf.vaddr_of(pgoff * PAGE)
            if vaddr is None:
                off, first = image.elf.loads[0][:2]
                if off // PAGE != pgoff:
                    continue
                vaddr = first & ~(PAGE - 1)
            modules[image.inode_offset] = (image, start - vaddr)
        return modules

    def _check(self, view: ProcessView) -> Iterator[Tuple]:
        modules = self._modules(view)
        defined: Dict[str, Set[int]] = {}
        resolvers: Dict[str, Set[int]] = {}
        for inode, (image, bias) in modules.items():
            for name, symbols in image.elf.by_name.items():
                for symbol in symbols:
                    defined.setdefault(name, set()).add(symbol.value + bias)
                    if symbol.kind == ElfFile.IFUNC:
                        resolvers.setdefault(name, set()).add(inode)
        for inode, (image, bias) in modules.items():
            for slot, name in image.elf.slots:
                address = slot + bias
                value = view.pointer(address, image.elf.bits)
                if not value or value in defined.get(name, ()):
                    continue
                entry = view.find(value)
                owner = entry[4] if entry else None
                if owner is not None:
                    if owner.inode_offset == inode:
                        continue  # not resolved yet: still points into its own PLT
                    if owner.inode_offset in resolvers.get(name, ()):
                        continue  # chosen by an IFUNC resolver
                    if name not in defined:
                        continue  # no definition cached, so nothing to compare with
                elif entry and name in resolvers:
                    label = entry[5].get_name(self.context, view.task) or ""
                    if label.startswith("[vdso"):
                        continue  # time(), gettimeofday() and friends
                bits = image.elf.bits
                expected = sorted(defined.get(name, ()))
                yield (
                    image.path,
                    name,
                    address,
                    value,
                    view.follow(value, bits),
                    ", ".join(view.describe(e) for e in expected[:2]),
                )

    def _generator(self):
        analysis = Analysis(self.context, self.config["kernel"])
        for view in analysis.views(self.config.get("pid")):
            for path, name, slot, value, target, expected in self._check(view):
                yield 0, (
                    view.pid,
                    view.name,
                    path,
                    name,
                    format_hints.Hex(slot),
                    format_hints.Hex(value),
                    target,
                    expected or renderers.NotAvailableValue(),
                )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("File", str),
                ("Slot", str),
                ("SlotAddress", format_hints.Hex),
                ("Value", format_hints.Hex),
                ("LeadsTo", str),
                ("Expected", str),
            ],
            self._generator(),
        )
