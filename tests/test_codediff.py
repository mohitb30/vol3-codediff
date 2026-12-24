"""Checks the plugins against what the guest printed about itself (sample/guest-*.log).

Run:  python3 -m pytest -q tests          (needs volatility3, pytest and the unpacked samples)
"""
import json, pathlib, re, shutil, struct, subprocess, sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "plugins" / "linux"))
import codediff  # noqa: E402

VERSIONS = [v for v in ("6.12", "6.1", "5.10") if (ROOT / f"sample/images/codediff-{v}.elf").exists()]


def vol(version, plugin, *args, cwd=None):
    command = ["vol", "-q", "-r", "json", "-p", str(ROOT / "plugins"), "-s", str(ROOT / "sample/isf"),
               "-f", str(ROOT / f"sample/images/codediff-{version}.elf"), f"linux.codediff.{plugin}", *args]
    done = subprocess.run(command, capture_output=True, text=True, cwd=cwd)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def guest(version):
    text = (ROOT / f"sample/guest-{version}.log").read_text()
    cases = {}
    for line in text.splitlines():
        found = re.match(r"READY (\w+) pid=(\d+) (.*)", line)
        if found and "=0x" in found[3]:
            addresses = {k: int(v, 16) for k, v in re.findall(r"(\w+)=(0x[0-9a-f]+)", found[3])}
            cases.setdefault(found[1], []).append((int(found[2]), addresses))
    return cases, int(re.search(r"DEBUGGED (\d+)", text)[1])


@pytest.fixture(scope="module", params=VERSIONS)
def image(request):
    version = request.param
    cases, debugged = guest(version)
    return version, cases, debugged, vol(version, "CodeDiff")


# case -> (kind, function in the guest log, words that must be in the explanation)
EXPECTED = {
    "anon": ("HOOK", "status", ["anonymous memory", "always returns 42"]),
    "file": ("HOOK", "status", ["/lib/libhook.so!hook_status"]),
    "stub": ("STUB", "check", ["always returns 1"]),
    "procmem": ("STUB", "count", ["always returns 7"]),
    "forked": ("STUB", "send", ["always returns 0"]),
}


@pytest.mark.parametrize("case", EXPECTED)
def test_each_patch(image, case):
    _, cases, _, rows = image
    kind, function, words = EXPECTED[case]
    assert cases[case]
    for pid, addresses in cases[case]:
        mine = [r for r in rows if r["PID"] == pid and r["Kind"] != "UPROBE"]
        assert [(r["Kind"], r["Address"], r["Function"]) for r in mine] == [(kind, addresses[function], f"demo_{function}")]
        assert all(w in mine[0]["Explanation"] for w in words)


def test_libc_patch(image):
    _, cases, _, rows = image
    mine = [r for r in rows if r["PID"] == cases["libc"][0][0] and r["Kind"] != "UPROBE"]
    assert [(r["Kind"], r["Function"], r["Size"]) for r in mine] == [("STUB", "getenv", 3)]


def test_breakpoint_is_told_apart_from_uprobes(image):
    _, cases, debugged, rows = image
    count = dict(cases["clean"])[debugged]["count"]
    assert [(r["PID"], r["Address"]) for r in rows if r["Kind"] == "BREAKPOINT"] == [(debugged, count)]


def test_untouched_process_shows_only_the_uprobes(image):
    _, cases, debugged, rows = image
    clean = [pid for pid, _ in cases["clean"] if pid != debugged] + [cases["got"][0][0]]
    assert {r["Kind"] for r in rows if r["PID"] in clean} == {"UPROBE"}


def test_uprobes(image):
    version, cases, _, rows = image
    found = vol(version, "Uprobes")
    assert [(r["Function"], r["Consumer"]) for r in found] == [("watch_login", "trace event"), ("watch_send", "perf")]
    assert found[0]["Detail"] == "watch:login" and found[1]["Programs"].startswith("peek_prog [id ")
    everyone = {pid for group in cases.values() for pid, _ in group}
    assert {int(p) for p in found[0]["MappedBy"].split(", ")} == everyone
    assert {r["PID"] for r in rows if r["Kind"] == "UPROBE"} == everyone


def test_got_hook_and_nothing_else(image):
    version, cases, _, _ = image
    rows = vol(version, "GotHooks")
    assert [(r["PID"], r["Slot"]) for r in rows] == [(cases["got"][0][0], "usleep")]
    assert "libhook.so!hook_sleep" in rows[0]["LeadsTo"] and "libc.so.6!usleep" in rows[0]["Expected"]


@pytest.mark.skipif(not VERSIONS, reason="no samples unpacked")
def test_reference_directory_checks_the_page_cache_itself(tmp_path):
    """A changed page-cache page looks normal to every process; only a known-good copy shows it."""
    version = VERSIONS[0]
    lib = tmp_path / "ref" / "lib"
    lib.mkdir(parents=True)
    out = tmp_path / "out"
    out.mkdir()
    # rebuild libdemo's code page from the image, then change one byte of the *reference*
    vol(version, "CodeDiff", "--dump", cwd=out)
    page = bytearray(next(out.glob("*libdemo.so*original.bin")).read_bytes())
    good = b"\0" * 0x1000 + bytes(page)
    (lib / "libdemo.so").write_bytes(good)
    clean = vol(version, "CodeDiff", "--reference", str(tmp_path / "ref"))
    assert not [r for r in clean if r["Kind"] == "CACHE" and "libdemo" in r["File"] and r["FileOffset"] >= 0x1000]
    page[0x120] ^= 0xFF
    (lib / "libdemo.so").write_bytes(b"\0" * 0x1000 + bytes(page))
    rows = vol(version, "CodeDiff", "--reference", str(tmp_path / "ref"))
    hits = [r for r in rows if r["Kind"] == "CACHE" and r["File"] == "/lib/libdemo.so"]
    assert hits and {r["FileOffset"] for r in hits} == {0x1120}


def test_reference_cannot_leave_its_directory(tmp_path):
    plugin = object.__new__(codediff.CodeDiff)
    (tmp_path / "secret").write_bytes(b"x" * 0x1000)
    (tmp_path / "ref").mkdir()

    class Image:
        path = "/../secret"

    plugin._config = {"reference": str(tmp_path / "ref")}
    type(plugin).config = property(lambda self: self._config)
    try:
        assert plugin._reference_page(Image, 0) is None
    finally:
        del type(plugin).config


B = 0x7F0000001000
DECODE = [
    (b"\xe9" + struct.pack("<i", 0x100), 64, "HOOK", B + 0x105),
    (b"\xe9" + struct.pack("<i", -0x100), 64, "HOOK", B - 0xFB),
    (b"\xeb\x10" + b"\x90" * 4, 64, "HOOK", B + 0x12),
    (b"\xff\x25\0\0\0\0", 64, "HOOK", 0x1234),
    (b"\x48\xb8" + struct.pack("<Q", 0xDEADBEEF) + b"\xff\xe0", 64, "HOOK", 0xDEADBEEF),
    (b"\x49\xbb" + struct.pack("<Q", 0xDEADBEEF) + b"\x41\xff\xe3", 64, "HOOK", 0xDEADBEEF),
    (b"\x48\xb8" + struct.pack("<Q", 0xDEADBEEF) + b"\x50\xc3", 64, "HOOK", 0xDEADBEEF),
    (b"\x68\x78\x56\x34\x12\xc3", 64, "HOOK", 0x12345678),
    (b"\x68\x78\x56\x34\x12\xc7\x44\x24\x04\xff\x7f\0\0\xc3", 64, "HOOK", 0x7FFF12345678),
    (b"\xf3\x0f\x1e\xfa\xe9\0\0\0\0", 64, "HOOK", B + 9),
    (b"\xb8\x78\x56\x34\x12\xff\xe0", 32, "HOOK", 0x12345678),
    (b"\xc3", 64, "STUB", None),
    (b"\x31\xc0\xc3", 64, "STUB", None),
    (b"\xb8\x01\0\0\0\xc3", 64, "STUB", None),
    (b"\x48\xc7\xc0\xff\xff\xff\xff\xc3", 64, "STUB", None),
]


@pytest.mark.parametrize("code,bits,kind,target", DECODE)
def test_decoder(code, bits, kind, target):
    hook = codediff.decode_hook(code, B if bits == 64 else 0x1000, bits, lambda a: 0x1234)
    assert (hook.kind, hook.target) == (kind, target)


@pytest.mark.parametrize("code", [b"", b"\x55\x48\x89\xe5", b"\xf3\x0f\x1e\xfa\x55", b"\x85\xff\x7e\x1b", b"\xe9\x01"])
def test_decoder_leaves_ordinary_code_alone(code):
    assert codediff.decode_hook(code, B, 64, lambda a: None) is None


def test_runs_close_small_gaps_only():
    old, new = bytearray(64), bytearray(64)
    for pos in (3, 5, 10, 40):
        new[pos] = 1
    assert codediff.CodeDiff.runs(bytes(old), bytes(new)) == [(3, 11), (40, 41)]
