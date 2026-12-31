#!/usr/bin/env python3
"""The cases of scripts/boot-test.sh: machines whose memory or cores are not
as usual, a small router on each.

usage: small_lab.py's
"""

import os
import re
import signal
import struct
import subprocess
import time
import zlib

from small_lab import ELF, SLOW, WAN, WORK, main

X86 = os.environ.get("LEATOS_ARCH") == "x86_64"
LEASE = "dhcp lease"


def low_ecam(c):
    """QEMU virt with its PCIe registers in the first GiB, where all is mapped."""
    c.image("", data=False)
    c.start(QEMU_EXTRA="-machine highmem-ecam=off")
    c.check("the network card is found and gets an address", c.wait(LEASE, 20), c.line("net "))


def small_pages(c):
    """An x86_64 CPU without 1 GiB pages. TCG lets such a page pass, so count
    the page tables: 2 MiB pages need more of them."""
    c.image("", data=False)
    tables = []
    for cpu in ("max", "max,pdpe1gb=off"):
        c.start(QEMU_MACHINE="pc", QEMU_MEM="4G", QEMU_EXTRA=f"-cpu {cpu}")
        tables.append(int(re.search(r"guard pages \((\d+) tables\)", c.text)[1]))
        c.stop()
    c.check("no 1 GiB page is used without the CPU's support", tables[1] > tables[0], f"{tables} tables")


def device_tree(c):
    """The device tree QEMU gives this case's machine: its file, its bytes."""
    dtb = f"{c.img}.dtb"
    env = dict(os.environ, QEMU_STORE=c.img, QEMU_NET="user", QEMU_EXTRA=f"-machine dumpdtb={dtb}")
    subprocess.run(["scripts/qemu-run.sh", ELF], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    b = open(dtb, "rb").read()
    h = struct.unpack(">10I", b[:40])
    size = max(h[2] + h[9], h[3] + h[8])  # QEMU pads it to 1 MiB: too long below the kernel
    return dtb, b[:4] + struct.pack(">I", size) + b[8:size]


def many_reserved(c):
    """Six reserved nodes of two ranges each."""
    c.image("", data=False)
    dtb, b = device_tree(c)
    h = list(struct.unpack(">10I", b[:40]))
    strings = b[h[3] : h[3] + h[8]]
    name = lambda s: strings.index(b"\0" + s + b"\0") + 1
    prop = lambda s, *cells: struct.pack(f">3I{len(cells)}I", 3, 4 * len(cells), name(s), *cells)
    start = lambda s: struct.pack(">I", 1) + s + bytes(4 - len(s) % 4)
    end = struct.pack(">I", 2)
    spans = [0x48000000 + i * 0x800000 for i in range(12)]
    node = start(b"reserved-memory") + prop(b"#address-cells", 2) + prop(b"#size-cells", 2) + prop(b"ranges")
    for x, y in zip(spans[::2], spans[1::2]):
        node += start(b"r@%x" % x) + prop(b"reg", 0, x, 0, 0x10000, 0, y, 0, 0x10000) + end
    # Before the root's end; the strings go behind the longer structure.
    tree = b[h[2] : h[2] + h[9]]
    assert tree.endswith(end + struct.pack(">I", 9)) and h[2] > h[4]
    tree = tree[:-8] + node + end + tree[-8:]
    h[3], h[9] = h[2] + len(tree), len(tree)
    h[1] = h[3] + len(strings)
    with open(dtb, "wb") as f:
        f.write(struct.pack(">10I", *h) + b[40 : h[2]] + tree + strings)
    c.start(QEMU_EXTRA=f"-dtb {dtb}")
    heap = [(int(a, 16), int(z, 16)) for a, z in re.findall(r"heap +: (0x\w+)\.\.(0x\w+)", c.text)]
    used = [hex(s) for s in spans if any(a < s + 0x10000 and s < z for a, z in heap)]
    c.check("none of the 12 reserved ranges is heap", heap and not used, f"heap: {used}")
    c.check("the router works", c.wait(LEASE, 20), c.line("net "))


def high_buses(c):
    """A PCIe host whose first bus is 16 (QEMU's cards are all on bus 0)."""
    c.image("", data=False)
    dtb, b = device_tree(c)
    size = 256 << 20
    reg = struct.pack(">4I", 0x40, 0x10000000, 0, size)
    buses = struct.pack(">2I", 0, 255)
    assert b.count(reg) == 1 and b.count(buses) == 1
    b = b.replace(reg, struct.pack(">4I", 0x40, 0x11000000, 0, size - (16 << 20))).replace(buses, struct.pack(">2I", 16, 255))
    with open(dtb, "wb") as f:
        f.write(b)
    c.start(QEMU_EXTRA=f"-dtb {dtb}", ready=r"leatos>|PANIC")
    c.check("PCIe starts at bus 16 (validity)", "buses 16..=255" in c.text, c.line("pcie "))
    c.check("it boots", "leatos>" in c.text, c.line("panicked"))


def no_pit(c):
    """No 8254 timer to measure the TSC with."""
    c.crashes = True
    c.image("", data=False)
    c.start(QEMU_EXTRA="-machine pit=off", ready=r"no clock to measure the TSC|dhcp lease")
    c.check("it says so, or knows the TSC's frequency", re.search(r"no clock to measure the TSC|dhcp lease", c.text), c.text[-300:])


def absent_cpu(c):
    """The firmware lists a CPU that could be plugged in (in a second table:
    the kernel reads QEMU's own too)."""
    c.image("", data=False)
    body = struct.pack("<II4BI", 0xFEE00000, 1, 0, 8, 7, 7, 2)
    head = lambda s: b"APIC" + struct.pack("<IBB", 36 + len(body), 3, s) + b"LEATOS" + b"LABTABLE" + struct.pack("<I4sI", 1, b"TEST", 1)
    with open(f"{c.img}.madt", "wb") as f:
        f.write(head(-sum(head(0) + body) & 255) + body)
    c.start(QEMU_EXTRA=f"-acpitable file={c.img}.madt", QEMU_SMP="2")
    c.check("both CPUs run, the absent one is not counted", "did not come online" not in c.text and "2 of 2 core" in c.text, c.line("smp  "))
    c.check("the router works", c.wait(LEASE, 20), c.line("net "))


def big_bar(c):
    """A card with a BAR of 16 GiB, which nothing here drives."""
    c.image("", data=False)
    t0 = time.time()
    c.start(QEMU_EXTRA="-device pci-testdev,membar=16G")
    c.check("the BAR is mapped (validity)", "16777216 KiB" in c.text, c.line("pci  "))
    c.check("the router works", c.wait(LEASE, 20), f"{time.time() - t0:.0f} s")
    on = re.search(r"bus mastering on for (\d+) of (\d+)", c.text)
    c.check("a card without a driver may do no DMA", on and int(on[1]) < int(on[2]), c.line("bus mastering on for"))


def reserved_near_top(c):
    """The device tree reserves 64 KiB just below the top of RAM."""
    c.image("", data=False)
    dtb, b = device_tree(c)
    h = list(struct.unpack(">10I", b[:40]))
    # magic, totalsize, off_dt_struct, off_dt_strings, off_mem_rsvmap, ...: one entry more there.
    at = h[4]
    assert h[2] > at and h[3] > at
    h[1], h[2], h[3] = len(b) + 16, h[2] + 16, h[3] + 16
    top = 0x40000000 + (256 << 20)
    b = struct.pack(">10I", *h) + b[40:at] + struct.pack(">QQ", top - (1 << 20), 65536) + b[at:]
    with open(dtb, "wb") as f:
        f.write(b)
    c.start(QEMU_EXTRA=f"-dtb {dtb}")
    c.check("RAM is reserved near the top (validity)", re.search(r"heap +: 0x4ff10000\.\.0x50000000", c.text), c.line("heap  "))
    c.check("the upgrade staging area goes below it", "upgrade staging" in c.text, c.line("heap  "))


def module_at_top(c):
    """256 MiB with a 64 MiB boot module at the top: room for the staging area
    or for the persistent log."""
    c.image("", data=False)
    with open(f"{c.img}.mod", "wb") as f:
        f.truncate(64 << 20)
    c.start(QEMU_EXTRA=f"-initrd {c.img}.mod")
    c.check("the upgrade staging area is there", "upgrade staging" in c.text, c.line("heap  "))


def upload(c, port, cmdline):
    """The answer's status and body, also of one that comes before all is sent."""
    b = open(f"{c.elf}.stripped", "rb").read()
    r = subprocess.run(
        ["curl", "-s", "-m", str(30 * SLOW), "-w", "\n%{http_code}", "-u", "admin:test", "-H", f"X-Image-CRC32: {zlib.crc32(b):08x}",
         "-H", f"X-Cmdline: {cmdline}", "--data-binary", f"@{c.elf}.stripped", f"http://127.0.0.1:{port}/api/upgrade"],
        capture_output=True, text=True)
    said, code = r.stdout.rsplit("\n", 1)
    return int(code), said


def hung_core(c):
    """Core 1 hangs while it starts, then an in-RAM upgrade."""
    c.image("", data=False)
    c.elf = f"{WORK}/release.elf"  # a debug one is too big to upload
    port, args = WAN + c.port, "log=console mgmt=wan mgmt_pass=test ntp= smp_lab_hang=1"
    c.start(append=args, QEMU_SMP="2", QEMU_WAN_HOSTFWD=f"tcp:127.0.0.1:{port}-:80")
    c.check("core 1 does not come online (validity)", "core 1 did not come online" in c.text, c.line("smp  "))
    c.check("the router works with one core", c.wait(LEASE, 20), c.line("net "))
    code, said = upload(c, port, args)
    if X86:
        # INIT stops any core.
        c.check("the upgrade is accepted", code == 200, f"{code} {said}")
        c.check("the next kernel starts", c.wait(r"lab: a core of the kernel before", 30, 2), c.text[-300:])
        last = re.findall(r"a core of the kernel before (.*)", c.text)[-1]
        c.check("the hung core was stopped before", last == "does not run", last)
    else:
        # PSCI: only a core itself can turn off.
        c.check("the upgrade is refused: the core cannot be stopped", code == 422 and "core" in said, f"{code} {said}")


BANNER = "bare metal"  # each boot prints one


def halt_stays(c):
    """panic=halt during the boot, with the hardware watchdog already armed."""
    c.crashes = True
    c.image("", data=False)
    c.start(append="ntp= panic=halt fatal_test=boot watchdog_secs=10", ready=r"halted \(panic=halt\)")
    time.sleep(13)
    c.check("it stays halted: no reset by the hardware watchdog", c.text.count(BANNER) == 1, f"{c.text.count(BANNER)} boots")


def second_fault(c):
    """A panic within the report of a panic, and no hardware watchdog."""
    c.crashes = True
    c.image("", data=False)
    c.start(append="ntp= fatal_test=twice", ready="deliberate panic", QEMU_WDT="0")
    c.check("the machine restarts all the same", c.wait(BANNER, 12, 2), c.text[-300:])


def paused_machine(c):
    """The host stops the machine for a little less than the watchdog's 5 s."""
    c.image("", data=False)
    c.start(append="ntp= watchdog_stagger_ms=240", QEMU_SMP="4")
    time.sleep(3)
    for secs in (4.5, 4.3, 4.7, 4.1, 4.6):
        os.kill(c.p.pid, signal.SIGSTOP)
        time.sleep(secs)
        os.kill(c.p.pid, signal.SIGCONT)
        time.sleep(2.3)
    c.check("a pause is no stuck core", "WATCHDOG" not in c.text and c.text.count(BANNER) == 1, c.line("WATCHDOG"))


ARCH_CASES = [small_pages, module_at_top, no_pit, absent_cpu, big_bar] if X86 else [low_ecam, reserved_near_top, many_reserved, high_buses]
main(ARCH_CASES + [hung_core, halt_stays, second_fault, paused_machine])
