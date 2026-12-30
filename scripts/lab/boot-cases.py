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


def reserved_near_top(c):
    """The device tree reserves 64 KiB just below the top of RAM."""
    c.image("", data=False)
    dtb = f"{c.img}.dtb"
    env = dict(os.environ, QEMU_STORE=c.img, QEMU_NET="user", QEMU_EXTRA=f"-machine dumpdtb={dtb}")
    subprocess.run(["scripts/qemu-run.sh", ELF], env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    b = open(dtb, "rb").read()
    h = list(struct.unpack(">10I", b[:40]))
    # magic, totalsize, off_dt_struct, off_dt_strings, off_mem_rsvmap, ...: one entry more there.
    at = h[4]
    assert h[2] > at and h[3] > at
    b = b[: max(h[2] + h[9], h[3] + h[8])]  # QEMU pads it to 1 MiB: too long below the kernel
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


main(([small_pages, module_at_top] if X86 else [low_ecam, reserved_near_top]) + [hung_core, halt_stays, second_fault, paused_machine])
