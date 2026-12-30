#!/usr/bin/env python3
"""The cases of scripts/disk-error-test.sh: a router per case on a disk
that fails in one way (QEMU's blkdebug, QEMU_STORE_FAULTS), its console on
pipes. Prints [PASS] / [FAIL] lines; exit 1 if one failed.

usage: disk-errors.py KERNEL LEATSTORE WORKDIR LAN_PORT WAN_PORT CASE...
"""

import os
import re
import socket
import struct
import threading
import time
import zlib

from small_lab import LAN, SLOW, WAN, WORK, Case, Peer, main, tool

BUS = os.environ.get("QEMU_STORE_BUS", "virtio")
# Sectors of an image from `leatstore create --data-mib 32` (`show`, `data show`).
CONFIG = (2048 + 8, 2048 + 8 + 512)
DATA = 34816
LOG = DATA + 30720
TRAFFIC = (DATA + 57344, DATA + 57344 + 4096)


def read_error(sector, once=False, state=None, write=False):
    k = "write" if write else "read"
    s = f'[inject-error]\nevent = "{k}_aio"\niotype = "{k}"\nerrno = "5"\nsector = "{sector}"\nonce = "{"on" if once else "off"}"\n'
    return s + (f'state = "{state}"\n' if state else "")


# The disk's state becomes 2 with the first write. An error of state 1 ends
# only when a read in state 2 brings another one: one that nothing meets.
AFTER_WRITE = '[set-state]\nevent = "write_aio"\nstate = "1"\nnew_state = "2"\n'
HEALS = AFTER_WRITE + read_error(1, state=2)


def history(kib):
    """A traffic history (crates/traffic, saved.rs): no devices, one hour, one row."""
    return struct.pack("<BIIIBII", 0, 1, int(time.time()) // 3600 - 2, 1, 0, kib, kib)


def one_slot_unreadable(c):
    # No data partition: its log's writes would end the errors' state.
    c.image("", "", data=False)  # slot A 10.20.0.1, slot B (newer) 10.21.0.1
    c.start(read_error(CONFIG[1]))
    c.has("one unreadable copy: the other one's settings are used", r"config +: stored \(slot A, seq 1\), lan 10\.20\.0\.1/24")
    c.has("  ... and the log says so", r"store config +: slot A seq 1 .*, slot B unreadable", "store config")
    c.stop()
    c.start(read_error(CONFIG[1], state=1) + HEALS)
    c.send("config set dns.cache_entries = 1234")
    out = c.send("config save")
    c.check("  ... a save rewrites the bad copy", "slot B, seq 2" in out, out[-200:])
    c.stop()
    c.start()
    c.has("  ... and the next boot uses it", r"config +: stored \(slot B, seq 2\), lan 10\.20\.0\.1/24")


def both_unreadable(c):
    c.image("", "")
    c.start(read_error(CONFIG[0]) + read_error(CONFIG[1]))
    c.has("control: both copies unreadable: defaults", r"config +: defaults \(")


def one_read_error(c):
    c.image("")
    c.start(read_error(CONFIG[0], once=True))
    c.has("one read error at boot: the settings are used", r"config +: stored \(slot A, seq 1\), lan 10\.20\.0\.1/24")
    c.stop()
    c.start(read_error(0, once=True))
    c.has("  ... also when reading the partition table fails once", r"config +: stored \(slot A, seq 1\), lan 10\.20\.0\.1/24")


def one_write_error(c):
    c.image("")
    c.start(read_error(CONFIG[1], once=True, write=True))
    c.send("config set dns.cache_entries = 1234")
    out = c.send("config save")
    c.check("one write error: the save succeeds", "slot B, seq 2" in out, out[-200:])


def failed_save(c):
    c.image("", data=False)  # as above: the save is the first write
    c.start(AFTER_WRITE + read_error(CONFIG[1], state=2))
    c.send("config set dns.cache_entries = 1234")
    out = c.send("config save")
    c.check("a save that cannot be read back is reported as failed", re.search("not saved|error", out), out[-200:])
    c.stop()
    c.start()
    c.has("  ... and is not used after a restart", r"config +: stored \(slot A, seq 1\)")


def history_one_error(c):
    c.image("\n[traffic]\nenabled = true\n")
    c.data_put("traffic", 1, history(1000))
    c.start(read_error(TRAFFIC[0] + 1, once=True))  # the payload: read only to load it
    c.has("one read error: the traffic history is read", r"traffic +: saved history loaded: 1 hours", "traffic  ")
    c.check("  ... the router restarts", c.reboot())
    n = c.text.count("traffic         : history saved")
    c.check("a restart saves the traffic history once", n == 1, f"{n} times")


def history_downgrade(c):
    c.image("\n[traffic]\nenabled = true\n")
    c.data_put("traffic", 1, history(1000))
    c.data_put("traffic", 2, b"of a newer kernel")
    c.start()
    c.check("the router restarts", c.reboot())
    first = re.search(r"traffic +: history saved.*\(slot (\w)", c.text)
    c.check("after a downgrade the only record this kernel reads is not the one replaced", first and first[1] == "B", first and first[0])


def wipe_unread(c):
    c.image("\n[unifi]\nhistory_days = 0\n")
    # A partition this small has no `clients` area: `traffic`, as big, becomes it.
    with open(c.img, "r+b") as f:
        for copy in (0, 1):
            f.seek((DATA + copy) * 512)
            h = f.read(508).replace(b"traffic\0", b"clients\0")
            f.seek((DATA + copy) * 512)
            f.write(h + struct.pack("<I", zlib.crc32(h)))
    c.data_put("clients", 2, b"of a newer kernel")
    c.start()
    c.wait(r"client history deleted, on the disk too", 15)
    c.has("history_days = 0 also deletes a client history this kernel cannot read", "client history deleted, on the disk too", "unifi  ")
    c.stop()
    show = [l for l in tool("data", "show", c.img).splitlines() if "clients" in l]
    c.check("  ... it is gone from the disk", show and "A: empty   B: empty" in show[0], show)


def ring_bad_block(c):
    c.image("")
    c.start(read_error(LOG))
    c.has("a log block that cannot be read: the ring is used all the same", r"log ring: \d+ of \d+ blocks in use", "log ring")
    c.stop()


def format_fails(c):
    c.image("")
    c.start(read_error(TRAFFIC[0], write=True))
    c.send("storage data format")
    out = c.send("storage data format yes")
    c.check("a format that fails says so", "not formatted" in out, out[-300:])
    out = c.send("storage data status")
    c.check("  ... and the data partition is still used", "data partition p2: 32 MiB of" in out, out[:300])


def format_repairs(c):
    c.image("")
    c.start(read_error(DATA, state=1) + read_error(DATA + 1, state=1) + HEALS)
    c.has("a data partition whose header cannot be read is not used", "data partition p2: .*not used")
    out = c.send("storage data format")
    c.check("  ... storage data format offers to repair it", "would format p2" in out, out[:300])
    out = c.send("storage data format yes")
    c.check("  ... and does", "formatted p2" in out and "not formatted" not in out, out[:300])


def header_copy(c):
    c.image("")
    c.start(read_error(DATA))
    c.has("one header copy unreadable: the data partition is used", r"data partition p2 at LBA \d+, 32 MiB")


def write_protected(c):
    if BUS == "ahci":
        return c.out.append("  [SKIP] QEMU has no write-protected AHCI disk")
    c.image("")
    c.start(QEMU_STORE_READONLY="1")
    c.has("a write-protected disk: its settings are used", r"config +: stored \(slot A, seq 1\), lan 10\.20\.0\.1/24")
    c.send("config set dns.cache_entries = 1234")
    out = c.send("config save")
    # QEMU does not tell an NVMe guest: the write fails.
    c.check("  ... a save says why it cannot", ("write fault" if BUS == "nvme" else "write-protected") in out and "not saved" in out, out[-300:])


def write_protected_trial(c):
    if BUS == "ahci":
        return c.out.append("  [SKIP] QEMU has no write-protected AHCI disk")
    c.image("")
    with open(f"{c.img}.toml", "w") as f:
        f.write('version = 2\n\n[[network]]\nname = "lan"\nipv4 = "10.29.0.1/24"\n')
    tool("put", c.img, "config", f"{c.img}.toml", "--trial")
    c.start(QEMU_STORE_READONLY="1")
    c.has("a trial that cannot be marked: the settings before it are used", r"config +: stored \(slot A, seq 1.*lan 10\.20\.0\.1/24")


# ---- faults QEMU's disks do not have (`disk_fault=`) -------------------------


def ahci_fault(c, fault):
    """A router whose disk has this fault at the first write or flush: a save."""
    c.image("", data=False)
    c.start(append=f"ntp= disk_fault={fault}")
    c.send("config set dns.cache_entries = 1234")
    out = c.send("config save", 60)
    c.check(f"  ... the disk had the fault ({fault})", f"disk_fault={fault}" in c.text)
    return out


def saved_and_kept(c, what, out):
    c.check(what, "slot B, seq 2" in out, out[-300:])
    c.stop()
    c.start()
    c.has("  ... and the next boot uses it", r"config +: stored \(slot B, seq 2\)")


def busy_disk(c):
    saved_and_kept(c, "a disk busy between commands is reset: the save succeeds", ahci_fault(c, "busy"))


def hung_command(c):
    saved_and_kept(c, "a disk that hangs in a command is reset: the save succeeds", ahci_fault(c, "hang"))


def late_read(c):
    saved_and_kept(c, "a read given up before cannot change what is written", ahci_fault(c, "late"))


def failed_flush(c):
    out = ahci_fault(c, "flush")
    c.check("a flush that ends with a device fault is no saved config", re.search("not saved|error", out), out[-300:])


def many_ports(c):
    # 4 controllers of 6 ports, one disk: rings from the 1 MiB uncached pool.
    c.image("")
    c.start(append="ntp= dma_uncached=1", QEMU_ACCEL="tcg", QEMU_NIC="igb",
            QEMU_EXTRA=" ".join(f"-device ahci,id=more{i}" for i in range(3)))
    c.has("23 empty SATA ports take no memory for good", r"config +: stored \(slot A, seq 1\)")


def slow_disable(c):
    c.image("", data=False)
    c.start(append="ntp= disk_fault=slow", QEMU_SMP="4")  # a core that sees the other one stall
    c.check("the router restarts", c.reboot())
    c.check("an NVMe disk slow to disable does not stall a core", "WATCHDOG" not in c.text, c.line("WATCHDOG"))


# ---- with clients on the LAN and the WAN link --------------------------------


def dns_during_format(c):
    c.image("")
    q = b"\x12\x34\x01\x00\x00\x01\0\0\0\0\0\0\x06router\x04home\x04arpa\0\0\x01\0\x01"
    p = Peer(LAN + c.port, "10.20.0.66", "10.20.0.1", (6353, "10.20.0.1", 53, q))
    c.start(**c.links(), QEMU_STORE_WRITES="4")
    p.start()
    end = time.monotonic() + 10 * SLOW
    while len(p.answers) < 10 and time.monotonic() < end:
        time.sleep(0.1)
    c.send("storage data format")
    t0 = time.monotonic()
    out = c.send("storage data format yes", 60)
    t1 = time.monotonic()
    time.sleep(1)
    p.stop()
    c.check("  ... formatted", "formatted p2" in out, out[-300:])
    a = p.answers
    seen = [x for x in a if x < t0][-1:] + [x for x in a if t0 <= x <= t1] + [x for x in a if x > t1][:1]
    gap = max((y - x for x, y in zip(seen, seen[1:])), default=99)
    c.check("DNS answers while a slow disk is formatted", t1 - t0 > 2 and gap < 1.0, f"format took {t1 - t0:.1f} s, longest without an answer {gap:.1f} s")
    c.out.append(f"         format {t1 - t0:.1f} s, longest without an answer {gap:.2f} s")


def history_read_error(c):
    c.image("\n[traffic]\nenabled = true\n")
    c.data_put("traffic", 1, history(1000))
    c.data_put("traffic", 1, history(2000))
    lan = Peer(LAN + c.port, "10.20.0.66", "10.20.0.1", (7000, "198.51.100.9", 7000, b"x" * 1000))
    wan = Peer(WAN + c.port, "192.0.2.1", "192.0.2.2")
    c.start(read_error(TRAFFIC[0], state=1) + read_error(TRAFFIC[1], state=1) + HEALS,
            "ntp=192.0.2.1 wan_mode=static wan_ip=192.0.2.2/24 wan_gw=192.0.2.1", **c.links())
    c.has("an unreadable traffic history is reported", r"traffic +: .*(disk error|cannot be read)", "traffic  ")
    wan.start()
    lan.start()
    c.wait("boot recorded as batch", 20)
    c.check("  ... the router has the time", c.wait(r"ntp +: synced", 15), c.line("ntp  "))
    time.sleep(13)  # the datapath's housekeeping hands over what it counted every 10 s
    c.check("  ... the router restarts", c.reboot())
    lan.stop()
    wan.stop()
    c.check("  ... new traffic was not saved over it", "history saved" not in c.text, c.line("history saved"))
    c.has("  ... the next boot has the old one", r"saved history loaded: 1 hours, 1 rows \(1 KiB, slot B seq 2", "traffic  ")


class Nbd(threading.Thread):
    """The image as a disk over the network (NBD) that can be slow or silent:
    `flush_delay` s before the answer to a flush, `silent` = no answers."""

    def __init__(self, img):
        super().__init__(daemon=True)
        self.f = open(img, "r+b", buffering=0)
        self.size = os.path.getsize(img)
        self.flush_delay, self.silent, self.held = 0, False, 0
        self.s = socket.create_server(("127.0.0.1", 0))
        self.url = f"nbd:127.0.0.1:{self.s.getsockname()[1]}"
        self.start()

    def run(self):
        while True:
            c, _ = self.s.accept()
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def serve(self, c):
        r = c.makefile("rb")
        flags = 1 | 4 | 8  # flags there, flush, FUA
        c.sendall(b"NBDMAGICIHAVEOPT" + struct.pack(">H", 3))
        r.read(4)
        while True:
            head = r.read(16)
            if len(head) < 16:
                return
            opt, n = struct.unpack(">8xII", head)
            r.read(n)

            def reply(kind, data=b""):
                c.sendall(struct.pack(">QIII", 0x3E889045565A9, opt, kind, len(data)) + data)

            if opt in (6, 7):
                reply(3, struct.pack(">HQH", 0, self.size, flags))
                reply(1)
                if opt == 7:
                    break
            elif opt == 1:
                c.sendall(struct.pack(">QH", self.size, flags))
                break
            else:
                reply(0x80000001)
        while len(head := r.read(28)) == 28:
            _, _, kind, handle, at, n = struct.unpack(">IHHQQI", head)
            data = r.read(n) if kind == 1 else b""
            if kind == 2:
                return
            if kind == 3:
                time.sleep(self.flush_delay)
            self.held += self.silent
            while self.silent:
                time.sleep(0.05)
            if kind == 1:
                os.pwrite(self.f.fileno(), data, at)
            try:
                c.sendall(struct.pack(">IIQ", 0x67446698, 0, handle) + (os.pread(self.f.fileno(), n, at) if kind == 0 else b""))
            except OSError:
                return


def save(c, n, secs=20):
    c.send(f"config set dns.cache_entries = {n}")
    return c.send("config save", secs)


def slow_flush(c):
    """The host's disk takes 7 s for a flush: longer than a core may be stuck."""
    c.image("", data=False)
    d = Nbd(c.img)
    c.disk = d.url
    c.start(QEMU_SMP="4")
    d.flush_delay = 7
    began = time.monotonic()
    out = save(c, 1234, 60)
    c.check("validity: the save waited for a slow flush", time.monotonic() - began > 6, f"{time.monotonic() - began:.1f} s")
    c.check("a slow flush: the settings are saved", "saved" in out and "error" not in out, out[-200:])
    c.check("  ... and no core is stuck", "WATCHDOG" not in c.text, c.line("WATCHDOG"))


def disk_stops_answering(c):
    c.image("", data=False)
    d = Nbd(c.img)
    c.disk = d.url
    c.start()
    d.silent = True
    out = save(c, 1234, 45)
    c.check("validity: a request waits at the disk", d.held > 0)
    c.check("a disk that does not answer: the save fails", re.search("not saved|error", out), out[-200:])
    began = time.monotonic()
    out = save(c, 1235, 45)
    c.check("  ... the next one at once", re.search("not saved|error", out) and time.monotonic() - began < 5, f"{time.monotonic() - began:.1f} s, {out[-200:]}")
    d.silent = False
    time.sleep(1)
    out = save(c, 1236)
    c.check("  ... and once it answers again, a save succeeds", "saved" in out and "error" not in out, out[-200:])
    c.disk = None
    c.stop()
    c.start()
    c.check("  ... and is there after a restart", "1236" in c.send("config show"), c.line("config  "))


def short_transfers(c):
    """Half a read's or a write's bytes, and the command ended well."""
    c.image("", data=False)
    c.start(append="ntp= disk_fault=short_read")
    c.has("validity: a read was cut short", r"disk_fault=short_read", "scsi")
    c.has("half a sector of partition table: read again", r"config +: stored \(slot A, seq 1\), lan 10\.20\.0\.1/24")
    c.stop()
    c.start(append="ntp= disk_fault=short_write")
    out = save(c, 1234)
    c.has("validity: a write was cut short", r"disk_fault=short_write", "scsi")
    c.has("  ... written again", r"write at LBA \d+ failed .*trying again", "disk  ")
    c.check("  ... and the settings are saved", "saved" in out and "error" not in out, out[-200:])


CASES = [one_slot_unreadable, both_unreadable, one_read_error, one_write_error, failed_save, history_read_error, history_one_error,
         history_downgrade, wipe_unread, ring_bad_block, format_fails, format_repairs, header_copy, write_protected, write_protected_trial, dns_during_format]
CASES += {"ahci": [busy_disk, hung_command, late_read, failed_flush], "nvme": [slow_disable], "virtio": [slow_flush, disk_stops_answering], "scsi": [slow_flush, disk_stops_answering, short_transfers]}.get(BUS, [])
if BUS == "ahci" and os.environ.get("LEATOS_ARCH") != "x86_64":
    CASES += [many_ports]  # dma_uncached= is for aarch64


main(CASES)
