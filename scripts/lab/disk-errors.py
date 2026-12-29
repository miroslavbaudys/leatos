#!/usr/bin/env python3
"""The cases of scripts/disk-error-test.sh: a router per case on a disk
that fails in one way (QEMU's blkdebug, QEMU_STORE_FAULTS), its console on
pipes. Prints [PASS] / [FAIL] lines; exit 1 if one failed.

usage: disk-errors.py KERNEL LEATSTORE WORKDIR LAN_PORT WAN_PORT CASE...
"""

import concurrent.futures
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import zlib

ELF, LEATSTORE, WORK = sys.argv[1:4]
LAN, WAN = int(sys.argv[4]), int(sys.argv[5])
WANT = sys.argv[6:]
SLOW = 4 if os.environ.get("LEATOS_ARCH") == "x86_64" or os.environ.get("QEMU_ACCEL") == "tcg" else 1
BUS = os.environ.get("QEMU_STORE_BUS", "virtio")
READY = "cli             : serial console ready"
# Sectors of an image from `leatstore create --data-mib 32` (`show`, `data show`).
CONFIG = (2048 + 8, 2048 + 8 + 512)
DATA = 34816
LOG = DATA + 30720
TRAFFIC = (DATA + 57344, DATA + 57344 + 4096)


def tool(*args):
    r = subprocess.run([LEATSTORE, *args], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"leatstore {args}: {r.stderr or r.stdout}")
    return r.stdout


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


class Case:
    def __init__(self, name):
        self.name, self.out, self.ok, self.runs = name, [], True, 0
        self.img = f"{WORK}/{name}.img"
        self.port = 2 if name == "dns_during_format" else 0  # two of a lane's ports per case with peers
        self.p = None

    def check(self, what, ok, detail=""):
        self.ok &= bool(ok)
        self.out.append(f"  [{'PASS' if ok else 'FAIL'}] {what}" + ("" if ok else f" ({detail})"))

    def image(self, *configs, data=True):
        tool("create", self.img, *(["--data-mib", "32"] if data else []))
        for i, extra in enumerate(configs):
            with open(f"{self.img}.toml", "w") as f:
                f.write(f'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "10.2{i}.0.1/24"\n{extra}')
            tool("put", self.img, "config", f"{self.img}.toml")

    def data_put(self, area, version, payload):
        with open(f"{self.img}.rec", "wb") as f:
            f.write(payload)
        tool("data", "put", self.img, area, str(version), f"{self.img}.rec")

    def start(self, faults="", append="", **env):
        self.runs += 1
        self.text, self.p = "", None
        env = dict(os.environ, QEMU_STORE=self.img, QEMU_NET=env.pop("net", "user"), QEMU_APPEND=f"log=console {append or 'ntp='}", **env)
        if faults:
            env["QEMU_STORE_FAULTS"] = f"{self.img}.{self.runs}.conf"
            with open(env["QEMU_STORE_FAULTS"], "w") as f:
                f.write(faults)
        self.p = subprocess.Popen(["scripts/qemu-run.sh", ELF], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, start_new_session=True)
        threading.Thread(target=self.pump, args=(self.p,), daemon=True).start()
        up = self.wait(READY, 40)
        self.check("the router starts", up, self.text[-300:])

    def pump(self, p):
        with open(f"{self.img}.{self.runs}.log", "wb") as log:
            while b := p.stdout.read1(65536):
                log.write(b)
                log.flush()
                self.text += b.decode("latin-1").replace("\r", "")

    def wait(self, pat, secs, n=1):
        end = time.monotonic() + secs * SLOW
        while len(re.findall(pat, self.text)) < n:
            if time.monotonic() > end:
                return False
            time.sleep(0.1)
        return True

    def send(self, line, secs=20):
        """The answer: up to the prompt after it. A message of the router's
        draws the prompt anew too, but with an escape sequence behind it."""
        at = len(self.text)
        self.p.stdin.write(line.encode() + b"\r")
        self.p.stdin.flush()
        end = time.monotonic() + secs * SLOW
        while time.monotonic() < end:
            echo = self.text.find(line + "\n", at)
            if echo >= 0 and re.search(r"\nleatos> $", self.text[echo:]):
                break
            time.sleep(0.05)
        time.sleep(0.2)
        return self.text[at:]

    def reboot(self):
        """Until the next boot is up: how often it was up before + 1."""
        n = self.text.count(READY)
        self.p.stdin.write(b"reboot\r")
        self.p.stdin.flush()
        return self.wait(READY, 40, n + 1)

    def stop(self):
        if self.p:
            try:
                os.killpg(self.p.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass  # gone already (macOS: EPERM while it is a zombie)
            self.p.wait()
            crash = re.search(r".*(UNHANDLED EXCEPTION|panicked at|stack overflow).*", self.text)
            self.check("the kernel did not crash", not crash, crash and self.text[crash.start():][:600])
            self.p = None

    def line(self, pat):
        m = re.findall(f".*(?:{pat}).*", self.text)
        return m[-1].strip() if m else f"no '{pat}'"

    def has(self, what, pat, else_show="config  |store "):
        self.check(what, re.search(pat, self.text), self.line(else_show))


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


# ---- with clients on the LAN and the WAN link --------------------------------


def csum(b):
    s = sum(struct.unpack(f">{(len(b) + 1) // 2}H", b + b"\0" * (len(b) % 2)))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Peer(threading.Thread):
    """A host on one of the router's links (QEMU's dgram sockets): answers
    ARP and NTP, sends `packet` to the router every 0.1 s, notes when UDP from
    port 53 came."""

    def __init__(self, port, ip, router, packet=None):
        super().__init__(daemon=True)
        self.port, self.ip, self.router, self.packet = port, socket.inet_aton(ip), socket.inet_aton(router), packet
        self.me = b"\x02\0" + self.ip
        self.answers, self.end = [], threading.Event()
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", port + 1))
        self.s.settimeout(0.02)

    def arp(self, op, dst, ip):
        return dst + self.me + b"\x08\x06" + struct.pack(">HHBBH", 1, 0x800, 6, 4, op) + self.me + self.ip + (dst if op == 2 else b"\0" * 6) + ip

    def udp(self, sport, dst, dport, data):
        u = struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data
        h = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 64, 17, 0, self.ip, socket.inet_aton(dst))
        return h[:10] + struct.pack(">H", csum(h)) + h[12:] + u

    def run(self):
        mac, due = None, 0
        while not self.end.is_set():
            now = time.monotonic()
            if now >= due:
                due = now + 0.1
                f = mac + self.me + b"\x08\0" + self.udp(*self.packet) if mac and self.packet else self.arp(1, b"\xff" * 6, self.router)
                self.s.sendto(f, ("127.0.0.1", self.port))
            try:
                f = self.s.recv(2048)
            except TimeoutError:
                continue
            if f[12:14] == b"\x08\x06":
                if f[28:32] == self.router:
                    mac = f[6:12]
                if f[21] == 1 and f[38:42] == self.ip:
                    self.s.sendto(self.arp(2, f[6:12], f[28:32]), ("127.0.0.1", self.port))
            elif f[12:14] == b"\x08\0" and f[23] == 17 and f[34:36] == b"\0\x35":
                self.answers.append(time.monotonic())
            elif f[12:14] == b"\x08\0" and f[23] == 17 and f[36:38] == b"\0\x7b":
                t = struct.pack(">II", int(time.time()) + 2208988800, 0)
                ntp = struct.pack(">BBbbII4s", 0x24, 1, 6, -20, 0, 16, b"LAB\0") + t + f[82:90] + t + t
                port = struct.unpack(">H", f[34:36])[0]
                self.s.sendto(f[6:12] + self.me + b"\x08\0" + self.udp(123, socket.inet_ntoa(f[26:30]), port, ntp), ("127.0.0.1", self.port))

    def stop(self):
        self.end.set()
        self.join()
        self.s.close()


def lab(c):
    """QEMU's options for both links."""
    return dict(net="lab", LAB_LAN_PORT=str(LAN + c.port), LAB_WAN_PORT=str(WAN + c.port))


def dns_during_format(c):
    c.image("")
    q = b"\x12\x34\x01\x00\x00\x01\0\0\0\0\0\0\x06router\x04home\x04arpa\0\0\x01\0\x01"
    p = Peer(LAN + c.port, "10.20.0.66", "10.20.0.1", (6353, "10.20.0.1", 53, q))
    c.start(**lab(c), QEMU_STORE_WRITES="4")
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
            "ntp=192.0.2.1 wan_mode=static wan_ip=192.0.2.2/24 wan_gw=192.0.2.1", **lab(c))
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


CASES = [one_slot_unreadable, both_unreadable, one_read_error, one_write_error, failed_save, history_read_error, history_one_error,
         history_downgrade, wipe_unread, ring_bad_block, format_fails, format_repairs, header_copy, write_protected, write_protected_trial, dns_during_format]


def run(f):
    c = Case(f.__name__)
    try:
        f(c)
    except Exception as e:  # noqa: BLE001 (a case that breaks has failed)
        c.check(f"{f.__name__} ran", False, repr(e))
    finally:
        c.stop()
    print(f"== {c.name}\n" + "\n".join(c.out), flush=True)
    return c.ok


with concurrent.futures.ThreadPoolExecutor(int(os.environ.get("DISK_ERROR_JOBS", "4"))) as pool:
    todo = [f for f in CASES if not WANT or f.__name__ in WANT]
    results = list(pool.map(run, todo))
sys.exit(0 if all(results) and results else 1)
