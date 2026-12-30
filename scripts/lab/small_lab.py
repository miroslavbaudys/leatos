"""Small routers for tests written in Python: a `Case` is a router in QEMU with
its console on pipes, a `Peer` a host on one of its links. `main` runs a
script's cases, several at once, and prints [PASS] / [FAIL] lines.

A script that imports it is called as
    SCRIPT KERNEL LEATSTORE WORKDIR LAN_PORT WAN_PORT CASE...
"""

import concurrent.futures
import os
import queue
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

ELF, LEATSTORE, WORK = sys.argv[1:4]
LAN, WAN = int(sys.argv[4]), int(sys.argv[5])
WANT = sys.argv[6:]
SLOW = 4 if os.environ.get("LEATOS_ARCH") == "x86_64" or os.environ.get("QEMU_ACCEL") == "tcg" else 1
READY = "cli             : serial console ready"


def tool(*args):
    r = subprocess.run([LEATSTORE, *args], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"leatstore {args}: {r.stderr or r.stdout}")
    return r.stdout


class Case:
    def __init__(self, name, port):
        self.name, self.out, self.ok, self.runs = name, [], True, 0
        self.img = f"{WORK}/{name}.img"
        self.port = port  # its links use LAN and WAN + port, + 1
        self.p = None
        self.elf = ELF
        self.disk = None  # QEMU's name of the store disk, if not the image itself
        self.crashes = False  # the case is about a crash

    def check(self, what, ok, detail=""):
        self.ok &= bool(ok)
        self.out.append(f"  [{'PASS' if ok else 'FAIL'}] {what}" + ("" if ok else f" ({detail})"))

    def image(self, *configs, data=True):
        """A store with these configs, in this order, after `lan`'s network."""
        tool("create", self.img, "--force", *(["--data-mib", "32"] if data else []))
        for i, extra in enumerate(configs):
            with open(f"{self.img}.toml", "w") as f:
                f.write(f'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "10.2{i}.0.1/24"\n{extra}')
            tool("put", self.img, "config", f"{self.img}.toml")

    def data_put(self, area, version, payload):
        with open(f"{self.img}.rec", "wb") as f:
            f.write(payload)
        tool("data", "put", self.img, area, str(version), f"{self.img}.rec")

    def start(self, faults="", append="", ready=READY, **env):
        self.runs += 1
        self.text, self.p = "", None
        env = dict(os.environ, QEMU_STORE=self.disk or self.img, QEMU_NET=env.pop("net", "user"), QEMU_APPEND=f"log=console {append or 'ntp='}", **env)
        if faults:
            env["QEMU_STORE_FAULTS"] = f"{self.img}.{self.runs}.conf"
            with open(env["QEMU_STORE_FAULTS"], "w") as f:
                f.write(faults)
        self.p = subprocess.Popen(["scripts/qemu-run.sh", self.elf], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, start_new_session=True)
        threading.Thread(target=self.pump, args=(self.p,), daemon=True).start()
        up = self.wait(ready, 40)
        self.check("the router starts" if ready == READY else f"it starts, up to: {ready}", up, self.text[-300:])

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
            self.check("the kernel did not crash", self.crashes or not crash, crash and self.text[crash.start():][:600])
            self.p = None

    def line(self, pat):
        m = re.findall(f".*(?:{pat}).*", self.text)
        return m[-1].strip() if m else f"no '{pat}'"

    def has(self, what, pat, else_show="config  |store "):
        self.check(what, re.search(pat, self.text), self.line(else_show))

    def links(self):
        """`start`'s options for a LAN and a WAN link with a `Peer` each."""
        return dict(net="lab", LAB_LAN_PORT=str(LAN + self.port), LAB_WAN_PORT=str(WAN + self.port))


def csum(b):
    s = sum(struct.unpack(f">{(len(b) + 1) // 2}H", b + b"\0" * (len(b) % 2)))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


class Peer(threading.Thread):
    """A host on one of the router's links (QEMU's dgram sockets). It answers
    ARP for `ip` and `more` and sends `packet` (sport, dst, dport, data) to
    the router every 0.1 s. By attribute, also while it runs: `ntp` answers
    NTP, `ping` echo requests, `dns` {name: [addresses]} A queries.
    `answers`: when UDP from port 53 came; `got`: all UDP as (time, sport,
    dst, dport, data)."""

    def __init__(self, port, ip, router, packet=None, more=()):
        super().__init__(daemon=True)
        self.port, self.ip, self.router, self.packet = port, ip, router, packet
        self.ips = [ip, *more]
        self.me = b"\x02\0" + socket.inet_aton(ip)
        self.mac = None  # the router's, once it answered ARP
        self.ntp, self.ping, self.dns = True, True, {}
        self.answers, self.got, self.end = [], [], threading.Event()
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.bind(("127.0.0.1", port + 1))
        self.s.settimeout(0.02)

    def frame(self, f):
        self.s.sendto(f, ("127.0.0.1", self.port))

    def ip4(self, proto, dst, payload, src=None, mac=None):
        """An IPv4 packet to the router (or `mac`)."""
        h = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, socket.inet_aton(src or self.ip), socket.inet_aton(dst))
        h = h[:10] + struct.pack(">H", csum(h)) + h[12:]
        self.frame((mac or self.mac) + self.me + b"\x08\0" + h + payload)

    def udp(self, sport, dst, dport, data, **to):
        self.ip4(17, dst, struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data, **to)

    def echo(self, kind, dst, ident_seq, data=b"", **to):
        m = struct.pack(">BBH", kind, 0, 0) + ident_seq + data
        self.ip4(1, dst, m[:2] + struct.pack(">H", csum(m)) + m[4:], **to)

    def arp(self, op, ip, mac=b"\xff" * 6, src=None):
        sha = self.me + socket.inet_aton(src or self.ip)
        self.frame(mac + self.me + b"\x08\x06" + struct.pack(">HHBBH", 1, 0x800, 6, 4, op) + sha + (mac if op == 2 else b"\0" * 6) + socket.inet_aton(ip))

    def run(self):
        due = 0
        while not self.end.is_set():
            now = time.monotonic()
            if now >= due:
                due = now + 0.1
                if self.mac is None:
                    self.arp(1, self.router)
                elif self.packet:
                    self.udp(*self.packet)
            try:
                f = self.s.recv(2048)
            except TimeoutError:
                continue
            if f[12:14] == b"\x08\x06":
                src, dst = socket.inet_ntoa(f[28:32]), socket.inet_ntoa(f[38:42])
                if src == self.router:
                    self.mac = f[6:12]
                if f[21] == 1 and dst in self.ips:
                    self.arp(2, src, f[6:12], dst)
            elif f[12:14] == b"\x08\0":
                self.packet_in(f[23], socket.inet_ntoa(f[26:30]), socket.inet_ntoa(f[30:34]), f[34 : 14 + struct.unpack(">H", f[16:18])[0]], f[6:12])

    def packet_in(self, proto, src, dst, p, mac):
        if proto == 1 and p[0] == 8 and self.ping and dst in self.ips:
            self.echo(0, src, p[4:8], p[8:], src=dst, mac=mac)
        if proto != 17:
            return
        sport, dport = struct.unpack(">HH", p[:4])
        data = p[8:]
        self.got.append((time.monotonic(), sport, dst, dport, data))
        if sport == 53:
            self.answers.append(time.monotonic())
        if dst not in self.ips:
            return
        if dport == 123 and self.ntp:
            now = time.time() + 2208988800
            t = struct.pack(">II", int(now), int(now % 1 * 2**32))
            r = struct.pack(">BBbbII4s", 0x24, 1, 6, -20, 0, 16, b"LAB\0") + t + data[40:48] + t + t
            self.udp(123, src, sport, r, src=dst, mac=mac)
        if dport == 53 and self.dns:
            at, labels = 12, []
            while data[at]:
                labels.append(data[at + 1 : at + 1 + data[at]].decode().lower())
                at += 1 + data[at]
            ips = self.dns.get(".".join(labels), []) if data[at + 1 : at + 3] == b"\0\x01" else []
            r = data[:2] + struct.pack(">HHHHH", 0x8180, 1, len(ips), 0, 0) + data[12 : at + 5]
            r += b"".join(struct.pack(">HHHIH4s", 0xC00C, 1, 1, 300, 4, socket.inet_aton(a)) for a in ips)
            self.udp(53, src, sport, r, src=dst, mac=mac)

    def stop(self):
        self.end.set()
        self.join()
        self.s.close()


def main(cases):
    jobs = int(os.environ.get("SMALL_LAB_JOBS", "4"))
    ports = queue.SimpleQueue()  # free ones: a pair per link and running case
    for n in range(jobs):
        ports.put(2 * n)

    def run(f):
        c = Case(f.__name__, ports.get())
        try:
            f(c)
        except Exception as e:  # noqa: BLE001 (a case that breaks has failed)
            c.check(f"{f.__name__} ran", False, repr(e))
        finally:
            c.stop()
            ports.put(c.port)
        print(f"== {c.name}\n" + "\n".join(c.out), flush=True)
        return c.ok

    todo = [f for f in cases if not WANT or f.__name__ in WANT]
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        results = list(pool.map(run, todo))
    sys.exit(0 if all(results) and results else 1)
