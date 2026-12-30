#!/usr/bin/env python3
"""The cases of scripts/net-case-test.sh: peers that misbehave towards the
router's own services (DNS over TCP on both sides, PPPoE), and a trial config
it cannot read. Raw frames, so a case says what to acknowledge and when.

usage: small_lab.py's
"""

import json
import os
import random
import re
import socket
import struct
import tempfile
import time

from small_lab import SLOW, WAN, Peer, csum, main, tool

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
ROUTER, ISP = "10.20.0.1", "192.0.2.1"
STATIC = f'\n[wan]\nmode = "static"\n[wan.static]\nipv4 = "192.0.2.2/24"\ngateway = "{ISP}"\n[dns]\nupstreams = ["{ISP}"]\n'


class Conn:
    def __init__(self, host, me, peer, passive=False):
        self.host, self.me, self.peer = host, me, peer  # (address, port)
        self.nxt, self.rcv, self.window = random.getrandbits(31), 0, 16000
        self.state, self.data, self.fin = "syn", b"", False
        self.probes = 0
        if not passive:
            self.seg(SYN)
            self.nxt += 1

    def seg(self, flags, data=b"", mac=None):
        h = struct.pack(">HHIIBBHHH", self.me[1], self.peer[1], self.nxt & 0xFFFFFFFF, self.rcv, 5 << 4, flags, self.window, 0, 0) + data
        pseudo = socket.inet_aton(self.me[0]) + socket.inet_aton(self.peer[0]) + struct.pack(">HH", 6, len(h))
        h = h[:16] + struct.pack(">H", csum(pseudo + h)) + h[18:]
        self.host.ip4(6, self.peer[0], h, src=self.me[0], mac=mac)

    def send(self, data, flags=0):
        self.seg(ACK | PSH | flags, data)
        self.nxt += len(data) + (flags & FIN)

    def got(self, seq, ack, flags, data):
        if flags & RST:
            self.state = "reset"
        elif self.state == "syn" and flags & SYN:
            self.rcv, self.state = (seq + 1) & 0xFFFFFFFF, "open"
        elif self.state == "open" and (data or flags & FIN):
            if self.window == 0:
                self.probes += 1
            elif seq == self.rcv:
                self.data += data
                self.fin |= bool(flags & FIN)
                self.rcv = (self.rcv + len(data) + (flags & FIN)) & 0xFFFFFFFF
            self.seg(ACK)

    def wait(self, cond, secs):
        end = time.monotonic() + secs * SLOW
        while not cond() and time.monotonic() < end:
            time.sleep(0.005)
        return cond()

    def open(self, secs=3):
        """The handshake to its end; false: refused, reset or no answer."""
        if self.wait(lambda: self.state != "syn", secs) and self.state == "open":
            self.seg(ACK)
            return True
        return False


class Host(Peer):
    """A Peer with TCP. Its DNS server gives truncated answers over UDP and
    whole ones over TCP; with `hold` those wait in `held`."""

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.conns, self.serves, self.hold, self.held, self.syns = {}, False, False, [], []

    def connect(self, port, src=None, at=None, window=16000):
        me = (src or self.ip, at or random.randint(20000, 60000))
        c = Conn.__new__(Conn)
        self.conns[(me, (self.router, port))] = c
        c.__init__(self, me, (self.router, port))
        c.window = window
        return c

    def packet_in(self, proto, src, dst, p, mac):
        if proto == 17 and self.serves and struct.unpack(">H", p[2:4])[0] == 53:
            q = p[8:]
            self.udp(53, src, struct.unpack(">H", p[:2])[0], q[:2] + b"\x83\x80" + q[4:6] + b"\0" * 6 + question(q), src=dst, mac=mac)
            return
        if proto != 6:
            return super().packet_in(proto, src, dst, p, mac)
        sport, dport, seq, ack = struct.unpack(">HHII", p[:12])
        flags, data = p[13], p[(p[12] >> 4) * 4 :]
        key = ((dst, dport), (src, sport))
        c = self.conns.get(key)
        if c is None and flags & SYN and not flags & ACK:
            self.syns.append(dport)
            if self.serves and dport == 53:
                c = self.conns[key] = Conn(self, *key, passive=True)
                c.rcv, c.state, c.served = (seq + 1) & 0xFFFFFFFF, "open", False
                c.seg(SYN | ACK)
                c.nxt += 1
            return
        if c is None:
            return
        c.got(seq, ack, flags, data)
        if hasattr(c, "served") and c.state == "open":
            if not c.served and len(c.data) > 2 and len(c.data) >= 2 + struct.unpack(">H", c.data[:2])[0]:
                c.served = True
                q = c.data[2:]
                a = q[:2] + b"\x81\x80" + q[4:6] + b"\0\1\0\0\0\0" + question(q) + struct.pack(">HHHIH4s", 0xC00C, 1, 1, 300, 4, bytes([93, 0, 0, 1]))
                if self.hold:
                    self.held.append((c, a))
                else:
                    c.send(struct.pack(">H", len(a)) + a)
            if c.fin:
                c.seg(FIN | ACK)
                c.nxt += 1


def question(q):
    at = 12
    while q[at]:
        at += 1 + q[at]
    return q[12 : at + 5]


def query(name, id):
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split("."))
    return struct.pack(">HHHHHH", id, 0x100, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"


def network(c, lan=Host, extra=""):
    """A router with a host on its LAN and the DNS server on its WAN."""
    c.image(STATIC + extra)
    c.start(**c.links())
    lan = lan(int(c.links()["LAB_LAN_PORT"]), "10.20.0.50", ROUTER)
    wan = Host(WAN + c.port, ISP, "192.0.2.2")
    lan.start()
    wan.start()
    end = time.monotonic() + 10 * SLOW
    while not (lan.mac and wan.mac) and time.monotonic() < end:
        time.sleep(0.05)
    c.check("both links answer", lan.mac and wan.mac)
    return lan, wan


def ask(lan, name, id, secs=2):
    """(flags, answers) of the answer over UDP, or None."""
    sport = random.randint(20000, 60000)
    lan.udp(sport, ROUTER, 53, query(name, id))
    end = time.monotonic() + secs * SLOW
    while time.monotonic() < end:
        for _, sp, _, dp, d in list(lan.got):
            if sp == 53 and dp == sport and d[:2] == struct.pack(">H", id):
                return struct.unpack(">H", d[2:4])[0], struct.unpack(">H", d[6:8])[0]
        time.sleep(0.003)
    return None


def many_truncated_answers(c):
    """24 names one after the other, each truncated over UDP: all whole."""
    lan, wan = network(c)
    wan.serves = True
    first = time.monotonic()
    got = [ask(lan, f"n{i}.example.com", 100 + i) for i in range(24)]
    took = time.monotonic() - first
    c.check("validity: all asked within 2 s, over TCP", took < 2 and wan.syns.count(53) >= 16, f"{took:.1f} s, {wan.syns.count(53)} connections")
    cut = sum(1 for g in got if g is None or g[0] & 0x200 or g[1] != 1)
    c.check("every answer is the whole one", cut == 0, f"{cut} of 24 truncated or missing")
    lan.stop()
    wan.stop()


def tls_switched_on(c):
    """dns.tls saved while a plain TCP connection has a query: its answer is
    not taken any more."""
    lan, wan = network(c)
    wan.serves = True
    a = ask(lan, "before.example.com", 7)
    c.check("control: plain TCP answers before", a and a[1] == 1, a)
    wan.hold = True
    lan.udp(4242, ROUTER, 53, query("held.example.com", 8))
    end = time.monotonic() + 3 * SLOW
    while not wan.held and time.monotonic() < end:
        time.sleep(0.01)
    c.check("validity: the query waits on a TCP connection", wan.held)
    c.send(f'config set dns.upstreams = ["{ISP}#dot.example"]')
    c.send("config set dns.tls = true")
    said = c.send("config save")
    c.check("DNS over TLS is on", "saved and applied" in said, said[-200:])
    for conn, answer in wan.held:
        conn.send(struct.pack(">H", len(answer)) + answer)
    time.sleep(1 * SLOW)
    plain = [d for _, sp, _, dp, d in lan.got if sp == 53 and dp == 4242 and struct.unpack(">H", d[6:8])[0]]
    c.check("the plain answer is not given", not plain, plain)
    c.check("the query goes out over TLS", 853 in wan.syns, wan.syns)
    lan.stop()
    wan.stop()


def status(lan):
    h = lan.connect(80, src="10.20.0.60")
    if not h.open():
        return None
    h.send(b"GET /api/status HTTP/1.1\r\nHost: 10.20.0.1\r\nConnection: close\r\n\r\n")
    h.wait(lambda: h.fin or h.state == "reset", 5)
    return json.loads(h.data.partition(b"\r\n\r\n")[2])


def svc_ms(lan):
    return next(t["ms"] for t in status(lan)["cpu"]["tasks"] if t["name"] == "svc")


def answer_not_read(c):
    """A client that takes no byte of its answer (window 0), yet acknowledges
    each probe: the services task must not spin until it gives up."""
    lan, wan = network(c, lambda p, ip, r: Host(p, ip, r, more=("10.20.0.60",)))
    before = svc_ms(lan)
    time.sleep(4)
    quiet = svc_ms(lan) - before
    s = lan.connect(53, window=0)
    c.check("a client connects", s.open(), s.state)
    q = query("router.home.arpa", 9)
    s.send(struct.pack(">H", len(q)) + q)
    time.sleep(13)
    c.check("validity: its answer waits, probed", s.probes > 0 and s.state == "open", f"{s.probes} probes, {s.state}")
    before = svc_ms(lan)
    time.sleep(4)
    busy = svc_ms(lan) - before
    c.check("the services task is as idle as before", busy < quiet + 1000, f"{busy} ms of 4000, {quiet} before")
    c.check("validity: still so", s.state == "open", s.state)
    lan.stop()
    wan.stop()


def handshake_after_a_scan(c):
    """A slot whose handshake once failed takes a new client's: the client is
    the newest of the half-open ones, so not the one cut."""
    lan, wan = network(c)
    held = [lan.connect(53) for _ in range(7)]
    c.check("7 slots are taken", all(h.open() for h in held))
    scan = lan.connect(53)
    c.check("the 8th by a scan", scan.wait(lambda: scan.state == "open", 3), scan.state)
    scan.seg(RST)
    time.sleep(0.5 * SLOW)
    for h in held:
        h.seg(RST | ACK)
    time.sleep(1 * SLOW)
    flood = []
    for i in range(7):  # one after the other: the first is the oldest
        flood.append(lan.connect(53, at=3000 + i))
        time.sleep(0.05)
    c.check("7 half-open connections", all(f.wait(lambda f=f: f.state == "open", 3) for f in flood))
    time.sleep(0.3 * SLOW)
    real = lan.connect(53)
    opened = real.open()
    time.sleep(0.3 * SLOW)
    c.check("the new client is not cut", opened and real.state == "open", real.state)
    c.check("  ... but the oldest of the others", [f.state for f in flood].count("reset") == 1 and flood[0].state == "reset", [f.state for f in flood])
    lan.stop()
    wan.stop()


def pppoe_options(c):
    """A PPPoE server whose LCP request holds 740 options we answer with a
    longer one each: no frame above the size of a buffer."""
    c.image('\n[wan]\nmode = "pppoe"\n[wan.pppoe]\nusername = "u"\npassword = "p"\n')
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", WAN + c.port + 1))
    s.settimeout(0.1)
    c.start(**c.links())
    me, sent, answers = b"\x02\0\0\0\0\x99", 0, []
    end = time.monotonic() + 12 * SLOW
    while time.monotonic() < end and len(answers) < 3:
        try:
            f = s.recv(4096)
        except TimeoutError:
            continue
        def reply(etype, code, sid, body):
            f2 = f[6:12] + me + struct.pack(">HBBHH", etype, 0x11, code, sid, len(body)) + body
            s.sendto(f2, ("127.0.0.1", WAN + c.port))
        if f[12:14] == b"\x88\x63" and f[15] in (0x09, 0x19):
            tags = f[20 : 20 + struct.unpack(">H", f[18:20])[0]]
            uniq = re.search(rb"\x01\x03(..)", tags, re.S)
            n = struct.unpack(">H", uniq[1])[0] if uniq else 0
            keep = tags[uniq.start() : uniq.end() + n] if uniq else b""
            body = b"\x01\x01\0\0" + b"\x01\x02\0\x02ac" + keep
            reply(0x8863, 0x07 if f[15] == 0x09 else 0x65, 0 if f[15] == 0x09 else 0x77, body)
        elif f[12:14] == b"\x88\x64" and f[20:22] == b"\xc0\x21":
            if f[22] == 1:  # its Configure-Request: ours
                opts = b"\x03\x02" * 740
                reply(0x8864, 0, 0x77, b"\xc0\x21\x01\x01" + struct.pack(">H", 4 + len(opts)) + opts)
                sent += 1
            elif f[22] in (3, 4):
                answers.append(len(f))
    c.check("validity: a session, and the request sent", sent > 0, sent)
    c.check("the router lives, and answers it", answers and max(answers) < 1514, f"answers {answers}; {c.line('panicked')}")
    s.close()


def unreadable_trial(c):
    """A trial config with a setting this kernel does not know (saved by a
    newer one): the confirmed one runs, not the defaults."""
    c.image("")
    with open(f"{c.img}.toml", "w") as f:
        f.write('version = 2\nfrom_the_future = 1\n[[network]]\nname = "lan"\nipv4 = "10.21.0.1/24"\n')
    tool("put", c.img, "config", f"{c.img}.toml", "--raw", "--version", "2", "--trial")
    c.start()
    c.has("the confirmed config runs", r"config +: stored \(slot A, seq 1, trial seq 2 reverted\), lan 10\.20\.0\.1/24")
    c.reboot()
    c.check("  ... also after a restart", len(re.findall(r"config +: stored \(slot A, seq 1", c.text)) == 2, c.line("config  "))


def good_trial(c):
    """Control: a trial it can read runs, and is reverted by the next boot."""
    c.image("", data=False)
    with open(f"{c.img}.toml", "w") as f:
        f.write('version = 2\n[[network]]\nname = "lan"\nipv4 = "10.21.0.1/24"\n')
    tool("put", c.img, "config", f"{c.img}.toml", "--trial")
    c.start()
    c.has("control: a good trial runs", r"config +: stored \(slot B, seq 2\), lan 10\.21\.0\.1/24")
    c.reboot()
    c.has("  ... and is reverted if never confirmed", r"trial seq 2 reverted\), lan 10\.20\.0\.1/24")


def agent_not_read(c):
    """A program on the host asks the guest agent on COM2 and reads no answer."""
    c.image("")
    path = f"{tempfile.mkdtemp(dir='/tmp')}/s"
    c.start(QEMU_QGA=path, QEMU_SMP="2")

    def connect():
        s = socket.socket(socket.AF_UNIX)
        s.connect(path)
        s.settimeout(1)
        return s

    s, sent = connect(), 0
    end = time.monotonic() + 20
    try:
        while time.monotonic() < end:
            sent += s.send(b'{"execute":"guest-info"}\n')
    except TimeoutError:
        pass
    c.check("validity: it asked until nothing went in any more", sent > 1000 and time.monotonic() < end, sent)
    time.sleep(8)
    out = c.send("status", 5)
    c.check("the services still run", "cross-core check" in out and "rebooting" not in out, out[-200:])
    c.check("  ... and no core is stuck", "WATCHDOG" not in c.text, c.line("WATCHDOG"))
    s.close()
    time.sleep(1)
    s, said = connect(), b""
    s.sendall(b'\xff{"execute":"guest-sync","arguments":{"id":77}}\n')
    try:
        while b'"return":77' not in said.replace(b" ", b""):
            said += s.recv(4096)
    except TimeoutError:
        pass
    c.check("  ... and the next program gets its answer", b"77" in said, said[-200:])
    s.close()
    os.unlink(path)
    os.rmdir(os.path.dirname(path))


main([answer_not_read, many_truncated_answers, tls_switched_on, handshake_after_a_scan, pppoe_options, unreadable_trial, good_trial]
     + ([agent_not_read] if os.environ.get("LEATOS_ARCH") == "x86_64" else []))
