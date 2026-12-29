#!/usr/bin/env python3
"""Hosts on the LAN and WAN wires of scripts/datapath-test.sh, and the hand on the router's console.

datapath-peer.py LAN_PORT WAN_PORT CONSOLE_FIFO CONSOLE_LOG: raw frames with QEMU_NET=lab. `lan` is
untagged, `guest` VLAN 20, later `cam` VLAN 30. Prints [PASS] / [FAIL] lines; exit code 1 with a
FAIL, 2 when a check could not be made.
"""
import ipaddress, os, re, select, socket, struct, sys, threading, time

lan_port, wan_port, fifo, log = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]


def wire(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("127.0.0.1", port + 1))
    s.connect(("127.0.0.1", port))
    return s


L, W = wire(lan_port), wire(wan_port)
ip = lambda a: ipaddress.ip_address(a).packed
SERVER, ROUTER_WAN = "192.0.2.9", "192.0.2.2"
MAC = lambda n: b"\2\0\0\0\0" + bytes([n])
HOST, ROGUE, FAR = MAC(0x50), MAC(0x66), MAC(0x09)
# Who answers ARP: (wire, tag, address) -> MAC
hosts = {(L, 0, ip("192.168.1.50")): HOST, (L, 20, ip("10.20.0.66")): ROGUE, (L, 30, ip("10.30.0.66")): ROGUE}
hosts.update({(W, 0, ip(a)): FAR for a in (SERVER, "192.0.2.1")})
router = {}  # wire -> the router's MAC
failed = False


def csum(b):
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return ~t & 0xFFFF


def frame(tag, dst, src, etype, body):
    vlan = struct.pack("!HH", 0x8100, tag) if tag else b""
    return (dst + src + vlan + struct.pack("!H", etype) + body).ljust(60, b"\0")


def packet(src, dst, body, id=1, off=0, more=False):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), id, off // 8 | (0x2000 if more else 0), 64, 17, 0, ip(src), ip(dst))
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + body


def udp(sport, dport, data, total=None):
    return struct.pack("!HHHH", sport, dport, 8 + (total or len(data)), 0) + data


def seen(s, until):
    """The next IPv4 packet on wire `s`: (tag, IP packet); ARP answered."""
    while (left := until - time.monotonic()) > 0 and select.select([s], [], [], left)[0]:
        try:
            f = s.recv(4096)
        except ConnectionRefusedError:
            continue
        tag, at = (struct.unpack("!H", f[14:16])[0] & 0xFFF, 16) if f[12:14] == b"\x81\0" else (0, 12)
        etype, p = f[at : at + 2], f[at + 2 :]
        router[s] = f[6:12]
        if etype == b"\x08\x06" and p[6:8] == b"\0\1" and (s, tag, p[24:28]) in hosts:
            me = hosts[s, tag, p[24:28]]
            s.send(frame(tag, f[6:12], me, 0x0806, p[:6] + b"\0\2" + me + p[24:28] + p[8:18]))
        elif etype == b"\x08\0":
            return tag, p[: struct.unpack("!H", p[2:4])[0]]
    return None


def check(name, ok, got=""):
    global failed
    failed |= not ok
    print("  [PASS] " + name if ok else "  [FAIL] %s%s" % (name, " (%s)" % got if got != "" else ""), flush=True)


def invalid(why):
    print("  [INVALID] " + why)
    sys.exit(2)


# --- the console ---------------------------------------------------------------------------------
con = os.open(fifo, os.O_WRONLY)
text = lambda: re.sub(rb"\r", b"", open(log, "rb").read()).decode("latin1")


def cli(line):
    os.write(con, line.encode() + b"\r")
    end = time.monotonic() + 20
    while "leatos> " + line not in text()[-4000:] and time.monotonic() < end:
        time.sleep(0.02)
    time.sleep(0.1)


def applied():
    return text().count("saved and applied")


def save():
    n = applied()
    cli("config save")
    end = time.monotonic() + 20
    while applied() == n:
        if time.monotonic() > end:
            invalid("a save was not applied live")
        time.sleep(0.05)
    time.sleep(0.5)


# --- both wires are up ---------------------------------------------------------------------------
def arp(s, tag, mac, me, who):
    s.send(frame(tag, b"\xff" * 6, mac, 0x0806, struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + mac + ip(me) + bytes(6) + ip(who)))


arp(L, 0, HOST, "192.168.1.50", "192.168.1.1")
arp(L, 20, ROGUE, "10.20.0.66", "10.20.0.1")
arp(W, 0, FAR, SERVER, ROUTER_WAN)
for _ in range(40):
    seen(L, time.monotonic() + 0.1), seen(W, time.monotonic() + 0.1)
    if L in router and W in router:
        break
else:
    invalid("the router is not on both wires")


# --- 1. fragments --------------------------------------------------------------------------------
def send(tag, mac, p):
    L.send(frame(tag, router[L], mac, 0x0800, p))


def out(seconds=0.5):
    """Bodies the server gets for the probes (source port or fragment data tells them apart)."""
    got, end = [], time.monotonic() + seconds
    while r := seen(W, end):
        if r[1][16:20] == ip(SERVER) and r[1][9] == 17:
            got.append(r[1][20:])
    return got


print("== 1. IP fragments of two networks on one port")
FIRST = lambda n: udp(17000 + n, 9, b"F" * 1000, total=2000)
good, evil = b"later-ok" * 125, b"EVIL-EVL" * 125
A, S = "192.168.1.50", SERVER
send(0, HOST, packet(A, S, FIRST(0), 99, 0, True))  # resolves the server
out()
send(0, HOST, packet(A, S, FIRST(1), 100, 0, True))
send(0, HOST, packet(A, S, good, 100, 1008))
if good not in out():
    invalid("a host's own fragments do not pass")
send(0, HOST, packet(A, S, good, 101, 1008))
time.sleep(0.05)
send(0, HOST, packet(A, S, FIRST(2), 101, 0, True))
check("a host's fragment before its first one passes", good in out())
send(20, ROGUE, packet(A, S, evil, 102, 1008))
time.sleep(0.05)
send(0, HOST, packet(A, S, FIRST(3), 102, 0, True))
got = out()
check("the first fragment passes", FIRST(3) in got)
check("a guest's fragment does not become part of it", evil not in got)
send(0, HOST, packet(A, S, FIRST(4), 103, 0, True))
time.sleep(0.05)
send(20, ROGUE, packet(A, S, FIRST(5), 103, 0, True))
time.sleep(0.05)
send(0, HOST, packet(A, S, good, 103, 1008))
got = out()
check("a guest's false first fragment does not pass", FIRST(5) not in got)
check("  ... nor end the host's datagram", good in got)

# --- 2., 3. a save under load --------------------------------------------------------------------
FLOWS = 60000


def fill():
    """Many tracked connections from many hosts: the firewall's recheck takes its time."""
    for n in range(FLOWS):
        a = "192.168.1.%d" % (60 + n % 120)
        send(0, HOST, packet(a, S, udp(1024 + n // 120, 9, b"")))
        if n % 32 == 0:
            time.sleep(0.0007)


class Flood(threading.Thread):
    """New flows from VLAN 20 to a host on lan, until stopped."""

    def __init__(self, src):
        super().__init__(daemon=True)
        self.frames = [frame(20, router[L], ROGUE, 0x0800, packet(src, "192.168.1.50", udp(1024 + n, 5000, b"guest"))) for n in range(60000)]
        self.go, self.sent = True, 0

    def run(self):
        while self.go:
            for i in range(0, len(self.frames), 8):
                for f in self.frames[i : i + 8]:
                    try:
                        L.send(f)
                    except OSError:
                        pass
                self.sent += 8
                time.sleep(0.0001)
                if not self.go:
                    break


def leaked(seconds):
    n, end = 0, time.monotonic() + seconds
    while r := seen(L, end):
        n += r[0] == 0 and r[1][28:33] == b"guest" and r[1][9] == 17
    return n


def under_load(what, src, lines):
    """Save `lines` while VLAN 20 floods `lan`: how many packets got there."""
    for line in lines:
        cli(line)
    fill()
    f = Flood(src)
    f.start()
    if leaked(1):
        invalid("the guest reaches lan before the change")
    n = applied()
    os.write(con, b"config save\r")
    got = leaked(3)
    f.go = False
    f.join()
    if applied() == n:
        invalid("the change was not applied")
    if f.sent < 40000:
        invalid("only %d packets sent" % f.sent)
    check(what, got == 0, "%d of %d did" % (got, f.sent))


print("== 2. a zone removed: the others get new numbers, under load")
for k in range(3):
    if k:
        # Before `guest` again: the order of the file is the numbering.
        cli("config unset zone.guest")
        cli('config set zone.trusted = { input = "accept", forward_to = ["wan", "lan"] }')
        cli('config set zone.guest = { input = "drop", forward_to = ["wan"] }')
        save()
    under_load("no guest packet passes with the old zone's rights, try %d" % (k + 1), "10.20.0.66", ["config unset zone.trusted"])

print("== 3. a network removed, a trusted one in its slot in the same save, under load")
cli('config set zone.trusted = { input = "accept", forward_to = ["wan", "lan"] }')
save()
under_load(
    "nothing from the old VLAN counts as the new network's",
    "10.30.0.66",
    ["config unset network.guest", 'config set network.cam = { ipv4 = "10.30.0.1/24", vlan = 30, zone = "trusted" }'],
)
# What a wrong judgement lets through.
send(30, ROGUE, packet("10.30.0.66", "192.168.1.50", udp(999, 5000, b"guest")))
if not leaked(1):
    invalid("the trusted network does not reach lan")
sys.exit(1 if failed else 0)
