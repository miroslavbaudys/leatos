#!/usr/bin/env python3
"""Hosts on the LAN wire of scripts/dns-net-test.sh: which network the router's DNS answers go
to, from which address, and what each network is told.

dns-net-peer.py LAN_PORT CONSOLE_FIFO CONSOLE_LOG: raw frames with QEMU_NET=lab (the router's dgram port; this side has the
next one). `lan` is untagged, `iot` VLAN 20. Every host here has a MAC of its own and answers ARP
and neighbor solicitations. An answer counts only at the host's MAC, on its VLAN and from the
address it asked. Prints [PASS] / [FAIL] lines; exit code 1 with a FAIL, 2 without a network.
"""
import ipaddress, os, select, socket, struct, sys, time

port, fifo, log = int(sys.argv[1]), sys.argv[2], sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", port + 1))
LAN, IOT = 0, 20
A, PTR, AAAA = 1, 12, 28
failed = False
hosts = {}  # (tag, address) -> MAC
ras = {}  # tag -> (router's link-local, RDNSS, prefixes)
ROUTER_MAC = {}


def ip(a):
    return ipaddress.ip_address(a).packed


def csum(b):
    b += b"\0" * (len(b) % 2)
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return ~t & 0xFFFF


def frame(tag, dst, src, etype, body):
    vlan = struct.pack("!HH", 0x8100, tag) if tag else b""
    s.sendto((dst + src + vlan + struct.pack("!H", etype) + body).ljust(64, b"\0"), ("127.0.0.1", port))


def packet(src, dst, proto, body, hops=64):
    if len(src) == 4:
        h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, hops, proto, 0, src, dst)
        return 0x0800, h[:10] + struct.pack("!H", csum(h)) + h[12:] + body
    return 0x86DD, struct.pack("!IHBB", 6 << 28, len(body), proto, hops) + src + dst + body


def with_sum(src, dst, proto, body, at):
    c = csum(src + dst + struct.pack("!II" if len(src) == 16 else "!HH", *((len(body), proto) if len(src) == 16 else (proto, len(body)))) + body)
    return body[:at] + struct.pack("!H", c or 0xFFFF) + body[at + 2 :]


def udp(src, dst, sport, dport, data):
    u = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    return packet(src, dst, 17, with_sum(src, dst, 17, u, 6))


def parse(f):
    """(tag, dst MAC, src MAC, ethertype, L3)"""
    if f[12:14] == b"\x81\x00":
        return struct.unpack("!H", f[14:16])[0] & 0xFFF, f[:6], f[6:12], struct.unpack("!H", f[16:18])[0], f[18:]
    return 0, f[:6], f[6:12], struct.unpack("!H", f[12:14])[0], f[14:]


def ra(tag, mac, p):
    dns, nets, o = None, [], p[56 : 40 + struct.unpack("!H", p[4:6])[0]]
    while len(o) >= 8 and o[1]:
        if o[0] == 25:
            dns = o[8:24]
        if o[0] == 3 and o[8:12] != b"\0\0\0\0":
            nets.append(o[16:24])
        o = o[8 * o[1] :]
    ras[tag] = (p[8:24], dns, nets)
    ROUTER_MAC[tag] = mac


def recv(until):
    """The next UDP datagram: (tag, dst MAC, src, dst, sport, dport, data); ARP and ND answered."""
    while True:
        left = until - time.monotonic()
        if left <= 0 or not select.select([s], [], [], left)[0]:
            return None
        tag, dst, src, etype, p = parse(s.recv(4096))
        ROUTER_MAC.setdefault(tag, src)
        if etype == 0x0806 and p[6:8] == b"\0\1" and (tag, p[24:28]) in hosts:
            me = hosts[tag, p[24:28]]
            frame(tag, src, me, 0x0806, p[:6] + b"\0\2" + me + p[24:28] + p[8:18])
        elif etype == 0x0800 and p[9] == 17:
            u = p[20 : struct.unpack("!H", p[2:4])[0]]
            return (tag, dst, p[12:16], p[16:20], *struct.unpack("!HH", u[:4]), u[8:])
        elif etype == 0x86DD and p[6] == 17:
            u = p[40 : 40 + struct.unpack("!H", p[4:6])[0]]
            return (tag, dst, p[8:24], p[24:40], *struct.unpack("!HH", u[:4]), u[8:])
        elif etype == 0x86DD and p[6] == 58 and p[40] == 134:
            ra(tag, src, p)
        elif etype == 0x86DD and p[6] == 58 and p[40] == 135 and (tag, p[48:64]) in hosts:
            me = hosts[tag, p[48:64]]
            na = struct.pack("!BBHI", 136, 0, 0, 0x60000000) + p[48:64] + b"\2\1" + me
            frame(tag, src, me, *packet(p[48:64], p[8:24], 58, with_sum(p[48:64], p[8:24], 58, na, 2), 255))


qid = 0


def ask(tag, src, dst, name, qtype=A, mac=None, to_mac=None):
    """rcode and addresses of the answer; "nothing", or where it went instead."""
    global qid
    src, dst = ip(src), ip(dst)
    mac = mac or hosts.setdefault((tag, src), b"\2\0\0\0" + bytes([tag, len(hosts) + 1]))
    seen = "nothing"
    for _ in range(2):
        qid += 1
        q = struct.pack("!HHHHHH", qid, 0x100, 1, 0, 0, 0)
        q += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
        frame(tag, ROUTER_MAC[tag], mac, *udp(src, dst, 40000 + qid, 53, q))
        end = time.monotonic() + 1.5
        while r := recv(end):
            rtag, rmac, rsrc, rdst, sport, dport, d = r
            if sport != 53 or dport != 40000 + qid or d[:2] != q[:2]:
                continue
            if rtag != tag or rmac != (to_mac or mac) or rdst != src or rsrc != dst:
                seen = "an answer on VLAN %d from %s" % (rtag, ipaddress.ip_address(rsrc))
                continue
            at, out = len(q), []
            for _ in range(struct.unpack("!H", d[6:8])[0]):
                at += 2  # a compressed name
                t, _, _, n = struct.unpack("!HHIH", d[at : at + 10])
                if t == qtype and t != PTR:
                    out.append(str(ipaddress.ip_address(d[at + 10 : at + 10 + n])))
                at += 10 + n
            return d[3] & 15, out
    return seen


def check(name, got, want):
    global failed
    ok = got == want
    failed |= not ok
    print("  [PASS] " + name if ok else "  [FAIL] %s (got %s, want %s)" % (name, got, want), flush=True)


def dhcp(tag, mac, name):
    """A lease for `mac`, calling itself `name`: its address."""
    lease = None
    for kind in (1, 3):
        for _ in range(5):
            opt = bytes([53, 1, kind, 12, len(name)]) + name.encode()
            if kind == 3:
                opt += b"\x32\4" + lease + b"\x36\4" + server
            b = struct.pack("!BBBBIHH", 1, 1, 6, 0, 0x1000 + kind, 0, 0x8000) + bytes(16) + mac + bytes(202) + b"\x63\x82\x53\x63" + opt + b"\xff"
            frame(tag, b"\xff" * 6, mac, *udp(bytes(4), b"\xff" * 4, 68, 67, b))
            r, end = None, time.monotonic() + 1
            while (r := recv(end)) and not (r[4:6] == (67, 68) and r[6][28:34] == mac and r[6][242] in (2, 5)):
                pass
            if r:
                lease, server = r[6][16:20], r[2]
                break
        else:
            return None
    return str(ipaddress.ip_address(lease))


# The networks are up once both advertise themselves with a global prefix.
end = time.monotonic() + 30
while not all(t in ras and len(ras[t][2]) == 2 for t in (LAN, IOT)):
    recv(time.monotonic() + 0.2)
    if time.monotonic() > end:
        print("  [FAIL] both networks advertise themselves (%s)" % ras)
        sys.exit(2)
ll, ula, nets = ras[LAN]
gua = next(n for n in nets if n[0] == 0x20)
R4, I4 = "192.168.1.1", "10.20.0.1"
LL, ULA = str(ipaddress.ip_address(ll)), str(ipaddress.ip_address(ula))
G = lambda n: str(ipaddress.ip_address(gua + struct.pack("!Q", n)))
OWN = "router.lan.home.arpa"

print("== an answer goes back where the question came from")
check("a host on lan", ask(LAN, "192.168.1.50", R4, OWN), (0, [R4]))
check("a host on iot, inside a route's subnet through lan", ask(IOT, "10.20.0.50", I4, "router.iot.home.arpa"), (0, [I4]))
hosts[LAN, ip("192.168.1.2")] = hop = bytes.fromhex("020000000002")
check("a host behind that route", ask(LAN, "10.55.0.7", R4, OWN, mac=hop), (0, [R4]))
check("IPv6: a global address asks the router's unique local one", ask(LAN, G(0x50), ULA, OWN), (0, [R4]))
check("IPv6: a link-local address asks the router's", ask(LAN, "fe80::50", LL, OWN), (0, [R4]))

print("== each network is told its own names (the first network's port is missing)")
check("a name for iot only, asked on iot", ask(IOT, "10.20.0.50", I4, "camera.iot.home.arpa"), (0, ["10.20.0.9"]))
check("  ... on lan: does not exist", ask(LAN, "192.168.1.50", R4, "camera.iot.home.arpa"), (3, []))
check("a name for lan only, asked on lan", ask(LAN, "192.168.1.50", R4, "desk.lan.home.arpa"), (0, ["192.168.1.30"]))
check("a name in dns.domain, which no network has", ask(LAN, "192.168.1.50", R4, "nas.home.arpa"), (0, ["192.168.1.10"]))

print("== names from DHCP")
honest, rogue, proxy = (bytes.fromhex("0200000000" + x) for x in ("a1", "a2", "a3"))
a1, a2, a3 = dhcp(LAN, honest, "laptop"), dhcp(LAN, rogue, "printer"), dhcp(LAN, proxy, "wpad")
check("three leases", None not in (a1, a2, a3), True)
check("a client's name", ask(LAN, "192.168.1.50", R4, "laptop.lan.home.arpa"), (0, [a1]))
check("a client that calls itself wpad gets no such name", ask(LAN, "192.168.1.50", R4, "wpad.lan.home.arpa"), (3, []))
for mac, n in ((honest, 0xA1), (rogue, 0xA2)):  # seen with a global address
    hosts[LAN, ip(G(n))] = mac
    ask(LAN, G(n), ULA, OWN)
end = time.monotonic() + 12
while (got := ask(LAN, "192.168.1.50", R4, "laptop.lan.home.arpa", AAAA)) != (0, [G(0xA1)]) and time.monotonic() < end:
    time.sleep(0.5)
check("a client's IPv6 address under its name", got, (0, [G(0xA1)]))
check("the reservation printer keeps its address", ask(LAN, "192.168.1.50", R4, "printer.lan.home.arpa"), (0, ["192.168.1.20"]))
check("  ... and gets no IPv6 address of a client with its name", ask(LAN, "192.168.1.50", R4, "printer.lan.home.arpa", AAAA), (0, []))
print("== mDNS from iot to lan (the first network's port is missing)")


def mdns(tag, mac, src, *records, query=False):
    """A message to the mDNS group: `records` = (name, type, data), or one question (name, type)."""
    n = lambda name: b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"
    if query:
        d = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + n(records[0][0]) + struct.pack("!HH", records[0][1], 1)
    else:
        d = struct.pack("!HHHHHH", 0, 0x8400, 0, len(records), 0, 0)
        for name, t, v in records:
            v = ip(v) if t == A else struct.pack("!HHH", 0, 0, 80) + n(v) if t == SRV else n(v)
            d += n(name) + struct.pack("!HHIH", t, 1 if t == PTR else 0x8001, 120, len(v)) + v
    frame(tag, b"\x01\x00\x5e\x00\x00\xfb", mac, *udp(ip(src), ip("224.0.0.251"), 5353, 5353, d))


def copy(tag, router, word, secs=2.0):
    """Whether the router's own mDNS message on `tag` that holds `word` comes."""
    end = time.monotonic() + secs
    while r := recv(end):
        if r[0] == tag and r[2] == ip(router) and r[5] == 5353 and word in r[6]:
            return True
    return False


SRV = 33
lamp, thief = (bytes.fromhex("0200000014" + x) for x in ("b1", "b2"))
heater = dhcp(IOT, bytes.fromhex("0200000014b3"), "heater")
check("a DHCP client on iot, asked on lan", ask(LAN, "192.168.1.50", R4, "heater.iot.home.arpa"), (0, [heater]))
mdns(IOT, lamp, "10.20.0.60", ("_hap._tcp.local", PTR, "Lamp._hap._tcp.local"), ("Lamp._hap._tcp.local", SRV, "lamp.local"), ("lamp.local", A, "10.20.0.60"))
check("a lamp on iot is announced on lan", copy(LAN, R4, b"lamp"), True)
check("  ... and found over DNS", ask(LAN, "192.168.1.50", R4, "lamp.iot.home.arpa"), (0, ["10.20.0.60"]))
mdns(IOT, thief, "10.20.0.66", ("X._hap._tcp.local", SRV, "heater.local"), ("heater.local", A, "10.20.0.66"))
time.sleep(0.3)
check("a name from DHCP is not taken over by mDNS", ask(LAN, "192.168.1.50", R4, "heater.iot.home.arpa"), (0, [heater]))
mdns(IOT, thief, "10.20.0.66", ("C._hap._tcp.local", SRV, "camera.local"), ("camera.local", A, "10.20.0.66"))
time.sleep(0.3)
check("a name that lan may not see from the zone is still found by mDNS", ask(LAN, "192.168.1.50", R4, "camera.iot.home.arpa"), (0, ["10.20.0.66"]))

print("== a saved config keeps what mDNS said")
text = lambda: open(log, "rb").read().decode("utf-8", "replace").replace("\r", "")
con = os.open(fifo, os.O_WRONLY)
saves = text().count("saved and applied")
for line in (b"config set dns.cache_entries = 1234", b"config save"):
    os.write(con, line + b"\r")
    end = time.monotonic() + 1
    while recv(end):
        pass
end = time.monotonic() + 20
while text().count("saved and applied") == saves:
    recv(time.monotonic() + 0.1)
    if time.monotonic() > end:
        print("  [FAIL] the config was not saved: " + text()[-300:])
        sys.exit(2)
check("the lamp over DNS", ask(LAN, "192.168.1.50", R4, "lamp.iot.home.arpa"), (0, ["10.20.0.60"]))
mdns(LAN, bytes.fromhex("0200000000a1"), "192.168.1.50", ("lamp.local", A), query=True)
check("a question on lan for it reaches iot", copy(IOT, I4, b"lamp"), True)
sys.exit(1 if failed else 0)
