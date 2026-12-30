#!/usr/bin/env python3
"""nic-peer.py LAN_PORT WAN_PORT CONSOLE_LOG STALL RESETS: hosts on both wires of scripts/nic-test.sh
(QEMU_NET=lab, raw frames). The LAN host pings the router and uploads through it for 12 s, while each
port's card stops sending after STALL frames and its first RESETS resets do not finish. Prints [PASS] / [FAIL]; exit code 1 with a FAIL, 2 when
the cards did not stop."""
import ipaddress, select, socket, struct, sys, time

lan_port, wan_port, log, stall = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
resets = int(sys.argv[5])
SECONDS = 20 if resets else 12
# Noticed within 2 s; then the retries, 2 and 4 s after a failed reset.
LONGEST = 3.5 + sum(2 ** (n + 1) for n in range(resets)) if resets < 5 else SECONDS
ip = lambda a: ipaddress.ip_address(a).packed
HOST, FAR = b"\2\0\0\0\0\x50", b"\2\0\0\0\0\x09"


def wire(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("127.0.0.1", port + 1))
    s.connect(("127.0.0.1", port))
    return s


L, W = wire(lan_port), wire(wan_port)
hosts = {(L, ip("192.168.1.50")): HOST, (W, ip("192.0.2.9")): FAR, (W, ip("192.0.2.1")): FAR}
router = {}


def csum(b):
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return struct.pack("!H", ~t & 0xFFFF)


def frame(dst, src, etype, body):
    return (dst + src + struct.pack("!H", etype) + body).ljust(60, b"\0")


def packet(proto, dst, body):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, 64, proto, 0, ip("192.168.1.50"), ip(dst))
    return h[:10] + csum(h) + h[12:] + body


def ping(n):
    b = struct.pack("!BBHHH", 8, 0, 0, 7, n) + bytes(32)
    return packet(1, "192.168.1.1", b[:2] + csum(b) + b[4:])


def arp(s, me, who):
    m = HOST if s is L else FAR
    s.send(frame(b"\xff" * 6, m, 0x0806, struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + m + ip(me) + bytes(6) + ip(who)))


def seen(until, got):
    while (left := until - time.monotonic()) > 0:
        for s in select.select([L, W], [], [], left)[0]:
            try:
                f = s.recv(4096)
            except ConnectionRefusedError:
                continue
            router[s] = f[6:12]
            e, p = f[12:14], f[14:]
            if e == b"\x08\x06" and p[6:8] == b"\0\1" and (s, p[24:28]) in hosts:
                me = hosts[s, p[24:28]]
                s.send(frame(f[6:12], me, 0x0806, p[:6] + b"\0\2" + me + p[24:28] + p[8:18]))
            elif e == b"\x08\0" and s is L and p[9] == 1 and p[20] == 0:
                got["pings"].append((struct.unpack("!H", p[26:28])[0], time.monotonic()))
            elif e == b"\x08\0" and s is W and p[9] == 17 and p[16:20] == ip("192.0.2.9"):
                got["upload"].append((struct.unpack("!I", p[28:32])[0], time.monotonic()))


got = {"pings": [], "upload": []}
for _ in range(40):
    arp(L, "192.168.1.50", "192.168.1.1"), arp(W, "192.0.2.9", "192.0.2.2")
    seen(time.monotonic() + 0.1, got)
    if L in router and W in router:
        break
else:
    print("  [INVALID] the router is not on both wires")
    sys.exit(2)

sent = {"pings": [], "upload": []}
start = time.monotonic()
while (now := time.monotonic()) - start < SECONDS:
    # 100 pings and 1,000 uploaded datagrams a second.
    while len(sent["pings"]) < (now - start) * 100:
        L.send(frame(router[L], HOST, 0x0800, ping(len(sent["pings"]))))
        sent["pings"].append(now)
    while len(sent["upload"]) < (now - start) * 1000:
        n = len(sent["upload"])
        data = struct.pack("!I", n) + bytes(1200)
        L.send(frame(router[L], HOST, 0x0800, packet(17, "192.0.2.9", struct.pack("!HHHH", 20000, 9, 8 + len(data), 0) + data)))
        sent["upload"].append(now)
    seen(now + 0.002, got)
seen(time.monotonic() + 0.5, got)

rc = 0
text = open(log, "rb").read().decode("latin-1")


def check(name, ok, why):
    global rc
    rc = rc or (0 if ok else 1)
    print("  [%s] %s (%s)" % ("PASS" if ok else "FAIL", name, why), flush=True)


if resets >= 5:
    # A card that stays broken.
    n = text.count("TX made no progress")
    if n == 0 or any(t > start + SECONDS - 3 for _, t in got["pings"]):
        print("  [INVALID] the cards still send (%d lines)" % n)
        sys.exit(2)
    n = text.count("reset did not finish")
    check("two dead cards: few lines in the log", 2 <= n <= 8, "%d in %d s" % (n, SECONDS))
    check("  ... none says restarted", ": restarted" not in text and "restarted after" not in text, [l for l in text.splitlines() if "restarted" in l][:1])
    sys.exit(rc)

for what, port in (("pings", "lan"), ("upload", "wan")):
    times = [start] + [t for _, t in got[what]] + [time.monotonic()]
    gap = max(b - a for a, b in zip(times, times[1:]))
    last = [n for n, t in enumerate(sent[what]) if t > start + SECONDS - 3]
    back = {n: t for n, t in got[what]}
    ok = [n for n in last if n in back]
    if gap < 0.5 or len(got[what]) < stall // 4:
        print("  [INVALID] %s: the card did not stop (longest gap %.2f s, %d answers)" % (what, gap, len(got[what])))
        sys.exit(2)
    check("%s: %s sends again after its card stopped" % (what, port), len(ok) > 0.95 * len(last) and gap < LONGEST, "gap %.1f s, %d of the last %d arrived" % (gap, len(ok), len(last)))
    if ok:
        delay = sorted(back[n] - sent[what][n] for n in ok)[len(ok) * 9 // 10]
        check("  ... as fast as before: interrupts work", delay < 0.1, "9 of 10 within %.1f ms" % (delay * 1000))
lines = text.count("TX made no progress")
check("the router says so, once per card", lines == 2, "%d lines" % lines)
if resets:
    n = text.count("restarted after %d failed tries" % resets)
    check("  ... and when the restart worked", n == 2, "%d lines" % n)
sys.exit(rc)
