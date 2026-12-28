#!/usr/bin/env python3
"""The wires of a router whose networks and WAN change live (scripts/live-net-test.sh).

live-net-peer.py WAN_PORT LAN_PORT: raw frames with QEMU_NET=lab (the router's dgram ports; this
side has the next ones). On the WAN it is two gateways with the same address, 192.0.2.1: one
untagged (MAC ..:0a), one on VLAN 848 (MAC ..:0b); each answers ARP and pings only on its own
VLAN and at its own MAC. Prints one line per frame that matters (tag 0 = untagged):

  ra tag=20 life=0 net=1         a router advertisement on the LAN: its router lifetime and the
                                 N of its prefixes 2001:db8:100:N::/64 (the Nth network's)
  ping tag=848 to=old|new|other  an echo request on the WAN, whose MAC it went to
  rs tag=848                     a router solicitation on the WAN (answered with an RA there)
  mld lan tag=0 left             an MLDv2 report (or wan): joined, left or member (state)
"""
import select, socket, struct, sys

wan, lan = int(sys.argv[1]), int(sys.argv[2])
PREFIX = socket.inet_pton(socket.AF_INET6, "2001:db8:100::")[:6]
GW = socket.inet_aton("192.0.2.1")
MACS = {0: bytes.fromhex("02000000000a"), 848: bytes.fromhex("02000000000b")}
NAMES = {MACS[0]: "old", MACS[848]: "new"}


def bind(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port + 1))
    return s


def csum(b):
    b += b"\0" * (len(b) % 2)
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return struct.pack("!H", ~t & 0xFFFF)


def send(tag, dst, etype, body):
    vlan = struct.pack("!HH", 0x8100, tag) if tag else b""
    ws.sendto((dst + MACS[tag] + vlan + struct.pack("!H", etype) + body).ljust(64, b"\0"), ("127.0.0.1", wan))


def send_ra(tag):
    mac = MACS[tag]
    src = b"\xfe\x80" + bytes(6) + bytes([mac[0] ^ 2]) + mac[1:3] + b"\xff\xfe" + mac[3:]
    dst = socket.inet_pton(socket.AF_INET6, "ff02::1")
    ra = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0) + b"\1\1" + mac
    c = csum(src + dst + struct.pack("!II", len(ra), 58) + ra)
    send(tag, b"\x33\x33\0\0\0\1", 0x86DD, struct.pack("!IHBB", 6 << 28, len(ra), 58, 255) + src + dst + ra[:2] + c + ra[4:])


def mld(wire, tag, etype, p):
    """A Hop-by-Hop header (8 bytes), then an MLDv2 report: its first record's type."""
    if etype == 0x86DD and p[6] == 0 and len(p) >= 57 and p[48] == 143:
        kind = {2: "member", 3: "left", 4: "joined"}.get(p[56], "other")
        print("mld %s tag=%d %s" % (wire, tag, kind), flush=True)


def on_wan(tag, dst, src, etype, p):
    mld("wan", tag, etype, p)
    if tag not in MACS:
        return
    if etype == 0x86DD and p[6] == 58 and p[40] == 133:
        print("rs tag=%d" % tag, flush=True)
        send_ra(tag)
        return
    if etype == 0x0806 and p[6:8] == b"\0\1" and p[24:28] == GW:
        send(tag, src, 0x0806, p[:6] + b"\0\2" + MACS[tag] + GW + p[8:18])
    elif etype == 0x0800 and p[9] == 1 and p[16:20] == GW and p[20] == 8:
        print("ping tag=%d to=%s" % (tag, NAMES.get(dst, "other")), flush=True)
        if dst == MACS[tag]:
            p = p[: struct.unpack("!H", p[2:4])[0]]
            echo = b"\0\0" + csum(b"\0\0\0\0" + p[24:]) + p[24:]
            head = p[:10] + b"\0\0" + GW + p[12:16]
            send(tag, src, 0x0800, head[:10] + csum(head) + head[12:] + echo)


def on_lan(tag, etype, p):
    mld("lan", tag, etype, p)
    if etype == 0x86DD and p[6] == 58 and p[40] == 134:
        nets, o = [], p[56 : 40 + struct.unpack("!H", p[4:6])[0]]
        while len(o) >= 8 and o[1]:
            if o[0] == 3 and o[16:22] == PREFIX:
                nets.append(str(struct.unpack("!H", o[22:24])[0]))
            o = o[8 * o[1] :]
        life = struct.unpack("!H", p[46:48])[0]
        print("ra tag=%d life=%d net=%s" % (tag, life, "+".join(nets)), flush=True)


ws, ls = bind(wan), bind(lan)
print("ready", flush=True)
while True:
    for s in select.select([ws, ls], [], [])[0]:
        f = s.recv(4096)
        if len(f) < 42:
            continue
        tag, at = 0, 12
        if f[12:14] == b"\x81\x00":
            tag, at = struct.unpack("!H", f[14:16])[0] & 0xFFF, 16
        etype, p = struct.unpack("!H", f[at : at + 2])[0], f[at + 2 :]
        if s is ws and len(p) >= 28:
            on_wan(tag, f[:6], f[6:12], etype, p)
        elif s is ls and len(p) >= 48:
            on_lan(tag, etype, p)
