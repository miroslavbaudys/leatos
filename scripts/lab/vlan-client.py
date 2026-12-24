#!/usr/bin/env python3
"""A second address of an emulated device, in a tagged network (scripts/unifi-test.sh).

vlan-client.py PORT MAC VLAN FILE: raw frames with QEMU's QEMU_LAN_HUB=PORT.
FILE, read all the time, says what it does: "off" (or no file) nothing, "dhcp"
takes an address by DHCP but answers nothing, "on" also answers ARP and pings.
Prints "address A" and "ping" (the first one answered).
"""
import os, socket, struct, sys, time

port, mac, vlan, control = int(sys.argv[1]), bytes.fromhex(sys.argv[2].replace(":", "")), int(sys.argv[3]), sys.argv[4]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", port + 1))
s.settimeout(0.3)
TAG = struct.pack("!HH", 0x8100, vlan)


def csum(b):
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b)) if len(b) % 2 == 0 else csum_odd(b)
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return ~t & 0xFFFF


def csum_odd(b):
    return sum(struct.unpack("!%dH" % ((len(b) + 1) // 2), b + b"\0"))


def send(dst, etype, body):
    s.sendto((dst + mac + TAG + struct.pack("!H", etype) + body).ljust(64, b"\0"), ("127.0.0.1", port))


def ipv4(src, dst, proto, body):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, 64, proto, 0, src, dst)
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + body


def dhcp(kind, more=b""):
    b = struct.pack("!BBBBIHH", 1, 1, 6, 0, 0x1EA705, 0, 0x8000) + bytes(16) + mac + bytes(10 + 192)
    b += b"\x63\x82\x53\x63" + bytes([53, 1, kind]) + more + b"\xff"
    b = b.ljust(300, b"\0")
    udp = struct.pack("!HHHH", 68, 67, 8 + len(b), 0) + b
    send(b"\xff" * 6, 0x0800, ipv4(bytes(4), b"\xff" * 4, 17, udp))


address, asked, pinged = None, 0.0, False
while True:
    mode = open(control).read().strip() if os.path.exists(control) else "off"
    if mode == "off":
        address = None
    elif address is None and time.time() - asked > 1:
        asked = time.time()
        dhcp(1)
    try:
        f = s.recv(4096)
    except (TimeoutError, OSError):
        continue
    if mode == "off" or len(f) < 34 or f[12:14] != b"\x81\x00" or struct.unpack("!H", f[14:16])[0] & 0xFFF != vlan:
        continue
    etype, p = struct.unpack("!H", f[16:18])[0], f[18:]
    if etype == 0x0806 and mode == "on" and address and p[6:8] == b"\0\1" and p[24:28] == address:
        send(p[8:14], 0x0806, p[:6] + b"\0\2" + mac + address + p[8:18])
    if etype != 0x0800:
        continue
    p = p[: struct.unpack("!H", p[2:4])[0]]
    if p[9] == 1 and mode == "on" and p[16:20] == address and p[20] == 8:
        e = b"\0\0\0\0" + p[24:]
        send(f[6:12], 0x0800, ipv4(address, p[12:16], 1, e[:2] + struct.pack("!H", csum(e)) + e[4:]))
        if not pinged:
            print("ping", flush=True)
        pinged = True
    if p[9] == 17 and p[22:24] == b"\0\x44" and p[28 + 28 : 28 + 34] == mac:
        d, opts, i = p[28:], {}, 240
        while i + 1 < len(d) and d[i] != 255:
            if d[i] == 0:
                i += 1
                continue
            opts[d[i]] = d[i + 2 : i + 2 + d[i + 1]]
            i += 2 + d[i + 1]
        if opts.get(53) == b"\2":
            dhcp(3, b"\x32\4" + d[16:20] + b"\x36\4" + opts[54])
        elif opts.get(53) == b"\5" and address is None:
            address = d[16:20]
            print("address", socket.inet_ntoa(address), flush=True)
