#!/usr/bin/env python3
"""udp-flood.py LAN_PORT DST PACKETS_PER_S SECONDS: a LAN host (192.168.1.50, untagged) uploads
1,400-byte datagrams to DST through the router (QEMU_NET=lab, raw frames), whoever listens."""
import ipaddress, socket, struct, sys, time

port, dst, rate, secs = int(sys.argv[1]), ipaddress.ip_address(sys.argv[2]).packed, int(sys.argv[3]), float(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def csum(b):
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return ~t & 0xFFFF


h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 1428, 1, 0, 64, 17, 0, bytes([192, 168, 1, 50]), dst)
h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
f = bytes.fromhex("525400000002" "020000000050" "0800") + h + struct.pack("!HHHH", 20000, 9, 1408, 0) + bytes(1400)
t, n = time.monotonic(), 0
while (now := time.monotonic() - t) < secs:
    while n < now * rate:
        s.sendto(f, ("127.0.0.1", port))
        n += 1
    time.sleep(0.0005)
print(n)
