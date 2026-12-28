#!/usr/bin/env python3
"""One host on the LAN advertises ever new IPv6 addresses (scripts/live-net-test.sh):
nd-flood.py LAN_PORT COUNT RATE. Valid neighbor advertisements, each for another address, as
raw frames to the router's dgram port. Prints how many were sent.
"""
import socket, struct, sys, time

port, count, rate = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
MAC = bytes.fromhex("020000000066")
SRC = socket.inet_pton(socket.AF_INET6, "fe80::66")
DST = socket.inet_pton(socket.AF_INET6, "ff02::1")
NET = socket.inet_pton(socket.AF_INET6, "2001:db8:666::")[:12]
head = b"\x33\x33\0\0\0\1" + MAC + b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, 32, 58, 255) + SRC + DST
opt = b"\2\1" + MAC
words = lambda b: sum(struct.unpack("!%dH" % (len(b) // 2), b))
base = words(SRC + DST + struct.pack("!II", 32, 58) + b"\x88\0" + b"\x20\0" + NET + opt)
start, sent = time.time(), 0
for i in range(count):
    if i % 64 == 0:
        while i > (time.time() - start) * rate:
            time.sleep(0.0005)
    t = base + (i >> 16) + (i & 0xFFFF)
    t = (t & 0xFFFF) + (t >> 16)
    t = (t & 0xFFFF) + (t >> 16)
    f = head + b"\x88\0" + struct.pack("!HI", ~t & 0xFFFF, 0x20000000) + NET + struct.pack("!I", i) + opt
    try:
        s.sendto(f, ("127.0.0.1", port))
        sent += 1
    except OSError:  # no buffer space
        time.sleep(0.001)
print(sent)
