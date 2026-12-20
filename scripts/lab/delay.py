#!/usr/bin/env python3
"""A lab link relay between the router's WAN NIC and the ISP VM
(scripts/lab-test.sh LAB_DNS_SERVERS=slow, docs/lab-tests.md).

QEMU's dgram netdevs send each Ethernet frame as one UDP datagram to
127.0.0.1:<peer>. The router sends to ROUTER_PEER, the ISP to ISP_PEER;
the relay forwards each to the other side's own port. IPv4 frames from
the address SLOW (one of the ISP's) toward the router wait MS first: a
server that is farther away. Nothing is dropped or reordered per flow.

Every 0.5 s (and on exit) it writes `forwarded=N delayed=N` to STATS, the
check's proof that the delay happened.

usage: delay.py ROUTER_PORT ROUTER_PEER ISP_PORT ISP_PEER SLOW MS STATS
"""

import collections
import os
import selectors
import signal
import socket
import sys
import time

router_port, router_peer, isp_port, isp_peer = map(int, sys.argv[1:5])
slow = socket.inet_aton(sys.argv[5])
delay = float(sys.argv[6]) / 1000
stats = sys.argv[7]


def bind(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("127.0.0.1", port))
    s.setblocking(False)
    return s


from_router, from_isp = bind(router_peer), bind(isp_peer)
sel = selectors.DefaultSelector()
sel.register(from_router, selectors.EVENT_READ)
sel.register(from_isp, selectors.EVENT_READ)
late = collections.deque()  # (when, frame), in order: one delay for all
forwarded = delayed = 0
stop = False


def end(*_):
    global stop
    stop = True


signal.signal(signal.SIGTERM, end)
signal.signal(signal.SIGINT, end)


def send(sock, frame, port):
    global forwarded
    try:
        sock.sendto(frame, ("127.0.0.1", port))
        forwarded += 1
    except OSError:
        pass  # the VM is gone or its buffer full: a lost frame


def write():
    with open(stats + ".new", "w") as f:
        f.write("forwarded=%d delayed=%d\n" % (forwarded, delayed))
    os.replace(stats + ".new", stats)


next_write = 0.0
while not stop:
    now = time.monotonic()
    if now >= next_write:
        write()
        next_write = now + 0.5
    while late and late[0][0] <= now:
        send(from_isp, late.popleft()[1], router_port)
    wait = min(next_write, late[0][0] if late else next_write) - time.monotonic()
    for key, _ in sel.select(max(wait, 0)):
        for _ in range(64):
            try:
                f = key.fileobj.recv(65535)
            except BlockingIOError:
                break
            except OSError:
                continue
            if key.fileobj is from_router:
                send(from_router, f, isp_port)
            elif len(f) >= 34 and f[12:14] == b"\x08\x00" and f[26:30] == slow:
                delayed += 1
                late.append((time.monotonic() + delay, f))
            else:
                send(from_isp, f, router_port)
write()
