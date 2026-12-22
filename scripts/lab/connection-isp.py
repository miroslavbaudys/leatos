#!/usr/bin/env python3
"""The ISP of scripts/connection-test.sh: the far end of QEMU's WAN link (UDP frames),
a gateway (203.0.113.1, 2001:db8:ffff::1) and the internet behind it, answering ARP / ND and
pings, IPv4 and IPv6, with delays that follow a schedule.

  connection-isp.py PORT SCHEDULE [--jitter]

Listens on 127.0.0.1:PORT+1, sends to PORT. SCHEDULE: comma-separated
SECONDS:GATEWAY_MS:IPV4_MS[:IPV6_MS] steps from the first ping on, x = no reply,
IPv6 as IPv4 when left out;
the last step stays (with "loop" as the last item: again from the start).
"""
import heapq, random, select, socket, struct, sys, time

GW = bytes([203, 0, 113, 1])
GW6 = socket.inet_pton(socket.AF_INET6, "2001:db8:ffff::1")
MAC = bytes.fromhex("525400000099")


def checksum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def icmp6(src, dst, body):
    """An IPv6 packet of ICMPv6 `body` (its checksum field zero)."""
    c = checksum(src + dst + struct.pack("!II", len(body), 58) + body)
    body = body[:2] + struct.pack("!H", c) + body[4:]
    return b"\x60\0\0\0" + struct.pack("!HBB", len(body), 58, 255) + src + dst + body


def main():
    port, steps = int(sys.argv[1]), sys.argv[2].split(",")
    jitter = "--jitter" in sys.argv
    loop = steps[-1] == "loop"
    plan = [s.split(":") for s in steps if s != "loop"]
    total = sum(float(p[0]) for p in plan)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port + 1))
    out, n, t0 = [], 0, None

    def delay(target, now):
        nonlocal t0
        t0 = now if t0 is None else t0
        t = now - t0
        t = t % total if loop else t
        for secs, *ms in plan:
            if t < float(secs):
                break
            t -= float(secs)
        v = ms[min(target, len(ms) - 1)]
        if v == "x":
            return None
        return float(v) / 1000 * (random.uniform(0.95, 1.12) if jitter else 1)

    while True:
        wait = max(0, out[0][0] - time.monotonic()) if out else None
        ready, _, _ = select.select([sock], [], [], wait)
        while out and out[0][0] <= time.monotonic():
            sock.sendto(heapq.heappop(out)[2], ("127.0.0.1", port))
        if not ready:
            continue
        f, now = sock.recv(2048), time.monotonic()
        if f[12:14] == b"\x08\x06" and f[20:22] == b"\0\x01" and f[38:42] == GW:
            sock.sendto(f[6:12] + MAC + f[12:20] + b"\0\x02" + MAC + GW + f[22:32], ("127.0.0.1", port))
        elif f[12:14] == b"\x08\0" and f[14] == 0x45 and f[23] == 1 and f[34] == 8:
            d = delay(int(f[30:34] != GW), now)
            if d is None:
                continue
            size = struct.unpack("!H", f[16:18])[0]
            icmp = b"\0\0\0\0" + f[38:14 + size]
            icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
            ip = f[14:24] + b"\0\0" + f[30:34] + f[26:30]
            ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
            n += 1
            heapq.heappush(out, (now + d, n, f[6:12] + MAC + f[12:14] + ip + icmp))
        elif f[12:14] == b"\x86\xdd" and f[20] == 58 and f[54] == 135 and f[62:78] == GW6 and any(f[22:38]):
            na = b"\x88\0\0\0\xe0\0\0\0" + GW6 + b"\x02\x01" + MAC
            sock.sendto(f[6:12] + MAC + f[12:14] + icmp6(GW6, f[22:38], na), ("127.0.0.1", port))
        elif f[12:14] == b"\x86\xdd" and f[20] == 58 and f[54] == 128:
            d = delay(2 if f[38:54] != GW6 else 0, now)
            if d is None:
                continue
            body = b"\x81\0\0\0" + f[58:54 + struct.unpack("!H", f[18:20])[0]]
            n += 1
            heapq.heappush(out, (now + d, n, f[6:12] + MAC + f[12:14] + icmp6(f[38:54], f[22:38], body)))


main()
