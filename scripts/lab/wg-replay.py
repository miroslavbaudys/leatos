#!/usr/bin/env python3
"""Replay WireGuard transport messages into the router's WAN link
(scripts/lab-test.sh LAB_WG=1, the replay check): from the WAN capture
(classic pcap, Ethernet, untagged or 802.1Q, IPv4 plain or in a PPPoE
session: LAB_PPPOE), the last COUNT data messages
(type 4, longer than a keepalive) the ISP (52:54:00:00:01:01) sent to UDP
port 51820, each sent again unchanged as a UDP datagram to
127.0.0.1:PORT (the router's WAN dgram netdev). Prints what it sent.

With "initiation", the ISP's last COUNT handshake initiations (type 1)
instead, from UDP port 51999: an attacker who recorded them.

usage: wg-replay.py PCAP PORT COUNT [initiation]
"""

import socket
import struct
import sys

ISP_MAC = bytes.fromhex("525400000101")


def frames(path):
    with open(path, "rb") as f:
        data = f.read()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        end = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        end = ">"
    else:
        raise SystemExit("wg-replay: not a pcap file")
    off = 24
    while off + 16 <= len(data):
        _, _, incl, _ = struct.unpack(end + "IIII", data[off:off + 16])
        off += 16
        yield data[off:off + incl]
        off += incl


def wireguard(frame):
    """(offset of the UDP header, payload) of an ISP message to port 51820."""
    if len(frame) < 14 or frame[6:12] != ISP_MAC:
        return None
    et, ip = struct.unpack("!H", frame[12:14])[0], 14
    if et == 0x8100:
        et, ip = struct.unpack("!H", frame[16:18])[0], 18
    # A PPPoE session frame (RFC 2516: ver/type 0x11, code 0) carrying PPP
    # IPv4 (0x0021): the IPv4 header follows its 6 + 2 bytes. Sent as is,
    # with the session's header (the last messages are the current one's).
    if et == 0x8864 and len(frame) >= ip + 8 and frame[ip] == 0x11 and frame[ip + 1] == 0:
        if struct.unpack("!H", frame[ip + 6:ip + 8])[0] != 0x0021:
            return None
        et, ip = 0x0800, ip + 8
    if et != 0x0800 or len(frame) < ip + 28 or frame[ip + 9] != 17:
        return None
    udp = ip + (frame[ip] & 0x0F) * 4
    dport = struct.unpack("!H", frame[udp + 2:udp + 4])[0]
    payload = frame[udp + 8:]
    return (udp, payload) if dport == 51820 else None


def transport_data(frame):
    """The frame is the ISP's WireGuard data message to port 51820."""
    m = wireguard(frame)
    return m is not None and len(m[1]) > 32 and m[1][:4] == b"\x04\0\0\0"


def initiation(frame):
    """The ISP's handshake initiation, from port 51999 (no UDP checksum)."""
    m = wireguard(frame)
    if m is None or m[1][:4] != b"\x01\0\0\0":
        return None
    udp = m[0]
    return frame[:udp] + struct.pack("!H", 51999) + frame[udp + 2:udp + 6] + b"\0\0" + frame[udp + 8:]


def main():
    path, port, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    old = sys.argv[4:] == ["initiation"]
    if old:
        found = [f for f in map(initiation, frames(path)) if f]
    else:
        found = [f for f in frames(path) if transport_data(f)]
    pick = found[-count:]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for f in pick:
        s.sendto(f, ("127.0.0.1", port))
    print(f"wg-replay: sent {len(pick)} of {len(found)} captured {'initiations' if old else 'data messages'} again")


main()
