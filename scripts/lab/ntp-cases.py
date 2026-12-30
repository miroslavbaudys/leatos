#!/usr/bin/env python3
"""The cases of scripts/ntp-test.sh: the router's clock with a broken internet
line, time servers or RTC. A small x86_64 router per case (it has an RTC) and
hosts made of raw frames on its links.

usage: small_lab.py's
"""

import base64
import os
import re
import struct
import time

from small_lab import LAN, SLOW, WAN, Case, Peer, main, tool

GW, ME = "192.0.2.1", "192.0.2.2"  # the gateway, the router
CONSOLE = "log=console"  # no `ntp=`: the config's servers


def wan(servers, extra=""):
    return f'''
[wan]
mode = "static"
[wan.static]
ipv4 = "{ME}/24"
gateway = "{GW}"
dns = ["{GW}"]
[time]
ntp_servers = [{", ".join(f'"{s}"' for s in servers)}]
{extra}'''


def wan_peer(c, more=()):
    return Peer(WAN + c.port, GW, ME, more=more)


def mark(c, ago):
    """The store's leases record: none, but the RTC's last check against SNTP."""
    with open(f"{c.img}.rec", "wb") as f:
        f.write(struct.pack(">BBBqB", 0, 0, 1, int(time.time()) - ago, 2))
    tool("put", c.img, "leases", f"{c.img}.rec", "--raw", "--version", "3")


def busy(c):
    """The services core's load over the last second (%), twice."""
    out = []
    for _ in range(2):
        time.sleep(1.5)
        m = re.search(r"cpu +: core 0 ([0-9.]+)%", c.send("status"))
        out.append(float(m[1]) if m else -1)
    return out


def late_reply(c):
    """The WAN has no address (DHCP, nobody answers): a datagram to the SNTP port."""
    c.image("")
    p = wan_peer(c)
    p.start()
    c.start(append=CONSOLE, **c.links())
    time.sleep(8)
    before = busy(c)
    for port in range(60000, 61000):
        p.udp(123, ME, port, b"x" * 48, mac=bytes.fromhex("525400000001"))
        time.sleep(0.001)
    after = busy(c)
    p.stop()
    c.check("the router was idle before (validity)", 0 <= max(before) < 50, before)
    c.check("no WAN address, a datagram to the SNTP port: the CPU stays idle", 0 <= max(after) < 50, f"{before} -> {after} %")


def dead_pool_member(c):
    c.image(wan(["pool.example"]))
    p = wan_peer(c, more=["192.0.2.12"])
    p.dns = {"pool.example": ["192.0.2.11", "192.0.2.12"]}  # nobody has .11
    p.start()
    c.start(append=CONSOLE, **c.links())
    c.check("the name is resolved", c.wait(r"ntp +: pool.example is ", 20), c.line("ntp  "))
    c.check("a name's first address is dead: the next one gives the time", c.wait(r"ntp +: synced to 192\.0\.2\.12 ", 25), c.line("ntp  "))
    c.check("the gateway's echo replies count (control)", c.wait(rf"net ping +: {re.escape(GW)} seq=", 5), "no 'net ping'")
    p.stop()


def new_server_silent(c):
    c.image(wan([GW]))
    p = wan_peer(c)
    ask = b"\x23" + b"\0" * 39 + b"\0\0\0\0\0\0\0\x07"
    lan = Peer(LAN + c.port, "10.20.0.66", "10.20.0.1", (5000, "10.20.0.1", 123, ask))
    p.start()
    lan.start()
    c.start(append=CONSOLE, **c.links())
    c.check("the router has the time", c.wait(r"ntp +: synced to", 30), c.line("ntp  "))
    time.sleep(1)
    served = lambda since: [g for g in lan.got if g[1] == 123 and g[0] > since]
    c.check("the LAN is served (control)", served(0))
    c.send('config set time.ntp_servers = ["192.0.2.99"]')
    out = c.send("config save")
    c.check("another server saved", "seq 2" in out, out[-200:])
    time.sleep(2)
    now = time.monotonic()
    time.sleep(3)
    got = served(now)
    c.check("a new server that does not answer: the LAN is still served", got and got[-1][4][1] == 2, f"{len(got)} answers")
    lan.stop()
    p.stop()


def forged_ping(c):
    """Echo replies "from" the gateway, sent by a device on the LAN."""
    c.image(wan([]))
    p = wan_peer(c)
    p.ping = False
    lan = Peer(LAN + c.port, "10.20.0.66", "10.20.0.1")
    p.start()
    lan.start()
    c.start(append=CONSOLE, **c.links())
    for i in range(80):
        if lan.mac:
            lan.echo(0, "10.20.0.1", struct.pack(">HH", 0x22B, i % 3), b"leatos", src=GW)
        time.sleep(0.1)
    c.check("the gateway is known (validity)", p.mac, "no ARP")
    c.check("an echo reply from another link is none of the gateway's", "net ping " not in c.text, c.line("net ping "))
    lan.stop()
    p.stop()


def rtc_ahead(c):
    key = lambda: base64.b64encode(os.urandom(32)).decode()
    c.image(wan([GW], f'''
[wireguard]
private_key = "{key()}"
address = "10.99.0.1/24"
[[wireguard.peer]]
name = "vpn"
public_key = "{key()}"
allowed_ips = ["172.16.0.0/24"]
endpoint = "{GW}:51820"
address = "172.16.0.10"
'''))
    mark(c, 600)
    p = wan_peer(c)
    p.ntp = False
    p.start()
    ahead = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() + 7200))
    c.start(append=CONSOLE, QEMU_EXTRA=f"-rtc base={ahead}", **c.links())
    c.check("the router holds the RTC's time (validity)", c.wait(r"rtc +: holding its time", 10), c.line("rtc  "))
    time.sleep(8)
    hello = lambda: [g for g in p.got if g[3] == 51820 and len(g[4]) == 148]
    c.check("no WireGuard handshake with a time SNTP did not check", not hello(), f"{len(hello())} initiations")
    p.ntp = True
    c.check("SNTP answers: synced", c.wait(r"ntp +: synced to", 40), c.line("ntp  "))
    end = time.monotonic() + 5 * SLOW
    while not hello() and time.monotonic() < end:
        time.sleep(0.2)
    c.check("  ... then the handshake starts", hello())
    p.stop()


def rtc_dead(c):
    c.image(wan([GW]))
    p = wan_peer(c)
    p.start()
    c.start(append=f"{CONSOLE} rtc_lab_fail=2:1000000", **c.links())
    c.check("the router has the time", c.wait(r"ntp +: synced to", 30), c.line("ntp  "))
    time.sleep(25)
    n = len(re.findall(r"rtc +: .*set to ", c.text))
    c.check("an RTC that never reads is written a few times, not for ever", 1 <= n <= 3, f"{n} times in 25 s")
    c.has("  ... and the log says it is left alone", r"rtc +: .*left as it is", "rtc  ")
    p.stop()


def rtc_one_error(c):
    c.image(wan([]))
    mark(c, 600)
    c.start(append=f"{CONSOLE} rtc_lab_fail=4:1", **c.links())
    c.check("one read of the RTC fails: its time is still used", c.wait(r"rtc +: holding its time", 8), c.line("rtc  "))


def rtc_coarse(c):
    """An RTC whose phase cannot be set (300 ms off) says so after a restart."""
    c.image(wan([GW]))
    p = wan_peer(c)
    ask = b"\x23" + b"\0" * 39 + b"\0\0\0\0\0\0\0\x07"
    lan = Peer(LAN + c.port, "10.20.0.66", "10.20.0.1", (5000, "10.20.0.1", 123, ask))
    p.start()
    lan.start()
    c.start(append=f"{CONSOLE} rtc_lab_phase=300", **c.links())
    c.check("the RTC's phase is found fixed (validity)", c.wait(r"does not move its phase", 30), c.line("rtc  "))
    p.ntp = False
    c.check("restarted", c.reboot(), c.text[-200:])
    c.check("the RTC's time is held (validity)", c.wait(r"rtc +: holding its time", 10), c.line("rtc  "))
    now = time.monotonic()
    time.sleep(3)
    got = [g[4] for g in lan.got if g[1] == 123 and g[0] > now]
    ms = struct.unpack(">I", got[-1][8:12])[0] * 1000 // 65536 if got else -1
    c.check("the LAN is told that it may be half a second off", ms >= 550, f"{len(got)} answers, root dispersion {ms} ms")
    lan.stop()
    p.stop()


main([late_reply, dead_pool_member, new_server_silent, forged_ping, rtc_ahead, rtc_dead, rtc_one_error, rtc_coarse])
