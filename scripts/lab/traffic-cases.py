#!/usr/bin/env python3
"""The cases of scripts/traffic-test.sh: the traffic history on the data
partition when the router cannot use what is there, or counts no more.

usage: small_lab.py's
"""

import re
import time

from small_lab import LAN, WAN, Peer, main, tool

GW, ME = "192.0.2.1", "192.0.2.2"  # the gateway, the router
CONSOLE = "log=console"  # no `ntp=`: the config's servers
ON = "\n[traffic]\nenabled = true\n"


def slots(c):
    """Both copies of the history, as leatstore describes them."""
    m = re.search(r"traffic +blob .*? A: (.*?) +B: (.*)", tool("data", "show", c.img))
    return m.groups() if m else ("no area",) * 2


def kept(c, version, payload):
    """A history this kernel cannot use, in both copies, then a boot."""
    c.image(ON)
    for _ in range(2):
        c.data_put("traffic", version, payload)
    before = slots(c)
    c.check("both copies written (validity)", all(f"version {version} " in s for s in before), before)
    c.start()
    c.check("counting is on (validity)", c.wait("traffic +: counted per device", 10), c.line("traffic  "))
    time.sleep(6)
    c.stop()
    c.check("the saved history is still on the disk", slots(c) == before, slots(c))


def newer_version(c):
    """Written by a newer kernel, then back to this one."""
    kept(c, 2, b"a format of the future")


def not_readable(c):
    kept(c, 1, b"\xff" * 40)
    c.has("  ... and said to be unused", "the saved history does not read: not used", "traffic  ")


def off_then_restart(c):
    """Counted, switched off and restarted, all in one hour."""
    c.image(f'''
[wan]
mode = "static"
[wan.static]
ipv4 = "{ME}/24"
gateway = "{GW}"
dns = ["{GW}"]
[time]
ntp_servers = ["{GW}"]
{ON}''')
    wan = Peer(WAN + c.port, GW, ME)
    lan = Peer(LAN + c.port, "10.20.0.66", "10.20.0.1", (5000, "198.51.100.5", 7000, b"x" * 1000))
    wan.start()
    lan.start()
    c.start(append=CONSOLE, **c.links())
    c.check("the router has the time (validity)", c.wait(r"ntp +: synced to", 30), c.line("ntp  "))
    time.sleep(4)
    c.check("the device's packets went out (validity)", any(g[3] == 7000 for g in wan.got), len(wan.got))
    c.send("config set traffic.enabled = false")
    c.send("config save")
    c.check("counting is off (validity)", c.wait("traffic +: not counted", 10), c.line("traffic  "))
    time.sleep(1)
    c.check("restarted", c.reboot())
    c.stop()
    lan.stop()
    wan.stop()
    got = tool("data", "traffic", c.img).strip()
    c.check("what was counted is on the disk", re.search(r"[1-9]\d* rows", got), got)
    c.has("  ... and loaded", "saved history loaded: 1 hours, 1 rows", "traffic  ")


main([newer_version, not_readable, off_then_restart])
