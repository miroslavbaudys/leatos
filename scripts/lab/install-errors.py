#!/usr/bin/env python3
"""The cases of scripts/install-error-test.sh: the installer (`install=1`)
started by QEMU's -kernel with a small install image (a store and nothing
else) as its module, on a target that fails or holds something odd. Prints
[PASS] / [FAIL] lines; exit 1 if one failed.

usage: install-errors.py KERNEL LEATSTORE WORKDIR LAN_PORT WAN_PORT CASE...
"""

import hashlib
import re
import struct
import subprocess

from small_lab import LEATSTORE, main, tool

STORE = 2048
CONFIG = (STORE + 8, STORE + 8 + 512)
END = r"install: done|nothing written|install: FAILED"
TARGET = "install_target=00:03.0"  # qemu-run.sh's store disk (virtio)
KEPT = "10.20.0.1/24"  # what Case.image's first config has; the second 10.21.
IMAGE = "10.99.0.1/24"
HASH = tool("hash", "image-s3cret-pass").strip()


def read_error(sector, once=False, state=None, write=False):
    k = "write" if write else "read"
    s = f'[inject-error]\nevent = "{k}_aio"\niotype = "{k}"\nerrno = "5"\nsector = "{sector}"\nonce = "{"on" if once else "off"}"\n'
    return s + (f'state = "{state}"\n' if state else "")


def state(event, old, new):
    return f'[set-state]\nevent = "{event}"\nstate = "{old}"\nnew_state = "{new}"\n'


def target(c, *configs):
    """The target (a LeatOS disk bigger than the image) and the install image."""
    c.image(*configs)
    raw = f"{c.img}.raw"
    tool("create", raw, "--force")
    with open(f"{raw}.toml", "w") as f:
        f.write(f'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "{IMAGE}"\n\n[mgmt]\npassword_hash = "{HASH}"\n')
    tool("put", raw, "config", f"{raw}.toml")
    tool("install-image", raw, f"{raw}.lin")


def digest(c):
    with open(c.img, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def install(c, faults="", args="", **env):
    c.start(faults, f"ntp= install=1 {TARGET} {args}", ready=END, QEMU_EXTRA=f"-initrd {c.img}.raw.lin", **env)
    c.wait(r"install: (stopped|done)", 5)


def stored(c, area="config"):
    r = subprocess.run([LEATSTORE, "get", c.img, area], capture_output=True)
    return r.stdout


def network(c):
    m = re.search(rb'ipv4 = "([^"]*)"', stored(c))
    return m[1].decode() if m else "none"


def refused(c, what, faults="", why=""):
    """The installer stops before it writes, and says how to go on."""
    before = digest(c)
    install(c, faults)
    line = c.line("nothing written|install: done|install: FAILED|install: config")
    c.check(what, "nothing written" in line and "install_keep=0" in line and re.search(why, line), line)
    c.stop()
    c.check("  ... the target is as it was", digest(c) == before)


def healthy(c):
    target(c, "")
    install(c)
    c.stop()
    c.check("control: a healthy target: its config is carried over", network(c) == KEPT, network(c))
    c.check("  ... with the image's web password", HASH.encode() in stored(c))
    c.has("  ... and p3 is made", "data partition p2 made and verified", "install: data")


def slot_unreadable(c):
    target(c, "", "")
    refused(c, "the newest config does not read: refused, not the older one taken", read_error(CONFIG[1]))


def only_slot_unreadable(c):
    target(c, "")
    refused(c, "the only config does not read: refused", read_error(CONFIG[0]))


def header_unreadable(c):
    target(c, "")
    refused(c, "the store's header does not read: refused", read_error(STORE))


def table_unreadable(c):
    target(c, "")
    refused(c, "the partition table does not read: refused", read_error(0))


def unknown_setting(c):
    target(c, "")
    with open(f"{c.img}.new", "w") as f:
        f.write(f'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "{KEPT}"\n\n[future]\nx = 1\n')
    tool("put", c.img, "config", f"{c.img}.new", "--raw", "--version", "2")
    refused(c, "a config with a setting this kernel does not know: refused")


def newer_version(c):
    target(c)
    tool("put", c.img, "config", f"{c.img}.raw.toml", "--raw", "--version", "3")
    refused(c, "a config of a newer version: refused")


def keep_0(c):
    target(c, "")
    install(c, read_error(CONFIG[0]), "install_keep=0")
    c.stop()
    c.check("control: install_keep=0 installs all the same", network(c) == IMAGE, c.line("install: "))


def long_config(c):
    # Short as text, longer the way the router writes it.
    names = [f"n{i:05}.{'x' * 43}.example.com" for i in range(1000)]
    target(c, f'[dns.block]\ndeny=[{",".join(chr(34) + n + chr(34) for n in names)}]\n')
    n = len(stored(c))
    pad = 65536 - n
    with open(f"{c.img}.toml", "a") as f:
        f.write("#" * (pad - 10) + "\n")
    tool("put", c.img, "config", f"{c.img}.toml")
    install(c)
    c.stop()
    got = stored(c)
    c.check(f"a long config ({len(got)} bytes) stays one the router can read", len(got) <= 65536, len(got))
    c.start()
    c.has("  ... and it does", rf"config +: stored .*lan {re.escape(KEPT)}")


def passing_failure(c):
    target(c, "")
    # Disk::write tries 3 times: the first pass over the disk fails.
    install(c, read_error(STORE + 4000, once=True, write=True) * 3)
    c.stop()
    c.check("a write that fails for a while: installed, with the target's config", network(c) == KEPT and "install: done" in c.text, c.line("install: "))


def lasting_failure(c):
    target(c, "")
    install(c, read_error(STORE + 4000, write=True))
    c.has("a write that keeps failing: the installer says the config is lost", "FAILED.*config.*(lost|gone)", "FAILED")


def bad_first_sector(c):
    # Sector 0 breaks once the image is verified: 2 = writing, 3 = reading back.
    target(c, "")
    install(c, state("write_aio", 1, 2) + state("read_aio", 2, 3) + state("write_aio", 3, 4)
            + read_error(0, state=4) + read_error(0, state=4, write=True))
    c.has("the first sector breaks while p3 is made: not called done", "install: FAILED", "install: ")


def blocked_clients(c):
    target(c, "")
    rec = b"\x01\x00" + bytes.fromhex("020000000801") + bytes.fromhex("020000000902")
    with open(f"{c.img}.rec", "wb") as f:
        f.write(rec)
    tool("put", c.img, "blocked", f"{c.img}.rec", "--raw", "--version", "1")
    install(c)
    c.stop()
    c.check("clients kept away from an access point are carried over", stored(c, "blocked") == rec, stored(c, "blocked"))


def iso_leftover(c, first):
    """The target with the installer ISO's descriptor and a partition from `first`."""
    target(c, "")
    with open(c.img, "r+b") as f:
        f.seek(64 * 512)
        f.write(b"\x01CD001\x01\x00".ljust(40) + b"LEATOS_INSTALL")
        if first != STORE:
            f.seek(446)
            f.write(struct.pack("<B3xB3xII", 0x80, 0xCD, first, 20000))


def reused_iso_disk(c):
    iso_leftover(c, STORE)
    install(c)
    c.stop()
    c.check("a disk that held the installer ISO and was partitioned since: offered", "install: done" in c.text, c.line("install: |not offered"))


def iso_disk(c):
    iso_leftover(c, 64)
    before = digest(c)
    install(c)
    c.has("control: the installer ISO itself: not offered", "the install medium, not offered", "install: ")
    c.stop()
    c.check("  ... and not written", digest(c) == before)


def long_command_line(c):
    c.image("")
    long = " ".join(f"unknown{i:03}=xxxxxxxxxxxxxxxxxxxx" for i in range(40))
    c.start(append=f"ntp= {long} last=1")
    c.has("a command line too long: the router says so", r"bootargs +: .*(1024|cut|ignored)", "bootargs")


main([healthy, slot_unreadable, only_slot_unreadable, header_unreadable, table_unreadable, unknown_setting, newer_version, keep_0, long_config,
      passing_failure, lasting_failure, bad_first_sector, blocked_clients, reused_iso_disk, iso_disk, long_command_line])
