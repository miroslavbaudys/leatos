#!/usr/bin/env python3
"""Run one QMP command on a running QEMU (its -qmp unix socket) and print
what it returned as JSON; exit 1 with QEMU's error. For lab checks that
change a device under the guest, e.g. scripts/store-test.sh's NVMe check:

  qmp-cmd.py SOCK qom-set '{"path": "/machine/peripheral/nvme0",
             "property": "smart_critical_warning", "value": 4}'

usage: qmp-cmd.py SOCKET COMMAND [ARGUMENTS-JSON]
"""

import json
import socket
import sys


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__.strip().splitlines()[-1])
    path, name = sys.argv[1], sys.argv[2]
    args = json.loads(sys.argv[3]) if len(sys.argv) == 4 else None
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(path)
    f = s.makefile("rw")
    f.readline()  # greeting

    def cmd(name, args=None):
        msg = {"execute": name}
        if args is not None:
            msg["arguments"] = args
        f.write(json.dumps(msg) + "\n")
        f.flush()
        while True:  # skip events
            r = json.loads(f.readline())
            if "return" in r or "error" in r:
                return r

    cmd("qmp_capabilities")
    r = cmd(name, args)
    if "error" in r:
        sys.exit("qmp-cmd: %s: %s" % (name, r["error"].get("desc", r["error"])))
    print(json.dumps(r["return"]))


main()
