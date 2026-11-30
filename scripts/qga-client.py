"""A QEMU guest agent client as Proxmox talks to one (docs/proxmox.md step 4).

    python3 -I scripts/qga-client.py SOCKET CMD...

Sends 0xFF + guest-sync-delimited and skips to the 0xFF-prefixed answer,
then each CMD (a command name or a JSON request) and prints one line per
answer: `<command> <JSON>`. guest-shutdown expects no answer. Exit 1 on a
timeout or a closed socket (used by scripts/smoke-test.sh's qga case).
"""
import json
import socket
import sys


def main(path, cmds):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(path)
    s.settimeout(10)
    buf = b""

    def read_line():
        nonlocal buf
        while b"\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                raise EOFError("the agent's socket closed")
            buf += chunk
        line, buf = buf.split(b"\n", 1)
        return line

    s.sendall(b"\xff" + json.dumps({"execute": "guest-sync-delimited", "arguments": {"id": 4242}}).encode())
    while True:
        line = read_line()
        if b"\xff" in line:
            line = line.split(b"\xff")[-1]
            break
    print("guest-sync-delimited", json.dumps(json.loads(line), sort_keys=True))
    for c in cmds:
        req = json.loads(c) if c.startswith("{") else {"execute": c}
        s.sendall(json.dumps(req).encode())
        if req["execute"] == "guest-shutdown":
            print("guest-shutdown sent")
            continue
        print(req["execute"], json.dumps(json.loads(read_line()), sort_keys=True))
    sys.stdout.flush()


try:
    main(sys.argv[1], sys.argv[2:])
except (OSError, EOFError, ValueError) as e:
    print("qga-client: %s" % e)
    sys.exit(1)
