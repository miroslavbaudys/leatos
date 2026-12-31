#!/usr/bin/env python3
"""Clients of the web interface that misbehave (scripts/mgmt-test.sh): mgmt-peer.py LAN_PORT LOG HASH2 PART.
Raw frames on the router's LAN link (UDP, QEMU dgram) with a small TCP of its own, so a check says
when to reset, what to acknowledge and from which address. LOG: the router's console. HASH2: a
password hash to import. PART: clients, saves, trial, gone or key. Prints [PASS] / [FAIL] lines; exit code 1 after a failure.
"""
import base64, json, random, re, socket, struct, sys, threading, time

port, log, hash2, part = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
MAC, BCAST = bytes.fromhex("020000000050"), b"\xff" * 6
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
sock.bind(("127.0.0.1", port + 1))
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
router = {"ip": "192.168.1.1", "mac": BCAST}
conns, lock, failed = {}, threading.RLock(), False


def csum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


ip = socket.inet_aton


def ether(dst, etype, p):
    sock.sendto(dst + MAC + struct.pack("!H", etype) + p, ("127.0.0.1", port))


class Conn:
    def __init__(self, src, half=False):
        self.src, self.dst, self.port = src, router["ip"], random.randint(20000, 60000)
        self.una = self.nxt = random.getrandbits(31)
        self.rcv, self.state, self.data = 0, "syn", b""
        self.fin = self.rst = False
        self.fins = set()  # their sequence numbers: one, however often sent
        self.quiet = half  # acknowledge nothing
        with lock:
            conns[(src, self.port)] = self
        for _ in range(3):
            self.seg(SYN, seq=self.nxt, opt=struct.pack("!BBH", 2, 4, 1460))
            if self.wait(lambda: self.state != "syn", 1):
                break

    def seg(self, flags, data=b"", seq=None, opt=b""):
        seq = self.nxt if seq is None else seq
        h = struct.pack("!HHIIBBHHH", self.port, 80, seq & 0xFFFFFFFF, self.rcv, (5 + len(opt) // 4) << 4, flags, 16000, 0, 0) + opt + data
        s, d = ip(self.src), ip(self.dst)
        c = csum(s + d + struct.pack("!HH", 6, len(h)) + h)
        h = h[:16] + struct.pack("!H", c) + h[18:]
        i = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(h), 1, 0, 64, 6, 0, s, d)
        ether(router["mac"], 0x0800, i[:10] + struct.pack("!H", csum(i)) + i[12:] + h)

    def got(self, seq, ack, flags, data):
        if flags & RST:
            self.rst, self.state = True, "closed"
            return
        if self.state == "syn":
            if flags & SYN:
                self.rcv, self.nxt, self.state = seq + 1 & 0xFFFFFFFF, self.nxt + 1, "up"
                self.una = self.nxt
                if not self.quiet:
                    self.seg(ACK)
            return
        if flags & ACK:
            self.una = ack
        if flags & FIN:
            self.fins.add(seq + len(data) & 0xFFFFFFFF)
        if self.quiet or not (data or flags & FIN):
            return
        if seq == self.rcv:
            self.data += data
            self.rcv = self.rcv + len(data) & 0xFFFFFFFF
            if flags & FIN and not self.fin:
                self.fin, self.rcv = True, self.rcv + 1 & 0xFFFFFFFF
        self.seg(ACK)

    def wait(self, cond, secs):
        end = time.time() + secs
        while time.time() < end:
            if cond():
                return True
            time.sleep(0.005)
        return cond()

    def send(self, data):
        for o in range(0, len(data), 1400):
            d, s = data[o : o + 1400], self.nxt
            for _ in range(8):  # one segment at a time, sent again if lost
                self.seg(ACK | PSH, d, seq=s)
                self.nxt = s + len(d)
                if self.quiet or self.wait(lambda: self.una == self.nxt & 0xFFFFFFFF or self.rst, 0.4):
                    break

    def reset(self):
        self.seg(RST | ACK)
        self.state = "closed"

    def answer(self, secs=5):
        """The whole answer: (status, body), or None. Then closes."""
        self.wait(lambda: self.fin or self.rst, secs)
        m = re.match(rb"HTTP/1.1 (\d+)", self.data)
        if self.state == "up":
            self.seg(FIN | ACK)
            self.nxt += 1
        return (int(m[1]), self.data.partition(b"\r\n\r\n")[2]) if m else None


def reader():
    while True:
        f = sock.recv(4096)
        if len(f) < 42:
            continue
        p = f[14:]
        if f[12:14] == b"\x08\x06" and p[6:8] == b"\0\1" and p[24] == 192 and p[24:28] != p[14:18] and p[27] >= 50:
            ether(f[6:12], 0x0806, p[:6] + b"\0\2" + MAC + p[24:28] + p[8:18])
        elif f[12:14] == b"\x08\x00" and p[9] == 6:
            router["mac"] = f[6:12]
            n, t = struct.unpack("!H", p[2:4])[0], p[(p[0] & 15) * 4 :]
            t = t[: n - (p[0] & 15) * 4]
            with lock:
                c = conns.get((socket.inet_ntoa(p[16:20]), struct.unpack("!H", t[2:4])[0]))
                if c:
                    seq, ack = struct.unpack("!II", t[4:12])
                    c.got(seq, ack, t[13], t[(t[12] >> 4) * 4 :])


threading.Thread(target=reader, daemon=True).start()


def head(method, path, length=0, *more):
    h = ["%s %s HTTP/1.1" % (method, path), "Host: " + router["ip"], *more]
    return "\r\n".join(h + ["Content-Length: %d" % length] * (length > 0) + ["", ""]).encode()


def ask(src, method, path, body=b"", *more, secs=5):
    c = Conn(src)
    if c.state != "up":
        return None
    c.send(head(method, path, len(body), *more) + body)
    return c.answer(secs)


def check(what, ok, note=""):
    global failed
    failed |= not ok
    print("  [%s] %s%s" % ("PASS" if ok else "FAIL", what, "" if ok else " (%s)" % (note,)), flush=True)


def basic(pw):
    return "Authorization: Basic " + base64.b64encode(b"admin:" + pw.encode()).decode()


def login(src, pw):
    r = ask(src, "POST", "/api/login", b"", basic(pw))
    return r, "Authorization: Bearer " + json.loads(r[1])["token"] if r and r[0] == 200 else ""


code = lambda r: r and r[0]
count = lambda what: len(re.findall(what, open(log, errors="replace").read()))


def until(cond, secs):
    end = time.time() + secs
    while time.time() < end and not cond():
        time.sleep(0.01)
    return cond()


def config(lan="192.168.1.1/24", cache=1000, more=""):
    return ('version = 2\n[[network]]\nname = "lan"\nipv4 = "%s"\n[dns]\ncache_entries = %d\n%s' % (lan, cache, more)).encode()


T = "Content-Type: application/toml"
READY = "serial console ready"
ME, OTHER, OWNER, THIEF = "192.168.1.50", "192.168.1.60", "192.168.1.70", "192.168.1.66"
if not until(lambda: code(ask(ME, "GET", "/api/info", secs=1)) == 200, 60):
    print("INVALID: the web interface never answered")
    sys.exit(1)

if part == "clients":
    print("== 1. one client holds every connection")
    for name, req in ("a body that never comes", head("GET", "/", 60000)), ("answers it never takes", head("GET", "/")):
        held = []
        for _ in range(8):
            c = Conn(ME)
            c.quiet = True
            c.send(req)
            held.append(c)
            time.sleep(0.05)
        r = ask(OTHER, "GET", "/api/info", secs=3)
        check("another one gets in: " + name, code(r) == 200, code(r))
        for c in held:
            c.reset()
        time.sleep(0.5)
    # No address holds half of the connections: an answer still goes after a second.
    held = []
    for k in range(8):
        c = Conn("192.168.1.%d" % (80 + k % 3))
        c.quiet = True
        c.send(head("GET", "/"))
        held.append(c)
        time.sleep(0.05)
    # The eighth may be cut at once: its request is still arriving, the others' answers are new.
    up = [c.state == "up" for c in held]
    time.sleep(1.2)
    r = ask(OTHER, "GET", "/api/info", secs=3)
    check("another one gets in: answers never taken by three addresses", all(up[:7]) and code(r) == 200, (up, code(r)))
    for c in held:
        c.reset()
    time.sleep(0.5)
    print("== 2. wrong passwords after someone else's aborted connection")
    tries, owner = [], []
    for _ in range(5):
        c = Conn(OWNER, half=True)
        time.sleep(0.05)
        c.reset()
        time.sleep(0.05)
        tries.append(ask(THIEF, "POST", "/api/login", b"", basic("wrong")))
        r, _ = login(OWNER, "first-password")
        owner.append(code(r))
        time.sleep(0.6)
    check("the owner is not blamed", owner == [200] * 5, owner)
    for _ in range(2):
        tries.append(ask(THIEF, "POST", "/api/login", b"", basic("wrong")))
    check("who sent them is", b"from this address" in (tries[-1] or (0, b""))[1], tries[-1])
    print("== 3. an answer that takes 3 s to deliver")
    c = Conn(ME)
    c.quiet = True
    c.send(head("GET", "/"))
    time.sleep(3)
    check("control: nothing taken yet", not c.data and not c.rst, len(c.data))
    c.quiet = False
    done = c.wait(lambda: c.fin or c.rst, 15)
    time.sleep(0.5)
    size = re.search(rb"Content-Length: (\d+)", c.data)
    check("arrives whole", bool(size) and len(c.data.partition(b"\r\n\r\n")[2]) == int(size[1]), len(c.data))
    check("the connection is not reset behind it", done and not c.rst, "reset")
    check("one FIN, not a new one after its acknowledgment", len(c.fins) == 1, len(c.fins))
    c.reset()
    print("== 10. a header with a character of several bytes")
    for value in "gzip;a\u00e9", "gzip;\u00e9", "\u00e9;q=1,gzip;q\u00e9=1":
        r = ask(ME, "GET", "/", b"", "Accept-Encoding: " + value, secs=8)
        check("answered: " + ascii(value), code(r) == 200, code(r))
    check("no crash", count("PANIC|panicked") == 0)

if part == "saves":
    print("== 4. a password hash imported")
    _, auth = login(ME, "first-password")
    check("the session works", code(ask(ME, "GET", "/api/log", b"", auth)) == 200)
    r = ask(ME, "POST", "/api/config", config(cache=900), auth, T)
    check("another setting saved leaves it alone", (code(r), code(ask(ME, "GET", "/api/log", b"", auth))) == (200, 200), r)
    # Let in with the old password, whole only after the change.
    late = [("a login", "/api/login", basic("first-password"), b"x"), ("a save by the old session", "/api/config", auth, config(cache=901))]
    held = []
    for _, path, cred, body in late:
        c = Conn(OTHER)
        c.send(head("POST", path, len(body), cred, T))
        held.append(c)
    time.sleep(0.2)
    r = ask(ME, "POST", "/api/config", config(more='[mgmt]\npassword_hash = "%s"\n' % hash2), auth, T)
    check("the hash is saved", code(r) == 200, r)
    for (what, _, _, body), c in zip(late, held):
        c.send(body)
        r = c.answer(5)
        check("complete after the change: %s is refused" % what, code(r) == 401, r)
    r = ask(ME, "GET", "/api/log", b"", auth)
    check("the old session ends", code(r) == 401, code(r))
    # Many addresses use up the password checks; ME logged in before, and the new password was
    # never checked yet.
    began = time.time()
    tries = [code(ask("192.168.1.%d" % (100 + k), "POST", "/api/login", b"", basic("wrong"))) for k in range(24)]
    slow = time.time() - began > len(tries) / 4  # the budget is 4 a second
    r, auth = login(ME, "second-password")
    if slow and 429 not in tries:
        print("  [SKIP] a flood of wrong passwords: this CPU checks fewer than the budget allows")
    else:
        check("the flood used up the checks (condition)", 429 in tries[-4:], tries)
    check("the new password works, after wrong ones from many addresses", code(r) == 200, r)
    print("== 5. saves that arrive whole while one is written")
    bad, seen = [], []
    for n in range(3):
        # Heads first: nothing runs yet. Then the first save is written (slowly) while the
        # bodies of the two others arrive.
        three, bodies = [Conn(ME), Conn(OTHER), Conn(OWNER)], [config(cache=600 + 10 * n + k) for k in range(3)]
        for c, b in zip(three, bodies):
            c.send(head("POST", "/api/config", len(b), auth, T))
        time.sleep(0.1)
        for c, b in zip(three, bodies):
            c.seg(ACK | PSH, b)
            c.nxt += len(b)
            time.sleep(0.03)
        got = sorted(str(code(c.answer(6))) for c in three)
        seen.append(got)
        if got not in (["200", "200", "200"], ["200", "200", "409"], ["200", "409", "409"]):
            bad.append(got)
    check("each gets an answer", not bad, bad)
    print("        answers: %s" % seen)

    print("== 6. a config that is too long once written as TOML")
    hosts = [{"mac": "02:00:00:01:%02x:%02x" % (i >> 8, i & 255), "ip": "10.9.%d.%d" % (1 + i // 250, 1 + i % 250)} for i in range(1000)]
    big = {"version": 2, "network": [{"name": "lan", "ipv4": "192.168.1.1/24"}, {"name": "big", "vlan": 9, "ipv4": "10.9.0.1/20", "dhcp": {"static": hosts}}]}
    body = json.dumps(big, separators=(",", ":")).encode()
    r = ask(ME, "POST", "/api/config", body, auth, "Content-Type: application/json", secs=20)
    check("is refused (%d bytes of JSON)" % len(body), code(r) == 422 and b"at most 65536" in r[1], r and (r[0], r[1][:200]))

if part == "key":
    print("== 11. saves the next boot would refuse, and passwords in errors")
    _, auth = login(ME, "first-password")
    wg = '[wireguard]\naddress = "10.99.0.1/24"\n'
    peer = '[[wireguard.peer]]\nname = "phone"\npublic_key = "%s"\nallowed_ips = ["10.99.0.2"]\n'
    r = ask(ME, "POST", "/api/config", config(more=wg), auth, T)
    key = re.findall(r"new private key, public key (\S+)", open(log, errors="replace").read())
    check("WireGuard on, with a key of the router's", code(r) == 200 and len(key) == 1, r)
    r = ask(ME, "POST", "/api/config", config(cache=888, more=wg + peer % "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="), auth, T)
    check("another peer is saved (control)", code(r) == 200, r)
    r = ask(ME, "POST", "/api/config", config(cache=777, more=wg + peer % key[0]), auth, T)
    check("that key as a peer's: refused, with its place", code(r) == 422 and b"wireguard.peer.phone.public_key" in r[1], r)
    r = ask(ME, "POST", "/api/config", config(more='[mgmt]\npasword = "hunter2"\n'), auth, T)
    check("a misspelt setting: refused, with its line", code(r) == 422 and b"line 8" in r[1], r)
    check("... and its value is not in the log", count("config rejected") >= 1 and count("hunter2") == 0, count("hunter2"))
    boots = count(READY)
    ask(ME, "POST", "/api/reboot", b"{}", auth)
    check("the router restarts", until(lambda: count(READY) > boots, 40))
    src = re.findall(r"  config +: (.*)", open(log, errors="replace").read())
    check("with the stored config", any("stored (slot" in x for x in src[-6:]) and not any("rejected" in x for x in src), src[-6:])

if part == "trial":
    print("== 7. a second save before the reboot into a trial")
    _, auth = login(ME, "first-password")
    boots = count(READY)
    c, d = Conn(ME), Conn(OTHER)
    c.quiet = True  # the answer is not taken: the router waits a second for that
    b = config("192.168.7.1/24")
    c.send(head("POST", "/api/config", len(b), auth, T))
    time.sleep(0.1)
    c.send(b)
    saved = until(lambda: count("saved as a trial, rebooting") >= 1, 5)
    b = config("192.168.8.1/24")
    d.send(head("POST", "/api/config", len(b), auth, T) + b)
    r = d.answer(2)
    check("the first is a trial", saved)
    check("the second is refused", code(r) == 409, r)
    check("the router reboots", until(lambda: count(READY) > boots, 30))
    check("reverts, unconfirmed", until(lambda: count(READY) > boots + 1, 60))
    lan = re.findall(r"  config +: .*, lan ([0-9./]*)", open(log, errors="replace").read())[-1]
    check("to the confirmed address", lan == "192.168.1.1/24", lan)

if part == "gone":
    print("== 8. a client gone before the answer to its save")
    _, auth = login(ME, "first-password")
    boots = count(READY)
    b = config("192.168.9.1/24")
    # The reset must come while the save is written: earlier, nothing is saved (tried again, later).
    for delay in (0.03, 0.06, 0.09, 0.12, 0.15):
        c = Conn(ME)
        c.send(head("POST", "/api/config", len(b), auth, T))
        time.sleep(0.1)
        c.seg(ACK | PSH, b)
        c.nxt += len(b)
        time.sleep(delay)
        c.reset()
        time.sleep(1.5)
        if count("saved as a trial"):
            break
    ok = until(lambda: count(READY) > boots, 15)
    check("the router still reboots into it", ok, "saved as a trial: %d" % count("saved as a trial, rebooting"))
    if not ok:
        ask(ME, "POST", "/api/config", config("192.168.9.1/24"), auth, T)
        until(lambda: count(READY) > boots, 30)
    print("== 9. confirmed twice at once")
    router["ip"], ME, OTHER = "192.168.9.1", "192.168.9.50", "192.168.9.60"
    until(lambda: code(ask(ME, "GET", "/api/info", secs=1)) == 200, 30)
    _, auth = login(ME, "first-password")
    pair = [Conn(ME), Conn(OTHER)]
    for c in pair:
        c.send(head("POST", "/api/config/confirm", 2, auth))
    time.sleep(0.1)
    pair[0].send(b"{}")
    first = pair[0].answer(4)
    pair[1].send(b"{}")
    second = pair[1].answer(4)
    check("the first is answered", code(first) == 200, first)
    check("the second too: nothing to confirm", code(second) == 409, second)
sys.exit(failed)
