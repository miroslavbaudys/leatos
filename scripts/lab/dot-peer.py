#!/usr/bin/env python3
"""DNS over TLS servers that misbehave (scripts/dot-test.sh): dot-peer.py WAN_PORT LAN_PORT DIR PART.
Raw frames on the router's WAN and LAN links (UDP, QEMU dgram) with a small TCP and Python's TLS on
top, so a server can vanish, stop reading or lose its address. DIR: ca.pem, srv.pem / srv.key (the
certificate, signed by ca.pem), PART.in (the router's console input), PART.log (its output).
PART: dead, slow, mute, poison, full, noipv6, address, ca or clock. Prints [PASS] / [FAIL]; exit code 1 after a failure.
"""
import re, socket, ssl, struct, sys, threading, time

wan, lan, work, part = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
MAC = {"wan": bytes.fromhex("02000000000a"), "lan": bytes.fromhex("020000000050")}
PORT = {"wan": wan, "lan": lan}
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
WINDOW = 16000
router = {"lan": b"\xff" * 6}
conns, answers, lock, failed = {}, {}, threading.RLock(), False
refuse = set()  # server addresses that answer a SYN with a RST
opened, sources = [], []  # connections and where SYNs came from
advertised = []  # router advertisements sent
LL, ALL_NODES = (socket.inet_pton(socket.AF_INET6, a) for a in ("fe80::ff:fe00:a", "ff02::1"))
behave = {"answer": True, "close": None}  # close: at a query with this in it


def sock_for(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("127.0.0.1", port + 1))
    return s


socks = {k: sock_for(p) for k, p in PORT.items()}


def csum(b):
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return struct.pack("!H", ~s & 0xFFFF)


def ether(link, dst, etype, body):
    socks[link].sendto((dst + MAC[link] + struct.pack("!H", etype) + body).ljust(60, b"\0"), ("127.0.0.1", PORT[link]))


def ip_send(link, dst_mac, src, dst, proto, l4, at):
    """`l4` with its checksum field at `at`, from src to dst (packed addresses)."""
    six = len(src) == 16
    pseudo = src + dst + (struct.pack("!II", len(l4), proto) if six else struct.pack("!HH", proto, len(l4)))
    l4 = l4[:at] + csum(pseudo + l4) + l4[at + 2 :]
    if six:
        return ether(link, dst_mac, 0x86DD, struct.pack("!IHBB", 6 << 28, len(l4), proto, 255) + src + dst + l4)
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, src, dst)
    ether(link, dst_mac, 0x0800, h[:10] + csum(h) + h[12:] + l4)


class Server:
    """One accepted connection."""

    def __init__(self, mac, us, them, seq):
        self.mac, self.us, self.them = mac, us, them
        self.rcv, self.nxt, self.window = seq + 1 & 0xFFFFFFFF, 1000, WINDOW
        self.gone = self.closed = False
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(work + "/srv.pem", work + "/srv.key")
        self.inp, self.out, self.plain, self.ready = ssl.MemoryBIO(), ssl.MemoryBIO(), b"", False
        self.tls = ctx.wrap_bio(self.inp, self.out, server_side=True)
        self.seg(SYN | ACK, opt=struct.pack("!BBH", 2, 4, 1360))
        self.nxt += 1

    def seg(self, flags, data=b"", opt=b""):
        if self.gone:
            return
        h = struct.pack("!HHIIBBHHH", self.us[1], self.them[1], self.nxt, self.rcv, (5 + len(opt) // 4) << 4, flags, self.window, 0, 0)
        ip_send("wan", self.mac, self.us[0], self.them[0], 6, h + opt + data, 16)
        self.nxt = self.nxt + len(data) + bool(flags & FIN) & 0xFFFFFFFF

    def got(self, seq, flags, data):
        if self.gone:
            return
        if flags & RST:
            self.closed = True
            return
        if seq != self.rcv or len(data) > self.window:
            if data or flags & (SYN | FIN):
                self.seg(ACK)  # also to a window probe: alive, but not reading
            return
        self.rcv = self.rcv + len(data) & 0xFFFFFFFF
        if data:
            self.inp.write(data)
            self.drive()
        if flags & FIN:
            self.rcv = self.rcv + 1 & 0xFFFFFFFF
            self.seg(ACK if self.closed else ACK | FIN)
            self.closed = True
        elif data:
            self.seg(ACK)

    def drive(self):
        try:
            if not self.ready:
                self.tls.do_handshake()
                self.ready = True
            while True:
                got = self.tls.read(65536)
                if not got:
                    break
                self.plain += got
        except (ssl.SSLWantReadError, ssl.SSLZeroReturnError):
            pass
        except ssl.SSLError as e:
            print("  peer: tls: %s" % e)
        while len(self.plain) >= 2 and len(self.plain) >= 2 + struct.unpack("!H", self.plain[:2])[0]:
            n = struct.unpack("!H", self.plain[:2])[0]
            q, self.plain = self.plain[2 : 2 + n], self.plain[2 + n :]
            if behave["close"] and behave["close"] in q:
                try:
                    self.tls.unwrap()
                except ssl.SSLError:
                    pass
                self.flush()
                self.seg(FIN | ACK)
                self.closed = True
                return
            if behave["answer"]:
                a = response(q)
                self.tls.write(struct.pack("!H", len(a)) + a)
        self.flush()

    def flush(self):
        out = self.out.read()
        for o in range(0, len(out), 1300):
            self.seg(ACK | PSH, out[o : o + 1300])


def response(q):
    """198.51.100.7, TTL 60, no EDNS."""
    end = 12
    while q[end]:
        end += q[end] + 1
    end += 5
    return q[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[12:end] + b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\xc6\x33\x64\x07"


def on_wan(f):
    et, p = f[12:14], f[14:]
    if et == b"\x08\x06" and p[6:8] == b"\0\1" and p[24:28] != p[14:18] and p[27] != 2:
        ether("wan", f[6:12], 0x0806, p[:6] + b"\0\2" + MAC["wan"] + p[24:28] + p[8:18])
        return
    if et == b"\x86\xdd" and p[6] == 58 and p[40] == 135 and any(p[8:24]):
        target = p[48:64]  # every address but the router's own is here
        ip_send("wan", f[6:12], target, p[8:24], 58, struct.pack("!BBHI", 136, 0, 0, 0x60000000) + target + b"\2\1" + MAC["wan"], 2)
        return
    if et == b"\x86\xdd" and p[6] == 58 and p[40] == 133 and part == "noipv6":
        ra = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0) + b"\1\1" + MAC["wan"]
        ip_send("wan", b"\x33\x33\0\0\0\1", LL, ALL_NODES, 58, ra, 2)
        advertised.append(1)
        return
    if et == b"\x08\x00" and p[9] == 6:
        src, dst, t = p[12:16], p[16:20], p[20 : struct.unpack("!H", p[2:4])[0]]
    elif et == b"\x86\xdd" and p[6] == 6:
        src, dst, t = p[8:24], p[24:40], p[40 : 40 + struct.unpack("!H", p[4:6])[0]]
    else:
        return
    sp, dp, seq, ack = struct.unpack("!HHII", t[:12])
    key, flags, data = (src, sp, dst, dp), t[13], t[(t[12] >> 4) * 4 :]
    with lock:
        if flags & SYN:
            sources.append(src)
            if dst in refuse:
                h = struct.pack("!HHIIBBHHH", dp, sp, 0, seq + 1 & 0xFFFFFFFF, 0x50, RST | ACK, 0, 0, 0)
                ip_send("wan", f[6:12], dst, src, 6, h, 16)
            elif key not in conns:
                conns[key] = Server(f[6:12], (dst, dp), (src, sp), seq)
                opened.append(conns[key])
        elif key in conns:
            conns[key].got(seq, flags, data)


def on_lan(f):
    p = f[14:]
    if f[12:14] == b"\x08\x06" and p[24:28] == LAN_IP and p[6:8] == b"\0\1":
        ether("lan", f[6:12], 0x0806, p[:6] + b"\0\2" + MAC["lan"] + p[24:28] + p[8:18])
    elif f[12:14] == b"\x08\x00" and p[9] == 17 and p[20:22] == b"\0\x35":
        router["lan"] = f[6:12]
        d = p[28:]
        with lock:
            answers.setdefault(d[:2], (time.time(), d[3] & 15, struct.unpack("!H", d[6:8])[0]))


def reader(link, on):
    while True:
        f = socks[link].recv(4096)
        if len(f) >= 42:
            try:
                on(f)
            except (IndexError, struct.error) as e:
                print("  peer: %s: %r" % (link, e))


LAN_IP, ROUTER = socket.inet_aton("192.168.1.50"), socket.inet_aton("192.168.1.1")
for link, on in (("wan", on_wan), ("lan", on_lan)):
    threading.Thread(target=reader, args=(link, on), daemon=True).start()
count = 0


def ask(label=None):
    """Send a query for a new name, or for `label`; its ID."""
    global count
    count += 1
    i = struct.pack("!H", count)
    name = label or b"q%d" % count
    q = i + b"\1\0\0\1\0\0\0\0\0\0" + bytes([len(name)]) + name + b"\7example\0\0\1\0\1"
    ip_send("lan", router["lan"], LAN_IP, ROUTER, 17, struct.pack("!HHHH", 40000, 53, 8 + len(q), 0) + q, 6)
    return i


def lookup(secs, label=None):
    """(resolved, seconds it took) of a new name, or of `label`."""
    t0, i = time.time(), ask(label)
    while time.time() < t0 + secs and i not in answers:
        time.sleep(0.01)
    t, rcode, n = answers.get(i, (time.time(), -1, 0))
    return rcode == 0 and n == 1, round(t - t0, 2)


def wait(cond, secs):
    end = time.time() + secs
    while time.time() < end and not cond():
        time.sleep(0.05)
    return cond()


def check(name, ok, got=""):
    global failed
    failed |= not ok
    print("  [%s] %s: %s%s" % ("PASS" if ok else "FAIL", part, name, "" if ok else " (%s)" % (got,)), flush=True)


def invalid(why):
    print("  [FAIL] %s: INVALID: %s" % (part, why))
    sys.exit(1)


def log():
    return open("%s/%s.log" % (work, part), "rb").read().decode("latin-1").replace("\r", "")


console = open("%s/%s.in" % (work, part), "wb", buffering=0)


def cli(line, done="leatos> ", secs=30):
    """One console command; what it printed."""
    at = len(log())
    for o in range(0, len(line), 64):  # the UART's FIFO is short
        console.write(line[o : o + 64].encode())
        time.sleep(0.02)
    console.write(b"\r")
    wait(lambda: done in log()[at + len(line) :], secs)
    return log()[at:]


def server_line():
    """The first DoT server's line in `status`: connects, failures, last error."""
    m = re.search(r"(\d+) connects, (\d+) failures(, last error: [^\n]*)?", cli("status"))
    return (int(m[1]), int(m[2]), m[3]) if m else (0, 0, None)


if not wait(lambda: "serial console ready" in log(), 90):
    invalid("the router did not start")
if part not in ("ca", "clock") and not wait(lambda: lookup(3)[0], 30):
    invalid("no answer over TLS at the start")
opened_before = len(opened)

if part == "dead":
    # The path loses the connection: nothing comes back any more.
    opened[-1].gone = True
    ok, t = lookup(12)
    check("a dead connection costs one try, not the question", ok and t < 5, (ok, t))
elif part == "slow":
    # The server's TCP takes the questions, its answers do not come for a while.
    behave["answer"] = False
    ok, t = lookup(6)
    behave["answer"] = True
    if ok:
        invalid("it answered")
    check("resolves again", wait(lambda: lookup(2)[0], 20))
    check("on the same connection", len(opened) == opened_before, len(opened) - opened_before)
elif part == "mute":
    # The server accepts, finishes the handshake and closes at the first query.
    opened[-1].gone = True
    behave["close"] = b"example"
    time.sleep(0.1)
    for _ in range(4):
        lookup(4)
    n, f, error = server_line()
    check("a server that closes without an answer counts as failing", f > 0 and error, (n, f, error))
    before = len(opened)
    for _ in range(40):
        ask()
        time.sleep(0.2)
    check("and is not dialled for every question", len(opened) - before <= 6, len(opened) - before)
    behave["close"] = None
    t0 = time.time()
    check("it is used again soon after it answers", wait(lambda: lookup(1)[0], 5), round(time.time() - t0, 1))
elif part == "poison":
    # A good server that closes the connection at one question.
    behave["close"] = b"poison"
    for _ in range(4):
        lookup(4, b"poison")
        ok, t = lookup(4)
        if not ok or t > 1:
            break
    check("one question does not cost the others the server", ok and t <= 1, (ok, t))
    if len(opened) == opened_before:
        invalid("the server closed no connection")
elif part == "full":
    # The server's host answers, the server no longer reads.
    opened[-1].window = 0
    opened[-1].seg(ACK)
    end = time.time() + 40
    while time.time() < end and len(opened) == opened_before:
        ask()
        time.sleep(0.004)
    check("a connection that takes nothing is given up", len(opened) > opened_before, "%d questions" % count)
    check("and the next one works", wait(lambda: lookup(3)[0], 20))
elif part == "noipv6":
    # The first server is IPv6, the WAN has only a link-local address.
    if not wait(lambda: advertised, 40):
        invalid("no router advertisement went out")
    time.sleep(1)
    for _ in range(4):
        lookup(4)
        time.sleep(2)
    n, f, error = server_line()
    check("an IPv6 server is not dialled without a global address", (n, f) == (0, 0), (n, f, error))
    check("no connection comes from fe80::", not any(len(s) == 16 for s in sources))
elif part == "address":
    # One IPv6 server; the WAN's IPv6 address goes and comes back.
    def ipv6(on):
        cli("config set ipv6.enabled = %s" % on)
        cli("config save")

    ipv6("false")
    time.sleep(1)
    ipv6("true")
    check("resolved again", wait(lambda: lookup(2)[0], 20))
    check("not on the connection of the old address", len(opened) > opened_before, len(opened))
    # Refused until the backoff is long, then another address.
    refuse.add(opened[-1].us[0])
    opened[-1].gone = True
    fails = server_line()[1]
    if not wait(lambda: lookup(1) and server_line()[1] >= fails + 4, 60):
        invalid("the server never failed")
    ipv6("false")
    refuse.clear()
    ipv6("true")
    t0 = time.time()
    check("a new address ends the backoff", wait(lambda: lookup(1)[0], 6), round(time.time() - t0, 1))
elif part == "ca":
    # dns.tls_ca is another CA; the right one is saved after a few failures.
    if not wait(lambda: lookup(1) and server_line()[1] >= 4, 60):
        invalid("the server never failed")
    pem = open(work + "/ca.pem").read().replace("\n", "\\n")
    cli('config set dns.tls_ca = "%s"' % pem)
    cli("config save")
    t0 = time.time()
    check("the right CA works at once", wait(lambda: lookup(1)[0], 6), round(time.time() - t0, 1))
    cli('config set dns.upstreams = ["192.0.2.53#dns.test", "192.0.2.53:8853#dns.test"]')
    said = cli("config save")
    check("a second server at the same address is not saved", "not saved" in said and "same address" in said, said[-200:])
elif part == "clock":
    # The RTC runs two days late and is held as the time; the certificate is from today.
    if not wait(lambda: "holding its time until SNTP" in log(), 40):
        invalid("the RTC's time was not held")
    check("a held clock that is late does not lock DNS out", wait(lambda: lookup(3)[0], 20), re.findall(r"dns-over-tls.*", log())[-1:])
sys.exit(failed)
