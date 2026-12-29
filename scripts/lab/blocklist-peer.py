#!/usr/bin/env python3
"""A list server that misbehaves, for scripts/blocklist-test.sh: DNS, HTTPS and (part clock) NTP on
this computer (10.0.2.2 for the router), and the checks through the router's web API.

blocklist-peer.py PART WORK API_PORT DNS_PORT HTTPS_PORT: reads WORK/{srv,expired}.{pem,key} and the
router's console WORK/PART.log. Prints [PASS] / [FAIL] lines; exit code 1 with a FAIL, 2 when a
check could not be made.
"""
import base64, gzip, http.client, http.server, json, os, re, socket, ssl, struct, sys, threading, time

part, work = sys.argv[1], sys.argv[2]
api_port, dns_port, https_port = map(int, sys.argv[3:6])
failed = False
asked = []  # the paths asked for, in order
LIST = "".join("n%d.ads.example\n" % i for i in range(6000))
ADDRS = {"lists.isp.example": ["10.0.2.2"], "two.isp.example": ["10.0.2.77", "10.0.2.2"], "dead.isp.example": ["10.0.2.77"]}
answer = {"mode": "good"}
slow_ends = threading.Event()


def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", dns_port))
    while True:
        q, who = s.recvfrom(2048)
        at, labels = 12, []
        while q[at]:
            labels.append(q[at + 1 : at + 1 + q[at]].decode("latin1").lower())
            at += 1 + q[at]
        qtype, end = struct.unpack("!H", q[at + 1 : at + 3])[0], at + 5
        name = ".".join(labels)
        ips = ADDRS.get(name, []) if qtype == 1 else []
        rr = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(a) for a in ips)
        flags = 0x8180 if name in ADDRS else 0x8183
        s.sendto(q[:2] + struct.pack("!HHHHH", flags, 1, len(ips), 0, 0) + q[12:end] + rr, who)


class Lists(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        asked.append(self.path)
        self.close_connection = True
        mode = "slow" if self.path == "/slow" else answer["mode"]
        body, extra = LIST.encode(), {}
        if mode == "interim":  # in one TLS record
            self.wfile.write(b"HTTP/1.1 100\n\n" * 1150)
            return
        if mode == "page":
            body = b"<!DOCTYPE html>\n<html><body><h1>We are back soon</h1></body></html>\n"
        elif mode == "gzip":
            body, extra = gzip.compress(body), {"Content-Encoding": "gzip"}
        elif self.path == "/one":
            body = b"one.example\n"
        self.send_response(200)
        for k, v in {"Content-Length": str(len(body)), "ETag": '"%s"' % mode, **extra}.items():
            self.send_header(k, v)
        self.end_headers()
        if mode == "slow":
            self.wfile.write(body[:1000])
            slow_ends.wait(100)
            body = body[1000:]
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *a):  # a connection the router gave up
        pass


def https(cert):
    s = Server(("127.0.0.1", https_port), Lists)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("%s/%s.pem" % (work, cert), "%s/%s.key" % (work, cert))
    s.socket = tls.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return tls


def ntp(go):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    try:
        s.bind(("0.0.0.0", 123))  # 127.0.0.1 alone needs root here
    except OSError as e:
        invalid("no NTP server: port 123: %s" % e)

    def run():
        while True:
            q, who = s.recvfrom(512)
            if who[0] != "127.0.0.1" or not go.is_set():
                continue
            now = struct.pack("!Q", int((time.time() + 2208988800) * 2**32))
            s.sendto(struct.pack("!BBbbII4s", 0x24, 2, 6, -20, 0, 0, b"TEST") + now + q[40:48] + now + now, who)

    threading.Thread(target=run, daemon=True).start()


def console():
    return open("%s/%s.log" % (work, part), "rb").read().decode("latin1").replace("\r", "")


def check(name, ok, got=""):
    global failed
    failed |= not ok
    print("  [PASS] " + name if ok else "  [FAIL] %s%s" % (name, " (%s)" % (got,) if got != "" else ""), flush=True)


def invalid(why):
    print("  [INVALID] " + why)
    sys.stdout.flush()
    os._exit(2)


def api(method, path, body=None):
    c = http.client.HTTPConnection("127.0.0.1", api_port, timeout=5)
    try:
        c.request(method, path, body, {"Authorization": "Basic " + base64.b64encode(b"admin:test").decode(), "Content-Type": "application/toml"})
        r = c.getresponse()
        return r.status, r.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as e:
        return 0, str(e)
    finally:
        c.close()


def block():
    code, t = api("GET", "/api/status")
    return json.loads(t)["dns"]["block"] if code == 200 else None


def source(i=1):
    b = block()
    return b["sources"][i] if b and len(b["sources"]) > i else {}


def until(secs, f):
    """The first true answer of f within secs, else its last."""
    end = time.monotonic() + secs
    while not (r := f()) and time.monotonic() < end:
        time.sleep(0.25)
    return r


def state(want, secs, i=1):
    return until(secs, lambda: source(i).get("state") == want)


def verdict(name):
    code, t = api("GET", "/api/dns/block/test?name=" + name)
    return json.loads(t).get("verdict") if code == 200 else "HTTP %d" % code


def save(**change):
    code, t = api("POST", "/api/config", config(**change))
    if code != 200:
        invalid("the config was not saved: %d %s" % (code, t[:200]))
    api("POST", "/api/config/confirm")


def config(urls=("https://lists.isp.example:%d/list" % https_port,), refresh=24, wan="10.0.2.15", ca="ca", allow=()):
    t = 'version = 2\n\n[wan]\nmode = "static"\n[wan.static]\nipv4 = "%s/24"\ngateway = "10.0.2.2"\n' % wan
    t += '\n[time]\nntp_servers = [%s]\n' % ('"10.0.2.2"' if part == "clock" else "")
    t += '\n[[network]]\nname = "lan"\nipv4 = "192.168.1.1/24"\n'
    t += '\n[dns]\nrebind_protection = false\nupstreams = ["10.0.2.2:%d"]\ntls_ca = """\n%s"""\n' % (dns_port, open("%s/%s.pem" % (work, ca)).read())
    t += "\n[dns.block]\nrefresh_hours = %d\nallow = %s\n" % (refresh, json.dumps(list(allow)))
    return t + "".join('\n[[dns.blocklist]]\nurl = "%s"\n' % u for u in urls)


FIRST = {"addresses": dict(urls=("https://two.isp.example:%d/list" % https_port,)), "settings": dict(refresh=168, ca="other")}
if __name__ == "__main__":
    if api_port == 0:  # only the config the router starts with
        print(config(**FIRST.get(part, {})))
        sys.exit(0)
    print("== " + part, flush=True)
    go = threading.Event()
    threading.Thread(target=dns, daemon=True).start()
    if part == "interim":
        answer["mode"] = "interim"
    elif part == "wan":
        answer["mode"] = "slow"
    elif part == "clock":
        ntp(go)
    tls = https("expired" if part == "clock" else "srv")
    open("%s/%s.ready" % (work, part), "w").close()
    if not until(90, lambda: block() is not None):
        invalid("no web interface: " + console()[-300:])
    begun = time.monotonic()

    if part == "interim":
        until(30, lambda: source().get("failed") or console().count("leatos ") > 1 or "panick" in console() or None)
        time.sleep(1)
        if not asked:
            invalid("the list was never asked for: " + console()[-300:])
        s = source()
        check("a flood of 1xx heads is refused, the router runs on", s.get("state") == "failed", s or console()[-200:])
        answer["mode"] = "good"
        api("POST", "/api/dns/block/update")
        check("  ... and the next answer is taken", state("loaded", 20), source())
    elif part == "wan":
        if not until(20, lambda: asked and source().get("state") == "fetching"):
            invalid("no download began (%s)" % source())
        answer["mode"] = "good"  # for the next one, which may come before the save's answer
        save(wan="10.0.2.16")
        ok = state("loaded", 25)
        s = source()
        check("the WAN's address changes during a download: it starts again at once", ok and len(asked) == 2, (asked, s))
        check("  ... and does not count as a failure of the server", s.get("failed") == 0, s)
    elif part == "addresses":
        ok = state("loaded", 45)
        check("the first address is dead: the second serves the list", ok, source())
        save(urls=("https://dead.isp.example:%d/list" % https_port,))
        check("control: only a dead address fails", state("failed", 45), source())
    elif part == "keep":
        if not state("loaded", 25):
            invalid("the list did not load (%s)" % source())
        n = source()["entries"]
        for mode, word in (("page", "no names"), ("gzip", "gzip")):
            answer["mode"] = mode
            api("POST", "/api/dns/block/update")
            state("failed", 15)
            s = source()
            check("answer 200 with %s: refused, the names stay" % mode, s["state"] == "failed" and s["entries"] == n, s)
            check("  ... and the reason says so", word in str(s["error"]), s["error"])
            check("  ... still blocked", verdict("n1.ads.example") == "blocked")
        answer["mode"] = "good"
        api("POST", "/api/dns/block/update")
        check("a good answer again", state("loaded", 15), source())
    elif part == "settings":
        if not state("failed", 25):
            invalid("the wrong CA did not fail the list (%s)" % source())
        save(refresh=168)
        check("the right dns.tls_ca: the failed list loads at once", state("loaded", 15), source())
        if source().get("state") != "loaded":
            api("POST", "/api/dns/block/update")
            state("loaded", 15)
        far = source()["next_in_secs"]
        save(refresh=1)
        near = source()["next_in_secs"]
        check("refresh_hours 168 -> 1: due within the hour", far > 500000 and near <= 3960, "%s -> %s" % (far, near))
        urls = ("https://lists.isp.example:%d/list" % https_port, "https://lists.isp.example:%d/slow" % https_port)
        if verdict("n1.ads.example") != "blocked":
            invalid("n1.ads.example is not blocked")
        save(refresh=1, urls=urls, allow=("n1.ads.example",))
        ok = until(8, lambda: verdict("n1.ads.example") == "allowed")
        check("an allow entry counts while a new list still downloads", ok, verdict("n1.ads.example"))
        if source(2).get("state") != "fetching":
            invalid("the new list was not downloading (%s)" % source(2))
        slow_ends.set()
        check("  ... which then loads", state("loaded", 15, 2), source(2))
    elif part == "clock":
        if not state("loaded", 30):
            invalid("the list with the expired certificate was not taken before the time was known (%s)" % source())
        time.sleep(max(0, os.stat(work + "/expired.pem").st_mtime + 27 - time.time()))  # it has expired
        go.set()
        if not until(75, lambda: json.loads(api("GET", "/api/status")[1] or "{}").get("time", {}).get("utc")):
            invalid("NTP was not answered")
        ok = until(20, lambda: "certificate" in str(source().get("error")).lower() or "expired" in str(source().get("error")).lower())
        check("fetched before the time was known: again after it, dates checked", ok, source())
        tls.load_cert_chain(work + "/srv.pem", work + "/srv.key")
        api("POST", "/api/dns/block/update")
        check("  ... and with a valid certificate in full, without a 304", state("loaded", 20) and source()["not_modified"] == 0, source())
        n = len(asked)
        time.sleep(3)
        check("  ... once", len(asked) == n, asked)
    bad = [l for l in console().split("\n") if "PANIC" in l or "panicked" in l or "(guard page)" in l]
    check("the router did not crash", not bad, bad[:1])
    sys.stdout.flush()
    os._exit(1 if failed else 0)
