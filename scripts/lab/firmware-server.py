#!/usr/bin/env python3
"""Ubiquiti's list of firmware for scripts/unifi-test.sh, over HTTPS.

firmware-server.py PORT CERT KEY VERSION: says that VERSION (v7.99.1+1) is the newest release of
whatever model is asked about. Prints each request's path.
"""
import http.server
import json
import ssl
import sys
import urllib.parse


class List(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        print(self.path, flush=True)
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        asked = dict(f.split("~~")[1:] for f in query.get("filter", []))
        firmware = {"channel": asked.get("channel"), "platform": asked.get("platform"),
                    "created": "2027-01-05T10:00:00Z", "version": sys.argv[4]}
        body = json.dumps({"_embedded": {"firmware": [firmware]}}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), List)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.minimum_version = ssl.TLSVersion.TLSv1_2
tls.load_cert_chain(sys.argv[2], sys.argv[3])
server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
server.serve_forever()
