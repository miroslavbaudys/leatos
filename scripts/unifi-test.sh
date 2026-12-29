#!/usr/bin/env bash
# Adopting a UniFi device and keeping it (docs/unifi-devices.md §7): a leatos
# with a store, and `unifi-tool fake` on its LAN as a USC-8 that takes a key.
#
#   scripts/unifi-test.sh
#   LAB_VERBOSE=1 ...              print the consoles
#   UNIFI_TEST_MODEL="USL16LPB 16 8" ...   another model instead: code, ports, ports with PoE
#                                  (one leatos was never tried with: `TESTED` in unifi-control)
#   UNIFI_TEST_TAKE=1 ...          a switch of another controller, taken over with its key
#   LEATOS_ARCH, QEMU_STORE_BUS, QEMU_NIC, QEMU_SMP, QEMU_ACCEL as scripts/qemu-run.sh
#
# Adopt: nothing is adopted by itself; needs a login; only a device seen in
#   factory state; its key is in the store with the answer, and in no status,
#   log or console.
# How much goes through it: the speeds of the device's counters, down and up as seen from the router.
# What went through it before (access point): kept over a restart, off the disk and forgotten when told
#   to be (controls: not known from before the start, gone after a restart then).
# Newer firmware (docs/unifi-devices.md §34): a list of our own (lab/firmware-server.py; Ubiquiti is
#   never asked) has a newer version: said, and that leatos was not tried with it; asked once.
#   Controls: off, nothing is asked or said; with a certificate the router does not trust, neither.
# Restart (power cut): still adopted, with the same key.
# Backup: restored on another router with an empty store, the device is that
#   one's.
# Configure: a device is sent nothing until the config names it; then its
#   ports in the router's networks, and a login; the uplink port is refused; a
#   failed one is not sent again. Controls: a port without its own setting has
#   none in what is sent, and the refused configuration never arrives.
# Move: a switch gets its own address in a tagged network only once it hears
#   the router there (control: nothing sent before that), for which the
#   router sends ARP requests (read from the wire; control: none before), and
#   a confirmation from the old network does not count.
# Forget: the device goes back to factory state, then leaves the list and the
#   store.
# Another model (UNIFI_TEST_MODEL): sent nothing until it is allowed; then the
#   defaults first, for every port it has, and the port settings only once
#   every port is back (control: a port without its link holds them up); PoE off.
# Access point (UNIFI_TEST_MODEL="U7UKU 0 0"): its Wi-Fi in the status, also
#   after a report about an event, which names none (control, by hand:
#   `Control::inform` that keeps nothing fails it). Sent nothing until its
#   model is allowed and, as another one hangs on it by radio, the mesh link is
#   given (controls); then the defaults, then its networks, each in its VLAN,
#   which it reports; passwords in no status, config, log or console, kept by
#   a save without them, and a network without one never sent.
# Take over (UNIFI_TEST_TAKE): nothing without its key, or with a wrong one
#   (control); then ours, its old settings read into ports (changes
#   nothing), and sent nothing until the config names it; the port
#   settings at once, only when it hears the router (control: not before); a
#   port that does not come back is named; a USW Flex (UNIFI_TEST_MODEL="USF5P
#   5 4") is sent no spanning tree (control: any other is);
#   its key is in no status or log.
#   An access point (UNIFI_TEST_MODEL="UAP6MP 0 0"): its old Wi-Fi settings
#   read (one with another encryption left out, with a note), saved and sent.
#   UNIFI_TEST_RADIO=1 too (model "U7UKU 0 0"): it has no cable but hangs on another one; sent
#   nothing without Mesh Connect (control), and with it still there after.
# Others with its address, and a restart (UNIFI_TEST_GUARD=1, 2 minutes): reports nobody can open add
#   no traffic (control: its own do); the factory key alone makes no reset; a client kept away is let
#   in after a power cut, without a history (control: not again at the next start).
# A move that is not taken (UNIFI_TEST_STAYS=1, 5 minutes): sent three times, then it failed.
# A weak client (UNIFI_TEST_ROAM=1, 7 minutes): two access points; the client was heard well at one
#   and is weak at the other: disconnected there once after 5 minutes (control: not after 4).
# Problems (UNIFI_TEST_WARN=1, 6 minutes): a port's errors and lost links, a restart by itself, a
#   silent device: each said once and over again (controls: what was counted before, a few more, a
#   restart asked for, 2 minutes of silence).
# A channel others use a lot (UNIFI_TEST_CHANNEL=1, 5 minutes): the record of a busy day is put on
#   the disk; another channel goes out at night, once, and is kept over a restart (controls: not by
#   day, nor when only radios on automatic may be changed and one is set); off: the config's again.
# Control (run here): with the stored keys destroyed the same device is not
#   ours after the restart.
set -euo pipefail
cd "$(dirname "$0")/.."
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)

ARCH="${LEATOS_ARCH:-aarch64}"
PORT="${STORE_TEST_PORT:-18081}"
INFORM="${UNIFI_TEST_PORT:-18084}"
# Raw frames on the LAN, for an access point's second address.
HUB=$((INFORM + 20000))
# The list of firmware.
LIST=$((INFORM + 10000))
read -r MODEL PORTS POE <<<"${UNIFI_TEST_MODEL:-USC8 8 0}"
TAKE="${UNIFI_TEST_TAKE:-0}"
RADIO="${UNIFI_TEST_RADIO:-0}"
[[ "$TAKE" == 0 ]] || read -r MODEL PORTS POE <<<"${UNIFI_TEST_MODEL:-US8P60 8 4}"
URL="http://127.0.0.1:$PORT"
MAC=02:00:00:00:00:08
WORK="$(mktemp -d -t leatos-unifi.XXXXXX)"
LOG=
QPID=
FPID=
VPID=
LPID=
stop() {
  if [[ -n "$QPID" ]]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; fi
  QPID=
  if [[ "${LAB_VERBOSE:-0}" == 1 && -n "$LOG" && -f "$LOG" ]]; then sed 's/^/  | /' "$LOG" >&2; fi
}
cleanup() {
  stop
  if [[ -n "$VPID" ]]; then kill "$VPID" 2>/dev/null || true; wait "$VPID" 2>/dev/null || true; fi
  if [[ -n "$FPID" ]]; then kill "$FPID" 2>/dev/null || true; wait "$FPID" 2>/dev/null || true; fi
  if [[ -n "$LPID" ]]; then kill "$LPID" 2>/dev/null || true; wait "$LPID" 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
FAILED=0
check() { # name expected actual
  if [[ "$2" == "$3" ]]; then echo "  [PASS] $1"; else echo "  [FAIL] $1: expected '$2', got '$3'"; FAILED=1; fi
}

echo "== build ($ARCH)"
cargo build -p leatos-kernel --target "$ARCH-unknown-none" --release --quiet
cp "$CARGO_OUT/$ARCH-unknown-none/release/leatos" "$WORK/leatos.elf"
cargo build -p leatstore -p unifi-tool --release --quiet
LEATSTORE="$CARGO_OUT"/release/leatstore

# The host is 10.0.2.2 for the router's WAN.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$WORK/ca.key" -out "$WORK/ca.pem" -days 30 \
  -subj "/CN=leatos test CA" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$WORK/list.key" -out "$WORK/list.csr" -subj "/CN=list" 2>/dev/null
printf 'subjectAltName=IP:10.0.2.2\nbasicConstraints=CA:FALSE\n' >"$WORK/ext.cnf"
openssl x509 -req -in "$WORK/list.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial -days 30 \
  -extfile "$WORK/ext.cnf" -out "$WORK/list.pem" 2>/dev/null
python3 -I scripts/lab/firmware-server.py "$LIST" "$WORK/list.pem" "$WORK/list.key" v7.99.1+1 >"$WORK/list.log" 2>&1 &
LPID=$!

# boot IMG NAME: start, wait for the API. The device reaches lan0 through
# QEMU: 127.0.0.1:$INFORM is the router's 192.168.1.1:8080.
boot() {
  LOG="$WORK/$2.log"
  env QEMU_STORE="$1" QEMU_NET=user QEMU_LAN_HUB="$HUB" QEMU_PCAP_DIR="$WORK/pcap" QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80" \
    QEMU_LAN_USER="net=192.168.1.0/24,host=192.168.1.2,hostfwd=tcp:127.0.0.1:$INFORM-192.168.1.1:8080" \
    QEMU_APPEND="mgmt=wan mgmt_pass=test unifi_firmware=https://10.0.2.2:$LIST ${MORE_ARGS:-}" scripts/qemu-run.sh "$WORK/leatos.elf" >"$LOG" 2>&1 &
  QPID=$!
  local i
  for i in $(seq 1 120); do
    curl -s -m 2 -u "$AUTH" -o /dev/null "$URL/api/status" && return 0
    sleep 1
  done
  echo "  [FAIL] $2: no web interface"; tail -20 "$LOG"; exit 1
}
AUTH=admin:test
code() { curl -s -m 30 -o "$WORK/resp" -w '%{http_code}' "$@" || true; }
act() { code -u "$AUTH" -X POST "$URL/api/unifi/$1?mac=$2"; }
# Where the device is: "waiting factory=true", "adopted", ..., or "-".
where() {
  curl -s -m 5 -u "$AUTH" -o "$WORK/status" "$URL/api/status" || true
  python3 -I - "$WORK/status" "$MAC" <<'PY' 2>/dev/null || echo "no status"
import json, sys
u = json.load(open(sys.argv[1]))["unifi"]
out = [d["state"] + ("" if d["seen_s"] is not None else " unseen") for d in u["devices"] if d["mac"] == sys.argv[2]]
out += ["waiting factory=" + str(d["factory"]).lower() for d in u["waiting"] if d["mac"] == sys.argv[2]]
print("; ".join(out) or "-")
PY
}
# wait_where SECONDS STATE: prints STATE, or where it is instead at the end.
wait_where() {
  local i w=
  for i in $(seq 1 "$1"); do
    w="$(where)"
    [[ "$w" == "$2" ]] && break
    sleep 1
  done
  echo "$w"
}
# The stored record as hex: a count, then MAC, flags, key per device.
record() { "$LEATSTORE" get "$1" unifi 2>/dev/null | xxd -p | tr -d '\n' || true; }

cat >"$WORK/config.toml" <<TOML
version = 2

[unifi]
enabled = true

[dns]
tls_ca = """
$(cat "$WORK/ca.pem")
"""
TOML
"$LEATSTORE" create "$WORK/a.img" --mib 32 --data-mib 300 >/dev/null # with room for the client history
"$LEATSTORE" put "$WORK/a.img" config "$WORK/config.toml" >/dev/null
"$LEATSTORE" create "$WORK/b.img" --mib 32 >/dev/null

# The configuration's state and why, or the ports.
config() {
  curl -s -m 5 -u "$AUTH" -o "$WORK/status" "$URL/api/status" || true
  python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1]))["unifi"]["devices"][0]
print(d["config"] if sys.argv[2] == "state" else d["problem"] if sys.argv[2] == "why" else len(d["ports"]))' "$WORK/status" "$1" 2>/dev/null || echo "no status"
}
wait_config() {
  local i s=
  for i in $(seq 1 "$1"); do s="$(config state)"; echo "$s" >>"$WORK/states"; [[ "$s" == "$2" ]] && break; sleep 1; done
  echo "$s"
}
sent() { grep -c '^fake: a configuration' "$WORK/fake.log" || true; }
has() { grep -c "^$1\$" "$WORK/fake.log" || true; }
# PORTS (TOML) [more of [unifi]]: saves it, prints the status.
save() {
  cat >"$WORK/new.toml" <<TOML
version = 2
[[network]]
name = "lan"
ipv4 = "192.168.1.1/24"
[[network]]
name = "iot"
vlan = 20
ipv4 = "192.168.20.1/24"
zone = "devices"
[[zone]]
name = "devices"
input = "drop"
allow = ["dhcp", "dns", "unifi"]
[unifi]
enabled = true
$2
[[unifi.device]]
mac = "$MAC"
$1
TOML
  [[ -z "${3:-}" ]] || sed -i.bak "s/^mac = .*/&\\"$'\n'"management = \"$3\"/" "$WORK/new.toml"
  code -u "$AUTH" -X POST -H 'Content-Type: application/toml' --data-binary @"$WORK/new.toml" "$URL/api/config"
}

if [[ "${UNIFI_TEST_GUARD:-0}" == 1 ]]; then
  echo "== others with the device's address, and what a restart must not forget (two minutes)"
  phone='client=02:00:00:00:01:01'
  boot "$WORK/a.img" guard
  "$CARGO_OUT"/release/unifi-tool fake --to "127.0.0.1:$INFORM" --mac "$MAC" --model U7UKU --secs 1200 >"$WORK/fake.log" 2>&1 &
  FPID=$!
  check "adopted" "200 adopted" "$(wait_where 30 "waiting factory=true" >/dev/null; act adopt "$MAC") $(wait_where 30 adopted)"
  ADOPTED=$SECONDS
  # Seconds of traffic counted, and how many too many.
  counted() { code -u "$AUTH" "$URL/api/unifi/traffic?mac=$MAC&range=day" >/dev/null; python3 -I -c 'import json,sys
print(sum(s[1] for s in json.load(open(sys.argv[1]))["steps"]))' "$WORK/resp" 2>/dev/null || echo 0; }
  for _ in $(seq 1 40); do [[ "$(counted)" -ge 10 ]] && break; sleep 1; done
  check "its traffic is counted (control)" yes "$([[ "$(counted)" -ge 10 ]] && echo yes || counted)"
  # A header with its address and nothing to open.
  python3 -I - "$INFORM" "$WORK/refused" <<'PY'
import socket, struct, sys, time
p = b"TNBU" + struct.pack("!I", 0) + bytes([2, 0, 0, 0, 0, 8]) + struct.pack("!H", 9) + bytes(16) + struct.pack("!II", 1, 32) + bytes(32)
n = 0
for _ in range(200):
    try:  # one too many at once is closed
        s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5)
        s.sendall(b"POST /inform HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(p) + p)
        n += b" 404 " in s.recv(200)
        s.close()
    except OSError:
        pass
    time.sleep(0.05)
    if n == 60:
        break
open(sys.argv[2], "w").write(str(n))
PY
  N="$(counted)"
  check "60 reports nobody can open: no traffic counted for them" "60 yes" "$(cat "$WORK/refused") $([[ "$N" -le $((SECONDS - ADOPTED + 5)) ]] && echo yes || echo "$N s of $((SECONDS - ADOPTED))")"
  "$CARGO_OUT"/release/unifi-tool fake --to "127.0.0.1:$INFORM" --mac "$MAC" --model U7UKU --secs 10 >"$WORK/thief.log" 2>&1 &
  VPID=$!
  SAW="$(for _ in $(seq 1 30); do where; sleep 0.2; done | sort -u | tr '\n' ' ')"
  check "another one with its address and the factory key: not taken for a reset, not adopted" "adopted  409 0" \
    "$SAW $(act adopt "$MAC") $(grep -c '^fake: a key' "$WORK/thief.log" || true)"
  wait "$VPID" 2>/dev/null || true; VPID=
  echo "== a client is kept away, and the router restarts"
  check "no history of clients is kept" 200 "$(printf 'version = 2\n[unifi]\nenabled = true\nhistory_days = 0\n' >"$WORK/new.toml"; code -u "$AUTH" -X POST -H 'Content-Type: application/toml' --data-binary @"$WORK/new.toml" "$URL/api/config")"
  said() { grep -c "^fake: $1 02:00:00:00:01:01\$" "$WORK/fake.log" || true; }
  check "kept away" "200 1 0" "$(code -u "$AUTH" -X POST "$URL/api/unifi/away?mac=$MAC&$phone") $(for _ in $(seq 1 10); do [[ "$(said block-sta)" == 1 ]] && break; sleep 0.5; done; said block-sta) $(sleep 1; said unblock-sta)"
  stop # as a power cut
  boot "$WORK/a.img" guard2
  # Said twice, should one be lost: the answer to a report that waited in QEMU for a slow boot is.
  for _ in $(seq 1 30); do [[ "$(said unblock-sta)" == 2 ]] && break; sleep 1; done
  N="$(said unblock-sta)"
  check "after a power cut: let in again" yes "$([[ "$N" == 2 || "$N" == 1 && "$(grep -c '^fake: no answer' "$WORK/fake.log")" != 0 ]] && echo yes || echo "$N times")"
  sleep 2; stop
  boot "$WORK/a.img" guard3
  check "  ... and not at the next start (control)" "adopted $N" "$(wait_where 30 adopted) $(sleep 8; said unblock-sta)"
  stop
  [[ "$FAILED" == 0 ]] && echo "UNIFI TEST ($ARCH, guard): PASS" || { echo "UNIFI TEST ($ARCH, guard): FAIL"; exit 1; }
  exit 0
fi
if [[ "${UNIFI_TEST_STAYS:-0}" == 1 ]]; then
  echo "== an access point that does not take the move to another network (4 minutes: three sends, a minute apart)"
  boot "$WORK/a.img" stays
  "$CARGO_OUT"/release/unifi-tool fake --to "127.0.0.1:$INFORM" --mac "$MAC" --model U7UKU --stays --secs 1200 >"$WORK/fake.log" 2>&1 &
  FPID=$!
  check "adopted" "200 adopted" "$(wait_where 30 "waiting factory=true" >/dev/null; act adopt "$MAC") $(wait_where 30 adopted)"
  echo on >"$WORK/second"
  python3 -I scripts/lab/vlan-client.py "$HUB" "$MAC" 20 "$WORK/second" >"$WORK/vlan.log" 2>&1 &
  VPID=$!
  W='untested = true
mesh_parent = true
[[unifi.wifi]]
ssid = "Home"
password = "correct horse"'
  moves() { grep -c '^fake: a move, not taken' "$WORK/fake.log" || true; }
  check "its management network changes: sent" "200" "$(save "$W" 'country = "CZ"' iot)"
  for _ in $(seq 1 40); do [[ "$(moves)" != 0 ]] && break; sleep 1; done
  T=$SECONDS; : >"$WORK/states"
  check "not taken: failed after 3 minutes" failed "$(wait_config 230 failed)"
  check "  ... sent three times, nothing else said meanwhile" "3 failed sent " "$(moves) $(sort -u "$WORK/states" | tr '\n' ' ')"
  check "  ... and the page says why; not sent again" "it did not report from iot within 3 minutes 3" "$(config why) $(sleep 15; moves)"
  stop
  [[ "$FAILED" == 0 ]] && echo "UNIFI TEST ($ARCH, stays): PASS" || { echo "UNIFI TEST ($ARCH, stays): FAIL"; exit 1; }
  exit 0
fi
if [[ "${UNIFI_TEST_ROAM:-0}" == 1 ]]; then
  echo "== a weak client connects again (docs/unifi-devices.md §24); takes the rules' 5 minutes"
  # Two access points; $WORK/phone1 and 2: how each hears the client, since when.
  NEAR=02:00:00:00:00:0a; FAR=02:00:00:00:00:0b; NOW="$(date +%s)"
  below() { # DBM (0: off)
    printf 'version = 2\n[unifi]\nenabled = true\n%s\n' "$([[ "$1" == 0 ]] || echo "reconnect_below = $1")" >"$WORK/new.toml"
    code -u "$AUTH" -X POST -H 'Content-Type: application/toml' --data-binary @"$WORK/new.toml" "$URL/api/config"
  }
  kicks() { grep -c '^fake: kick-sta 02:00:00:00:01:01' "$WORK/fake$1.log" || true; }
  tries() { code -u "$AUTH" "$URL/api/unifi/clients?mac=02:00:00:00:01:01" >/dev/null; python3 -I -c 'import json,sys
print(*[(t["from"], t["signal"], t["hope"], t["hoped"], t["outcome"]) for t in json.load(open(sys.argv[1]))["tries"]] or ["none"])' "$WORK/resp" 2>&1 | tail -1; }
  echo "-55 $((NOW - 7200))" >"$WORK/phone1"; : >"$WORK/phone2"
  boot "$WORK/a.img" roam
  for n in 1 2; do
    "$CARGO_OUT"/release/unifi-tool fake --to "127.0.0.1:$INFORM" --mac "$([[ "$n" == 1 ]] && echo "$NEAR" || echo "$FAR")" --model U7UKU --phone "$WORK/phone$n" --secs 1200 >"$WORK/fake$n.log" 2>&1 &
    [[ "$n" == 1 ]] && FPID=$! || VPID=$!
  done
  MAC=$NEAR; check "one adopted" "200 adopted" "$(wait_where 30 "waiting factory=true" >/dev/null; act adopt "$MAC") $(wait_where 30 adopted)"
  MAC=$FAR; check "the other too" "200 adopted" "$(wait_where 30 "waiting factory=true" >/dev/null; act adopt "$MAC") $(wait_where 30 adopted)"
  check "saved: below -75 dBm" 200 "$(below -75)"
  sleep 12 # heard well at the first one
  : >"$WORK/phone1"; echo "-82 $(date +%s)" >"$WORK/phone2"; T=$SECONDS
  sleep 240
  check "weak for 4 minutes: left alone (control)" "0 0 none" "$(kicks 1) $(kicks 2) $(tries)"
  for _ in $(seq 1 150); do [[ "$(kicks 2)" != 0 ]] && break; sleep 1; done
  check "after 5: disconnected there, once, for the one that heard it well" "0 1 yes ('$FAR', -82, '$NEAR', -55, 'open')" \
    "$(kicks 1) $(kicks 2) $([[ $((SECONDS - T)) -ge 290 ]] && echo yes || echo $((SECONDS - T))) $(tries)"
  : >"$WORK/phone2"; echo "-56 $(date +%s)" >"$WORK/phone1"
  sleep 25
  check "it moved: nobody asked again" "0 1" "$(kicks 1) $(kicks 2)"
  check "  ... in the log, and off again" "1 200" "$(grep -c 'reconnects: -82 dBm at fake, -55 dBm at fake before' "$LOG" || true) $(below 0)"
  stop
  [[ "$FAILED" == 0 ]] && echo "UNIFI TEST ($ARCH, roam): PASS" || { echo "UNIFI TEST ($ARCH, roam): FAIL"; exit 1; }
  exit 0
fi
if [[ "${UNIFI_TEST_CHANNEL:-0}" == 1 ]]; then
  echo "== another channel at night (docs/unifi-devices.md §28), and the light (§29)"
  # 24 hours on channel 11, 80 % by others.
  python3 -I - "$WORK/air.bin" <<'PY'
import struct, sys, time
now = int(time.time())
rows = b"".join(struct.pack("<IBBBBH", now - 3600 * h, 11, 20, 90, 80, 360) for h in range(24, 0, -1))
open(sys.argv[1], "wb").write(struct.pack("<H", 1) + bytes([2, 0, 0, 0, 0, 8, 0]) + struct.pack("<H", 24) + rows)
PY
  "$LEATSTORE" data put "$WORK/a.img" air 1 "$WORK/air.bin" >/dev/null
  # chosen: what is thought of the 2.4 GHz radio, and the changes.
  chosen() { code -u "$AUTH" "$URL/api/unifi/air" >/dev/null; python3 -I -c 'import json,sys
a = json.load(open(sys.argv[1])); print(*[(w["why"], w.get("to")) for w in a["choose"] if w["band"] == "ng"], *[(c["from"], c["to"], c["before"], c["outcome"]) for c in a["changes"]])' "$WORK/resp" 2>&1 | tail -1; }
  state() { where >/dev/null; python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["unifi"]["devices"][0]["config"])' "$WORK/status" 2>/dev/null || echo "no status"; }
  wait_state() { local i s=; for i in $(seq 1 "$1"); do s="$(state)"; [[ "$s" == "$2" ]] && break; sleep 1; done; echo "$s"; }
  last() { sed -n 's/^radio.1.channel=//p' "$WORK/fake.log" | tail -1; }
  sends() { grep -c '^radio.1.channel=' "$WORK/fake.log" || true; }
  # CHANNEL (a TOML line) CHOOSE
  put() { save "untested = true
${LIGHTS:-}
mesh_parent = true
[[unifi.device.radio]]
band = \"2.4\"
$1
[[unifi.wifi]]
ssid = \"Home\"
password = \"correct horse\"" "country = \"CZ\"
$2"; }
  AUTO='choose_channels = "automatic"'
  MORE_ARGS="unifi_night=0-0"; boot "$WORK/a.img" day
  "$CARGO_OUT"/release/unifi-tool fake --to "127.0.0.1:$INFORM" --mac "$MAC" --model U7UKU --secs 1200 >"$WORK/fake.log" 2>&1 &
  FPID=$!
  check "adopted" "200 adopted" "$(wait_where 30 "waiting factory=true" >/dev/null; act adopt "$MAC") $(wait_where 30 adopted)"
  check "set to automatic, the router may choose" "200 applied" "$(put 'power = "low"' "$AUTO") $(wait_state 60 applied)"
  WAS="$(last)"
  check "busy: another channel is planned, not the neighbour's" "('next', 1)" "$(for _ in $(seq 1 20); do [[ "$(chosen)" == *next* ]] && break; sleep 1; done; chosen)"
  N="$(sends)"; sleep 70
  check "not by day (control)" "('next', 1) $N" "$(chosen) $(sends)"
  stop
  MORE_ARGS="unifi_night=0-24"; boot "$WORK/a.img" set
  check "at night, but a channel is set and only automatic ones may change: nothing (control)" "200 applied ('set', None) 11" \
    "$(put 'channel = 11' "$AUTO") $(sleep 12; wait_state 30 applied) $(sleep 65; chosen) $(last)"
  check "automatic again: it gets the other channel" "200 1 ('trying', None) (11, 1, 80, 'open')" \
    "$(put 'power = "low"' "$AUTO") $(for _ in $(seq 1 100); do [[ "$(last)" == 1 ]] && break; sleep 1; done; last) $(chosen)"
  check "  ... in the log, and its power as set" "1 applied" "$(tr -d '\r' <"$LOG" | grep -c '2.4 GHz: channel 1 instead of 11, which others used 80 % of the time$' || true) $(wait_state 30 applied)"
  N="$(sends)"
  stop
  boot "$WORK/a.img" again
  check "after a restart: still, and not sent again" "applied $N 1 ('trying', None) (11, 1, 80, 'open')" "$(sleep 25; wait_state 30 applied) $(sends) $(last) $(chosen)"
  check "  ... from the disk, which the status lists" air "$(where >/dev/null; python3 -I -c 'import json,sys
print(*[a["name"] for a in json.load(open(sys.argv[1]))["data"]["areas"] if a["name"] == "air" and a["used_bytes"] > 0])' "$WORK/status")"
  check "off: as the config says" "200 yes " "$(put 'power = "low"' '') $(for _ in $(seq 1 90); do [[ "$(last)" == "$WAS" ]] && break; sleep 1; done; [[ "$(last)" == "$WAS" && "$WAS" != 1 ]] && echo yes || last) $(chosen)"
  lights() { sed -n 's/^fake: lights //p' "$WORK/fake.log" | tail -1; }
  wait_lights() { local i; for i in $(seq 1 60); do [[ "$(lights)" == "$1" ]] && break; sleep 1; done; lights; }
  check "its light is on (control)" true "$(lights)"
  LIGHTS="leds = false"
  check "off: sent, and applied" "200 false applied" "$(put 'power = "low"' '') $(wait_lights false) $(sleep 12; wait_state 60 applied)"
  LIGHTS=
  check "on again" "200 true applied" "$(put 'power = "low"' '') $(wait_lights true) $(sleep 12; wait_state 60 applied)"
  stop
  [[ "$FAILED" == 0 ]] && echo "UNIFI TEST ($ARCH, channel): PASS" || { echo "UNIFI TEST ($ARCH, channel): FAIL"; exit 1; }
  exit 0
fi
if [[ "${UNIFI_TEST_WARN:-0}" == 1 ]]; then
  echo "== problems (docs/unifi-devices.md §25); takes the 3 minutes until a device counts as gone"
  # $WORK/port1: damaged packets and lost links of port 1, and the uptime.
  problems() { where >/dev/null; python3 -I -c 'import json,sys
print(*["%s:%d:%d:%s" % (p["what"], p["port"], p["a"], "now" if p["to_s"] is None else "over") for p in json.load(open(sys.argv[1]))["unifi"]["problems"]] or ["none"])' "$WORK/status" 2>&1 | tail -1; }
  wait_problems() { # SECONDS EXPECTED
    local i p=
    for ((i = 0; i < $1; i++)); do p="$(problems)"; [[ "$p" == "$2" ]] && break; sleep 1; done; echo "$p"
  }
  switch_on() {
    "$CARGO_OUT"/release/unifi-tool fake --to "127.0.0.1:$INFORM" --port1 "$WORK/port1" --blocked "$WORK/blocked" $1 --secs 900 >>"$WORK/fake.log" 2>&1 &
    FPID=$!
  }
  echo "5000 180 90000" >"$WORK/port1"
  boot "$WORK/a.img" warn
  switch_on ""
  check "adopted" "200 adopted" "$(wait_where 30 "waiting factory=true" >/dev/null; act adopt "$MAC") $(wait_where 30 adopted)"
  check "what port 1 counted before is no problem (control)" none "$(sleep 12; problems)"
  echo "5009 183 90020" >"$WORK/port1"
  check "nor a few more (control)" none "$(sleep 12; problems)"
  echo "5020 184 90030" >"$WORK/port1"
  check "more than that: both, for port 1" "errors:1:20:now drops:1:4:now" "$(wait_problems 20 "errors:1:20:now drops:1:4:now")"
  echo "0 0 20" >"$WORK/port1"
  check "it restarted by itself" "errors:1:20:now drops:1:4:now restarted:0:90030:over" "$(wait_problems 20 "errors:1:20:now drops:1:4:now restarted:0:90030:over")"
  echo "0 0 9000" >"$WORK/port1"; sleep 12
  check "restarted from the page: no news (control)" "200 1" "$(act restart "$MAC") $(sleep 3; echo "0 0 20" >"$WORK/port1"; sleep 12; problems | grep -o restarted | wc -l | tr -d ' ')"
  DEV_KEY="$(record "$WORK/a.img")"; DEV_KEY="${DEV_KEY: -32}"
  kill "$FPID"; wait "$FPID" 2>/dev/null || true; FPID=; T=$SECONDS
  check "silent for 2 minutes: not yet (control)" 0 "$(sleep 120; problems | grep -c offline || true)"
  for _ in $(seq 1 90); do [[ "$(problems)" == *offline* ]] && break; sleep 1; done
  check "after 3: said" "offline:0:0:now yes" "$(problems | grep -o 'offline[^ ]*') $([[ $((SECONDS - T)) -ge 170 ]] && echo yes || echo $((SECONDS - T)))"
  switch_on "--key $DEV_KEY"
  for _ in $(seq 1 30); do [[ "$(problems)" == *offline:0:0:over* ]] && break; sleep 1; done
  check "it reports again: over" "offline:0:0:over" "$(problems | grep -o 'offline[^ ]*')"
  blocked() { problems | grep -o 'blocked[^ ]*' || echo none; }
  wait_blocked() { local i; for i in $(seq 1 "$1"); do [[ "$(blocked)" == "$2" ]] && break; sleep 1; done; blocked; }
  check "no port blocked so far (control)" none "$(blocked)"
  echo 1 >"$WORK/blocked"; T=$SECONDS
  check "a loop: said after a minute, not at once" "none blocked:1:0:now yes" "$(sleep 25; blocked) $(wait_blocked 70 blocked:1:0:now) $([[ $((SECONDS - T)) -ge 55 ]] && echo yes || echo $((SECONDS - T)))"
  : >"$WORK/blocked"
  check "  ... and over" "blocked:1:0:over" "$(wait_blocked 20 blocked:1:0:over)"
  check "  ... each in the log, when it began and when it was over" "1 1 1 1" "$(for t in 'fake, port 1: 20 damaged packets in an hour' 'fake: restarted by itself, up 90030 s before' 'fake: does not report' 'fake: does not report (over)'; do tr -d '\r' <"$LOG" | grep -c ": $t\$" || true; done | tr '\n' ' ' | sed 's/ $//')"
  stop
  [[ "$FAILED" == 0 ]] && echo "UNIFI TEST ($ARCH, warn): PASS" || { echo "UNIFI TEST ($ARCH, warn): FAIL"; exit 1; }
  exit 0
fi
if [[ "$TAKE" == 1 ]]; then
  echo "== take over"
  KEY=00112233445566778899aabbccddeeff
  take() { code -u "$AUTH" -X POST -H 'Content-Type: text/plain' --data-binary "$1" "$URL/api/unifi/take?mac=${2:-$MAC}"; }
  # What became of the key given: checking, wrong or None.
  key_state() {
    where >/dev/null
    python3 -I -c 'import json,sys
print(next((w["key"] for w in json.load(open(sys.argv[1]))["unifi"]["waiting"] if w["mac"] == sys.argv[2]), "-"))' "$WORK/status" "$MAC"
  }
  foreign() { where >/dev/null; python3 -I -c 'import json,sys
print(json.load(open(sys.argv[1]))["unifi"]["devices"][0]["foreign"])' "$WORK/status"; }
  boot "$WORK/a.img" take
  "$CARGO_OUT"/release/unifi-tool fake --to "127.0.0.1:$INFORM" --mac "$MAC" $([[ "$RADIO" == 0 ]] || echo --by-radio) --key "$KEY" --sees "$WORK/sees" --model "$MODEL" --ports "$PORTS" --poe "$POE" --down "$WORK/down" --secs 1200 >"$WORK/fake.log" 2>&1 &
  FPID=$!
  check "it is found, as another controller's" "waiting factory=false" "$(wait_where 30 "waiting factory=false")"
  check "it cannot be adopted -> 409" 409 "$(act adopt "$MAC")"
  check "without a login -> 401" 401 "$(code -X POST --data-binary "$KEY" "$URL/api/unifi/take?mac=$MAC")"
  check "no key, half a key -> 422; the factory key, a device never seen -> 409" "422 422 409 409" \
    "$(take "") $(take "${KEY:0:31}") $(take ba86f2bbe107c7c57eb5f2690775c712) $(take "$KEY" 02:00:00:00:00:77)"
  check "a wrong key: said, nothing taken or stored (control)" "200 wrong waiting factory=false / " \
    "$(take "${KEY:0:31}0") $(sleep 3; key_state) $(where) / $(record "$WORK/a.img")"
  check "its key: ours" "200 adopted True" "$(take "$KEY") $(wait_where 30 adopted) $(foreign)"
  sleep 3
  check "  ... stored, as taken over" "0102000000000805$KEY" "$(record "$WORK/a.img")"
  check "  ... and sent nothing: no key, no configuration" 0 "$(grep -c '^fake: ' "$WORK/fake.log" || true)"
  code -u "$AUTH" "$URL/api/log" >/dev/null
  check "the key is in no status, log or console" "0 0 0" \
    "$(grep -ci "$KEY" "$WORK/status" || true) $(grep -ci "$KEY" "$WORK/resp" || true) $(grep -aci "$KEY" "$LOG" || true)"
  if [[ "$MODEL" == U[A7]* ]]; then
    settings() { code -u "$AUTH" -X POST -H 'Content-Type: text/plain' --data-binary @"$1" "$URL/api/unifi/settings?mac=$MAC"; }
    # What a controller had given it, and one network with another encryption.
    cat >"$WORK/old.cfg" <<'CFG'
radio.countrycode=203
radio.1.channel=auto
radio.1.ieee_mode=11nght20
radio.1.txpower_mode=low
radio.2.channel=48
radio.2.ieee_mode=11naht40
radio.2.txpower_mode=auto
bridge.1.devname=br0
bridge.1.port.1.devname=eth0
bridge.2.devname=br0.20
bridge.2.port.1.devname=eth0.20
mesh.psk=mesh secret
CFG
    net() { # NUMBER NAME PASSWORD BRIDGE RADIO KEYS USAGE
      printf 'aaa.%s.%s\n' "$1" "ssid=$2" "$1" "wpa.psk=$3" "$1" "br.devname=$4" "$1" "wpa=2" "$1" "wpa.1.pairwise=CCMP" "$1" "wpa.key.1.mgmt=$6"
      printf 'wireless.%s.%s\n' "$1" "parent=$5" "$1" "usage=$7"
    }
    { net 1 Home "correct horse" br0 wifi0 WPA-PSK user; net 2 Lamps "battery staple" br0.20 wifi0 WPA-PSK user
      net 3 Home "correct horse" br0 wifi1 WPA-PSK user; net 4 vwire-1 "mesh secret" br0 wifi1 WPA-PSK downlink
      net 5 Secure "correct horse" br0 wifi1 SAE user; } >>"$WORK/old.cfg"
    if [[ "$RADIO" != 0 ]]; then
      { net 6 vport-020000000008 "" br0 wifi1 "" uplink; echo aaa.6.status=disabled; echo wireless.6.mode=managed; } >>"$WORK/old.cfg"
    fi
    for _ in $(seq 1 10); do [[ "$(settings "$WORK/old.cfg")" == 200 ]] && break; sleep 1; done
    check "a network whose VLAN the router does not have is left out (control)" "200 1" \
      "$(settings "$WORK/old.cfg") $(grep -c 'Wi-Fi Lamps on 2.4 GHz is left out: its VLAN is no network' "$WORK/resp" || true)"
    check "the router gets that network; no country yet -> sent nothing" "200 refused 0" "$(save '' '') $(wait_config 10 refused) $(sent)"
    check "its settings are read: networks, radios, country, mesh link" "200 CZ Home//2.4,5 Lamps/iot/2.4 | 2.4:None:low 5:48:None | vwire-1" \
      "$(settings "$WORK/old.cfg") $(python3 -I -c 'import json,sys
s = json.load(open(sys.argv[1]))
print(s["country"], *["%s/%s/%s" % (w["ssid"], w["network"], ",".join(w["bands"])) for w in s["wifis"]], "|", *["%s:%s:%s" % (r["band"], r["channel"], r["power"]) for r in s["radios"]], "|", s["mesh"]["ssid"])' "$WORK/resp")"
    check "  ... the one with another encryption is left out, and said" 1 "$(grep -c 'Wi-Fi Secure on 5 GHz is left out' "$WORK/resp" || true)"
    # Into a config, as the page does.
    python3 -I - "$WORK/resp" >"$WORK/wifi.toml" <<'PY'
import json, sys
s = json.load(open(sys.argv[1])); q = json.dumps
print("untested = true")
if s["mesh"]:
    print("mesh_connect = true" if s["connect"] else "mesh_parent = true")
for r in s["radios"]:
    print("[[unifi.device.radio]]", *["%s = %s" % (k, q(v)) for k, v in r.items() if v is not None], sep="\n")
for w in s["wifis"]:
    print("[[unifi.wifi]]", *["%s = %s" % (k, q(v)) for k, v in w.items() if v not in ("", False)], sep="\n")
print("[unifi.mesh]", *["%s = %s" % (k, q(v)) for k, v in s["mesh"].items()], sep="\n")
PY
    check "reading them sent nothing, and changed nothing" "refused 0" "$(sleep 3; config state) $(sent)"
    check "no Wi-Fi in the text, no login -> 422 401" "422 401" \
      "$(echo hello >"$WORK/hello"; settings "$WORK/hello") $(code -X POST --data-binary @"$WORK/old.cfg" "$URL/api/unifi/settings?mac=$MAC")"
    if [[ "$RADIO" != 0 ]]; then
      check "it has no cable, and its settings say Mesh Connect" "True 1" "$(where >/dev/null; python3 -I -c 'import json,sys
print(json.load(open(sys.argv[1]))["unifi"]["devices"][0]["by_radio"])' "$WORK/status") $(grep -c '^mesh_connect = true' "$WORK/wifi.toml" || true)"
      check "without Mesh Connect: sent nothing (control)" "200 refused 0 1" \
        "$(save "$(grep -v '^mesh_connect' "$WORK/wifi.toml")" 'country = "CZ"') $(wait_config 10 refused) $(sleep 3; sent) $(config why | grep -c 'turn on Mesh Connect' || true)"
    fi
    check "saved: sent at once, not the defaults first" "200 applied 1" "$(save "$(cat "$WORK/wifi.toml")" 'country = "CZ"') $(wait_config 30 applied) $(sent)"
    check "  ... each network with its password in its VLAN, the mesh link kept" "2 1 1 1" \
      "$(grep -c '^aaa.[0-9]*.wpa.psk=correct horse$' "$WORK/fake.log" || true) $(has 'aaa.2.wpa.psk=battery staple') $(has 'aaa.2.br.devname=br0.20') $(has 'mesh.psk=mesh secret')"
    if [[ "$RADIO" != 0 ]]; then
      sleep 3
      check "  ... it is still there, by radio, and was not cut off" "True True 02:00:00:00:02:09 0" "$(where >/dev/null; python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1]))["unifi"]["devices"][0]
print(d["by_radio"], d["seen_s"] < 3, d["joined"])' "$WORK/status") $(has 'fake: Waiting for IP')"
    fi
    # As the router makes it, made here again.
    roam() { python3 -I -c 'import hashlib,sys
print(hashlib.pbkdf2_hmac("sha256", sys.argv[2].encode(), b"leatos roaming\0" + sys.argv[1].encode(), 4096, 16).hex())' "$1" "$2"; }
    check "  ... the key to tell others who moved: by network, on both bands, not for the mesh link" "1 1 1 3" \
      "$(has "aaa.1.iapp_key=$(roam Home "correct horse")") $(has "aaa.2.iapp_key=$(roam Lamps "battery staple")") $(has "aaa.3.iapp_key=$(roam Home "correct horse")") $(grep -c '^aaa.[0-9]*.iapp_key=' "$WORK/fake.log" || true)"
    check "  ... what access points talk to each other with, made from all networks" "1 1" \
      "$(python3 -I - "$WORK/fake.log" <<'PY'
import hashlib, sys
k = hashlib.pbkdf2_hmac("sha256", b"Home\0correct horse\0Lamps\0battery staple\0vwire-1\0mesh secret\0", b"leatos access points", 4096, 18)
t = open(sys.argv[1]).read().split("\n")
print(t.count("unifi.key=" + k[:16].hex()), t.count("unifi.mcip=239.254.%d.%d" % (1 + k[16] % 254, 1 + k[17] % 254)))
PY
)"
    where >/dev/null; code -u "$AUTH" "$URL/api/log" >/dev/null
    check "  ... whose passwords are in no status, log or console" 0 "$(cat "$WORK/status" "$WORK/resp" "$LOG" | grep -ac 'correct horse\|battery staple\|mesh secret' || true)"
    sleep 3
    check "  ... now as any other of ours" False "$(foreign)"
    stop
    [[ "$FAILED" == 0 ]] && echo "UNIFI TEST ($ARCH, $MODEL, taken over): PASS" || { echo "UNIFI TEST ($ARCH, $MODEL, taken over): FAIL"; exit 1; }
    exit 0
  fi
  P="[[unifi.device.port]]
port = $PORTS
network = \"iot\"
tagged = []"
  # Its old settings, as on the switch: read into what the page fills in.
  settings() { code -u "$AUTH" -X POST -H 'Content-Type: text/plain' --data-binary "$1" "$URL/api/unifi/settings?mac=${2:-$MAC}"; }
  OLD="switch.managementvlan=1
switch.port.2.poe=shutdown
switch.port.3.name=TV
switch.vlan.1.id=1
switch.vlan.1.mode=untagged
switch.vlan.1.port.3.mode=exclude
switch.vlan.2.id=20
switch.vlan.2.mode=exclude
switch.vlan.2.port.3.mode=untagged
switch.vlan.3.id=7
switch.vlan.3.mode=exclude
switch.vlan.3.port.4.mode=tagged"
  port() { python3 -I -c 'import json,sys
p = next(p for p in json.load(open(sys.argv[1]))["ports"] if p["port"] == int(sys.argv[2])); print(p["name"], p["enabled"], p["poe"], p["network"], p["tagged"])' "$WORK/resp" "$1"; }
  check "its settings before it hears the router: its own VLAN is not known -> 422 (control)" 422 "$(settings "$OLD")"
  # The USW Flex is one that was tried: only what it does not hear holds it up.
  check "a model never tried -> sent nothing" "200 $([[ "$MODEL" == USF5P ]] && echo waiting || echo refused) 0" "$(save "$P" '') $(wait_config 10 refused) $(sent)"
  check "allowed, but it does not hear the router: its VLAN is not known, nothing sent (control)" "200 waiting 0" \
    "$(save "untested = true
$P" '') $(sleep 5; config state) $(sent)"
  LANMAC="$(python3 -I -c 'import json,sys
print(next(i["mac"] for i in json.load(open(sys.argv[1]))["interfaces"] if i["name"] == "lan0"))' "$WORK/status")"
  echo "$LANMAC 1" >"$WORK/sees"
  for _ in $(seq 1 10); do [[ "$(settings "$OLD")" == 200 ]] && break; sleep 1; done
  check "it hears it: its settings are read" "200 / True False  [] / TV True True iot [] / True True  []" \
    "$(settings "$OLD") /$(port 2) / $(port 3) /$(port 4)"
  check "  ... with what cannot be taken over" "port 4: VLAN 7" "$(python3 -I -c 'import json,sys
print(*(n[:14] for n in json.load(open(sys.argv[1]))["notes"]))' "$WORK/resp")"
  tree() { settings "$1" >/dev/null; python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1])); print(d["spanning_tree_priority"], d["spanning_tree"])' "$WORK/resp"; }
  check "  ... and its spanning tree, but for one that has none; the default without (control)" \
    "32768 True $([[ "$MODEL" == USF5P ]] && echo "32768 True" || echo "4096 False")" "$(tree "$OLD") $(tree "$OLD
switch.stp.priority=4096
switch.stp.status=disabled")"
  check "  ... no settings, no login -> 422 401" "422 401" "$(settings "hello") $(code -X POST --data-binary "$OLD" "$URL/api/unifi/settings?mac=$MAC")"
  check "it hears it: its port settings at once, not the defaults first" "1 1 1" \
    "$(for _ in $(seq 1 30); do [[ "$(sent)" == 1 ]] && break; sleep 1; done; echo 2 >"$WORK/down"; sent) $(has "switch.port.$PORTS.pvid=20") $(has "switch.vlan.1.port.$PORTS.mode=exclude")"
  check "  ... with a spanning tree, but for the USW Flex, which has none" "$([[ "$MODEL" == USF5P ]] && echo 0 || echo 3)" \
    "$(grep -c '^switch\.stp\.' "$WORK/fake.log" || true)"
  check "a port that does not come back is named" "lost yes" \
    "$(wait_config 30 lost) $([[ "$(config why)" == *"port 2" ]] && echo yes || config why)"
  : >"$WORK/down"
  check "back: applied, sent once" "applied 1" "$(wait_config 30 applied) $(sent)"
  sleep 3
  check "  ... now as any other of ours" "False 0102000000000801$KEY" "$(foreign) $(record "$WORK/a.img")"
  stop
  boot "$WORK/a.img" restart
  check "after a restart: ours, not sent again" "adopted applied 1" "$(wait_where 30 adopted) $(wait_config 30 applied) $(sleep 3; sent)"
  stop
  [[ "$FAILED" == 0 ]] && echo "UNIFI TEST ($ARCH, taken over): PASS" || { echo "UNIFI TEST ($ARCH, taken over): FAIL"; exit 1; }
  exit 0
fi

echo "== adopt"
boot "$WORK/a.img" adopt
"$CARGO_OUT"/release/unifi-tool fake --to "127.0.0.1:$INFORM" --mac "$MAC" --sees "$WORK/sees" --model "$MODEL" --ports "$PORTS" --poe "$POE" --down "$WORK/down" --secs 1200 >"$WORK/fake.log" 2>&1 &
FPID=$!
check "the device is found" "waiting factory=true" "$(wait_where 30 "waiting factory=true")"
sleep 3
check "it is not adopted by itself, and nothing is stored" "waiting factory=true / " "$(where) / $(record "$WORK/a.img")"
check "without a login -> 401" 401 "$(code -X POST "$URL/api/unifi/adopt?mac=$MAC")"
check "a device never seen -> 409" 409 "$(act adopt 02:00:00:00:00:77)"
check "no MAC -> 400" 400 "$(act adopt "")"
check "adopt -> 200" 200 "$(act adopt "$MAC")"
REC="$(record "$WORK/a.img")"
KEY="${REC:16:32}"
check "its key is in the store with the answer" "01020000000008 32" "${REC:0:14} ${#KEY}"
check "it takes the key" adopted "$(wait_where 30 adopted)"
check "  ... sent once" 1 "$(grep -c 'fake: a key' "$WORK/fake.log" || true)"
sleep 3
check "  ... stored as taken, the same" "0102000000000801$KEY" "$(record "$WORK/a.img")"
check "adopting it again -> 409" 409 "$(act adopt "$MAC")"
code -u "$AUTH" "$URL/api/log" >/dev/null
check "the key is in no status, log or console" "0 0 0" \
  "$(grep -ci "$KEY" "$WORK/status" || true) $(grep -ci "$KEY" "$WORK/resp" || true) $(grep -aci "$KEY" "$LOG" || true)"
check "the backup has it" "200 1" "$(code -u "$AUTH" "$URL/api/backup") $(grep -c "^key = \"$KEY\"" "$WORK/resp" || true)"
cp "$WORK/resp" "$WORK/backup.toml"

echo "== newer firmware"
# What the page gets: of the device, of the check.
release() {
  curl -s -m 5 -u "$AUTH" -o "$WORK/status" "$URL/api/status" || true
  python3 -I -c 'import json,sys
u = json.load(open(sys.argv[1]))["unifi"]; r = u["devices"][0]["release"]; f = u["firmware"]
print(r and (r["version"], r["date"], r["newer"], r["support"]), f and (f["checked_s"] is not None, f["error"]))' "$WORK/status" 2>/dev/null || echo "no status"
}
wait_release() { local i; for i in $(seq 1 "$1"); do [[ "$(release)" == "$2" ]] && break; sleep 1; done; release; }
asked() { grep -c "platform~~$MODEL&filter=eq~~channel~~release" "$WORK/list.log" || true; }
KNOWN="'untested'"; [[ "$MODEL" != U[A7]* ]] || KNOWN=None
NEWER="('7.99.1.1', '2027-01-05', True, $KNOWN) (True, None)"
check "a newer version on the list is said, and what leatos knows of it" "$NEWER" "$(wait_release 60 "$NEWER")"
sleep 5
check "  ... the list asked once, for this model" "1 1" "$(asked) $(grep -c . "$WORK/list.log" || true)"
awk '{ print } /^enabled = true/ { print "firmware_check = false" }' "$WORK/config.toml" >"$WORK/off.toml"
check "control: off -> not said" "200 None None" "$(code -u "$AUTH" -X POST -H 'Content-Type: application/toml' --data-binary @"$WORK/off.toml" "$URL/api/config") $(sleep 8; release)"
check "  ... nor asked" 1 "$(asked)"
check "on again -> asked and said" "200 $NEWER 2" "$(code -u "$AUTH" -X POST -H 'Content-Type: application/toml' --data-binary @"$WORK/config.toml" "$URL/api/config") $(wait_release 30 "$NEWER") $(asked)"

echo "== configure"
check "a device the config does not name is sent nothing" "none 0 $PORTS" "$(config state) $(sent) $(config ports)"
check "restarted on request, once; not an unknown one, not without a login" "200 409 401 1" \
  "$(act restart "$MAC") $(act restart 02:00:00:00:00:77) $(code -X POST "$URL/api/unifi/restart?mac=$MAC") $(for _ in $(seq 1 8); do grep -q '^fake: restart' "$WORK/fake.log" && break; sleep 1; done; sleep 3; grep -c '^fake: restart' "$WORK/fake.log" || true)"
# field NAME: of the device, as the page gets it. wait_field SECONDS NAME VALUE
field() { curl -s -m 5 -u "$AUTH" -o "$WORK/status" "$URL/api/status" || true; python3 -I -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["unifi"]["devices"][0][sys.argv[2]]))' "$WORK/status" "$1" 2>/dev/null || echo "no status"; }
wait_field() { local i; for i in $(seq 1 "$1"); do [[ "$(field "$2")" == "$3" ]] && break; sleep 1; done; field "$2"; }
check "blinks when asked, and stops; each said once" "false 200 true 200 false 1 1" \
  "$(field locating) $(act locate "$MAC") $(sleep 3; field locating) $(act unlocate "$MAC") $(sleep 3; field locating) $(grep -c '^fake: set-locate' "$WORK/fake.log" || true) $(grep -c '^fake: unset-locate' "$WORK/fake.log" || true)"
check "no power to switch off on a port that feeds nothing or leads to the router; no port named" "409 409 400" \
  "$(act power "$MAC&port=3") $(act power "$MAC&port=1") $(act power "$MAC")"
if [[ "$MODEL" != U[A7]* ]]; then
  check "  ... what says it is plugged into port 1, and nothing at port 2 (control)" "['02:00:00:00:00:98'] []" \
    "$(python3 -I -c 'import json,sys; print(*[p["connected"] for p in json.load(open(sys.argv[1]))["unifi"]["devices"][0]["ports"][:2]])' "$WORK/status" 2>&1 | tail -1)"
  # Port 1 leads to the router; a fake switch has a link at port 2 if that has PoE (else: control).
  WANT="(2, '02:00:00:00:02:01', '192.0.2.9', 1)"; [[ "$POE" -gt 0 ]] || WANT=""
  check "  ... the clients at its ports, not one long gone; with a login only (controls)" "401 200 $WANT" \
    "$(code "$URL/api/unifi/hosts") $(code -u "$AUTH" "$URL/api/unifi/hosts") $(python3 -I -c 'import json,sys
print(*[(h["port"], h["mac"], h["ip"], h["vlan"]) for h in json.load(open(sys.argv[1]))["hosts"]])' "$WORK/resp" 2>&1 | tail -1)"
fi
check "the makers of network cards, gzipped; with a login only (control)" "401 200 Apple Cisco" \
  "$(code "$URL/api/makers") $(code -u "$AUTH" "$URL/api/makers") $(gunzip -c <"$WORK/resp" 2>/dev/null | awk -F'\t' '$1 == "Apple" || $1 == "Cisco" { printf "%s%s", s, $1; s = " " }')"
# How much goes through it, [down, up] in Mbit/s: a switch's first two ports; an access point's first
# network, its client, and the mesh link's one, which counts nothing (control).
flows() {
  curl -s -m 5 -u "$AUTH" -o "$WORK/status" "$URL/api/status" || true
  python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1]))["unifi"]["devices"][0]
of = [x["bps"] for w in d["wifis"] if w["clients"] for x in (w, w["clients"][0])] or [p["bps"] for p in d["ports"][:2]]
print(*[b and [round(n / 1e6) for n in b] for b in of])' "$WORK/status" 2>/dev/null || echo "no status"
}
WANT="[8, 1] [0, 0]"
[[ "$MODEL" != U[A7]* ]] || WANT="[8, 1] [8, 1] [8, 1] [0, 0]"
# Looked at often: an access point's reports about an event, every other one, do not name it.
check "how busy it is, always" "16 24 895" "$(for _ in $(seq 1 12); do echo "$(field cpu) $(field memory) $(field memory_mib)"; sleep 0.3; done | sort -u)"
check "how much goes through it now" "$WANT" "$(for _ in $(seq 1 30); do [[ "$(flows)" == "$WANT" ]] && break; sleep 1; done; flows)"
# And its history: what is known, then of one the last step's Mbit/s: average down, up, highest down, up.
through() { code -u "$AUTH" "$URL/api/unifi/traffic?mac=$MAC&of=$1&range=${2:-day}" >/dev/null; python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1])); print(d["of"][0], len(d["of"]) > 2, len(d["steps"]), *[round(n / 1e6) for n in d["steps"][-1][2:]] if d["steps"] else ["none"])' "$WORK/resp" 2>&1 | tail -1; }
# A fake switch has a link at port 1, and at port 2 if that has PoE.
OF=1; OF_ALL="all True"; [[ "$MODEL" == U[A7]* || "$POE" -gt 0 ]] || OF_ALL="all False"
[[ "$MODEL" != U[A7]* ]] || OF="$(python3 -I -c 'import json,sys,urllib.parse
print(urllib.parse.quote(*["%s %s" % (w["band"], w["ssid"]) for w in json.load(open(sys.argv[1]))["unifi"]["devices"][0]["wifis"] if w["clients"] and not w["mesh"]]))' "$WORK/status" 2>&1 | tail -1)"
check "  ... and its history, with a login only; of a device not named, of nothing known (controls)" \
  "401 400 $OF_ALL 1 8 1 8 1 $OF_ALL 1 8 1 8 1 $OF_ALL 0 none" \
  "$(code "$URL/api/unifi/traffic?mac=$MAC") $(code -u "$AUTH" "$URL/api/unifi/traffic") $(through "$OF") $(through "$OF" month) $(through 99)"
if [[ "$MODEL" == U[A7]* ]]; then
  # What the page shows of it: networks, clients on the first, mesh links, how busy.
  wifi() {
    curl -s -m 5 -u "$AUTH" -o "$WORK/status" "$URL/api/status" || true
    python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1]))["unifi"]["devices"][0]
print(len(d["wifis"]), *[(c["mac"], c["signal"], c["rate"]) for w in d["wifis"][:1] for c in w["clients"]], sum(w["mesh"] for w in d["wifis"]), [r["busy"] for r in d["radios"]])' "$WORK/status" 2>/dev/null || echo "no status"
  }
  WANT="3 ('02:00:00:00:01:01', -56, 455800) 1 [41, 2]"
  for _ in $(seq 1 10); do [[ "$(wifi)" == "$WANT" ]] && break; sleep 1; done
  check "an access point: its Wi-Fi networks, clients and radios" "$WANT" "$(wifi)"
  # Where its client was; the reports without a client in between (every second one) are no leaving.
  check "its client's history: one stay, still there; nothing of another one, nothing without a login" \
    "200 1 02:00:00:00:01:01 $MAC on 0 0 200 1 -56 0 401 400" \
    "$(code -u "$AUTH" "$URL/api/unifi/clients") $(python3 -I -c 'import json,sys
c = json.load(open(sys.argv[1]))["clients"]; print(len(c), *[(x["mac"], x["ap"], "on" if x["on"] else "off", x["moves"], x["again"]) for x in c][0])' "$WORK/resp" 2>&1 | tail -1) $(code -u "$AUTH" "$URL/api/unifi/clients?mac=02:00:00:00:01:01") $(python3 -I -c 'import json,sys
s = json.load(open(sys.argv[1]))["stays"]; print(len(s), s[0]["signals"][-1][1])' "$WORK/resp" 2>&1 | tail -1) $(code -u "$AUTH" "$URL/api/unifi/clients?mac=02:00:00:00:01:77" >/dev/null; python3 -I -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["stays"]))' "$WORK/resp" 2>&1 | tail -1) $(code "$URL/api/unifi/clients") $(code -u "$AUTH" "$URL/api/unifi/clients?mac=x")"
  # Every second report is about an event and names no Wi-Fi.
  check "  ... still there after reports about events" "12 $WANT" "$(for _ in $(seq 1 12); do wifi; sleep 0.7; done | sort | uniq -c | sed 's/^ *//')"
  kick() { code -u "$AUTH" -X POST "$URL/api/unifi/kick?mac=$MAC&client=$1"; }
  check "what its radios hear, with a login only" '401 ng Next "door" 6 -71 [[1, 20, 37]] 64648; na Next "door" 36 -71 [[36, 20, 37]] 64648' \
    "$(code "$URL/api/unifi/channels") $(code -u "$AUTH" "$URL/api/unifi/channels" >/dev/null; python3 -I -c 'import json,sys
print("; ".join(" ".join(str(x) for x in (r["band"], h["ssid"], h["channel"], h["signal"], r["measured"], r["measured_s"])) for r in json.load(open(sys.argv[1]))["radios"] for h in r["heard"]))' "$WORK/resp" 2>&1 | tail -1)"
  check "a client disconnected on request, once; not the other access point, no unknown one, not without a login" \
    "200 409 409 401 1 1" "$(kick 02:00:00:00:01:01) $(kick 02:00:00:00:01:02) $(kick 02:00:00:00:01:77) $(code -X POST "$URL/api/unifi/kick?mac=$MAC&client=02:00:00:00:01:01") $(for _ in $(seq 1 8); do grep -q kick-sta "$WORK/fake.log" && break; sleep 1; done; sleep 3; grep -c '^fake: kick-sta' "$WORK/fake.log" || true) $(grep -c '^fake: kick-sta 02:00:00:00:01:01$' "$WORK/fake.log" || true)"
  AWAY=$SECONDS
  check "kept away from it: refused, then disconnected; not without a login (control)" "401 200 block-sta kick-sta" \
    "$(code -X POST "$URL/api/unifi/away?mac=$MAC&client=02:00:00:00:01:01") $(code -u "$AUTH" -X POST "$URL/api/unifi/away?mac=$MAC&client=02:00:00:00:01:01") $(for _ in $(seq 1 10); do [[ "$(grep -c '^fake: kick-sta' "$WORK/fake.log")" == 2 ]] && break; sleep 1; done; grep -o '^fake: [a-z]*-sta' "$WORK/fake.log" | tail -2 | cut -c7- | tr '\n' ' ' | sed 's/ $//')"
  check "  ... named in the config, without a country: sent nothing" "200 refused 0" "$(save '' '') $(wait_config 10 refused) $(sent)"
  why() { [[ "$(config why)" == *"$1"* ]] && echo yes || config why; }
  # Its radios and the networks; the mesh link.
  W='[[unifi.device.radio]]
band = "5"
channel = 100
width = 80
[[unifi.wifi]]
ssid = "Home"
password = "correct horse"
[[unifi.wifi]]
ssid = "Lamps"
password = "battery staple"
network = "iot"
bands = ["2.4"]
iot = true'
  M='
[unifi.mesh]
ssid = "vwire-1"'
  CZ='country = "CZ"'
  check "Wi-Fi without a country -> refused by the config" 422 "$(save "$W" '')"
  check "another access point hangs on it: not sent without Mesh Parent (control)" "200 refused 0 yes" \
    "$(save "$W" "$CZ") $(wait_config 10 refused) $(sleep 2; sent) $(why "hangs on this one by radio")"
  check "  ... nor with a link that has no password" "200 refused 0 yes" "$(save "mesh_parent = true
$W$M" "$CZ") $(wait_config 10 refused) $(sleep 2; sent) $(why "no password")"
  check "with it: its networks at once, the mesh link kept" "200 applied 1 1 1" "$(save "mesh_parent = true
$W$M
password = \"mesh secret\"" "$CZ") $(wait_config 30 applied) $(sent) $(has 'aaa.1.ssid=Home') $(has 'mesh.essid=vwire-1')"
  # The status: name, band, up; what it reports from what it was sent.
  now() { where >/dev/null; python3 -I -c 'import json,sys
print(*[w["ssid"] + ":" + w["band"] + ("" if w["up"] else ":down") + (":mesh%d" % len(w["clients"]) if w["mesh"] else "") for w in json.load(open(sys.argv[1]))["unifi"]["devices"][0]["wifis"]])' "$WORK/status"; }
  for _ in $(seq 1 10); do [[ "$(now)" == *Lamps* ]] && break; sleep 1; done
  check "  ... which it has, the mesh link too, with the other one still on it" "Home:ng Lamps:ng Home:na vwire-1:na:mesh1" "$(now)"
  check "  ... the address of its end, by which the other one is named; it hangs on none" "02:00:00:00:02:01 None" "$(python3 -I -c 'import json,sys
d = json.load(open(sys.argv[1]))["unifi"]["devices"][0]; print(*[w["bssid"] for w in d["wifis"] if w["mesh"]], d["joined"])' "$WORK/status")"
  check "  ... Lamps in iot, Home not, 5 GHz as set" "1 1 0 1 1" \
    "$(has 'aaa.2.br.devname=br0.20') $(has 'bridge.2.port.1.devname=wifi0ap1') $(has 'aaa.1.br.devname=br0.20') $(has 'radio.2.channel=100') $(has 'radio.2.ieee_mode=11acvht80')"
  code -u "$AUTH" "$URL/api/config" >/dev/null; cp "$WORK/resp" "$WORK/shown.toml"
  code -u "$AUTH" "$URL/api/log" >/dev/null
  secrets() { cat "$@" | grep -ac 'correct horse\|battery staple\|mesh secret' || true; }
  check "the passwords are in the store and the backup, and in no status, config, log or console" "3 3 0" \
    "$("$LEATSTORE" get "$WORK/a.img" config | secrets) $(code -u "$AUTH" "$URL/api/backup" >/dev/null; secrets "$WORK/resp") $(where >/dev/null; code -u "$AUTH" "$URL/api/log" >/dev/null; secrets "$WORK/status" "$WORK/shown.toml" "$WORK/resp" "$LOG")"
  check "saved as shown, without them: nothing changes" "200 applied 1" \
    "$(code -u "$AUTH" -X POST -H 'Content-Type: application/toml' --data-binary @"$WORK/shown.toml" "$URL/api/config") $(sleep 12; config state) $(sent)"
  sed 's/"Lamps"/"Lights"/' "$WORK/shown.toml" >"$WORK/renamed.toml"
  check "renamed without a password -> not sent, never open" "200 refused 1 yes" \
    "$(code -u "$AUTH" -X POST -H 'Content-Type: application/toml' --data-binary @"$WORK/renamed.toml" "$URL/api/config") $(wait_config 10 refused) $(sleep 2; sent) $(why "Wi-Fi Lights has no password")"
  echo "== its own address to a tagged network, whose zone allows no pings"
  W="mesh_parent = true
$W"
  python3 -I scripts/lab/vlan-client.py "$HUB" "$MAC" 20 "$WORK/second" >"$WORK/vlan.log" 2>&1 &
  VPID=$!
  check "that network does not reach it: a second address asked for, not moved (control)" "200 checking 2 1 0 yes" \
    "$(save "$W" "$CZ" iot) $(wait_config 30 checking) $(sleep 3; sent) $(has 'dhcpc.2.devname=br0.20') $(has 'aaa.1.br.devname=br1') $(why "iot (VLAN 20) does not reach")"
  echo dhcp >"$WORK/second"
  for _ in $(seq 1 20); do grep -q address "$WORK/vlan.log" && break; sleep 1; done
  check "it has an address there, but does not answer: not moved (control)" "1 checking 2" "$(grep -c 'address 192.168.20' "$WORK/vlan.log" || true) $(sleep 6; config state) $(sent)"
  echo on >"$WORK/second"
  check "it answers from there: moved, with its address on br0 still, Home on br1" "sent 3 1 1 1" \
    "$(wait_config 20 sent) $(sent) $(has 'bridge.2.devname=br0') $(has 'aaa.1.br.devname=br1') $(has 'fake: reports to http:..192.168.20.1:8080.inform')"
  sleep 4
  heard() { python3 -I -c 'import json,sys
print("heard" if json.load(open(sys.argv[1]))["unifi"]["devices"][0]["seen_s"] < 4 else "silent")' "$WORK/status"; }
  check "it goes on reporting" "heard 0" "$(where >/dev/null; heard) $(has 'fake: Waiting for IP on br0')"
  check "confirmed from the old network: not applied" "sent it is moving to iot" "$(config state) $(config why)"
  check "  ... its Wi-Fi networks stay where they were" "Home:ng Lamps:ng Home:na vwire-1:na:mesh1 1" "$(now) $(has 'bridge.1.port.1.devname=eth0' | sed "s/^[1-9].*/1/")"
  check "back to the untagged one: sent and taken" "200 applied" "$(save "$W" "$CZ") $(wait_config 40 applied)"
  check "Mesh Parent off, then on without a link: one made up, shown in no config" "200 200 1 1 0" \
    "$(save '' '') $(save 'mesh_parent = true' "$CZ") $("$LEATSTORE" get "$WORK/a.img" config | grep -Ec '^(ssid = "vwire-[0-9a-f]{16}"|password = "[0-9a-f]{32}")$' | sed 's/^2$/1 1/') $(code -u "$AUTH" "$URL/api/config" >/dev/null; grep -Ec '^password = "[0-9a-f]{32}"' "$WORK/resp" || true)"
  acl() { grep -Ec '^wireless.[0-9]*.mac_acl.1.mac=02:00:00:00:01:01$' "$WORK/fake.log" || true; }
  check "no list of refused clients so far (control)" 0 "$(acl)"
  check "that client refused: in each network, not on the mesh link; as it is still there, disconnected" "200 applied 3 3" \
    "$(save "refuse = [\"02:00:00:00:01:01\"]
$W" "$CZ") $(wait_config 40 applied) $(acl) $(for _ in $(seq 1 25); do [[ "$(grep -c '^fake: kick-sta' "$WORK/fake.log")" == 3 ]] && break; sleep 1; done; grep -c '^fake: kick-sta' "$WORK/fake.log")"
  for _ in $(seq 1 190); do [[ "$(grep -c '^fake: unblock-sta 02:00:00:00:01:01$' "$WORK/fake.log" || true)" == 2 ]] && break; sleep 1; done
  check "kept away for 3 minutes, then let in, said twice" "yes 2" "$([[ $((SECONDS - AWAY)) -ge 175 ]] && echo yes || echo $((SECONDS - AWAY))) $(grep -c '^fake: unblock-sta 02:00:00:00:01:01$' "$WORK/fake.log" || true)"
  # Where its client was: "kept" if known from before the last restart.
  hist() { code -u "$AUTH" "$URL/api/unifi/clients?mac=02:00:00:00:01:01" >/dev/null; python3 -I -c 'import json,sys
s = [p for s in json.load(open(sys.argv[1]))["stays"] for p in s["signals"]]; print("none" if not s else "kept" if s[0][0] > int(sys.argv[2]) else "anew")' "$WORK/resp" "$((SECONDS - BOOTED))" 2>/dev/null || echo none; }
  wait_hist() { local i h=; for i in $(seq 1 60); do h="$(hist)"; [[ "$h" == "$1" ]] && break; sleep 1; done; echo "$h"; }
  reboot() { DOWN="$(code -u "$AUTH" -X POST "$URL/api/reboot")"; BOOTED=$((SECONDS + 1)); sleep 4; }
  # How busy the channels were: the same, and the last 2.4 GHz entry.
  air() { code -u "$AUTH" "$URL/api/unifi/air" >/dev/null; python3 -I -c 'import json,sys
h = [r["hours"] for r in json.load(open(sys.argv[1]))["radios"] if r["band"] == "ng"][0]; print("kept" if h[0][0] > int(sys.argv[2]) + 15 else "anew", *h[-1][1:])' "$WORK/resp" "$((SECONDS - BOOTED))" 2>/dev/null || echo none; }
  BOOTED=0
  check "how busy its channel was: as reported, with a login only; not from before the start (control)" "401 anew 11 0 41 0" "$(code "$URL/api/unifi/air") $(air)"
  reboot
  check "the router restarts: where its client was is still known" "200 kept" "$DOWN $(wait_hist kept)"
  check "  ... and how busy its channel was" "kept" "$(for _ in $(seq 1 30); do [[ "$(air)" == kept* ]] && break; sleep 1; done; air | cut -d" " -f1)"
  # What went through it: "kept" if known from before the last restart.
  kept() { code -u "$AUTH" "$URL/api/unifi/traffic?mac=$MAC&range=$1" >/dev/null; python3 -I -c 'import json,sys
s = json.load(open(sys.argv[1]))["steps"]; print("none" if not s else "kept" if s[0][0] > int(sys.argv[2]) + 15 else "anew")' "$WORK/resp" "$((SECONDS - BOOTED))" 2>/dev/null || echo none; }
  wait_kept() { local i; for i in $(seq 1 60); do [[ "$(kept day)" == "$1" ]] && break; sleep 1; done; kept "$2"; }
  check "  ... and what went through it, in both steps" "kept kept" "$(wait_kept kept day) $(kept month)"
  check "kept in memory only: off the disk" "200 1" "$(save "$W" "$CZ
history_days = 0") $(for _ in $(seq 1 20); do grep -q 'client history deleted, on the disk too' "$LOG" && break; sleep 1; done; grep -c 'client history deleted, on the disk too' "$LOG" || true)"
  reboot
  check "  ... and gone after a restart (control)" "anew 0" "$(wait_hist anew) $(sleep 12; hist | grep -c kept || true)"
  check "  ... and so is what went through it" "1 anew" "$(tr -d '\r' <"$LOG" | grep -c 'traffic history deleted, on the disk too' || true) $(wait_kept anew day)"
  check "deleted on request, not without a login" "401 200 1" "$(code -X POST "$URL/api/unifi/clients/clear") $(code -u "$AUTH" -X POST "$URL/api/unifi/clients/clear") $(sleep 2; tr -d '\r' <"$LOG" | grep -c 'client history deleted$' || true)"
  check "  ... with what went through it" 1 "$(tr -d '\r' <"$LOG" | grep -c 'traffic history deleted$' || true)"
  stop
  boot "$WORK/a.img" restart
  check "after a restart: known" adopted "$(wait_where 30 adopted)"
  check "forget -> 200, and it is told to reset" "200 1" "$(act forget "$MAC") $(for _ in $(seq 1 20); do grep -q 'fake: reset' "$WORK/fake.log" && break; sleep 1; done; grep -c 'fake: reset' "$WORK/fake.log" || true)"
  stop
  [[ "$FAILED" == 0 ]] && echo "UNIFI TEST ($ARCH, $MODEL): PASS" || { echo "UNIFI TEST ($ARCH, $MODEL): FAIL"; exit 1; }
  exit 0
fi
if [[ -n "${UNIFI_TEST_MODEL:-}" ]]; then
  P="[[unifi.device.port]]
port = 2
poe = false
[[unifi.device.port]]
port = $PORTS
network = \"iot\""
  check "a model never tried -> sent nothing, with the reason" "200 refused 0 yes" \
    "$(save "$P" '') $(wait_config 10 refused) $(sent) $([[ "$(config why)" == *"never tried"* ]] && echo yes || config why)"
  check "allowed: the defaults first" "200 first 1" "$(save "untested = true
$P" '') $(wait_config 30 first) $(sent)"
  echo 2 >"$WORK/down" # its link does not come back
  check "  ... for every port, PoE on where there is any, no setting of a port" "$PORTS $POE 0" \
    "$(grep -c '^switch.port.[0-9]*.opmode=switch' "$WORK/fake.log" || true) $(grep -c '^switch.port.[0-9]*.poe=auto' "$WORK/fake.log" || true) $(grep -c '^switch.port.[0-9]*.\(pvid\|poe=shutdown\)' "$WORK/fake.log" || true)"
  sleep 40
  check "a port that is not back holds up the rest (control)" "first 1 yes" \
    "$(config state) $(sent) $([[ "$(config why)" == *"port 2" ]] && echo yes || config why)"
  : >"$WORK/down"
  check "back: its settings follow, after half a minute" "2 applied" "$(for _ in $(seq 1 50); do [[ "$(sent)" == 2 ]] && break; sleep 1; done; sent) $(wait_config 30 applied)"
  check "  ... PoE off on port 2, port $PORTS in iot, nothing else" "1 1 1" \
    "$(has 'switch.port.2.poe=shutdown') $(has "switch.port.$PORTS.pvid=20") $(grep -c 'pvid=20\|=shutdown$' "$WORK/fake.log" | awk '{print ($1 == 2)}')"
  stop
  boot "$WORK/a.img" restart
  check "after a restart: known, not sent again" "applied 2" "$(wait_config 30 applied) $(sleep 3; sent)"
  if [[ "$POE" != 0 ]]; then
    check "PoE off in the config: no power to switch off (control)" 409 "$(act power "$MAC&port=2")"
    check "on again: port 2 feeds its device" "200 applied 3" "$(save 'untested = true' '') $(wait_config 30 applied) $(sent)"
    sleep 4 # the fake names no uplink port for 3 s after a configuration
    check "its power off and on: that port, once, and back to what it had" "200 2 null applied 5 auto shutdown auto 2" \
      "$(act power "$MAC&port=2") $(wait_field 10 cycling 2) $(wait_field 40 cycling null) $(config state) $(sent) $(sed -n 's/^switch.port.2.poe=//p' "$WORK/fake.log" | tail -3 | tr '\n' ' ')$(grep -c '^switch.port.[0-9]*.poe=shutdown' "$WORK/fake.log" || true)"
    check "  ... it feeds its device again" 4200 "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["unifi"]["devices"][0]["ports"][1]["poe"])' "$WORK/status")"
    check "switched off, then the router restarts" "200 2" "$(sleep 4; act power "$MAC&port=2") $(wait_field 10 cycling 2)"
    for _ in $(seq 1 10); do [[ "$(sent)" == 6 ]] && break; sleep 0.5; done
    stop
    OFF="$(sent) $(sed -n 's/^switch.port.2.poe=//p' "$WORK/fake.log" | tail -1)"
    boot "$WORK/a.img" restart
    check "  ... and gives the power back" "6 shutdown 7 auto applied" \
      "$OFF $(for _ in $(seq 1 40); do [[ "$(sent)" == 7 ]] && break; sleep 1; done; sent) $(sed -n 's/^switch.port.2.poe=//p' "$WORK/fake.log" | tail -1) $(wait_config 30 applied)"
  fi
  stop
  [[ "$FAILED" == 0 ]] && echo "UNIFI TEST ($ARCH, $MODEL): PASS" || { echo "UNIFI TEST ($ARCH, $MODEL): FAIL"; exit 1; }
  exit 0
fi
check "ports saved -> 200" 200 "$(save '[[unifi.device.port]]
port = 3
name = "TV"
network = "iot"
tagged = []
[[unifi.device.port]]
port = 4
enabled = false' 'ssh_password = "correct horse"')"
check "the device has it" applied "$(wait_config 30 applied)"
check "  ... sent once" 1 "$(sent)"
sleep 1 # the fake names no uplink port for 3 s after a configuration, as a USC-8 for a minute
for _ in 1 2 3; do config state >>"$WORK/states"; sleep 1; done
check "  ... never called refused while the switch is busy" 0 "$(grep -c refused "$WORK/states" || true)"
check "  ... port 3 is in iot only, port 4 is off, port 5 has no setting (control)" "1 1 1 1 0" \
  "$(has 'switch.port.3.pvid=20') $(has 'switch.vlan.2.port.3.mode=untagged') $(has 'switch.vlan.1.port.3.mode=exclude') $(has 'switch.port.4.status=disabled') $(grep -c '^switch.port.5.pvid\|^switch.port.5.status' "$WORK/fake.log" || true)"
check "  ... with a login: the device gets its hash, the console and the config shown nothing in clear" "1 1 0 0 0" \
  "$(has 'users.1.name=leatos') $(grep -c '^users.1.password=\$6\$' "$WORK/fake.log" || true) $(grep -c 'correct horse' "$WORK/fake.log" || true) $(grep -ac 'correct horse' "$LOG" || true) $(curl -s -m 10 -u "$AUTH" "$URL/api/config" "$URL/api/config.json" "$URL/api/config/effective" "$URL/api/status" | grep -c 'correct horse' || true)"
check "  ... its password only to who is logged in" '{"user":"leatos","set":true,"password":"correct horse"} 401' \
  "$(curl -s -m 10 -u "$AUTH" "$URL/api/unifi/ssh") $(code "$URL/api/unifi/ssh")"
check "the port to the router changed -> not sent, with the reason" "200 refused 1 yes" \
  "$(save '[[unifi.device.port]]
port = 1
network = "iot"' '') $(wait_config 10 refused) $(sleep 2; sent) $([[ "$(config why)" == *"port 1 leads to this router"* ]] && echo yes || config why)"
check "back to the defaults: sent and taken, the login kept" "200 applied 2 2" \
  "$(save '' '') $(wait_config 30 applied) $(sent) $(has 'users.1.name=leatos')"

# arps VLAN: the router's ARP requests by broadcast there, for another host
# than itself, on the wire so far.
arps() {
  python3 -I - "$WORK/pcap/lan.pcap" "$LANMAC" "$1" <<'PY'
import struct, sys
b, mac, vlan, n, i = open(sys.argv[1], "rb").read(), bytes.fromhex(sys.argv[2].replace(":", "")), int(sys.argv[3]), 0, 24
assert b[:4] == bytes.fromhex("d4c3b2a1")
while i + 16 <= len(b):
    size = struct.unpack_from("<I", b, i + 8)[0]
    f, i = b[i + 16:i + 16 + size], i + 16 + size
    if f[:14] == b"\xff" * 6 + mac + b"\x81\x00" and f[14] % 16 * 256 + f[15] == vlan and f[16:18] == b"\x08\x06":
        a = f[18:46]
        n += a[6:8] == b"\0\1" and a[8:14] == mac and a[14:17] == a[24:27] and a[17] != a[27]
print(n)
PY
}

echo "== move to a tagged network"
LANMAC="$(python3 -I -c 'import json,sys
print(next(i["mac"] for i in json.load(open(sys.argv[1]))["interfaces"] if i["name"] == "lan0"))' "$WORK/status")"
check "no ARP request in that network before (control)" 0 "$(arps 20)"
check "not while it does not hear the router there -> stays, nothing sent (control)" "200 checking 2 0" \
  "$(save '' '' iot) $(wait_config 10 checking) $(sleep 2; sent) $(has 'switch.managementvlan=20')"
check "  ... and says so" yes "$([[ "$(config why)" == "iot (VLAN 20) does not reach"* ]] && echo yes || config why)"
echo "02:00:00:00:00:99 20" >"$WORK/sees"; sleep 3
check "another host there does not count" "checking 2" "$(config state) $(sent)"
# A USW Lite 8 PoE says that it hears the router only after an ARP request.
for _ in $(seq 1 25); do [[ "$(arps 20)" -ge 2 ]] && { echo "$LANMAC 20" >"$WORK/sees"; break; }; sleep 1; done
check "the router asks by ARP there, after each report" yes "$([[ "$(arps 20)" -ge 2 ]] && echo yes || arps 20)"
check "it hears the router: sent, to report to its address there" "sent 1 1" \
  "$(wait_config 10 sent) $(has 'switch.managementvlan=20') $(has 'fake: reports to http:..192.168.20.1:8080.inform')"
sleep 4
check "confirmed from the old network: not applied" "sent 3 it is moving to iot" "$(config state) $(sent) $(config why)"
check "back to the untagged one: sent and taken" "200 applied 4" "$(save '' '') $(wait_config 30 applied) $(sent)"
stp() { sed -n "s/^switch.stp.$1=//p" "$WORK/fake.log" | tail -1; }
check "its spanning tree: the default (control), then the priority set, reported, then off; a wrong one refused" \
  "32768 enabled 200 applied 4096 enabled 4096 $MAC 200 applied disabled 422" \
  "$(stp priority) $(stp status) $(save 'spanning_tree_priority = 4096' '') $(wait_config 30 applied) $(stp priority) $(stp status) $(sleep 2; config state >/dev/null; python3 -I -c 'import json,sys
s = json.load(open(sys.argv[1]))["unifi"]["devices"][0]["stp"]; print(s["priority"], s["root"])' "$WORK/status" 2>&1 | tail -1) $(sleep 3; save 'spanning_tree = false' '') $(wait_config 30 applied) $(stp status) $(save 'spanning_tree_priority = 5000' '')"
check "  ... on again" "200 applied enabled 7" "$(sleep 4; save '' '') $(wait_config 30 applied) $(stp status) $(sent)"

echo "== restart (power cut)"
stop
boot "$WORK/a.img" restart
check "still adopted" adopted "$(wait_where 30 adopted)"
check "  ... with the key it had" "1 0102000000000801$KEY" "$(grep -c 'fake: a key' "$WORK/fake.log" || true) $(record "$WORK/a.img")"
check "  ... and its configuration is not sent again" "applied 7" "$(wait_config 30 applied) $(sent)"
# The configuration has no dns.tls_ca any more.
for _ in $(seq 1 30); do [[ "$(release)" == *ertificate* ]] && break; sleep 1; done
check "control: a list whose certificate is not trusted is not read" "None (False, yes 2" "$(release | sed 's/[^,]*ertificate.*/ yes/') $(asked)"
stop

echo "== backup on another router"
boot "$WORK/b.img" empty
check "restore -> 200" 200 "$(code -u "$AUTH" -X POST --data-binary @"$WORK/backup.toml" "$URL/api/restore?then=poweroff")"
for _ in $(seq 1 30); do kill -0 "$QPID" 2>/dev/null || break; sleep 1; done
stop
boot "$WORK/b.img" moved
check "the device is that router's" adopted "$(wait_where 30 adopted)"

echo "== forget"
check "forget -> 200" 200 "$(act forget "$MAC")"
check "it is told to reset, and leaves the list for the waiting ones" "waiting factory=true" "$(wait_where 100 "waiting factory=true")"
check "  ... told" 1 "$(grep -c 'fake: reset' "$WORK/fake.log" || true)"
sleep 3
check "  ... and its key is out of the store" 00 "$(record "$WORK/b.img")"
check "it can be adopted again" "200 adopted" "$(act adopt "$MAC") $(wait_where 30 adopted)"
check "  ... with a new key" yes "$([[ "$(record "$WORK/b.img")" != *"$KEY"* ]] && echo yes || echo no)"
sleep 3
stop

echo "== control: the stored keys destroyed"
"$LEATSTORE" corrupt "$WORK/b.img" unifi --slot A >/dev/null
"$LEATSTORE" corrupt "$WORK/b.img" unifi --slot B >/dev/null
boot "$WORK/b.img" lost
check "control: the device is not ours, and cannot be adopted" "waiting factory=false 409" \
  "$(wait_where 30 "waiting factory=false") $(act adopt "$MAC")"
stop

if [[ "$FAILED" == 0 ]]; then echo "UNIFI TEST ($ARCH): PASS"; else echo "UNIFI TEST ($ARCH): FAIL"; exit 1; fi
