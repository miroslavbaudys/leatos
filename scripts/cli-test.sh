#!/usr/bin/env bash
# Serial CLI end to end: boot the router with a store, type commands into
# its UART (QEMU's stdin, fed from a FIFO) and check the console.
#
#   scripts/cli-test.sh
#   LEATOS_ARCH=x86_64 scripts/cli-test.sh
#   QEMU_STORE_BUS=sd scripts/cli-test.sh      # store on the SD card
#   CLI_TEST_SKIP_SAVE=1 scripts/cli-test.sh   # negative control: the
#                                              # persistence checks must fail
#   CLI_TEST_LOG=console scripts/cli-test.sh   # negative control: log
#                                              # messages stay on the console,
#                                              # "log messages stay off the
#                                              # console" must fail
#   CLI_TEST_BOOTLOG=0 scripts/cli-test.sh     # negative control: bootlog=0,
#                                              # the boot log checks must fail
#   CLI_TEST_PSTORE=0 scripts/cli-test.sh      # negative control: pstore=0,
#                                              # the previous-boot checks must fail
#   LEATOS_ARCH=x86_64 CLI_TEST_KBD=0 scripts/cli-test.sh  # negative control:
#                                              # kbd=0, the keyboard check
#                                              # (x86_64: keys typed through
#                                              # QEMU's PS/2 keyboard) must fail
#   CLI_TEST_VERBOSE=1 ...                     # print the console
set -euo pipefail
cd "$(dirname "$0")/.."
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)

ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64 | x86_64) ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
TARGET="$ARCH-unknown-none"
# x86_64 runs under TCG on Apple Silicon: allow more time.
T=20; [[ "$ARCH" == x86_64 ]] && T=60
WORK="$(mktemp -d -t leatos-cli.XXXXXX)"
IMG="$WORK/store.img"
LOG="$WORK/console.log"
FIFO="$WORK/stdin"
# QMP for the keyboard check (x86_64). Short path: macOS limits socket
# paths to 104 bytes, and mktemp's directory is long.
QMP="/tmp/leatos-cli-qmp.$$"
QPID=
cleanup() {
  exec 3>&- 2>/dev/null || true
  if [[ -n "$QPID" ]]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; fi
  if [[ "${CLI_TEST_VERBOSE:-0}" == 1 && -f "$LOG" ]]; then tr -d '\r' <"$LOG" | sed 's/^/  | /'; fi
  rm -rf "$WORK"
  rm -f "$QMP"
}
trap cleanup EXIT
FAILED=0
pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }

count() { tr -d '\r' <"$LOG" | grep -ac -- "$1" || true; }
wait_count() { # n pattern seconds
  local i
  for i in $(seq 1 $(($3 * 5))); do
    [[ "$(count "$2")" -ge "$1" ]] && return 0
    sleep 0.2
  done
  return 1
}
OUT=
# send LINE: type it (with Enter) and wait for the next prompt; OUT = what
# the console printed in between.
send() {
  local before n
  before=$(wc -c <"$LOG" | tr -d ' ')
  n=$(count "leatos> ")
  printf '%s\r' "$1" >&3
  wait_count $((n + 1)) "leatos> " "$T" || true
  sleep 0.2
  OUT=$(tail -c +$((before + 1)) "$LOG" | tr -d '\r')
}
has() { echo "$OUT" | grep -aq -- "$1"; }
expect() { # name pattern
  if has "$2"; then pass "$1"; else fail "$1 (no '$2' in: $(echo "$OUT" | head -5 | tr '\n' '|'))"; fi
}

# The CLI-ready line on the console (`log boot` prints it too, stamped).
READY='^  cli             : serial console ready'

cargo build -p leatos-kernel --target "$TARGET" --quiet
cargo build -p leatstore --release --quiet
cp "$CARGO_OUT/$TARGET/debug/leatos" "$WORK/leatos.elf"
"$CARGO_OUT"/release/leatstore create "$IMG" --mib 32 >/dev/null
mkfifo "$FIFO"

# The kernel's default: log messages go to the RAM log once the CLI runs.
KBD_ARG=; [[ "${CLI_TEST_KBD:-1}" == 0 ]] && KBD_ARG=" kbd=0"
[[ "${CLI_TEST_BOOTLOG:-1}" == 0 ]] && KBD_ARG="$KBD_ARG bootlog=0"
[[ "${CLI_TEST_PSTORE:-1}" == 0 ]] && KBD_ARG="$KBD_ARG pstore=0"
EXTRA="${QEMU_EXTRA:-}"; [[ "$ARCH" == x86_64 ]] && EXTRA="$EXTRA -qmp unix:$QMP,server=on,wait=off"
# The web interface on the WAN side: a save from there during an edit here.
PORT=$((${LAB_LAN_PORT:-$((21000 + $$ % 2000))} + 5))
QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80" \
QEMU_APPEND="mgmt=wan mgmt_pass=test log=${CLI_TEST_LOG:-ram}$KBD_ARG${QEMU_APPEND:+ $QEMU_APPEND}" QEMU_EXTRA="$EXTRA" \
QEMU_STORE="$IMG" QEMU_NET=user scripts/qemu-run.sh "$WORK/leatos.elf" <"$FIFO" >"$LOG" 2>&1 &
QPID=$!
exec 3>"$FIFO"
wait_count 1 "$READY" $((T * 2)) || { fail "cli started"; exit 1; }
pass "cli started"

echo "== RAM log"
# The net self-test reports after the CLI is up: into the RAM log.
for _ in $(seq 1 "$T"); do send "log"; has "net self-test" && break; sleep 1; done
expect "log lists messages from after boot" '^\[ *[0-9]*\.[0-9]*\]   net self-test'
# On the console it would read "  net self-test" (after a redrawn prompt);
# in log output it has a timestamp.
if [[ "$(tr -d '\r' <"$LOG" | grep -a "net self-test   :" | grep -vac '^\[')" == 0 ]]; then pass "log messages stay off the console"; else fail "log messages stay off the console"; fi
send "log 1"
if [[ "$(echo "$OUT" | grep -ac '^\[')" == 1 ]]; then pass "log 1 shows one line"; else fail "log 1 shows one line"; fi

echo "== boot log"
# Kept from the first line (before the heap), stamped, closed at the CLI.
send "log boot"
expect "log boot starts with the banner" '^\[ *0\.[0-9]*\] LeatOS [0-9.]* — bare metal'
expect "  ... has the PCI scan" '^\[ *[0-9]*\.[0-9]*\]   pci             : '
expect "  ... ends with the CLI ready" '^\[ *[0-9]*\.[0-9]*\]   cli             : serial console ready'
expect "  ... says how long boot took" '^(boot log: [0-9]*\.[0-9]* s to the CLI)'
if has "net self-test"; then fail "  ... has nothing from after boot"; else pass "  ... has nothing from after boot"; fi
send "status"; expect "status: boot time" "^boot     : [0-9]*\.[0-9]* s to the CLI"

echo "== commands"
send "help"; expect "help lists the commands" "config set <setting> = <value>"
send "status"; expect "status: uptime" ", up "
expect "status: WAN port" "^wan0 "
expect "status: watchdog" "^watchdog : "
# No temperature sensor in QEMU (drivers/cputemp.rs: AMD family 16h only).
expect "status: temperature" "^temp     : - (no sensor)"
send "leases"; expect "leases answers" "no leases"
send "disk"
if [[ "${QEMU_STORE_BUS:-virtio}" == ahci ]]; then expect "disk: the SATA disk's verdict" "^  passed (31 °C, 1 h, 7 attributes)"
elif [[ "${QEMU_STORE_BUS:-virtio}" == nvme ]]; then expect "disk: the NVMe disk's verdict" "^  passed (50 °C, 0 % used, 0 h, 0 unsafe shutdowns, spare 0 % (threshold 0 %))"
else expect "disk: no health data off SATA and NVMe" "no health data (only SATA and NVMe disks report it)"; fi
# Line editing: "statsx" + 2 backspaces + "us" = "status".
send $'statsx\x7f\x7fus'; expect "backspace edits the line" ", up "
send "bogus"; expect "unknown command" "unknown command: bogus"
send "status"; expect "console input through the interrupt" "^console  : rx interrupt"
# A paste: several lines at once run one by one, output in order.
n=$(count "leatos> "); before=$(wc -c <"$LOG" | tr -d ' ')
printf 'leases\rhelp\rbogus2\r' >&3
wait_count $((n + 3)) "leatos> " "$T" || true; sleep 0.2
OUT=$(tail -c +$((before + 1)) "$LOG" | tr -d '\r')
if echo "$OUT" | grep -a -e "no leases" -e "config set <setting>" -e "unknown command: bogus2" | tr '\n' '|' \
  | grep -aq "no leases|.*config set <setting>.*|.*unknown command: bogus2"; then pass "pasted lines run in order"
else fail "pasted lines run in order ($(echo "$OUT" | grep -a -e leases -e "config set" -e bogus2 | tr '\n' '|'))"; fi

if [[ "$ARCH" == x86_64 ]]; then
  echo "== keyboard (PS/2, as a Proxmox noVNC console types)"
  n=$(count "leatos> "); before=$(wc -c <"$LOG" | tr -d ' ')
  python3 -I scripts/lab/qmp-type.py "$QMP" $'Leases\nleases\n' || fail "qmp send-key"
  wait_count $((n + 2)) "leatos> " "$T" || true; sleep 0.2
  OUT=$(tail -c +$((before + 1)) "$LOG" | tr -d '\r')
  expect "keyboard: Shift types upper case" "unknown command: Leases"
  expect "keyboard: a command typed on it runs" "no leases"
fi

echo "== config edit"
send "config show stored"; expect "show stored" "cache_entries = 4096"
send "config set dns.nosuch = 1"; expect "unknown setting refused" "unknown field"
send "config set dns.cache_entries = 5"; expect "out-of-range value pending" "pending: "
[[ "${CLI_TEST_SKIP_SAVE:-0}" == 1 ]] || { send "config save"; expect "save refuses an invalid config" "dns.cache_entries: must be 16"; }
send "config set dns.cache_entries = 1234"
# A blocked name with the same save (docs/dns-blocklists.md §6); with
# CLI_TEST_SKIP_SAVE=1 the dns block checks below fail too.
send 'config set dns.block.deny = ["ads.example.com"]'
send "config diff"; expect "diff shows the change" "+ dns.cache_entries = 1234"
if [[ "${CLI_TEST_SKIP_SAVE:-0}" != 1 ]]; then send "config save"; fi
expect "save applies live" "saved and applied"
send "log 10"; expect "the save is in the RAM log" "cli             : config saved"
send "config show running"; expect "running config has the new value" "cache_entries = 1234"
send "config diff"; expect "nothing pending after the save" "no pending edit"
send "dns block test x.ads.example.com"
expect "dns block test names the entry" "x.ads.example.com: blocked for lan by dns.block (entry ads.example.com and its subdomains)"
send "dns block test example.com guest"; expect "dns block test: an unknown network" 'no network "guest"'
send "dns block test example.com"; expect "dns block test: a name not blocked" "example.com: not blocked for lan"
send "dns block"; expect "dns block shows the entries" "^dns block: 1 name(s) blocked, 0 allowed"
send "dns block update"; expect "dns block update without lists" "no \[\[dns.blocklist\]\] to fetch"

echo "== Ctrl-C stops long output, also what was typed after the command"
stop() { # name, command, a pattern of its full output
  send "$2"
  if ! has "$3"; then fail "$1 (control: '$3' is in the full output)"; return; fi
  local before n
  before=$(wc -c <"$LOG" | tr -d ' ') n=$(count "leatos> ")
  printf '%s\r\003' "$2" >&3
  wait_count $((n + 1)) "leatos> " "$T" || true; sleep 0.5
  OUT=$(tail -c +$((before + 1)) "$LOG" | tr -d '\r')
  if has "$3"; then fail "$1 (printed to the end)"; else pass "$1"; fi
}
stop "log boot" "log boot" "serial console ready"
stop "leases" "leases" "no leases"
stop "config show" "config show stored" "cache_entries"
send "config set dns.cache_entries = 2000"
stop "config diff" "config diff" "+ dns.cache_entries = 2000"
send "config discard"
send "status"; expect "the console goes on" ", up "

echo "== passwords typed here are not in the history"
send 'config set wan.pppoe.password = "hush-hush"'
send "config discard"
before=$(wc -c <"$LOG" | tr -d ' ')
printf '\033[A\033[A\033[A\003' >&3; sleep 1
OUT=$(tail -c +$((before + 1)) "$LOG" | tr -d '\r')
expect "Up shows the lines before (control)" "config discard"
if has "hush-hush"; then fail "Up does not show the password"; else pass "Up does not show the password"; fi

if [[ "${CLI_TEST_SKIP_SAVE:-0}" != 1 ]]; then
  echo "== a save on the web page during an edit here"
  web() { curl -s -m 20 -u admin:test "$@" "http://127.0.0.1:$PORT/api/config.json"; }
  send "config set dns.cache_entries = 3000"
  web -o "$WORK/cfg.json" || true
  python3 -I -c 'import json,sys
c=json.load(open(sys.argv[1])); c["shaping"]["up_kbit"]=18000
open(sys.argv[1],"w").write(json.dumps(c))' "$WORK/cfg.json" || fail "the web interface answers"
  code=$(curl -s -m 20 -u admin:test -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
    --data-binary @"$WORK/cfg.json" "http://127.0.0.1:$PORT/api/config" || true)
  if [[ "$code" == 200 ]]; then pass "saved on the web page"; else fail "saved on the web page ($code)"; fi
  send "config save"; expect "config save is refused" "changed since"
  send "config show stored"; expect "  ... the web page's setting is still there" "up_kbit = 18000"
  send "config discard"
  send "config set dns.cache_entries = 3000"
  send "config save"; expect "  ... done again, it saves" "saved and applied"
  send "config show stored"; expect "  ... with both" "up_kbit = 18000"
  expect "  ... with both (2)" "cache_entries = 3000"
  send "config set dns.cache_entries = 1234"; send "config save"
fi

echo "== WireGuard from the CLI (docs/wireguard.md §7)"
PEER_KEY=$("$CARGO_OUT"/release/leatstore wg-key | sed -n 's/^# public key: //p')
send "config set wireguard.peer.phone = { public_key = \"$PEER_KEY\", allowed_ips = [\"10.99.0.2\"] }"
expect "a peer by name" "pending: "
if [[ "${CLI_TEST_SKIP_SAVE:-0}" != 1 ]]; then
  send "config save"
  expect "a new section applies live" "saved and applied"
  send "log 20"; expect "  ... with a private key made at save" "cli             : new WireGuard key, public key"
  send "config show stored"
  expect "  ... the peer is stored" 'name = "phone"'
  if has "private_key"; then fail "the private key stays off the console"; else pass "the private key stays off the console"; fi
  send 'config set wireguard.private_key = ""'
  send "config diff"; expect "diff masks the private key" "wireguard.private_key = (secret)"
  send "config discard"
  send "status"
  expect "status shows the tunnel" "^wg0      : udp 51820, 10.99.0.1/24, public key "
  expect "  ... and its peer" "^  peer phone     : no endpoint, no handshake"
fi

echo "== LAN change: saved for good, reboots"
send 'config set lan.ipv4 = "10.20.0.1/24"'
# The lab's nas reservation (192.168.1.10) does not fit the new subnet.
[[ "${CLI_TEST_SKIP_SAVE:-0}" == 1 ]] || { send "config save"; expect "save names the reservation outside the subnet" "lan.dhcp.static\[0\].ip"; }
send "config unset lan.dhcp.static"
if [[ "${CLI_TEST_SKIP_SAVE:-0}" != 1 ]]; then
  printf 'config save\r' >&3
  wait_count 2 "$READY" $((T * 3)) || true
else
  send "reboot"
  wait_count 2 "$READY" $((T * 3)) || true
fi
if [[ "$(count "config          : .*lan 10.20.0.1/24")" -ge 1 ]]; then pass "rebooted with the new LAN"; else fail "rebooted with the new LAN"; fi
# The persistent log: the boot before ended in the save's reboot.
send "log prev"
expect "log prev: the previous boot ended by the reboot" '^(previous boot: boot #1 (build .*) ended: reboot)'
if [[ "${CLI_TEST_SKIP_SAVE:-0}" != 1 ]]; then
  expect "  ... and has its save" '^\[ *[0-9]*\.[0-9]*\]   cli             : config saved'
fi
send "status"; expect "status: the previous boot" "^previous : boot #1 (build .*) ended: reboot (log prev)"
send "config show stored"
expect "stored config kept the cache size" "cache_entries = 1234"
expect "  ... and has the LAN address" 'ipv4 = "10.20.0.1/24"'

echo
if [[ "$FAILED" == 0 ]]; then echo "CLI TEST ($ARCH, ${QEMU_STORE_BUS:-virtio}): PASS"; else echo "CLI TEST ($ARCH, ${QEMU_STORE_BUS:-virtio}): FAIL"; exit 1; fi
