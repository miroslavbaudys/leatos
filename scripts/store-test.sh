#!/usr/bin/env bash
# End-to-end test of the persistent store (docs/config-and-storage.md):
# virtio-blk disk with a store partition (made by tools/leatstore), config
# read at boot, saved through the management interface, used after a
# reboot.
#
#   scripts/store-test.sh                       # aarch64 (HVF on Apple Silicon)
#   LEATOS_ARCH=x86_64 scripts/store-test.sh   # x86_64 (TCG)
#   LAB_VERBOSE=1 ...                           # print the router consoles
#   QEMU_STORE_BUS=sd ...                       # store on an SD card (sdhci-pci)
#   QEMU_STORE_BUS=nvme ...                     # store on an NVMe SSD (-device nvme)
#   STORE_MIB=2048 ...                          # image size; QEMU's SD card is
#                                               # SDHC (block addressing) above 1 GiB
#
# Boot-time reads (each a control for the others):
#   empty store -> defaults; stored config -> used; stored config that does
#   not validate -> defaults; config=defaults -> store ignored.
# Save (WAN on user networking, mgmt=wan, host port forwarded to :80):
#   GET /api/info is public; status and config reads need the password
#   (401 without, as a token-less page gets); GET /api/config (TOML) and
#   /api/config.json; POST without password -> 401; invalid TOML -> 422, inconsistent config -> 422 naming the field,
#   both leave the store unchanged; a change without a trial (JSON, as the
#   page sends it) -> saved and applied live, no reboot: shaper rate, qdisc
#   rebuild, DHCP/DNS reconfigured; a rate-only change keeps the queue;
#   port.lan0.rx_moderation_us 0 -> 50 -> 0 and tx_moderation_us
#   0 -> 20 -> 0 live, wan0 untouched (QEMU_NIC=igb; null on
#   virtio-net); port_names = the ports
#   present, plus [port.lan2] (no such NIC) while a save has it, with an
#   "unused" line (control: the next save drops it, the list shrinks).
# Trials (LAN address changes; trial_secs=20):
#   saved as a trial -> boots as one; saving again -> 409; confirm without
#   password -> 401; confirm -> kept across a reboot. Controls: no confirm
#   -> reverted after the timeout; "revert now" -> reverted; router killed
#   during the trial -> the next boot reverts it.
# Negative controls for the store: corrupt the newest record -> the router
#   falls back to the previous one; corrupt both -> defaults.
# Two stores (a second virtio-blk disk, later in PCI order; docs/install.md
#   §3.5): without store_id= the first, with a warning; store_id= of the
#   second -> the second (the control: order alone would pick the first);
#   an ID no disk has, or no ID at all -> no store.
# Disk health (docs/disk-health.md): with QEMU_STORE_BUS=ahci the store disk
#   reads passed, 31 °C, 1 h, QEMU's 7 attributes, a boot line; a short
#   self-test lands in the self-test log as passed; /api/disk needs the
#   password. Control: smart_sig=0 (SMART commands without 4Fh/C2h, which
#   QEMU aborts) -> no verdict, "SMART commands refused", self-test 409. On
#   the other buses (the control for "no health data"): disk_health is
#   empty, /api/disk says not available. With QEMU_STORE_BUS=nvme (M20,
#   disk_poll_s=2 and a QMP socket): passed, 50 °C, spare 0 % of 0 %, a
#   boot line; a config save raises the log's write commands (the log is
#   live, not a constant); the control: still passed after several polls
#   with nothing changed; then QMP qom-set smart_critical_warning 4 (the
#   reliability bit) -> failing within seconds, "reliability degraded", a
#   log line; QEMU's NVMe has no self-test -> 409.
set -euo pipefail
cd "$(dirname "$0")/.."
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: a third NIC here
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)

ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64 | x86_64) ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
TARGET="$ARCH-unknown-none"
PORT="${STORE_TEST_PORT:-18081}"
URL="http://127.0.0.1:$PORT"
WORK="$(mktemp -d -t leatos-store.XXXXXX)"
IMG="$WORK/store.img"
# Power of two: QEMU's SD card needs it.
STORE_MIB="${STORE_MIB:-32}"
LOG=
QPID=
stop() {
  if [[ -n "$QPID" ]]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; fi
  QPID=
  if [[ "${LAB_VERBOSE:-0}" == 1 && -n "$LOG" && -f "$LOG" ]]; then sed 's/^/  | /' "$LOG" >&2; fi
}
cleanup() { stop; rm -rf "$WORK"; }
trap cleanup EXIT
FAILED=0
check() { # name expected actual
  if [[ "$2" == "$3" ]]; then echo "  [PASS] $1"; else echo "  [FAIL] $1: expected '$2', got '$3'"; FAILED=1; fi
}
wait_for() { # count pattern seconds
  local i
  for i in $(seq 1 "$3"); do
    [[ "$(grep -ac -- "$2" "$LOG" || true)" -ge "$1" ]] && return 0
    sleep 1
  done
  return 1
}
# The config line of boot number $1 (1 = first) in $LOG.
CFG_LINE='  config          : .*, lan '
config_line() { grep -a -- "$CFG_LINE" "$LOG" | sed -n "${1}p" | sed 's/^ *config *: //' | tr -d '\r'; }
count() { grep -ac -- "$1" "$LOG" || true; }

cargo build -p leatos-kernel --target "$TARGET" --release --quiet
cargo build -p leatstore --release --quiet
LEATSTORE="$CARGO_OUT"/release/leatstore
cp "$CARGO_OUT/$TARGET/release/leatos" "$WORK/leatos.elf" # the build may change under us

boot() { # name append [extra env...]: boot with the store, log to $WORK/name.log
  local name="$1" append="$2"
  shift 2
  LOG="$WORK/$name.log"
  env QEMU_STORE="$IMG" QEMU_APPEND="$append" "$@" scripts/qemu-run.sh "$WORK/leatos.elf" >"$LOG" 2>&1 &
  QPID=$!
}
boot_config() { # name append: boot, return the config line, stop
  boot "$1" "$2"
  wait_for 1 "$CFG_LINE" 90 || true
  config_line 1
  stop
}

echo "== boot-time reads ($ARCH, ${QEMU_STORE_BUS:-virtio}, $STORE_MIB MiB)"
"$LEATSTORE" create "$IMG" --mib "$STORE_MIB" --force >/dev/null
r="$(boot_config empty "")"
check "empty store -> defaults" "defaults (store has no valid config)" "${r%%,*}"

printf 'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "10.20.0.1/24"\n' >"$WORK/a.toml"
"$LEATSTORE" put "$IMG" config "$WORK/a.toml" >/dev/null
r="$(boot_config stored "")"
check "stored config used" "stored (slot A, seq 1), lan 10.20.0.1/24" "${r%%, dhcp*}"
r="$(boot_config ignored "config=defaults")"
check "config=defaults ignores the store" "defaults (config=defaults: store ignored)" "${r%%,*}"

"$LEATSTORE" create "$IMG" --mib "$STORE_MIB" --force >/dev/null
printf 'version = 2\nbogus = 1\n' >"$WORK/bad.toml"
"$LEATSTORE" put "$IMG" config "$WORK/bad.toml" --raw >/dev/null
r="$(boot_config rejected "")"
check "stored config that does not validate -> defaults" "defaults (stored config slot A rejected" "${r%%:*}"

# Schema version 1 ([lan]) is no longer read: such a record is rejected.
"$LEATSTORE" create "$IMG" --mib "$STORE_MIB" --force >/dev/null
printf 'version = 1\n\n[lan]\nipv4 = "10.20.0.1/24"\n' >"$WORK/v1.toml"
"$LEATSTORE" put "$IMG" config "$WORK/v1.toml" --raw --version 1 >/dev/null
r="$(boot_config v1 "")"
check "stored version 1 config -> defaults" "defaults (stored config slot A rejected" "${r%%:*}"

echo "== two stores (store_id=)"
"$LEATSTORE" create "$IMG" --mib "$STORE_MIB" --force >/dev/null
"$LEATSTORE" put "$IMG" config "$WORK/a.toml" >/dev/null
IMG2="$WORK/second.img"
"$LEATSTORE" create "$IMG2" --mib 32 --force >/dev/null
printf 'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "10.21.0.1/24"\n' >"$WORK/b.toml"
"$LEATSTORE" put "$IMG2" config "$WORK/b.toml" >/dev/null
ID1="$("$LEATSTORE" id "$IMG")"
ID2="$("$LEATSTORE" id "$IMG2")"
SECOND="-drive file=$IMG2,format=raw,if=none,id=second -device virtio-blk-pci,drive=second"
two() { # name append: boot with both disks, return the config line
  boot "$1" "$2" QEMU_EXTRA="$SECOND"
  wait_for 1 "$CFG_LINE" 90 || true
  config_line 1
  stop
}
r="$(two two-first "")"
check "no store_id: the first store" "stored (slot A, seq 1), lan 10.20.0.1/24" "${r%%, dhcp*}"
LOG="$WORK/two-first.log" # set in the $(...) subshell only
check "  ... with a warning" 1 "$(count "WARNING: 2 stores found")"
r="$(two two-second "store_id=$ID2")"
check "store_id= of the second disk: its store" "stored (slot A, seq 1), lan 10.21.0.1/24" "${r%%, dhcp*}"
LOG="$WORK/two-second.log"
check "  ... named in the log" 1 "$(count "(store_id=$ID2)")"
r="$(two two-own "store_id=$ID1")"
check "store_id= of the first disk: its store" "stored (slot A, seq 1), lan 10.20.0.1/24" "${r%%, dhcp*}"
r="$(two two-none "store_id=0123456789abcdef")"
check "store_id= no disk has: no store" "defaults (no store)" "${r%%,*}"
LOG="$WORK/two-none.log"
check "  ... said so" 1 "$(count "matches no disk's store: no store used")"
r="$(two two-bad "store_id=xyz")"
check "store_id= not an ID: no store" "defaults (no store)" "${r%%,*}"

echo "== save through the management interface"
"$LEATSTORE" create "$IMG" --mib "$STORE_MIB" --force >/dev/null
"$LEATSTORE" put "$IMG" config "$WORK/a.toml" >/dev/null # A, seq 1: lan 10.20.0.1/24
boot save "mgmt=wan mgmt_pass=test trial_secs=20" QEMU_NET=user QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80"
BOOTS=1
# Wait for boot number $1 to come up with a WAN lease (the API answers).
up() {
  wait_for "$1" "$CFG_LINE" 120 && wait_for "$1" "dhcp lease" 120
}
up 1 || { echo "  [FAIL] router did not get a WAN lease"; stop; exit 1; }
code() { curl -s -m 20 -o "$WORK/resp" -w '%{http_code}' "$@" || true; }
json() { python3 -I -c 'import json,sys
v=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): v=v[k] if not isinstance(v,list) else v[int(k)]
print(json.dumps(v) if isinstance(v,(dict,list,bool)) or v is None else v)' "$@" 2>/dev/null || true; }
AUTH=admin:test # reads need the password too (the one of the running boot)
status() { curl -s -m 10 -u "$AUTH" -o "$WORK/status" "$URL/api/status" || true; json "$WORK/status" "$1"; }
slot() { "$LEATSTORE" get "$IMG" config 2>&1 >/dev/null | sed -n 's/.*slot \([AB]\), seq \([0-9]*\), version [0-9]*, flags \([0-9]*\).*/\1 \2 \3/p'; }
save_toml() { code -u admin:test -X POST -H 'Content-Type: application/toml' --data-binary @"$1" "$URL/api/config"; }
lan_toml() { printf 'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "%s"\n\n[[network.dhcp.static]]\nmac = "52:54:00:00:00:07"\nip = "%s"\nhostname = "printer"\n' "$1/24" "${1%.1}.7" >"$WORK/lan.toml"; }

check "GET /api/info is public: a password exists" '{"auth":true}' "$(curl -s -m 10 "$URL/api/info" || true)"
check "reads without password -> 401 (status, config, config.json, effective.json)" "401 401 401 401" \
  "$(code "$URL/api/status") $(code "$URL/api/config") $(code "$URL/api/config.json") $(code "$URL/api/config/effective.json")"
check "  ... with a made-up token -> 401" 401 "$(code -H "Authorization: Bearer 0123456789abcdef0123456789abcdef" "$URL/api/status")"
check "GET /api/config shows the stored LAN" 1 "$(curl -s -m 10 -u "$AUTH" "$URL/api/config" | grep -c '^ipv4 = "10.20.0.1/24"' || true)"
curl -s -m 10 -u "$AUTH" -o "$WORK/cfg.json" "$URL/api/config.json" || true
check "GET /api/config.json shows the stored LAN (schema v2)" "10.20.0.1/24" "$(json "$WORK/cfg.json" network.0.ipv4)"
check "status reports the config source" "stored (slot A, seq 1)" "$(status config)"
check "status: no trial" "null" "$(json "$WORK/status" trial)"
check "no CPU clock to set on a virtual machine (the page hides the card)" null "$(json "$WORK/status" cpu.clock)"
check "status lists the boot-argument overrides (mgmt=wan only)" '{"mgmt.on_wan": "mgmt=wan"}' "$(json "$WORK/status" overrides)"
curl -s -m 10 -u "$AUTH" -o "$WORK/eff.json" "$URL/api/config/effective.json" || true
check "effective config = stored + boot arguments (on_wan from mgmt=wan)" "10.20.0.1/24 true false" \
  "$(json "$WORK/eff.json" network.0.ipv4) $(json "$WORK/eff.json" mgmt.on_wan) $(json "$WORK/cfg.json" mgmt.on_wan)"
lan_toml 10.30.0.1
check "save without password -> 401" 401 "$(code -X POST --data-binary @"$WORK/lan.toml" "$URL/api/config")"
check "invalid TOML -> 422" 422 "$(save_toml "$WORK/bad.toml")"
printf 'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "10.30.0.1/24"\n\n[network.dhcp]\nrange = ["10.40.0.100", "10.40.0.199"]\n' >"$WORK/incons.toml"
check "inconsistent config -> 422" 422 "$(save_toml "$WORK/incons.toml")"
check "422 names the field" "network.lan.dhcp.range" "$(json "$WORK/resp" issues.0.path | cut -d'[' -f1)"
# Valid, but beyond what this kernel implements (a network on two ports,
# a bridge: routed ports only): refused.
python3 -I -c 'import json,sys
c=json.load(open(sys.argv[1]))
c["network"][0]["ports"]=["lan0","lan1"]
open(sys.argv[2],"w").write(json.dumps(c))' "$WORK/cfg.json" "$WORK/v2.json"
check "unsupported setting (network on lan0 + lan1: bridge) -> 422" 422 "$(code -u admin:test -X POST -H 'Content-Type: application/json' --data-binary @"$WORK/v2.json" "$URL/api/config")"
check "  ... names it" "network.lan.ports" "$(json "$WORK/resp" issues.0.path)"
check "refused saves left the store unchanged" "A 1 0" "$(slot)"

# A change without a trial, sent as JSON the way the page does: saved and
# applied live, no reboot (DHCP reservation, DNS cache, shaping, qdisc, and
# another zone the one in use may open connections to).
python3 -I -c 'import json,sys
c=json.load(open(sys.argv[1])); c["dns"]["cache_entries"]=1000
c["network"][0]["dhcp"]["static"]=[{"mac":"52:54:00:00:00:08","ip":"10.20.0.8","hostname":"tv"}]
c["shaping"]["down_kbit"]=50000; c["shaping"]["qdisc"]="fq_codel"
c["zone"]=[{"name":"lan","input":"accept","forward_to":["wan","lab"]},{"name":"lab","input":"drop","forward_to":[]}]
c["port"]={"lan0":{"rx_moderation_us":50,"tx_moderation_us":20},"lan2":{"rx_moderation_us":30}}
open(sys.argv[2],"w").write(json.dumps(c))' "$WORK/cfg.json" "$WORK/new.json"
status uptime_s >/dev/null; up0="$(json "$WORK/status" uptime_s)"
# port.<name>.rx_moderation_us (docs/igb-interrupt-moderation.md): igb
# only, null on virtio-net. Off before this save; after it 50 on lan0 and
# still 0 on wan0 (no table); off again after the next save leaves [port.*]
# out (each state, and each port, the control of the others).
if [[ "${QEMU_NIC:-virtio}" == igb ]]; then ITR=("0 0" "0 50" "0 0"); else ITR=("null null" "null null" "null null"); fi
# TX-completion moderation (EITR1) only where TX completions have their own
# MSI-X vector: igb; virtio-net reports null.
if [[ "${QEMU_NIC:-virtio}" == igb ]]; then TXI=("0 0" "0 20" "0 0"); else TXI=("null null" "null null" "null null"); fi
check "igb rx moderation before the save (wan0, lan0)" "${ITR[0]}" "$(json "$WORK/status" interfaces.0.rx_moderation_us) $(json "$WORK/status" interfaces.1.rx_moderation_us)"
check "igb tx moderation before the save (wan0, lan0)" "${TXI[0]}" "$(json "$WORK/status" interfaces.0.tx_moderation_us) $(json "$WORK/status" interfaces.1.tx_moderation_us)"
# port_names = the ports this machine has (QEMU_NET=user: wan0, lan0) and
# those the stored config has settings for (docs/dynamic-ports.md).
check "status lists the ports present" '["wan0", "lan0"]' "$(json "$WORK/status" port_names)"
check "JSON save -> 200" 200 "$(code -u admin:test -X POST -H 'Content-Type: application/json' --data-binary @"$WORK/new.json" "$URL/api/config")"
check "JSON save: no trial, applied live" "false true" "$(json "$WORK/resp" trial) $(json "$WORK/resp" applied)"
sleep 3
check "no reboot (same boot, uptime went on)" "1 1" "$(count "$CFG_LINE") $([[ "$(status uptime_s)" -ge "$up0" ]] && echo 1 || echo 0)"
check "status: new config source" "stored (slot B, seq 2)" "$(status config)"
check "download shaper (WAN ingress) changed live" 50000 "$(json "$WORK/status" ingress.shaped_kbit)"
check "  ... upload shaper untouched, lan0 unshaped" "null null" "$(json "$WORK/status" interfaces.0.qdisc.shaped_kbit) $(json "$WORK/status" interfaces.1.qdisc.shaped_kbit)"
# (The queue's byte limit sits in between since shaping.queue_ms.)
check "qdisc rebuilt as FQ-CoDel" "1 1" "$(count 'qos ingress    : now shaped 50000 kbit/s (download), overhead 0 B, queue [0-9]* KiB ([0-9]* ms), FQ-CoDel') $(count 'qos lan0       : now unshaped, queue [0-9]* KiB, FQ-CoDel')"
check "DHCP and DNS reconfigured (1 reservation, cache 1000)" 1 "$(count 'lan services    : reconfigured: .*(1 static, 0 lease(s) dropped).*cache 1000')"
check "port.lan0.rx_moderation_us applied live, to lan0 only (wan0, lan0)" "${ITR[1]}" "$(status interfaces.0.rx_moderation_us) $(json "$WORK/status" interfaces.1.rx_moderation_us)"
check "port.lan0.tx_moderation_us applied live, to lan0 only (wan0, lan0)" "${TXI[1]}" "$(json "$WORK/status" interfaces.0.tx_moderation_us) $(json "$WORK/status" interfaces.1.tx_moderation_us)"
# [port.lan2], a port this machine lacks: kept, listed, reported.
check "[port.lan2] (no such NIC): listed in port_names" '["wan0", "lan0", "lan2"]' "$(status port_names)"
check "  ... reported unused" 1 "$(count 'net             : \[port.lan2\] unused: no port lan2 on this machine')"
if [[ "${QEMU_NIC:-virtio}" == igb ]]; then
  check "  ... logged for lan0 only" "0 1" "$(count 'net wan0       : rx moderation now') $(count 'net lan0       : rx moderation now 50 us')"
fi
if [[ "${TXI[1]}" == "0 20" ]]; then
  check "  ... tx logged for lan0 only" "0 1" "$(count 'net wan0       : tx moderation now') $(count 'net lan0       : tx moderation now 20 us')"
fi
curl -s -m 10 -u "$AUTH" -o "$WORK/cfg.json" "$URL/api/config.json" || true
check "saved values read back" "lab 1000 tv" "$(json "$WORK/cfg.json" zone.0.forward_to.1) $(json "$WORK/cfg.json" dns.cache_entries) $(json "$WORK/cfg.json" network.0.dhcp.static.0.hostname)"
check "no trial after a harmless save" "0 null" "$(count 'config          : trial (') $(status trial)"
check "kernel stored canonical TOML (defaults written out)" 1 "$("$LEATSTORE" get "$IMG" config 2>/dev/null | grep -c '^cache_entries = 1000' || true)"
# Always schema version 2, header and text (docs/config-v2.md §5).
check "  ... as version 2 (header and text)" "1 1 1" "$("$LEATSTORE" show "$IMG" 2>/dev/null | grep -c 'seq 2 version 2 ' || true) $("$LEATSTORE" get "$IMG" config 2>/dev/null | grep -c -e '^version = 2$' || true) $("$LEATSTORE" get "$IMG" config 2>/dev/null | grep -c '^\[\[network\]\]$' || true)"
# Rate only: the queue is kept.
python3 -I -c 'import json,sys
c=json.load(open(sys.argv[1])); c["shaping"]["down_kbit"]=60000; c.pop("port",None)
open(sys.argv[1],"w").write(json.dumps(c))' "$WORK/cfg.json"
# A page that loaded an older config: its save would undo the one before.
REV="$(curl -s -m 10 -u "$AUTH" -D - -o /dev/null "$URL/api/config.json" | tr -d '\r' | sed -n 's/^[Xx]-[Cc]onfig-[Rr]ev: //p')"
check "the config's revision: in its answer and the status" "8 same" "${#REV} $([[ "$(status config_rev)" == "$REV" ]] && echo same)"
revsave() { code -u admin:test -X POST -H "X-Config-Rev: $REV" -H 'Content-Type: application/json' --data-binary @"$WORK/cfg.json" "$URL/api/config"; }
OLDREV="$REV"
REV=00000000
check "a save made from another config -> 409, nothing stored" "409 stored (slot B, seq 2)" "$(revsave) $(status config)"
REV="$OLDREV"
check "rate-only change -> 200, applied" "200 true" "$(revsave) $(json "$WORK/resp" applied)"
check "  ... the same page again: its config is old now -> 409" 409 "$(revsave)"
check "  ... queue kept, new rate" "1 60000" "$(count 'qos ingress    : now shaped 60000 kbit/s (download), overhead 0 B, queue [0-9]* KiB ([0-9]* ms), queue kept') $(status ingress.shaped_kbit)"
sleep 2
check "  ... [port.*] left out: igb rx moderation off again" "${ITR[2]}" "$(status interfaces.0.rx_moderation_us) $(json "$WORK/status" interfaces.1.rx_moderation_us)"
check "  ... [port.*] left out: lan2 no longer listed" '["wan0", "lan0"]' "$(status port_names)"
check "  ... and tx moderation" "${TXI[2]}" "$(json "$WORK/status" interfaces.0.tx_moderation_us) $(json "$WORK/status" interfaces.1.tx_moderation_us)"

echo "== trials"
check "LAN change -> 200" 200 "$(save_toml "$WORK/lan.toml")"
check "LAN change is saved as a trial" "true 20 10.30.0.1" "$(json "$WORK/resp" trial) $(json "$WORK/resp" confirm_within_s) $(json "$WORK/resp" lan)"
up 2 || true
check "boots the trial" 1 "$(count 'config          : trial (slot B, seq 4)')"
check "rebooted into the trial config" "stored (slot B, seq 4), lan 10.30.0.1/24" "$(config_line 2 | sed 's/, dhcp.*//')"
check "status shows the trial" 4 "$(status trial.seq)"
check "store marks it booted" "B 4 3" "$(slot)"
check "save during a trial -> 409" 409 "$(save_toml "$WORK/a.toml")"
check "confirm without password -> 401" 401 "$(code -X POST "$URL/api/config/confirm")"
check "confirm -> 200" 200 "$(code -u admin:test -X POST "$URL/api/config/confirm")"
check "confirmed: no trial, flags cleared" "null B 4 0" "$(status trial) $(slot)"
check "confirm again -> 409" 409 "$(code -u admin:test -X POST "$URL/api/config/confirm")"
check "reboot -> 200" 200 "$(code -u admin:test -X POST "$URL/api/reboot")"
up 3 || true
check "confirmed config kept across a reboot" "stored (slot B, seq 4), lan 10.30.0.1/24" "$(config_line 3 | sed 's/, dhcp.*//')"
check "  ... and not as a trial" "1 null" "$(count 'config          : trial (') $(status trial)"

lan_toml 10.40.0.1
check "control, no confirm: trial saved" "200 true" "$(save_toml "$WORK/lan.toml") $(json "$WORK/resp" trial)"
up 4 || true
check "  ... boots as a trial" "stored (slot A, seq 5), lan 10.40.0.1/24" "$(config_line 4 | sed 's/, dhcp.*//')"
REV="$(status config_rev)"
ok=0; wait_for 1 "not confirmed within 20 s: reverting" 40 && ok=1
check "  ... reverted after 20 s" 1 "$ok"
up 5 || true
check "  ... back on the confirmed config" "stored (slot B, seq 4), lan 10.30.0.1/24" "$(config_line 5 | sed 's/, dhcp.*//')"
check "  ... trial record erased" 1 "$("$LEATSTORE" show "$IMG" | grep '^  config' | grep -c 'A: empty' || true)"

lan_toml 10.50.0.1
check "control, revert now: trial saved" 200 "$(save_toml "$WORK/lan.toml")"
up 6 || true
check "  ... boots as a trial" "stored (slot A, seq 5), lan 10.50.0.1/24" "$(config_line 6 | sed 's/, dhcp.*//')"
OLDREV="$REV" REV="$(status config_rev)"
check "  ... another revision than the reverted trial's in the same place" "8 8 new" "${#OLDREV} ${#REV} $([[ "$REV" != "$OLDREV" ]] && echo new)"
check "  ... revert -> 200" 200 "$(code -u admin:test -X POST "$URL/api/config/revert")"
up 7 || true
check "  ... back on the confirmed config" "stored (slot B, seq 4), lan 10.30.0.1/24" "$(config_line 7 | sed 's/, dhcp.*//')"

lan_toml 10.60.0.1
check "control, killed during the trial: trial saved" 200 "$(save_toml "$WORK/lan.toml")"
wait_for 8 "$CFG_LINE" 120 || true
check "  ... boots as a trial" "stored (slot A, seq 5), lan 10.60.0.1/24" "$(config_line 8 | sed 's/, dhcp.*//')"
stop
r="$(boot_config killed "")"
check "  ... next boot reverts it" "stored (slot B, seq 4, trial seq 5 reverted), lan 10.30.0.1/24" "${r%%, dhcp*}"
check "  ... trial record erased" "B 4 0" "$(slot)"

echo "== the web interface on the WireGuard tunnel: any peer's zone counts"
"$LEATSTORE" create "$WORK/wg.img" --mib "$STORE_MIB" --force >/dev/null
for zone in lan vpn; do # the peer's; vpn: control, nobody on the tunnel may reach it
  { printf 'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "10.20.0.1/24"\n\n[[zone]]\nname = "vpn"\ninput = "drop"\nallow = ["dns"]\n'
    printf '\n[wireguard]\naddress = "10.99.0.1/24"\nzone = "vpn"\nprivate_key = "%s"\n' "$("$LEATSTORE" wg-key | grep -oE '[A-Za-z0-9+/]{43}=' | sed -n 1p)"
    printf '\n[[wireguard.peer]]\nname = "laptop"\nzone = "%s"\nallowed_ips = ["10.99.0.2"]\npublic_key = "%s"\n' "$zone" "$("$LEATSTORE" wg-key | grep -oE '[A-Za-z0-9+/]{43}=' | sed -n 2p)"
  } >"$WORK/wg.toml"
  "$LEATSTORE" put "$WORK/wg.img" config "$WORK/wg.toml" >/dev/null
  boot "wg-$zone" "" QEMU_NET=user QEMU_STORE="$WORK/wg.img"
  wait_for 1 '  mgmt            : http :80 on ' 90 || true
  check "peer in zone $zone (the tunnel's: vpn)" "$([[ "$zone" == lan ]] && echo "lan + wireguard" || echo lan)" \
    "$(grep -a 'mgmt            : http :80 on ' "$LOG" | tr -d '\r' | sed 's/.* on \(.*\), upgrade.*/\1/')"
  stop
done

echo "== negative controls"
"$LEATSTORE" put "$IMG" config "$WORK/a.toml" >/dev/null # A, seq 5: lan 10.20.0.1/24
"$LEATSTORE" corrupt "$IMG" config --slot A >/dev/null
r="$(boot_config fallback "")"
check "newest record corrupt -> previous record" "stored (slot B, seq 4), lan 10.30.0.1/24" "${r%%, dhcp*}"
"$LEATSTORE" corrupt "$IMG" config --slot B >/dev/null
r="$(boot_config both "")"
check "both records corrupt -> defaults" "defaults (store has no valid config)" "${r%%,*}"

echo "== networks change live (docs/config-v2.md §7)"
"$LEATSTORE" create "$IMG" --mib "$STORE_MIB" --force >/dev/null
boot net "mgmt=wan mgmt_pass=test" QEMU_NET=user QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80"
up 1 || true
curl -s -m 10 -u "$AUTH" -o "$WORK/cfg.json" "$URL/api/config.json" || true
python3 -I -c 'import json,sys
c=json.load(open(sys.argv[1]))
c["network"].append({"name":"guest","vlan":20,"ipv4":"10.20.0.1/24","zone":"guest"})
c["zone"]=[{"name":"guest","input":"drop","allow":["dhcp","dns"]}]
open(sys.argv[2],"w").write(json.dumps(c))' "$WORK/cfg.json" "$WORK/net.json"
check "network added -> 200, live: no reboot, no trial" "200 true false false" "$(code -u admin:test -X POST -H 'Content-Type: application/json' --data-binary @"$WORK/net.json" "$URL/api/config") $(json "$WORK/resp" applied) $(json "$WORK/resp" reboot) $(json "$WORK/resp" trial)"
check "  ... stored as version 2" "1 1" "$("$LEATSTORE" show "$IMG" 2>/dev/null | grep -c 'seq 1 version 2 ' || true) $("$LEATSTORE" get "$IMG" config 2>/dev/null | grep -c -e '^version = 2$' || true)"
sleep 1
check "  ... in effect, same boot" "lan guest 20 guest 1" "$(status networks.0.name) $(status networks.1.name) $(status networks.1.vlan) $(status networks.1.zone) $(count "$CFG_LINE")"
check "  ... guest network up on VLAN 20, with services" "1 1" "$(count 'net lan0       : guest 10.20.0.1/24 (vlan 20, zone 2)') $(count 'lan services    : guest: dhcp 10.20.0.100')"
# Changed live too: another VLAN, then gone again.
python3 -I -c 'import json,sys
c=json.load(open(sys.argv[1])); c["network"][1]["vlan"]=30
open(sys.argv[2],"w").write(json.dumps(c))' "$WORK/net.json" "$WORK/net30.json"
check "  ... VLAN 20 -> 30, live" "200 false 30" "$(code -u admin:test -X POST -H 'Content-Type: application/json' --data-binary @"$WORK/net30.json" "$URL/api/config") $(json "$WORK/resp" reboot) $(sleep 1; status networks.1.vlan)"
check "  ... removed again, live" "200 false 1 1" "$(code -u admin:test -X POST -H 'Content-Type: application/json' --data-binary @"$WORK/cfg.json" "$URL/api/config") $(json "$WORK/resp" reboot) $(sleep 1; status networks | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)))') $(count 'lan services    : guest: removed')"
# Back to the two networks for the rule checks below.
code -u admin:test -X POST -H 'Content-Type: application/json' --data-binary @"$WORK/net.json" "$URL/api/config" >/dev/null
# A forwarding rule applies live (no reboot, no trial); the status lists it.
curl -s -m 10 -u "$AUTH" -o "$WORK/cfg.json" "$URL/api/config.json" || true
python3 -I -c 'import json,sys
c=json.load(open(sys.argv[1]))
c["firewall"]={"rule":[{"name":"no-smtp","from":"lan","to":"wan","proto":"tcp","dst_port":25,"action":"drop"}],
  "forward":[{"name":"nas","wan_port":8443,"to":"10.20.0.10:443"}]}
open(sys.argv[2],"w").write(json.dumps(c))' "$WORK/cfg.json" "$WORK/rule.json"
check "rule + port forward added -> 200, applied live" "200 true false" "$(code -u admin:test -X POST -H 'Content-Type: application/json' --data-binary @"$WORK/rule.json" "$URL/api/config") $(json "$WORK/resp" applied) $(json "$WORK/resp" reboot)"
check "  ... in effect (status), still the same boot" "no-smtp 0 nas 0 1" "$(status rules.0.name) $(status rules.0.hits) $(status forwards.0.name) $(status forwards.0.hits) $(count "$CFG_LINE")"
stop

echo "== management password in the config, login sessions"
"$LEATSTORE" create "$IMG" --mib "$STORE_MIB" --force >/dev/null
# As build-image.sh --mgmt-pass makes it: the hash in the config, no mgmt_pass=.
printf 'version = 2\n\n[mgmt]\non_wan = true\n' >"$WORK/pw.toml"
"$LEATSTORE" put "$IMG" config "$WORK/pw.toml" >/dev/null
echo 's3cret-pass' >"$WORK/pass"
"$LEATSTORE" set-password "$IMG" "$WORK/pass" >/dev/null
boot pw "" QEMU_NET=user QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80"   # no mgmt_pass=
up 1 || true
AUTH=admin:s3cret-pass
check "reads without password -> 401 (password from the config)" "401 200" "$(code "$URL/api/status") $(code -u "$AUTH" "$URL/api/status")"
check "password from the config" "true config" "$(status mgmt.auth) $(status mgmt.password)"
check "wrong password -> 401" 401 "$(code -u admin:wrong -X POST "$URL/api/login")"
check "  ... the right one at once -> 429 (one try per second)" 429 "$(code -u admin:s3cret-pass -X POST "$URL/api/login")"
sleep 1.2
check "right password -> 200" 200 "$(code -u admin:s3cret-pass -X POST "$URL/api/login")"
TOKEN="$(json "$WORK/resp" token)"
check "  ... with a 32-digit token" 32 "${#TOKEN}"
check "  ... which reads the status, but makes no other session (login takes the password only)" "200 401" "$(code -H "Authorization: Bearer $TOKEN" "$URL/api/status") $(code -H "Authorization: Bearer $TOKEN" -X POST "$URL/api/login")"
curl -s -m 10 -u "$AUTH" -o "$WORK/cfg.json" "$URL/api/config.json" || true
check "the hash is never shown" 0 "$(grep -c pbkdf2 "$WORK/cfg.json" || true)"
check "save with the token -> 200" 200 "$(code -H "Authorization: Bearer $TOKEN" -X POST -H 'Content-Type: application/json' --data-binary @"$WORK/cfg.json" "$URL/api/config")"
check "  ... the hash is kept" 1 "$("$LEATSTORE" get "$IMG" config 2>/dev/null | grep -c '^password_hash = "pbkdf2-sha256' || true)"
check "a made-up token -> 401" 401 "$(code -H "Authorization: Bearer 0123456789abcdef0123456789abcdef" -X POST "$URL/api/reboot")"
python3 -I -c 'import json,sys
c=json.load(open(sys.argv[1])); c["mgmt"]["password"]="n3w-password"
open(sys.argv[2],"w").write(json.dumps(c))' "$WORK/cfg.json" "$WORK/pw.json"
check "password change -> 200, live" "200 true" "$(code -H "Authorization: Bearer $TOKEN" -X POST -H 'Content-Type: application/json' --data-binary @"$WORK/pw.json" "$URL/api/config") $(json "$WORK/resp" applied)"
check "  ... the session ends" 401 "$(code -H "Authorization: Bearer $TOKEN" "$URL/api/status")"
check "  ... stored as a hash only" "1 0" "$("$LEATSTORE" get "$IMG" config 2>/dev/null | grep -c '^password_hash = "pbkdf2-sha256' || true) $("$LEATSTORE" get "$IMG" config 2>/dev/null | grep -c 'n3w-password' || true)"
check "  ... the new password works" 200 "$(code -u admin:n3w-password -X POST "$URL/api/login")"
AUTH=admin:n3w-password
TOKEN="$(json "$WORK/resp" token)"
check "  ... the old one not" 401 "$(code -u admin:s3cret-pass -X POST "$URL/api/login")"
check "logout ends the session" "200 200 401" "$(code -H "Authorization: Bearer $TOKEN" "$URL/api/status") $(code -H "Authorization: Bearer $TOKEN" -X POST "$URL/api/logout") $(code -H "Authorization: Bearer $TOKEN" "$URL/api/status")"
stop
"$LEATSTORE" create "$IMG" --mib "$STORE_MIB" --force >/dev/null
boot nopw "mgmt=wan" QEMU_NET=user QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80"
up 1 || true
check "control, no password anywhere: login refused" "403 false none" "$(code -u admin:anything -X POST "$URL/api/login") $(status mgmt.auth) $(status mgmt.password)"
check "  ... reads are public then (info, status, config.json)" '{"auth":false} 200 200' "$(curl -s -m 10 "$URL/api/info" || true) $(code "$URL/api/status") $(code "$URL/api/config.json")"
stop

echo "== disk health"
"$LEATSTORE" create "$IMG" --mib "$STORE_MIB" --force >/dev/null
AUTH=admin:test
disk() { curl -s -m 10 -u "$AUTH" -o "$WORK/disk" "$URL/api/disk" || true; json "$WORK/disk" "$1"; }
attr_ids() { python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1]))["disks"][0]
print(",".join(str(a["id"]) for a in (d.get("ata") or {}).get("attributes", [])))' "$WORK/disk" 2>/dev/null || true; }
if [[ "${QEMU_STORE_BUS:-virtio}" == ahci ]]; then
  boot health "mgmt=wan mgmt_pass=test" QEMU_NET=user QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80"
  up 1 || true
  check "SATA store disk: passed, 31 °C, 1 h" "passed 31 1 true" \
    "$(status disk_health.0.verdict) $(status disk_health.0.temperature_c) $(status disk_health.0.power_on_hours) $(status disk_health.0.store)"
  disk available >/dev/null
  check "  ... QEMU's 7 attributes" "1,3,4,5,9,12,190" "$(attr_ids)"
  check "  ... a boot line" 1 "$(count 'disk health     : [0-9a-f:.]*/0: passed (31 °C, 1 h, 7 attributes)')"
  check "  ... /api/disk needs the password" 401 "$(code "$URL/api/disk")"
  check "short self-test -> 200" 200 "$(code -u "$AUTH" -X POST "$URL/api/disk/selftest/short")"
  r=""
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    r="$(status disk_health.0.last_self_test.result)"
    [[ "$r" == passed ]] && break
    sleep 1
  done
  check "  ... in the self-test log, passed" passed "$r"
  stop
  boot health-sig "mgmt=wan mgmt_pass=test smart_sig=0" QEMU_NET=user QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80"
  up 1 || true
  check "control smart_sig=0: the check above fails (no verdict)" null "$(status disk_health.0.verdict)"
  check "  ... SMART commands refused" 1 "$(status disk_health.0.problem | grep -c 'SMART commands refused' || true)"
  check "  ... self-test refused" 409 "$(code -u "$AUTH" -X POST "$URL/api/disk/selftest/short")"
  check "  ... the store still works" 1 "$(count 'store at LBA')"
  stop
elif [[ "${QEMU_STORE_BUS:-virtio}" == nvme ]]; then
  # Short path: macOS limits socket paths to 104 bytes.
  QMP="/tmp/leatos-store-qmp.$$"
  rm -f "$QMP"
  boot health "mgmt=wan mgmt_pass=test disk_poll_s=2" QEMU_NET=user QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80" \
    QEMU_EXTRA="${QEMU_EXTRA:-} -qmp unix:$QMP,server=on,wait=off"
  up 1 || true
  check "NVMe store disk: passed, 50 °C, spare 0 % of 0 %" "passed 50 0 0 true" \
    "$(status disk_health.0.verdict) $(status disk_health.0.temperature_c) $(status disk_health.0.spare_pct) $(status disk_health.0.spare_threshold_pct) $(status disk_health.0.store)"
  check "  ... a boot line" 1 "$(count 'disk health     : [0-9a-f:.]*: passed (50 °C, 0 % used, 0 h, 0 unsafe shutdowns, spare 0 % (threshold 0 %))')"
  check "  ... /api/disk: the controller and its log" "QEMU NVMe Ctrl 0" "$(disk disks.0.nvme.model) $(json "$WORK/disk" disks.0.nvme.log.critical_warning)"
  w0="$(json "$WORK/disk" disks.0.nvme.log.host_writes)"
  lan_toml 10.50.0.1
  check "a config save -> 200" 200 "$(save_toml "$WORK/lan.toml")"
  w1="$w0"
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    w1="$(disk disks.0.nvme.log.host_writes)"
    [[ -n "$w1" && -n "$w0" && "$w1" -gt "$w0" ]] && break
    sleep 1
  done
  if [[ -n "$w0" && -n "$w1" && "$w1" -gt "$w0" ]]; then r=rises; else r="stays at $w0 -> $w1"; fi
  check "  ... the log's write commands rise (it is live: $w0 -> $w1)" rises "$r"
  sleep 7 # three polls or more
  check "control: nothing changed -> still passed after several polls" "passed 0" \
    "$(status disk_health.0.verdict) $(count 'disk health     : .* -> ')"
  qmp_out="$(python3 -I scripts/lab/qmp-cmd.py "$QMP" qom-set \
    '{"path": "/machine/peripheral/nvme0", "property": "smart_critical_warning", "value": 4}' 2>&1 || true)"
  check "QMP qom-set smart_critical_warning 4" "{}" "$qmp_out"
  v=""
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    v="$(status disk_health.0.verdict)"
    [[ "$v" == failing ]] && break
    sleep 1
  done
  check "  ... the disk turns failing" failing "$v"
  check "  ... finding: reliability degraded" 1 "$(status disk_health.0.findings | grep -c 'reliability degraded' || true)"
  check "  ... a log line" 1 "$(count 'disk health     : [0-9a-f:.]*: passed -> FAILING')"
  check "  ... self-test refused (QEMU's NVMe has none)" 409 "$(code -u "$AUTH" -X POST "$URL/api/disk/selftest/short")"
  stop
  rm -f "$QMP"
else
  boot health "mgmt=wan mgmt_pass=test" QEMU_NET=user QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80"
  up 1 || true
  check "no SATA disk: no health data (control for the ahci check)" "[] false" "$(status disk_health) $(disk disks.0.available)"
  check "  ... self-test refused" 409 "$(code -u "$AUTH" -X POST "$URL/api/disk/selftest/short")"
  stop
fi

WHAT="$ARCH, ${QEMU_STORE_BUS:-virtio}, $STORE_MIB MiB"
if [[ "$FAILED" == 0 ]]; then echo "STORE TEST ($WHAT): PASS"; else echo "STORE TEST ($WHAT): FAIL"; exit 1; fi
