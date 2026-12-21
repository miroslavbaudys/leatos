#!/usr/bin/env bash
# End-to-end test of the management interface and the in-RAM upgrade on
# the x86_64 kernel in QEMU (q35, igb NICs, WAN on user networking with a
# host port forwarded to the router's port 80, booted with mgmt=wan);
# LEATOS_ARCH=aarch64: the aarch64 kernel on QEMU virt (kexec.S of its
# own, the other cores off through PSCI; QEMU_SMP=4 runs the upgrade from
# core 2, where the services task lives).
#
#   scripts/upgrade-test.sh        # LAB_VERBOSE=1 prints the router console
#
# Checks (each refusal is a negative control for the accepting case):
#   status JSON and page; upload without / with a wrong password -> 401;
#   garbage -> 422; wrong CRC -> 422; unknown path -> 404; a valid upload
#   -> 200, the old kernel jumps, the new one boots with the new command
#   line, gets DHCP and serves the API again; a second upgrade from the
#   upgraded kernel; reboot -> the firmware boots the original kernel.
#   Position-independent kernel (docs/uefi-and-pie.md): upgrade 1 loads the
#   kernel where the old one ran (BIOS: its link address); its command line gives the
#   next kernel kexec_base=$UPGRADE_KEXEC_BASE (default random), so upgrade
#   2 loads it elsewhere, where it must run, get DHCP and serve the API.
#   Negative control: UPGRADE_KEXEC_BASE= (empty) fails "runs elsewhere".
#   With QEMU_SMP > 1 every upgraded kernel must bring up as many cores as
#   the first (the old one powers its others off, PSCI CPU_OFF on aarch64);
#   not checked under HVF, whose CPU_OFF returns and never lets CPU_ON
#   restart the core (a QEMU bug, docs/uefi-and-pie.md §4).
#   Persistent log (pstore): after each upgrade and the reboot,
#   /api/log/prev is the kernel before (its number, how it ended: upgrade or
#   reboot, its own gen= in the text). Negative control: UPGRADE_PSTORE=0
#   (pstore=0) must fail these.
#   Devices across kexec (docs/upgrades.md §6): each upgraded kernel finds
#   no endpoint with bus mastering on (and no disk running). Negative
#   control: UPGRADE_QUIESCE=0 (kexec_quiesce=0) fails it.
#   LEATOS_BOOT=uefi: the first kernel boots from an build-image.sh --uefi image
#   under OVMF (leatos-efi, its default placement: the lowest free place;
#   efi_base=random can leave too little RAM above the kernel for the
#   staging area in this 256 MiB VM), so both upgrades run from a
#   UEFI-booted kernel: its memory map and boot facts come from leatos-efi.
set -euo pipefail
cd "$(dirname "$0")/.."
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)

PORT="${UPGRADE_TEST_PORT:-18080}"
URL="http://127.0.0.1:$PORT"
WORK="$(mktemp -d -t leatos-upgrade.XXXXXX)"
LOG="$WORK/router.log"
QPID=
cleanup() {
  [[ -n "$QPID" ]] && kill "$QPID" 2>/dev/null || true
  if [[ "${LAB_VERBOSE:-0}" == 1 && -f "$LOG" ]]; then sed 's/^/  | /' "$LOG"; fi
  rm -rf "$WORK"
}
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

ARCH="${LEATOS_ARCH:-x86_64}"
cargo build -p leatos-kernel --target "$ARCH-unknown-none" --release --quiet
ELF="$CARGO_OUT/$ARCH-unknown-none/release/leatos"
OBJCOPY="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
if [[ -x "$OBJCOPY" ]]; then "$OBJCOPY" --strip-debug "$ELF" "$WORK/new.elf"; else cp "$ELF" "$WORK/new.elf"; fi
cp "$ELF" "$WORK/boot.elf" # boot a copy: the build may change under us
CRC="$(python3 -I -c 'import sys,zlib; print("%08x" % zlib.crc32(open(sys.argv[1],"rb").read()))' "$WORK/new.elf")"
# log=console: the uploaded kernels get ARGS as their command line, and
# the checks read their log messages from the console.
ARGS="log=console mgmt=wan mgmt_pass=test lan=10.10.0.1/24"
[[ "${UPGRADE_PSTORE:-1}" == 0 ]] && ARGS="$ARGS pstore=0"
[[ "${UPGRADE_QUIESCE:-1}" == 0 ]] && ARGS="$ARGS kexec_quiesce=0"

BOOT_WAIT=90
if [[ "${LEATOS_BOOT:-kernel}" == uefi ]]; then
  BOOT_WAIT=180 # OVMF under TCG
  scripts/build-image.sh --uefi --arch "$ARCH" --cmdline "$ARGS" --out "$WORK/boot.img" >/dev/null
  # aarch64: AAVMF leaves the DTB mid-RAM; with 256 MiB the gap after it is
  # too small for the upgrade staging area, which needs 128 MiB in the
  # highest gap above the kernel (docs/uefi-and-pie.md §2.4).
  mem=; [[ "$ARCH" == aarch64 ]] && mem=512M
  QEMU_MEM="${mem:-${QEMU_MEM:-256M}}" LEATOS_ARCH="$ARCH" QEMU_FIRMWARE=uefi QEMU_DISK="$WORK/boot.img" QEMU_NET=user QEMU_NIC=igb \
    QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80" scripts/qemu-run.sh </dev/null >"$LOG" 2>&1 &
else
  QEMU_NET=user QEMU_NIC=igb QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80" QEMU_APPEND="$ARGS" \
    scripts/qemu-run.sh "$WORK/boot.elf" >"$LOG" 2>&1 &
fi
QPID=$!
wait_for 1 "dhcp lease" "$BOOT_WAIT" || { echo "  [FAIL] router did not boot"; exit 1; }
if [[ "${LEATOS_BOOT:-kernel}" == uefi ]]; then
  check "booted through leatos-efi" 1 "$(grep -ac '^leatos-efi: kernel' "$LOG" || true)"
fi

# The console of the last boot only (from its banner on).
last_boot() { awk '/bare metal \(build/ { buf = "" } { buf = buf $0 "\n" } END { printf "%s", buf }' "$LOG"; }
# Wait until the n-th boot is the last one and has a DHCP lease of its own (a
# watchdog reset into a fresh boot must not count: it would also get one).
wait_boot() { # n seconds
  local i
  for i in $(seq 1 "$2"); do
    if [[ "$(grep -ac 'bare metal (build' "$LOG" || true)" == "$1" ]] && last_boot | grep -aq "dhcp lease"; then return 0; fi
    sleep 1
  done
  return 1
}

code() { curl -s -m 20 -o /dev/null -w '%{http_code}' "$@" || true; }
check "status without password -> 401, /api/info public" '401 {"auth":true}' "$(code "$URL/api/status") $(curl -s -m 5 "$URL/api/info" || true)"
check "status JSON" "$ARCH" "$(curl -s -m 5 -u admin:test "$URL/api/status" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["arch"])' 2>/dev/null || true)"
check "status page" "1" "$(curl -s -m 5 "$URL/" | grep -c '<title>leatos</title>' || true)"
check "unknown path -> 404" 404 "$(code "$URL/nope")"
check "upload without password -> 401" 401 "$(code -X POST --data-binary @"$WORK/new.elf" "$URL/api/upgrade")"
check "upload with wrong password -> 401" 401 "$(code -u admin:wrong -X POST --data-binary @"$WORK/new.elf" "$URL/api/upgrade")"
sleep 1.2 # a wrong password blocks password checks for a second (429)
head -c 100000 /dev/urandom >"$WORK/garbage"
check "garbage upload -> 422" 422 "$(code -u admin:test -X POST --data-binary @"$WORK/garbage" "$URL/api/upgrade")"
# A whole kernel: as long as a real upload (the CRC is checked at the end).
check "wrong CRC -> 422" 422 "$(code -m 120 -u admin:test -H 'X-Image-CRC32: deadbeef' -X POST --data-binary @"$WORK/new.elf" "$URL/api/upgrade")"
check "refused uploads did not restart the kernel" 1 "$(grep -ac 'leatos 0.1.0' "$LOG")"

# The kernel entered by the last kexec ("upgrade : jumping to"), up to its
# DHCP lease: "<endpoints with bus mastering on at entry> <disks running at
# entry>" (docs/upgrades.md §6: "0 0" when the old kernel quiesced them).
at_entry() {
  awk '
    index($0, "upgrade         : jumping to") { seen = 1; done = 0; bm = "?"; run = 0; next }
    !seen || done { next }
    /bus mastering on at entry: / { s = $0; sub(/.*bus mastering on at entry: /, "", s); split(s, w, " "); bm = w[1] }
    /: running at entry/ { run++ }
    /dhcp lease/ { done = 1 }
    END { print bm, run }' "$LOG"
}
KEXEC_BASE="${UPGRADE_KEXEC_BASE-random}"
# Where the n-th booted kernel ran ("kernel : 0x...").
start_of() { grep -a "kernel          :" "$LOG" | sed -n "$1p" | sed -n 's/.*kernel          : \(0x[0-9a-f]*\)\.\..*/\1/p' || true; }
# The load offset the last booted kernel printed ("kernel : ... offset +0x...").
offset() { grep -a "kernel          :" "$LOG" | tail -1 | sed -n 's/.*offset \([-+]0x[0-9a-f]*\)).*/\1/p' || true; }
# The previous boot's log as the API gives it: state, boot number, end, and
# whether its text has "gen=N" (N = $1).
prev_log() {
  curl -s -m 5 -u admin:test "$URL/api/log/prev" | python3 -I -c '
import json, sys
j = json.load(sys.stdin)
print(j["state"], j.get("seq"), j.get("end"), ("gen=" + sys.argv[1]) in j.get("text", ""))' "$1" 2>/dev/null || true
}
for gen in 2 3; do
  extra=; [[ "$gen" == 2 && -n "$KEXEC_BASE" ]] && extra=" kexec_base=$KEXEC_BASE"
  check "upgrade $((gen - 1)) accepted" 200 "$(code -m 120 -u admin:test -H "X-Image-CRC32: $CRC" -H "X-Cmdline: $ARGS gen=$gen$extra" -X POST --data-binary @"$WORK/new.elf" "$URL/api/upgrade")"
  ok=0
  wait_boot "$gen" "$BOOT_WAIT" && last_boot | grep -aq "bootargs .*gen=$gen" && ok=1
  check "upgrade $((gen - 1)): new kernel booted with gen=$gen and got DHCP" 1 "$ok"
  check "upgrade $((gen - 1)): no bus master or disk running at entry" "0 0" "$(at_entry)"
  check "upgrade $((gen - 1)): API answers again" "$ARCH" "$(curl -s -m 5 -u admin:test "$URL/api/status" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["arch"])' 2>/dev/null || true)"
  cores_of() { grep -a "smp             : .* of .* core" "$LOG" | sed -n "$1p" | sed -n 's/.*: \([0-9]*\) of.*/\1/p' || true; }
  if [[ "${QEMU_SMP:-1}" -gt 1 ]]; then
    if [[ "$ARCH" == aarch64 && "${QEMU_ACCEL:-hvf}" == hvf ]]; then
      echo "  [SKIP] upgrade $((gen - 1)): cores online (HVF restarts no core after CPU_OFF)"
    else
      check "upgrade $((gen - 1)): cores online as before ($(cores_of 1))" "$(cores_of 1)" "$(cores_of "$gen")"
    fi
  fi
  if [[ "$gen" == 2 ]]; then
    check "upgrade 1: the previous log is the first kernel's, ended by the upgrade" "ok 1 upgrade False" "$(prev_log 1)"
  else
    check "upgrade 2: the previous log is gen=2's, ended by the upgrade" "ok 2 upgrade True" "$(prev_log 2)"
  fi
  if [[ "$gen" == 2 ]]; then
    check "upgrade 1: kernel where the old one ran ($(start_of 1))" "$(start_of 1)" "$(start_of 2)"
  else
    o="$(offset)"
    ok=0; [[ -n "$o" && "$o" != "+0x0" ]] && ok=1
    check "upgrade 2: kexec_base=$KEXEC_BASE: kernel runs elsewhere (offset ${o:-?})" 1 "$ok"
  fi
done
check "password masked in the log" 0 "$(grep -ac 'mgmt_pass=test' "$LOG" || true)"

check "reboot accepted" 200 "$(code -u admin:test -X POST "$URL/api/reboot")"
ok=0
wait_for 4 "leatos 0.1.0" "$BOOT_WAIT" && [[ "$(grep -a 'bootargs' "$LOG" | tail -1)" != *gen=* ]] && ok=1
check "reboot: firmware boots the original kernel" 1 "$ok"
p=
for _ in $(seq 1 "$BOOT_WAIT"); do p="$(prev_log 3)"; [[ -n "$p" ]] && break; sleep 1; done
check "reboot: the previous log is gen=3's, ended by the reboot" "ok 3 reboot True" "$p"

if [[ "$FAILED" == 0 ]]; then echo "UPGRADE TEST: PASS"; else echo "UPGRADE TEST: FAIL"; exit 1; fi
