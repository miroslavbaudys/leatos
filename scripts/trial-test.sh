#!/usr/bin/env bash
# A trial kernel's way back when the kernel itself lacks something (docs/upgrades.md
# §4), and what an upgrade must refuse; under a minute, every case a QEMU of its own, at the
# same time:
#
#   no-net     a stored trial kernel on a machine without a network card (no web
#              interface runs): rolled back after trial_secs. Control: a
#              confirmed kernel there stays up.
#   no-store   entered as a trial, but it cannot read the store: reboots
#              after trial_secs, also when the loader did not say (an older one). Control:
#              entered as confirmed, it stays up.
#   long-args  a command line with no room for `image=`: the boot partition's
#              kernel runs, the trial is left alone. Also X-Cmdline -> 422.
#   reserved   (aarch64) kexec_base= in memory the device tree reserves -> 422.
#              Control: 4 MiB further on it is accepted.
#
#   scripts/trial-test.sh            # also LEATOS_ARCH=x86_64
#   TRIAL_TEST_KERNEL=elf ...        # this kernel instead of building one
#   LAB_VERBOSE=1                    # print the console logs
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C
unset LAB_LAN1_PORT LAB_LAN_PORTS # test-matrix.sh sets one: every QEMU here would take that port
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64 | x86_64) ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
TARGET="$ARCH-unknown-none"
PORT="${UPGRADE_TEST_PORT:-18090}"
WORK="$(mktemp -d -t leatos-trial.XXXXXX)"
PIDS=()
cleanup() {
  local p
  for p in "${PIDS[@]:-}"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [[ "${LAB_VERBOSE:-0}" == 1 ]]; then
    for p in "$WORK"/*.log; do tr -d '\r' <"$p" | sed "s/^/  $(basename "$p" .log)| /"; done
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT
FAILED=0
check() { # name expected actual
  if [[ "$2" == "$3" ]]; then echo "  [PASS] $1"; else echo "  [FAIL] $1: expected '$2', got '$3'"; FAILED=1; fi
}
count() { grep -ac -- "$2" "$WORK/$1.log" || true; } # case pattern
wait_count() { # case count pattern seconds
  local i
  for i in $(seq 1 $(($4 * 2))); do
    [[ "$(count "$1" "$3")" -ge "$2" ]] && return 0
    sleep 0.5
  done
  return 1
}
code() { curl -s -m 60 -o /dev/null -w '%{http_code}' "$@" || true; }

if [[ -z "${TRIAL_TEST_KERNEL:-}" ]]; then
  cargo build -p leatos-kernel --target "$TARGET" --release --quiet
  TRIAL_TEST_KERNEL="$CARGO_OUT/$TARGET/release/leatos"
fi
cp "$TRIAL_TEST_KERNEL" "$WORK/boot.elf"
objcopy="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
if [[ -x "$objcopy" ]]; then "$objcopy" --strip-all "$WORK/boot.elf" "$WORK/new.elf"; else cp "$WORK/boot.elf" "$WORK/new.elf"; fi
cargo build -p leatstore --release --quiet
LEATSTORE="$CARGO_OUT/release/leatstore"
store() { # case [--trial]: a store with the kernel in slot A
  "$LEATSTORE" create "$WORK/$1.img" --mib 32 >/dev/null
  "$LEATSTORE" put "$WORK/$1.img" images "$WORK/new.elf" ${2:+$2} >/dev/null
}
slot_a() { "$LEATSTORE" show "$WORK/$1.img" | sed -n 's/^  images .*A: \([a-z]*\).*\(trial.*\)   B: .*$/\1 \2/p; s/^  images .*A: \(empty\) .*$/\1/p'; }
SECS=8
run() { # case boot-arguments [VAR=value ...]
  local name="$1" args="$2"; shift 2
  env ${@+"$@"} QEMU_APPEND="$args" scripts/qemu-run.sh "$WORK/boot.elf" </dev/null >"$WORK/$name.log" 2>&1 &
  PIDS+=($!)
}
BOOT="— bare metal"
A="trial_secs=$SECS ntp="

store no-net --trial
store no-net-ok
store long-args --trial
run no-net "$A" QEMU_NET=none QEMU_STORE="$WORK/no-net.img"
run no-net-ok "$A" QEMU_NET=none QEMU_STORE="$WORK/no-net-ok.img"
run no-store "$A image=A:1 image_trial=1" QEMU_NET=user
run no-store-old "$A image=A:1" QEMU_NET=user
run no-store-ok "$A image=A:1 image_trial=0" QEMU_NET=user
pad="$(printf 'x%.0s' $(seq 1 $((1015 - ${#A} - 5))))"
run long-args "$A pad=$pad" QEMU_NET=none QEMU_STORE="$WORK/long-args.img"
M="ntp= mgmt=wan mgmt_pass=test"
DTB=() RESERVED=0x46000000 FREE=0x46400000
if [[ "$ARCH" == aarch64 ]]; then
  # QEMU's device tree with 2 MiB more in its reservation block.
  QEMU_EXTRA="-machine dumpdtb=$WORK/virt.dtb" QEMU_NET=user scripts/qemu-run.sh "$WORK/boot.elf" </dev/null >/dev/null 2>&1 || true
  python3 -I - "$WORK/virt.dtb" "$RESERVED" <<'PY'
import struct, sys
path, at = sys.argv[1], int(sys.argv[2], 16)
b = open(path, "rb").read()
h = list(struct.unpack(">10I", b[:40]))
# magic, totalsize, off_struct, off_strings, off_rsvmap, version, last_comp, cpu, size_strings, size_struct
rsv = struct.pack(">QQQQ", at, 2 << 20, 0, 0)
st, sr = b[h[2]:h[2] + h[9]], b[h[3]:h[3] + h[8]]
h[4] = 40
h[2] = 40 + len(rsv)
h[3] = h[2] + len(st)
h[1] = h[3] + len(sr)
open(path, "wb").write(struct.pack(">10I", *h) + rsv + st + sr)
PY
  DTB=("QEMU_EXTRA=-dtb $WORK/virt.dtb")
  run reserved "$M kexec_base=$RESERVED" QEMU_NET=user QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80" "${DTB[@]}"
  run reserved-ok "$M kexec_base=$FREE" QEMU_NET=user QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$((PORT + 1))-:80" "${DTB[@]}"
fi
run cmdline "$M" QEMU_NET=user QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$((PORT + 2))-:80"

echo "== no network card"
check "control: the loader entered the trial" 0 "$(wait_count no-net 1 'entering the stored kernel (slot A, seq 1, trial)' 60; echo $?)"
check "the trial kernel is rolled back" 0 "$(wait_count no-net 1 'slot A seq 1: trial kernel never confirmed: rolling back' $((SECS + 25)); echo $?)"
check "its record is erased" empty "$(slot_a no-net)"

echo "== the store cannot be read"
check "a trial reboots" 0 "$(wait_count no-store 2 "$BOOT" $((SECS + 25)); echo $?)"
check "also with an older loader" 0 "$(wait_count no-store-old 2 "$BOOT" 10; echo $?)"

echo "== a command line with no room for the loader's arguments"
check "control: a store with a trial" 0 "$(wait_count long-args 1 'store images    : slot A seq 1' 10; echo $?)"
check "the boot partition's kernel runs" 1 "$(count long-args 'image           : boot partition (.*command line')"
check "no crash" 0 "$(count long-args 'PANIC\|bootargs.*pad=.*image=')"
check "the trial is left alone" "seq trial" "$(slot_a long-args)"

echo "== in-RAM upgrade: refusals"
up() { # port [curl option ...]
  local p="$1" i; shift
  for i in $(seq 1 60); do [[ "$(code -m 2 -u admin:test "http://127.0.0.1:$p/api/config")" == 200 ]] && break; sleep 0.5; done
  code -u admin:test "$@" -X POST --data-binary @"$WORK/new.elf" "http://127.0.0.1:$p/api/upgrade"
}
check "X-Cmdline of 1100 bytes -> 422" 422 "$(up "$((PORT + 2))" -H "X-Cmdline: $M pad=$pad$(printf 'y%.0s' $(seq 1 85))")"
check "for its length" 1 "$(count cmdline 'upgrade rejected: command line of 11')"
check "control: X-Cmdline of 900 bytes -> 200" 200 "$(up "$((PORT + 2))" -H "X-Cmdline: $M pad=$(printf 'z%.0s' $(seq 1 865))")"
check "it runs with all of it" 0 "$(wait_count cmdline 1 'bootargs .*zzz image=ram' 20; echo $?)"
if [[ "$ARCH" == aarch64 ]]; then
  check "control: the reserved range is known" 1 "$(count reserved "reserved        : $RESERVED")"
  check "kexec_base= in reserved memory -> 422" 422 "$(up "$PORT")"
  check "control: next to it -> 200" 200 "$(up "$((PORT + 1))")"
fi

echo "== controls: confirmed kernels stay up"
for c in no-net-ok no-store-ok; do
  up_s=0
  wait_count "$c" 1 "$BOOT" 5 && up_s=1
  check "$c: booted" 1 "$up_s"
done
sleep $((SECS + 5))
check "no-net-ok: entered once, still up" 1 "$(count no-net-ok 'entering the stored kernel')"
check "no-store-ok: one boot" 1 "$(count no-store-ok "$BOOT")"

if [[ "$FAILED" == 0 ]]; then echo "TRIAL TEST ($ARCH): PASS"; else echo "TRIAL TEST ($ARCH): FAIL"; exit 1; fi
