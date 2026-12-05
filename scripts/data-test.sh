#!/usr/bin/env bash
# The data partition (docs/data-partition.md, M22 step 2): a store image
# with a data partition made by `leatstore create --data-mib`, booted;
# the kernel finds it, records each boot in the `log` ring, and shows it
# with `storage data status`. Three runs:
#
#   1. normal: found; boot 1 = batch 1; after `reboot`, batch 2; the host
#      tool reads 2 batches back; the store ID is unchanged.
#   2. control: both header copies damaged: "header invalid", not used,
#      nothing recorded, the partition's bytes unchanged, the store used.
#   3. control: the data partition of another store (copied in from a
#      second image): "belongs to store", not used, its bytes unchanged.
#
#   scripts/data-test.sh
#   LEATOS_ARCH=x86_64 scripts/data-test.sh
#   QEMU_STORE_BUS=sd|ahci|nvme scripts/data-test.sh
#   DATA_TEST_VERBOSE=1 ...                    # print the consoles
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

ARCH="${LEATOS_ARCH:-aarch64}"
TARGET=aarch64-unknown-none; [[ "$ARCH" == x86_64 ]] && TARGET=x86_64-unknown-none
T=30; [[ "$ARCH" == x86_64 ]] && T=90
WORK="$(mktemp -d -t leatos-data.XXXXXX)"
QPID=
cleanup() {
  exec 3>&- 2>/dev/null || true
  if [[ -n "$QPID" ]]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
FAILED=0
pass() { echo "  [PASS] $1"; }
fail() { echo "  [FAIL] $1"; FAILED=1; }

LOG=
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
send() {
  local before n
  before=$(wc -c <"$LOG" | tr -d ' ')
  n=$(count "leatos> ")
  printf '%s\r' "$1" >&3
  wait_count $((n + 1)) "leatos> " "$T" || true
  sleep 0.2
  OUT=$(tail -c +$((before + 1)) "$LOG" | tr -d '\r')
}
has_log() { tr -d '\r' <"$LOG" | grep -aq -- "$1"; }
expect_log() { if has_log "$2"; then pass "$1"; else fail "$1 (no '$2' on the console)"; fi; }
refute_log() { if has_log "$2"; then fail "$1 ('$2' on the console)"; else pass "$1"; fi; }
expect() { if echo "$OUT" | grep -aq -- "$2"; then pass "$1"; else fail "$1 (no '$2' in: $(echo "$OUT" | head -6 | tr '\n' '|'))"; fi; }

READY='^  cli             : serial console ready'
LEATSTORE=target/release/leatstore
cargo build -p leatos-kernel --target "$TARGET" --quiet
cargo build -p leatstore --release --quiet
cp "target/$TARGET/debug/leatos" "$WORK/leatos.elf"

# The data partition's first sector on an image (`leatstore data show`)
# and a hash of the whole partition.
p3_lba() { "$LEATSTORE" data show "$1" 2>/dev/null | sed -n 's/^data: LBA \([0-9]*\),.*/\1/p'; }
P3_SECTORS=$((32 * 2048))
p3_hash() { dd if="$1" bs=512 skip="$2" count="$P3_SECTORS" 2>/dev/null | shasum | cut -d' ' -f1; }

# boot NAME IMG: start the router on IMG, console in $LOG, CLI on fd 3.
boot() {
  LOG="$WORK/$1.log"
  rm -f "$WORK/stdin"; mkfifo "$WORK/stdin"
  QEMU_APPEND="log=console${QEMU_APPEND:+ $QEMU_APPEND}" QEMU_STORE="$2" QEMU_NET=user \
    scripts/qemu-run.sh "$WORK/leatos.elf" <"$WORK/stdin" >"$LOG" 2>&1 &
  QPID=$!
  exec 3>"$WORK/stdin"
  wait_count 1 "$READY" $((T * 2)) || { fail "$1: router started"; return 1; }
}
stop() {
  exec 3>&-
  kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; QPID=
  if [[ "${DATA_TEST_VERBOSE:-0}" == 1 ]]; then tr -d '\r' <"$LOG" | sed 's/^/  | /'; fi
}

echo "== 1. a data partition made by leatstore"
IMG="$WORK/a.img"
"$LEATSTORE" create "$IMG" --data-mib 32 >/dev/null
ID=$("$LEATSTORE" id "$IMG")
boot normal "$IMG"
expect_log "data partition found on the store's disk" "store at LBA .*; data partition p2 at LBA [0-9]*, 32 MiB, areas blocklst (2 x 7 MiB), log (ring 17 MiB)"
wait_count 1 "boot recorded as batch" "$T" || true
expect_log "the boot is recorded as batch 1" "data            : boot recorded as batch 1$"
send "storage data status"
expect "storage data status names the partition" "^data partition p2: 32 MiB, header copy 0 generation 1"
expect "  ... and the blob area" "^  blocklst A: empty   B: empty"
expect "  ... and the log ring with the boot" "^  log      ring: 1 of 17 blocks in use, next batch 2; newest: boot: leatos "
n=$(count "data            : boot recorded as batch")
printf 'reboot\r' >&3
wait_count $((n + 1)) "data            : boot recorded as batch" $((T * 2)) || true
expect_log "after a reboot, batch 2" "data            : boot recorded as batch 2$"
expect_log "  ... found where batch 1 ended" "log ring: 1 of 17 blocks in use, next batch 2 (block 0, sector 2)"
stop
if "$LEATSTORE" data show "$IMG" | grep -q "log      ring first .* 2 batches"; then
  pass "the host tool reads 2 batches back"
else
  fail "the host tool reads 2 batches back ($("$LEATSTORE" data show "$IMG" | tail -1))"
fi
if [[ "$("$LEATSTORE" id "$IMG")" == "$ID" ]]; then pass "the store is unchanged (its ID)"; else fail "the store is unchanged (its ID)"; fi

echo "== 2. control: both header copies damaged"
IMG="$WORK/b.img"
"$LEATSTORE" create "$IMG" --data-mib 32 >/dev/null
LBA=$(p3_lba "$IMG")
for s in 0 1; do printf 'X' | dd of="$IMG" bs=1 seek=$(((LBA + s) * 512 + 100)) conv=notrunc 2>/dev/null; done
BEFORE=$(p3_hash "$IMG" "$LBA")
boot damaged "$IMG"
expect_log "a damaged header: not used" "data partition p2: header invalid (BadChecksum): not formatted, not used"
expect_log "  ... the store is used" "store           : using\|store at LBA"
sleep 3
refute_log "  ... nothing recorded" "boot recorded as batch"
send "storage data status"
expect "  ... storage data status says why" "header invalid (BadChecksum): not formatted, not used"
stop
if [[ "$(p3_hash "$IMG" "$LBA")" == "$BEFORE" ]]; then pass "  ... its bytes unchanged"; else fail "  ... its bytes unchanged"; fi

echo "== 3. control: another store's data partition"
IMG="$WORK/c.img"; OTHER="$WORK/d.img"
"$LEATSTORE" create "$IMG" --data-mib 32 >/dev/null
"$LEATSTORE" create "$OTHER" --data-mib 32 >/dev/null
LBA=$(p3_lba "$IMG")
dd if="$OTHER" of="$IMG" bs=512 skip="$LBA" seek="$LBA" count="$P3_SECTORS" conv=notrunc 2>/dev/null
OTHER_ID=$("$LEATSTORE" id "$OTHER")
BEFORE=$(p3_hash "$IMG" "$LBA")
boot foreign "$IMG"
expect_log "another store's: not used" "data partition p2 belongs to store $OTHER_ID, not this one: not used"
sleep 3
refute_log "  ... nothing recorded" "boot recorded as batch"
stop
if [[ "$(p3_hash "$IMG" "$LBA")" == "$BEFORE" ]]; then pass "  ... its bytes unchanged"; else fail "  ... its bytes unchanged"; fi

if [[ "$FAILED" == 0 ]]; then echo "DATA TEST: PASS"; else echo "DATA TEST: FAIL"; fi
exit "$FAILED"
