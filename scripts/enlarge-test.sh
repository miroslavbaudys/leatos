#!/usr/bin/env bash
# A bigger store on a disk in use (`storage enlarge`, docs/upgrades.md §8): a disk as the routers
# installed before 2026-12-26 have it (a 16 MiB store, the data partition right behind it), with
# two stored kernels, a config, a saved blocklist and a log. For each step N of the change:
#
#   the command shown, then `yes`; the power cut after step N (enlarge_stop=N, then QEMU killed);
#   the next boot enters the stored kernel, has the config, the log and the blocklist (the
#   fallback kernel, the blocklist and the log also compared by the host tool); the command again
#   finishes it.
#
# Then on the finished disk: the router goes on without a restart; after one all is there; a
# kernel bigger than an old slot is stored by the host tool and entered. Controls: `yes` without
# the plan writes nothing; the big kernel does not fit before; again on the bigger store: refused;
# another partition in the way: refused, nothing written; ENLARGE_TEST_CONTROL=1: the fallback
# kernel's copy damaged, which the comparison must see (the test fails).
#
#   scripts/enlarge-test.sh
#   LEATOS_ARCH=x86_64 scripts/enlarge-test.sh    # stored kernels: the loader only, no bigger one fits
#   ENLARGE_TEST_LOADER=ELF ...                   # an older kernel as the boot partition's
#   QEMU_STORE_BUS=ahci|nvme ...
#   ENLARGE_TEST_PORT=N                           # host port of the web API (default 18087)
#   ENLARGE_TEST_VERBOSE=1 ...                    # print the consoles
set -euo pipefail
cd "$(dirname "$0")/.."
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
export LC_ALL=C

ARCH="${LEATOS_ARCH:-aarch64}"
TARGET=$ARCH-unknown-none
T=30; [[ "$ARCH" == x86_64 ]] && T=120
WORK="$(mktemp -d -t leatos-enlarge.XXXXXX)"
QPID=
cleanup() {
  exec 3>&- 2>/dev/null || true
  if [[ -n "$QPID" ]]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
FAILED=0
check() { # name expected actual
  if [[ "$2" == "$3" ]]; then echo "  [PASS] $1"; else echo "  [FAIL] $1: expected '$2', got '$3'"; FAILED=1; fi
}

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
said() { if grep -aqE -- "$1" <<<"$OUT"; then echo yes; else echo "no: $(head -5 <<<"$OUT" | tr '\n' '|')"; fi; }
logged() { if tr -d '\r' <"$LOG" | grep -aqE -- "$1"; then echo yes; else echo no; fi; }

LEATSTORE="$CARGO_OUT"/release/leatstore
cargo build -p leatos-kernel --target "$TARGET" --release --quiet
cargo build -p leatstore --release --quiet
OBJCOPY="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
"$OBJCOPY" --strip-all "$CARGO_OUT/$TARGET/release/leatos" "$WORK/new.elf"
cp "${ENLARGE_TEST_LOADER:-$CARGO_OUT/$TARGET/release/leatos}" "$WORK/loader.elf"
# Bigger than an old slot, the same kernel: what follows an ELF's contents is not read.
cp "$WORK/new.elf" "$WORK/big.elf"
head -c 5000000 /dev/zero >>"$WORK/big.elf"

# boot NAME IMG [ARGS]: the loader on IMG, console in $LOG, CLI on fd 3.
boot() {
  LOG="$WORK/$1.log"
  rm -f "$WORK/stdin"; mkfifo "$WORK/stdin"
  QEMU_APPEND="log=console${3:+ $3}" QEMU_STORE="$2" QEMU_NET=user \
    scripts/qemu-run.sh "$WORK/loader.elf" <"$WORK/stdin" >"$LOG" 2>&1 &
  QPID=$!
  exec 3>"$WORK/stdin"
  wait_count 1 '^  cli             : serial console ready' $((T * 2)) || { echo "  [FAIL] $1: no router"; tail -5 "$LOG"; exit 1; }
}
stop() { # the power cut
  exec 3>&-
  kill -9 "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; QPID=
  if [[ "${ENLARGE_TEST_VERBOSE:-0}" == 1 ]]; then tr -d '\r' <"$LOG" | sed 's/^/  | /'; fi
}
# What the disk holds, by the host tool: kernels, config, UniFi keys, blocklist, first log batches.
holds() {
  "$LEATSTORE" show "$1" | grep -aE 'seq' | sed -E 's/^ +//; s/  +/ /g; s/slot [0-9]+ sectors //'
  "$LEATSTORE" get "$1" images | shasum
  "$LEATSTORE" get "$1" config | shasum
  "$LEATSTORE" data blocklist "$1" | grep -v LBA
  "$LEATSTORE" data batches "$1" | grep -aE '^seq [12] ' | sed 's/lba [0-9]*//'
}

echo "== a disk as before 2026-12-26"
BASE="$WORK/base.img"
"$LEATSTORE" create "$BASE" --mib 17 --data-mib 1400 >/dev/null
printf 'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "10.31.0.1/24"\n\n[[dns.blocklist]]\nurl = "https://lists.invalid/a"\n' >"$WORK/c.toml"
"$LEATSTORE" put "$BASE" config "$WORK/c.toml" >/dev/null
printf 'ads.example\ntracker.example\n' >"$WORK/list"
"$LEATSTORE" data blocklist-put "$BASE" https://lists.invalid/a "$WORK/list" >/dev/null
KERNELS=yes
for i in 1 2; do "$LEATSTORE" put "$BASE" images "$WORK/new.elf" --raw >/dev/null 2>&1 || KERNELS=no; done
SOURCE='entering the stored kernel \(slot B, seq 2'
if [[ "$KERNELS" == no ]]; then
  echo "  (this kernel does not fit an old slot: the loader's own is used)"
  SOURCE='serial console ready'
fi
check "a bigger kernel does not fit (control)" no "$("$LEATSTORE" put "$BASE" images "$WORK/big.elf" --raw >/dev/null 2>&1 && echo yes || echo no)"
boot base "$BASE"
check "the stored kernel runs" yes "$(logged "$SOURCE")"
wait_count 1 "boot recorded as batch" "$T" || true
send "log mark before-the-change"
send "storage enlarge yes"
check "yes without the plan: nothing written (control)" yes "$(said 'show it first \(storage enlarge\), nothing written')"
printf 'reboot\r' >&3
wait_count 2 "boot recorded as batch" $((T * 2)) || true
stop
HOLDS="$(holds "$BASE")"
check "it holds a config, a blocklist and a log" "1 1 2" \
  "$(grep -c '^config' <<<"$HOLDS") $(grep -c 'lists.invalid' <<<"$HOLDS") $(grep -c '^seq' <<<"$HOLDS")"

# After a cut or the whole change: IMG boots as before.
as_before() { # name img
  boot after "$2"
  check "$1: the stored kernel runs, with its config" "yes yes" "$(logged "$SOURCE") $(logged '10[.]31[.]0[.]1')"
  check "  ... the data partition, the saved blocklist" "yes yes" \
    "$(logged 'data partition p2 at LBA [0-9]+, .*blocklst.*log') $(logged 'blocklist.*(loaded|saved)')"
  send "log disk 2000"
  check "  ... the log from before" yes "$(said 'before-the-change')"
}

for N in 1 2 3 4; do
  echo "== the power cut after step $N"
  IMG="$WORK/cut.img"; cp -c "$BASE" "$IMG" 2>/dev/null || cp "$BASE" "$IMG"
  boot cut "$IMG" "enlarge_stop=$N"
  send "storage enlarge"
  check "shown" yes "$(said 'would make the store 64 MiB, for kernels of up to 31 MiB')"
  send "storage enlarge yes"
  wait_count 1 "stopped after step $N" "$T" || true
  check "stopped there" "1 0" "$(count "enlarge: step $N of 4") $(count "enlarge: step $((N + 1)) of 4")"
  stop
  if [[ "${ENLARGE_TEST_CONTROL:-0}" == 1 && "$N" == 4 ]]; then
    # Slot B of 31 MiB: 33 MiB into the store, which starts at 1 MiB.
    printf 'X' | dd of="$IMG" bs=1 seek=$(((1 + 2 + 31) * 1048576 + 600)) conv=notrunc 2>/dev/null
  fi
  check "the disk holds what it held" "$HOLDS" "$(holds "$IMG")"
  as_before "the next boot" "$IMG"
  send "storage enlarge"
  if [[ "$N" == 4 ]]; then
    check "it was done: refused" yes "$(said 'the store is 64 MiB already')"
  else
    send "storage enlarge yes"
    check "the command again finishes it" yes "$(said 'the store is 64 MiB: kernels of up to 31 MiB')"
  fi
  send "storage data status"
  check "  ... and the router goes on with it, no restart" yes "$(said '^data partition p2: 1352 MiB of the 1417 MiB disk')"
  stop
done

echo "== the bigger store"
check "the disk holds what it held" "$HOLDS" "$(holds "$IMG")"
check "a bigger kernel fits" yes "$("$LEATSTORE" put "$IMG" images "$WORK/big.elf" --raw >/dev/null 2>&1 && echo yes || echo no)"
SOURCE="entering the stored kernel \\(slot [AB], seq $([[ "$KERNELS" == yes ]] && echo 3 || echo 1)"
as_before "it is entered" "$IMG"
stop

echo "== another partition in the way (control)"
IMG="$WORK/other.img"; cp -c "$BASE" "$IMG" 2>/dev/null || cp "$BASE" "$IMG"
# Entry 4: type 0x83, 1 MiB at 40 MiB.
printf '\000\376\377\377\203\376\377\377\000\100\001\000\000\010\000\000' | dd of="$IMG" bs=1 seek=$((446 + 48)) conv=notrunc 2>/dev/null
boot other "$IMG"
send "storage enlarge"
check "refused" yes "$(said 'not made bigger: partition 4 is in the way')"
send "storage enlarge yes"
check "  ... nothing written" "yes 0" "$(said 'nothing written') $(count 'enlarge: step')"
stop

echo "== over the web API"
IMG="$WORK/web.img"; cp -c "$BASE" "$IMG" 2>/dev/null || cp "$BASE" "$IMG"
PORT="${ENLARGE_TEST_PORT:-18087}"
post() { curl -s -m 60 -o "$WORK/resp" -w '%{http_code}' -X POST "${@:2}" "http://127.0.0.1:$PORT/api/storage/enlarge$1" || true; }
QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80" boot web "$IMG" "mgmt=wan mgmt_pass=test"
for _ in $(seq 1 "$T"); do [[ "$(post "")" == 401 ]] && break; sleep 1; done
check "without the password: refused (control)" "401 401" "$(post "") $(post /confirm)"
check "confirm without the plan: refused (control)" "409 1" "$(post /confirm -u admin:test) $(grep -c 'nothing written' "$WORK/resp")"
check "the plan" "200 1" "$(post "" -u admin:test) $(grep -c 'would make the store 64 MiB.*"confirm_within_s":60' "$WORK/resp")"
check "  ... nothing written yet" 0 "$(count 'enlarge: step')"
check "confirm: done" "200 1" "$(post /confirm -u admin:test) $(grep -c 'the store is 64 MiB: kernels of up to 31 MiB' "$WORK/resp")"
check "again: refused" "409 1" "$(post "" -u admin:test) $(grep -c '64 MiB already' "$WORK/resp")"
stop
check "the disk holds what it held" "$HOLDS" "$(holds "$IMG")"

[[ "$FAILED" == 0 ]] && echo "ENLARGE TEST ($ARCH): PASS" || { echo "ENLARGE TEST ($ARCH): FAIL"; exit 1; }
