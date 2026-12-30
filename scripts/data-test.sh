#!/usr/bin/env bash
# The data partition (docs/data-partition.md, M22 step 2): a store image
# with a data partition made by `leatstore create --data-mib`, booted;
# the kernel finds it, records each boot in the `log` ring, and shows it
# with `storage data status`; `storage data create` / `format` (step 3)
# make and erase one. Runs:
#
#   1. normal: found; boot 1's boot log = batch 1; `log mark` before a
#      `reboot`: batch 2 = the lines (with the mark), batch 3 = boot 2's boot
#      log; `log disk` lists boot 1, the mark, boot 3 in order (a mark after
#      the reboot not yet: in RAM only); the host tool reads 3 batches back
#      (`data batches`: batch 2 holds the mark); the store ID is unchanged.
#   1b. control: boot 3's batch torn (payload damaged): dropped (host tool:
#      1 2), the next boot writes batch 3 again, the mark still listed.
#   2. control: both header copies damaged: "header invalid", not used,
#      nothing recorded, the partition's bytes unchanged, the store used.
#   3. control: the data partition of another store (copied in from a
#      second image): "belongs to store", not used, its bytes unchanged.
#   4. a disk without one (17 MiB store image grown to 64 MiB): `create yes`
#      before `create` is refused (MBR unchanged); `create` shows it, `yes`
#      writes it; used at once (boot batch only after the next boot, which
#      finds it); `create` again refused (entry in use); `leatstore`
#      reads p2.
#   5. control: no free space (store image not grown): refused, MBR
#      unchanged.
#   6. `format` on run 2's damaged partition: shown, `yes`: used, the
#      next boot records batch 1; also on run 3's foreign one.
#   6b. a batch of another format (run 6's first image, its batch 3) put where
#      the second image's batch 3 is: right place, next number, valid, but not
#      this format's: not read (host tool: 1 2), the next boot writes batch 3.
#      Control: in its own image the same batch is read.
#   7. a saved blocklist set (`leatstore data blocklist-put`, step 5) for
#      a list URL in the config that cannot be fetched (lists.invalid):
#      loaded at boot, a listed name blocked by that list before any
#      fetch, the failed fetch keeps it. Controls: no saved set, and a set
#      whose URL the config no longer has (dropped): not blocked.
#   8. the web interface (`POST /api/storage/data/...`, mgmt on the WAN,
#      host port forwarded): `/api/status` shows the disk, the store's use
#      and what create would make; confirm without a plan, and any POST
#      without the password, refused (MBR unchanged); create shows it,
#      confirm writes it; status shows its areas; format + confirm makes
#      generation 2 (the host tool agrees).
#
#   scripts/data-test.sh
#   LEATOS_ARCH=x86_64 scripts/data-test.sh
#   QEMU_STORE_BUS=ahci|nvme scripts/data-test.sh  (not sd: QEMU's SD card
#                                                  needs a power-of-two image)
#   DATA_TEST_VERBOSE=1 ...                    # print the consoles
set -euo pipefail
cd "$(dirname "$0")/.."
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)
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
LEATSTORE="$CARGO_OUT"/release/leatstore
cargo build -p leatos-kernel --target "$TARGET" --quiet
cargo build -p leatstore --release --quiet
cp "$CARGO_OUT/$TARGET/debug/leatos" "$WORK/leatos.elf"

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
"$LEATSTORE" create "$IMG" --data-mib 32 --force >/dev/null
ID=$("$LEATSTORE" id "$IMG")
boot normal "$IMG"
expect_log "data partition found on the store's disk" "store at LBA .*; data partition p2 at LBA [0-9]*, 32 MiB, areas blocklst (2 x 7 MiB), log (ring 13 MiB), traffic (2 x 2 MiB)"
wait_count 1 "boot recorded as batch" "$T" || true
expect_log "the boot log is recorded as batch 1" "data            : boot recorded as batch 1 ("
send "storage data status"
expect "storage data status names the partition" "^data partition p2: 32 MiB of the 49 MiB disk, header copy 0 generation 1"
expect "  ... and the blob area" "^  blocklst 2 x 7 MiB, 0 KiB used (0 %); A: empty   B: empty"
expect "  ... and the log ring with the boot" "^  log      ring 13 MiB, 1 of 13 blocks in use (7 %), next batch 2; newest: batch 1: boot log, "
MARK="mark-before-reboot-$$"
send "log mark $MARK"
expect "log mark" "^marked"
send "log disk 400"
expect "log disk shows boot 1's boot log" "^---- boot 1: LeatOS "
if echo "$OUT" | grep -aq -- "$MARK"; then fail "  ... the mark not on disk before the next batch"; else pass "  ... the mark not on disk before the next batch"; fi
n=$(count "data            : boot recorded as batch")
printf 'reboot\r' >&3
wait_count $((n + 1)) "data            : boot recorded as batch" $((T * 2)) || true
expect_log "after a reboot: batch 2 = the lines before it, batch 3 = the new boot log" "data            : boot recorded as batch 3 ("
expect_log "  ... found where batch 2 ended" "log ring: 1 of 13 blocks in use, next batch 3 (block 0, sector "
send "log mark after-the-reboot"
send "log disk 400"
OUT2=$(echo "$OUT" | grep -aoE -- "---- boot [0-9]+|mark-before-reboot-[0-9]+|after-the-reboot" | sed 's/mark-before-reboot-[0-9]*/mark-before/' | tr '\n' ' ' || true)
if [[ "$OUT2" == "---- boot 1 mark-before ---- boot 3 " ]]; then
  pass "log disk: boot 1, the mark, boot 3, in order (the new mark not yet saved)"
else
  fail "log disk: boot 1, the mark, boot 3, in order (got: $OUT2)"
fi
stop
SHOW=$("$LEATSTORE" data show "$IMG" 2>&1 || true)
if echo "$SHOW" | grep -q "log      ring first .* 3 batches"; then
  pass "the host tool reads 3 batches back"
else
  fail "the host tool reads 3 batches back ($(echo "$SHOW" | tail -1))"
fi
BATCHES=$("$LEATSTORE" data batches "$IMG" --text 2>&1 || true)
if echo "$BATCHES" | grep -q "^seq 2 lba .*kind=lines boot=1 " && echo "$BATCHES" | grep -q "mark            : $MARK"; then
  pass "  ... batch 2 holds boot 1's lines with the mark"
else
  fail "  ... batch 2 holds boot 1's lines with the mark ($(echo "$BATCHES" | grep '^seq' | tr '\n' '|'))"
fi

echo "== 1b. control: a torn batch (boot 3's payload damaged)"
LBA3=$("$LEATSTORE" data batches "$IMG" | sed -n 's/^seq 3 lba \([0-9]*\) .*/\1/p')
printf 'torn' | dd of="$IMG" bs=512 seek=$((LBA3 + 1)) conv=notrunc 2>/dev/null
SEQS=$("$LEATSTORE" data batches "$IMG" | sed -n 's/^seq \([0-9]*\) .*/\1/p' | tr '\n' ' ')
if [[ "$SEQS" == "1 2 " ]]; then pass "the host tool drops it (batches 1 2)"; else fail "the host tool drops it (got $SEQS)"; fi
boot torn "$IMG"
wait_count 1 "boot recorded as batch" "$T" || true
expect_log "the next boot writes batch 3 again, after batch 2" "data            : boot recorded as batch 3 ("
send "log disk 400"
expect "  ... the earlier lines are still listed" "  mark            : $MARK"
stop

if [[ "$("$LEATSTORE" id "$IMG")" == "$ID" ]]; then pass "the store is unchanged (its ID)"; else fail "the store is unchanged (its ID)"; fi

echo "== 2. control: both header copies damaged"
IMG="$WORK/b.img"
"$LEATSTORE" create "$IMG" --data-mib 32 --force >/dev/null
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
"$LEATSTORE" create "$IMG" --data-mib 32 --force >/dev/null
"$LEATSTORE" create "$OTHER" --data-mib 32 --force >/dev/null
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

mbr_hash() { dd if="$1" bs=512 count=1 2>/dev/null | shasum | cut -d' ' -f1; }

echo "== 4. storage data create"
IMG="$WORK/e.img"
"$LEATSTORE" create "$IMG" --mib 17 --force >/dev/null
# Grow the disk to 64 MiB: free space from the store's end (17 MiB) on.
dd if=/dev/zero of="$IMG" bs=1048576 seek=63 count=1 conv=notrunc 2>/dev/null
ID=$("$LEATSTORE" id "$IMG")
BEFORE=$(mbr_hash "$IMG")
boot create "$IMG"
expect_log "no data partition yet" "; no data partition$"
send "storage data create yes"
expect "yes before the plan is shown: refused" "error: no plan shown in the last minute"
send "storage data create"
expect "create shows the partition" "^would create p2, type 0xda: 46 MiB from LBA 34816 (17 MiB) to 63 MiB of the 64 MiB disk"
expect "  ... its areas" "^areas: blocklst (2 x 11 MiB), log (ring 19 MiB), traffic (2 x 2 MiB)"
expect "  ... asks for yes" 'type "storage data create yes" within 60 s'
if [[ "$(mbr_hash "$IMG")" == "$BEFORE" ]]; then pass "  ... nothing written yet (MBR unchanged)"; else fail "  ... nothing written yet (MBR unchanged)"; fi
send "storage data create yes"
expect "create yes writes it" "^created p2 (46 MiB)"
expect "  ... and it is in use at once" "^data partition p2: 46 MiB of the 64 MiB disk, header copy 0 generation 1"
send "storage data create"
expect "create again: refused" "error: p2 is the data partition already"
n=$(count "data            : boot recorded as batch")
printf 'reboot\r' >&3
wait_count $((n + 1)) "data            : boot recorded as batch" $((T * 2)) || true
expect_log "the next boot finds it" "data partition p2 at LBA 34816, 46 MiB, areas blocklst (2 x 11 MiB), log (ring 19 MiB), traffic (2 x 2 MiB)"
expect_log "  ... and records its boot log as batch 3 (1: at the create, 2: before the reboot)" "data            : boot recorded as batch 3 ("
stop
SHOW=$("$LEATSTORE" data show "$IMG" 2>&1 || true)
if echo "$SHOW" | grep -q "^data: LBA 34816, 94208 sectors, header copy 0 generation 1, store $ID,"; then
  pass "leatstore reads the new partition"
else
  fail "leatstore reads the new partition ($(echo "$SHOW" | head -1))"
fi
if [[ "$("$LEATSTORE" id "$IMG")" == "$ID" ]]; then pass "  ... the store is unchanged (its ID)"; else fail "  ... the store is unchanged (its ID)"; fi

echo "== 5. control: no free space"
IMG="$WORK/f.img"
"$LEATSTORE" create "$IMG" --mib 17 --force >/dev/null
BEFORE=$(mbr_hash "$IMG")
boot full "$IMG"
send "storage data create"
expect "refused" "error: no data partition can be made: 0 MiB free after the last partition, at least 16 MiB needed"
send "storage data create yes"
expect "  ... yes too" "error: no plan shown in the last minute"
stop
if [[ "$(mbr_hash "$IMG")" == "$BEFORE" ]]; then pass "  ... MBR unchanged"; else fail "  ... MBR unchanged"; fi

echo "== 6. storage data format"
for case in b c; do
  IMG="$WORK/$case.img"
  boot "format-$case" "$IMG"
  send "storage data format"
  if [[ "$case" == b ]]; then
    expect "format shows the damaged one" "^would format p2 (32 MiB at LBA [0-9]*; its header is not valid): ERASES"
  else
    expect "format shows another store's" "^would format p2 (32 MiB at LBA [0-9]*; it belongs to store $OTHER_ID (not this one)): ERASES"
  fi
  send "storage data format yes"
  expect "  ... yes formats it" "^formatted p2"
  expect "  ... in use at once" "^data partition p2: 32 MiB of the [0-9]* MiB disk, header copy 0 generation"
  n=$(count "data            : boot recorded as batch")
  printf 'reboot\r' >&3
  wait_count $((n + 1)) "data            : boot recorded as batch" $((T * 2)) || true
  expect_log "  ... the next boot records batch 3 (1: at the format, 2: before the reboot)" "data            : boot recorded as batch 3 ("
  stop
done

echo "== 6b. a batch from another format"
batch3() { "$LEATSTORE" data batches "$1" | sed -n 's/^seq 3 lba \([0-9]*\) len \([0-9]*\):.*/\1 \2/p'; }
seqs() { "$LEATSTORE" data batches "$1" | sed -n 's/^seq \([0-9]*\) .*/\1/p' | tr '\n' ' '; }
IMG="$WORK/c.img"
read -r FROM LEN <<<"$(batch3 "$WORK/b.img")"
read -r TO _ <<<"$(batch3 "$IMG")"
if [[ -n "$FROM" && -n "$TO" && "$(seqs "$WORK/b.img")" == "1 2 3 " ]]; then
  pass "control: read in its own image (batches 1 2 3)"
  dd if="$WORK/b.img" of="$IMG" bs=512 skip="$FROM" seek="$TO" count=$((1 + (LEN + 511) / 512)) conv=notrunc 2>/dev/null
  GOT=$(seqs "$IMG")
  if [[ "$GOT" == "1 2 " ]]; then pass "not read in the other one (batches 1 2)"; else fail "not read in the other one (got $GOT)"; fi
  boot other-format "$IMG"
  wait_count 1 "boot recorded as batch" "$T" || true
  expect_log "  ... the router writes its own batch 3 over it" "data            : boot recorded as batch 3 ("
  stop
else
  fail "control: read in its own image (batches $(seqs "$WORK/b.img"))"
fi

echo "== 7. the saved blocklist set"
LIST_URL=https://lists.invalid/blocklist.txt
printf '0.0.0.0 ads.saved.example\n||tracker.saved.example^\n' >"$WORK/list.txt"
blconfig() { printf 'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "10.31.0.1/24"\n\n[[dns.blocklist]]\nurl = "%s"\n' "$1" >"$WORK/bl.toml"; }
for case in saved none other; do
  IMG="$WORK/bl-$case.img"
  "$LEATSTORE" create "$IMG" --data-mib 32 --force >/dev/null
  blconfig "$LIST_URL"
  "$LEATSTORE" put "$IMG" config "$WORK/bl.toml" >/dev/null
  case $case in
    saved) "$LEATSTORE" data blocklist-put "$IMG" "$LIST_URL" "$WORK/list.txt" --etag '"v1"' >/dev/null ;;
    other) "$LEATSTORE" data blocklist-put "$IMG" https://lists.invalid/other.txt "$WORK/list.txt" >/dev/null ;;
  esac
  boot "blocklist-$case" "$IMG"
  case $case in
    saved)
      expect_log "the saved set is loaded at boot" "dns blocklist   : saved set loaded: 1 list(s), 2 entries (0 KiB, slot A seq 1"
      send "dns block test ads.saved.example"
      expect "  ... a listed name blocked before any fetch" "^ads.saved.example: blocked for lan by $LIST_URL (entry ads.saved.example, exact)"
      send "dns block test x.tracker.saved.example"
      expect "  ... an adblock entry with its subdomains" "^x.tracker.saved.example: blocked for lan by $LIST_URL (entry tracker.saved.example and its subdomains)"
      wait_count 1 "cannot resolve lists.invalid" "$T" || true
      expect_log "  ... the fetch fails" "$LIST_URL: cannot resolve lists.invalid.*old entries kept"
      send "dns block test ads.saved.example"
      expect "  ... and the saved entries stay" "^ads.saved.example: blocked for lan by"
      ;;
    none)
      expect_log "control: no saved set" "dns blocklist   : no saved set"
      send "dns block test ads.saved.example"
      expect "  ... the name is not blocked" "^ads.saved.example: not blocked for lan"
      ;;
    other)
      expect_log "control: a set for a URL no longer in the config" "saved set: none of its 1 list(s) is in the config any more: not used"
      send "dns block test ads.saved.example"
      expect "  ... the name is not blocked" "^ads.saved.example: not blocked for lan"
      ;;
  esac
  stop
done

echo "== 8. the web interface"
PORT="${DATA_TEST_PORT:-18083}"
URL="http://127.0.0.1:$PORT"
AUTH=admin:test
json() { python3 -I -c 'import json,sys
v=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): v=v[k] if not isinstance(v,list) else v[int(k)]
print(json.dumps(v) if isinstance(v,(dict,list,bool)) or v is None else v)' "$@" 2>/dev/null || true; }
code() { curl -s -m 30 -o "$WORK/resp" -w '%{http_code}' "$@" || true; }
post() { code -u "$AUTH" -X POST "$URL/api/storage/data/$1"; }
status() { curl -s -m 10 -u "$AUTH" -o "$WORK/status" "$URL/api/status" || true; json "$WORK/status" "data.$1"; }
check() { if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1 (want '$2', got '$3')"; fi; }
IMG="$WORK/w.img"
"$LEATSTORE" create "$IMG" --mib 17 --force >/dev/null
dd if=/dev/zero of="$IMG" bs=1048576 seek=63 count=1 conv=notrunc 2>/dev/null
ID=$("$LEATSTORE" id "$IMG")
BEFORE=$(mbr_hash "$IMG")
QEMU_APPEND="mgmt=wan mgmt_pass=test" QEMU_WAN_HOSTFWD="tcp:127.0.0.1:$PORT-:80" boot web "$IMG"
wait_count 1 "mgmt            : http" "$T" || true
check "status: no data partition, the disk, create would make p2 (46 MiB)" "false 64 2 46" \
  "$(status used) $(status disk_mib) $(status create.partition) $(status create.mib)"
check "  ... the store's areas and their use" "config leases images" \
  "$(python3 -I -c 'import json,sys; print(" ".join(a["name"] for a in json.load(open(sys.argv[1]))["data"]["store"]))' "$WORK/status" 2>/dev/null || true)"
check "  ... the disk's partitions (p1 = the store)" "1 0xda 1 16" \
  "$(status partitions.0.n) $(status partitions.0.kind) $(status partitions.0.from_mib) $(status partitions.0.mib)"
check "confirm without a plan: refused" "409 no plan shown" "$(post create/confirm) $(json "$WORK/resp" error | cut -c1-13)"
check "a POST without the password: refused" 401 "$(code -X POST "$URL/api/storage/data/create")"
check "create shows the plan (60 s to confirm)" "200 60" "$(post create) $(json "$WORK/resp" confirm_within_s)"
check "  ... the plan's text" "would create p2, type 0xda: 46 MiB from LBA 34816" "$(json "$WORK/resp" detail | head -1 | cut -c1-49)"
if [[ "$(mbr_hash "$IMG")" == "$BEFORE" ]]; then pass "  ... nothing written yet (MBR unchanged)"; else fail "  ... nothing written yet (MBR unchanged)"; fi
check "confirm writes it" "200 created p2 (46 MiB)" "$(post create/confirm) $(json "$WORK/resp" detail | head -1)"
check "status: in use, its areas" "true 2 blocklst blob log ring" \
  "$(status used) $(status partition) $(status areas.0.name) $(status areas.0.kind) $(status areas.1.name) $(status areas.1.kind)"
check "  ... the disk has 2 partitions" "2 0xda 17 46" \
  "$(status partitions.1.n) $(status partitions.1.kind) $(status partitions.1.from_mib) $(status partitions.1.mib)"
check "create again: refused" "409" "$(post create)"
check "GET /api/log/disk: this boot's boot log on the new partition" "200 ---- boot 1: LeatOS" \
  "$(code -u "$AUTH" "$URL/api/log/disk") $(json "$WORK/resp" text | head -1 | cut -c1-19)"
check "  ... all there is (no older page)" "None" "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["older"])' "$WORK/resp" 2>/dev/null || true)"
check "  ... not without the password" 401 "$(code "$URL/api/log/disk")"
check "format shows the plan" "200" "$(post format)"
check "  ... confirm formats it" "200 formatted p2 2" "$(post format/confirm) $(json "$WORK/resp" detail | head -1) $(status generation)"
expect_log "  ... the console notes it" "mgmt            : data partition: formatted p2"
stop
SHOW=$("$LEATSTORE" data show "$IMG" 2>&1 || true)
if echo "$SHOW" | grep -q "^data: LBA 34816, 94208 sectors, header copy [01] generation 2, store $ID,"; then
  pass "leatstore reads it (generation 2)"
else
  fail "leatstore reads it (generation 2) ($(echo "$SHOW" | head -1))"
fi

if [[ "$FAILED" == 0 ]]; then echo "DATA TEST: PASS"; else echo "DATA TEST: FAIL"; fi
exit "$FAILED"
