#!/usr/bin/env bash
# Boot-test the kernel in QEMU. Each case builds the kernel with specific
# features, boots it (the kernel powers off via PSCI so QEMU exits), and
# checks the console output. Exit code 0 = all cases passed.
#
#   scripts/smoke-test.sh                 # all cases
#   SMOKE_CASES="boot" scripts/smoke-test.sh
#   QEMU_ACCEL=tcg scripts/smoke-test.sh  # without hardware acceleration
#   LEATOS_ARCH=x86_64 scripts/smoke-test.sh   # x86_64 kernel on QEMU q35 (TCG)
#   LEATOS_BOOT=limine scripts/smoke-test.sh   # x86_64 via the apu4 disk image:
#                                               # SeaBIOS -> Limine -> Multiboot2
#   LEATOS_BOOT=uefi scripts/smoke-test.sh     # x86_64 (or LEATOS_ARCH=aarch64: QEMU virt +
#                                               # AAVMF) via the same image built with --uefi:
#                                               # OVMF -> leatos-efi -> Multiboot2, the kernel
#                                               # at efi_base=$SMOKE_EFI_BASE (default random;
#                                               # empty: the stub's choice). The boot case also
#                                               # checks that leatos-efi placed the kernel where
#                                               # it runs (docs/uefi-and-pie.md); negative
#                                               # control: SMOKE_UEFI_FIRMWARE=bios (Limine boots
#                                               # the image) must fail it. With
#                                               # QEMU_STORE_BUS=nvme|ahci|scsi|virtio the
#                                               # image boots from a disk on that bus (a
#                                               # copy, QEMU_DISK=store), e.g. NVMe (M20)
#   SMOKE_VERBOSE=1 ...                   # print full console output
#
# Cases:
#   boot         normal boot with 2 NICs: self-tests pass, WAN gets a DHCP lease, gateway answers ping
#   fault-wx     writing to .text must raise a permission fault (W^X)
#   fault-relro  writing to the relocated constants (vtables, pointers;
#                docs/uefi-and-pie.md) must raise a permission fault
#   fault-stack  unbounded recursion must hit the kernel stack guard page
#   panic        a panic after boot must reboot the machine (second boot seen)
#                negative control: QEMU_APPEND=panic=halt must fail it;
#                and the second boot must show the first one's log ended in
#                that panic (pstore); negative control: QEMU_APPEND=pstore=0
#   wdt-task     a task stuck in its poll on one core (2 cores): another core's
#                watchdog check must notice, name it and reboot
#                negative control: QEMU_APPEND=watchdog=0 must fail it;
#                the next boot shows the report (pstore; control pstore=0)
#   wdt-hw       the same with cores=1: nothing in software can notice, the
#                i6300esb hardware watchdog must reset (and report it on the next boot)
#                negative control: QEMU_WDT=0 must fail it; the next boot shows
#                the previous log, its end not recorded (pstore; control pstore=0)
#   rng          a virtio entropy device (QEMU_RNG=1, Proxmox rng0, docs/proxmox.md step 1):
#                found, its first fill checked, and fills keep arriving at use time
#                without a use waiting (entropy self-test; with QEMU_PROXMOX=1 under
#                Proxmox's 1 KiB/s limit); x86_64 also RDSEED or RDRAND (TCG -cpu max)
#                negative controls: SMOKE_RNG=0 (no device) must fail it; x86_64:
#                QEMU_EXTRA="-cpu max,-rdrand,-rdseed" must fail it
#   power-button x86_64 only: a normal build (no smoke-test feature, so it keeps running);
#                once booted, QEMU's system_powerdown (Proxmox's "Shutdown") presses the
#                ACPI power button: the router must log the press, save its leases, enter
#                S5, and QEMU must exit by itself (docs/proxmox.md step 3)
#                negative control: QEMU_APPEND=power_button=0 must fail it
#   power-disk   x86_64 only: the power button with the store on an AHCI SATA disk and
#                QEMU's IDE commands traced (ide_bus_exec_cmd): after the press the router
#                must flush the disk (FLUSH CACHE EXT) and then put it in standby
#                (STANDBY IMMEDIATE, E0h) before S5 (docs/disk-health.md §6)
#                negative control: QEMU_APPEND=disk_shutdown=0 must fail it
#   power-disk-nvme  the same with the store on an NVMe SSD (QEMU_STORE_BUS=nvme, M20):
#                after the press QEMU's trace must show a FLUSH (pci_nvme_flush_ns) and
#                then the shutdown notification (pci_nvme_mmio_shutdown_set) before S5,
#                and no reset of the controller (pci_nvme_mmio_stopped) after it
#                negative control: QEMU_APPEND=disk_shutdown=0 must fail it
#   qga          x86_64 only: a normal build with the QEMU guest agent's channel (QEMU_QGA:
#                an isa-serial on COM2, as Proxmox's agent: 1,type=isa); once booted,
#                scripts/qga-client.py syncs as Proxmox does, pings, reads the interfaces
#                (wan0 with its DHCP address), has guest-exec refused, then sends
#                guest-shutdown: the router shuts down cleanly and QEMU exits by itself
#                (docs/proxmox.md step 4); negative control: QEMU_APPEND=qga=0 must fail it
#   qga-virtio   the same over Proxmox's default agent: 1 (QEMU_QGA_TYPE=virtio: a
#                virtio-serial port org.qemu.guest_agent.0, drivers/virtio_serial.rs); the
#                boot log must name the port; negative control: QEMU_APPEND=qga=0
#   image        aarch64 only: the flat arm64 Image (llvm-objcopy -O binary) with
#                text_offset = SMOKE_IMAGE_OFFSET (default 0x2000000) through QEMU's
#                Linux loader: the position-independent kernel must boot away from
#                its link address (docs/uefi-and-pie.md), the DTB kept out of the heap
#                negative control: SMOKE_IMAGE_OFFSET=0 (link address) must fail it
#   efi-files    LEATOS_BOOT=uefi only: a \boot\cmdline that does not read or is no text, or
#                a \boot\module that does not read, stops leatos-efi with a message (an
#                installer would start as a router); control: the same image as built boots
#   raspi        aarch64 only: QEMU's raspi4b with the CM4's device tree (QEMU_MACHINE=raspi4b,
#                docs/raspberry-pi.md): the console found through /chosen/stdout-path at its
#                CPU address (bus 0x7e201000 -> 0xfe201000 via `ranges`), the GIC-400 (GICv2),
#                4 cores started through the spin table, the firmware's spin table kept out
#                of the heap, self-tests ok, and the power-off through the PM watchdog ends
#                QEMU by itself; then a panic build: the PM watchdog's reset boots it again,
#                and that boot shows the panic (pstore). The IO board's RTC (PCF85063A,
#                crate::rtc): its bus from the DTB (I2C0, GPIO 44/45), nobody at 0x51 = none
#                and no hang; an EEPROM at 0x51 on that bus holding the RTC's registers is
#                read as the clock and becomes wallclock's hint; with the OS flag set the
#                time is refused (the flag's own control). pi-image.sh's image (needs
#                mtools): its kernel and arguments load its seeded config; control:
#                another store_id. The PM block's hardware
#                watchdog: armed at 15 s (QEMU 11.2 on; before it QEMU resets at once, so
#                qemu-run.sh sets hw_watchdog=0 and the line must say so), and with QEMU
#                11.2 on a hung single core is reset by it (else SKIP)
#                The CM4's eMMC (emmc2 from the DTB): none in the slot = no card, no
#                hang; QEMU's emmc with a store on emmc2's bus is read and its store found.
#                The firmware's mailbox answers with QEMU's revision. A release kernel as a trial in
#                the eMMC's store is entered (the other cores started by it), and
#                rolled back on the next boot
#                negative controls: QEMU_APPEND=cores=1 must fail it (no core released);
#                QEMU_APPEND=panic=halt must fail it (no reset); SMOKE_RTC_BUS=1 (the
#                EEPROM on another controller's bus) must fail the RTC read,
#                SMOKE_FAN_BUS=1 and QEMU_APPEND=fan=0 the fan controller's;
#                SMOKE_EMMC_BUS=/bcm2835-sdhost/sd-bus (the eMMC on another controller)
#                must fail the eMMC check; QEMU_APPEND=image=golden (stored kernels not
#                entered) must fail the stored-trial check (and the rollback after it)
set -euo pipefail
cd "$(dirname "$0")/.."
CARGO_OUT="${CARGO_TARGET_DIR:-target}" # cargo's output (scripts/test-matrix.sh: one per lane)

CASES="${SMOKE_CASES:-boot fault-wx fault-relro fault-stack panic wdt-task wdt-hw rng power-button power-disk power-disk-nvme qga qga-virtio image raspi efi-files}"
BOOT_MODE="${LEATOS_BOOT:-kernel}"
case "$BOOT_MODE" in
  kernel) ;;
  limine) LEATOS_ARCH=x86_64 ;;
  uefi) LEATOS_ARCH="${LEATOS_ARCH:-x86_64}" ;; # aarch64: QEMU virt + AAVMF
  *) echo "LEATOS_BOOT must be kernel, limine or uefi" >&2; exit 2 ;;
esac
ARCH="${LEATOS_ARCH:-aarch64}"
case "$ARCH" in aarch64 | x86_64) ;; *) echo "LEATOS_ARCH must be aarch64 or x86_64" >&2; exit 2 ;; esac
TARGET="$ARCH-unknown-none"
KERNEL="$CARGO_OUT/$TARGET/debug/leatos"
# x86_64 runs under TCG on Apple Silicon: allow more time.
[[ "$ARCH" == x86_64 ]] && SMOKE_TIMEOUT="${SMOKE_TIMEOUT:-40}"
# OVMF under TCG takes its time before leatos-efi runs.
[[ "$BOOT_MODE" == uefi ]] && SMOKE_TIMEOUT="${SMOKE_TIMEOUT_UEFI:-70}"
EFI_BASE="${SMOKE_EFI_BASE-random}"
LOG="$(mktemp -t leatos-smoke.XXXXXX)"
IMG="$LOG.img"
# The QEMU monitor socket (power-button): macOS limits socket paths to 104 bytes.
MON="$(mktemp -u /tmp/leatos-mon.XXXXXX)"
QGA="$(mktemp -u /tmp/leatos-qga.XXXXXX)"
trap 'rm -f "$LOG" "$IMG" "$LOG.arm64" "$LOG.killed" "$LOG.qga" "$LOG.store" "$LOG.disk" "$MON" "$QGA"' EXIT
FAILED=0

boot() { # features [extra kernel arguments] [boots to wait for]
  rm -f "$LOG.killed"
  local args="${QEMU_APPEND:-}${2:+ $2}"
  args="${args# }"
  if [[ "$BOOT_MODE" == limine ]]; then
    scripts/build-image.sh --debug --features "$1" --cmdline "log=console${args:+ $args}" --out "$IMG" >/dev/null
  elif [[ "$BOOT_MODE" == uefi ]]; then
    scripts/build-image.sh --debug --uefi --arch "$ARCH" --features "$1" \
      --cmdline "log=console${args:+ $args}${EFI_BASE:+ efi_base=$EFI_BASE}" --out "$IMG" >/dev/null
  else
    cargo build -p leatos-kernel --target "$TARGET" --features "$1" --quiet
  fi
  # macOS has no `timeout`: a background watchdog kills QEMU if the kernel hangs.
  if [[ "$BOOT_MODE" == limine ]]; then
    QEMU_MONITOR="${PRESS_POWER:+$MON}" QEMU_QGA="${TALK_QGA:+$QGA}" QEMU_DISK="$IMG" QEMU_NET="${QEMU_NET:-user}" scripts/qemu-run.sh >"$LOG" 2>&1 &
  elif [[ "$BOOT_MODE" == uefi ]]; then
    local disk=(QEMU_DISK="$IMG")
    if [[ -n "${QEMU_STORE_BUS:-}" ]]; then
      cp "$IMG" "$LOG.disk"
      disk=(QEMU_DISK=store QEMU_STORE="$LOG.disk")
    fi
    env QEMU_MONITOR="${PRESS_POWER:+$MON}" QEMU_QGA="${TALK_QGA:+$QGA}" LEATOS_ARCH="$ARCH" QEMU_FIRMWARE="${SMOKE_UEFI_FIRMWARE:-uefi}" "${disk[@]}" QEMU_NET="${QEMU_NET:-user}" \
      scripts/qemu-run.sh </dev/null >"$LOG" 2>&1 &
  else
    QEMU_MONITOR="${PRESS_POWER:+$MON}" QEMU_QGA="${TALK_QGA:+$QGA}" QEMU_APPEND="$args" QEMU_NET="${QEMU_NET:-user}" scripts/qemu-run.sh "${BOOT_FILE:-$KERNEL}" >"$LOG" 2>&1 &
  fi
  local qpid=$!
  ( sleep "${CASE_TIMEOUT:-${SMOKE_TIMEOUT:-20}}"; kill -0 "$qpid" 2>/dev/null && touch "$LOG.killed"; kill "$qpid" 2>/dev/null ) &
  local wpid=$!
  # PRESS_POWER=1: once booted, the ACPI power button over the monitor.
  local ppid=
  if [[ -n "${PRESS_POWER:-}" ]]; then
    ( while ! grep -q -- "leatos: boot ok" "$LOG" 2>/dev/null; do sleep 1; done; sleep 1
      echo system_powerdown | nc -U "$MON" >/dev/null 2>&1 ) &
    ppid=$!
  fi
  # TALK_QGA=1: once booted, the guest agent client (its output in $LOG.qga).
  if [[ -n "${TALK_QGA:-}" ]]; then
    ( while ! grep -q -- "leatos: boot ok" "$LOG" 2>/dev/null; do sleep 1; done; sleep 1
      python3 -I scripts/qga-client.py "$QGA" guest-ping guest-network-get-interfaces \
        '{"execute":"guest-exec","arguments":{"path":"/bin/sh"}}' guest-shutdown >"$LOG.qga" 2>&1 ) &
    ppid=$!
  fi
  # Reboot cases: the machine never powers off; stop once enough boots are seen.
  local upid=
  if [[ -n "${3:-}" ]]; then
    ( while [[ "$(boots)" -lt "$3" ]]; do sleep 1; done; sleep 1; kill "$qpid" 2>/dev/null ) &
    upid=$!
  fi
  wait "$qpid" || true
  kill "$wpid" ${upid:+"$upid"} ${ppid:+"$ppid"} 2>/dev/null || true
  wait "$wpid" 2>/dev/null || true
  [[ -n "$upid" ]] && { wait "$upid" 2>/dev/null || true; }
  if [[ "${SMOKE_VERBOSE:-0}" == "1" ]]; then cat "$LOG"; fi
}

# Kernel banners in the log (each boot prints one).
boots() { grep -c -- "— bare metal" "$LOG" 2>/dev/null || true; }

has() { grep -q -- "$1" "$LOG"; }

# The second boot's persistent log lines (pstore): the first boot, how it
# ended, and its fatal report (if the case has one).
pstore_check() { # what end-pattern [fatal-report-pattern]
  local ok=0 lines
  # leatos-efi with efi_base=random may put the second kernel on the log's
  # place: then there is nothing to check.
  if tr -d '\r' <"$LOG" | grep -aq "^  pstore          : none (its place in RAM is taken"; then
    echo "  [SKIP]   ... the next boot shows $1 (pstore: the randomly placed kernel took its place)"
    return
  fi
  lines="$(tr -d '\r' <"$LOG" | grep -a "^  pstore          : .*previous boot" || true)"
  if echo "$lines" | grep -q "previous boot #1 .*$2, [0-9]* KiB of log" \
    && { [[ -z "${3:-}" ]] || echo "$lines" | grep -q "previous boot's fatal report: $3"; }; then ok=1; fi
  result "  ... the next boot shows $1 (pstore)" "$ok"
  echo "$lines" | head -2 | sed 's/^ */        /'
}

result() { # name ok
  if [[ "$2" == "1" ]]; then
    echo "  [PASS] $1"
  else
    echo "  [FAIL] $1"
    FAILED=1
    sed 's/^/        | /' "$LOG" | tail -25
  fi
}

for c in $CASES; do
  case "$c" in
    boot)
      boot smoke-test
      ok=0
      if has "leatos: boot ok" && has "net self-test   : ok" && has "temp self-test  : ok" && ! has "PANIC" && ! has "UNHANDLED"; then ok=1; fi
      # Finished tasks' slots are reused (executor::spawn_on). Negative
      # control: QEMU_APPEND=task_reuse=0 must fail this case.
      if ! has "task slots      : ok"; then ok=0; fi
      # With QEMU_SMP=N (N > 1, up to 4): every core online, the
      # cross-core wake works and every core's counter agrees with core 0's,
      # at boot and in the run-time recheck from a task.
      # Negative controls (QEMU_SMP=4): QEMU_APPEND=cores=1 and
      # QEMU_APPEND=counter_skew_ns=1000000 must fail this case.
      smp="${QEMU_SMP:-1}"; [[ "$smp" -gt 4 ]] && smp=4
      if [[ "$smp" -gt 1 ]] && ! { has "smp             : $smp of" && has "smp self-test   : ok" \
        && has "counter sync    : all cores agree" \
        && has "counter sync    : recheck: all cores agree"; }; then ok=0; fi
      # A network slot moved on one core while another reads its place
      # (LinkShared::place): never the port of one with the VLAN of the other.
      if [[ "$smp" -gt 1 ]] && ! has "link self-test  : ok"; then ok=0; fi
      # Services get a share of a core whose datapath never pauses, and no more
      # than that; no core waits long for a busy core 0 in the counter recheck;
      # a busy services core is not taken for a busy forwarding one.
      # Negative control: QEMU_APPEND=service_share=0 (the share).
      if [[ "$(grep -c "service share   : ok" "$LOG")" != 2 ]]; then ok=0; fi
      if [[ "$smp" -gt 1 ]] && ! { has "counter recheck : ok" && has "forwarding load : ok"; }; then ok=0; fi
      # Every NIC interrupts by MSI-X, the only way there is for one on PCI
      # (docs/msi-x-arm.md). Negative control (aarch64): QEMU_ACCEL=tcg
      # QEMU_GIC=3, which has no MSI receiver leatos can use, must fail.
      if ! has "net wan0 .*(MSI-X)" || has "no irq: polling"; then ok=0; fi
      # UEFI: leatos-efi loaded the kernel, at the address it then runs at.
      if [[ "$BOOT_MODE" == uefi ]]; then
        efi_at="$(tr -d '\r' <"$LOG" | sed -n 's/^leatos-efi: kernel \(0x[0-9a-f]*\)\.\..*/\1/p' | head -1 || true)"
        runs_at="$(tr -d '\r' <"$LOG" | sed -n 's/^  kernel          : \(0x[0-9a-f]*\)\.\..*/\1/p' | head -1 || true)"
        if [[ -z "$efi_at" || "$efi_at" != "$runs_at" ]]; then ok=0; fi
        echo "        leatos-efi placed the kernel at ${efi_at:-?}, it runs at ${runs_at:-?}"
      fi
      result "boot" "$ok"
      grep -E "service share|counter recheck|forwarding load|link self-test|sleep overshoot|executor  |task slots|net ping|net self-test|smp  |counter sync" "$LOG" | sed 's/^/        /' || true
      ;;
    fault-wx)
      boot fault-wx panic=halt
      ok=0
      if has "UNHANDLED EXCEPTION" && has "permission fault" && ! has "FAILED"; then ok=1; fi
      result "fault-wx (W^X: .text not writable)" "$ok"
      ;;
    fault-relro)
      boot fault-wx "panic=halt fault_wx=relro"
      ok=0
      if has "writing to the patched constants" && has "UNHANDLED EXCEPTION" && has "permission fault" && ! has "FAILED"; then ok=1; fi
      result "fault-relro (relocated constants not writable)" "$ok"
      ;;
    fault-stack)
      boot fault-stack panic=halt
      ok=0
      if has "kernel stack overflow (guard page)" && ! has "FAILED"; then ok=1; fi
      result "fault-stack (guard page catches overflow)" "$ok"
      ;;
    panic)
      CASE_TIMEOUT=$(( ${SMOKE_TIMEOUT:-20} + 15 )) boot fault-panic "" 2
      ok=0
      if has "KERNEL PANIC" && has "deliberate panic" && has "rebooting in" && [[ "$(boots)" -ge 2 ]]; then ok=1; fi
      result "panic (panic reboots the machine; $(boots) boot(s))" "$ok"
      pstore_check "the panic" "ended: fatal error" "!!! KERNEL PANIC"
      ;;
    wdt-task)
      smp="${QEMU_SMP:-1}"; [[ "$smp" -lt 2 ]] && smp=2
      QEMU_SMP=$smp CASE_TIMEOUT=$(( ${SMOKE_TIMEOUT:-20} + 25 )) boot fault-hang "" 2
      ok=0
      if has "WATCHDOG: core $((smp - 1)) stalled" && has 'in task "hang"' && has "rebooting in" && [[ "$(boots)" -ge 2 ]]; then ok=1; fi
      result "wdt-task (cross-core check catches a stuck task, $smp cores; $(boots) boot(s))" "$ok"
      pstore_check "the watchdog report" "ended: fatal error" "!!! WATCHDOG: core"
      grep -E "WATCHDOG" "$LOG" | head -1 | sed 's/^/        /' || true
      ;;
    rng)
      QEMU_RNG="${SMOKE_RNG:-1}" boot smoke-test
      ent="$(tr -d '\r' <"$LOG" | grep -a "^  entropy         :" | head -1 || true)"
      ok=0
      if has "leatos: boot ok" && has "entropy self-test: ok" && [[ "$ent" == *"virtio-rng ("* && "$ent" != *"switched off"* ]]; then ok=1; fi
      if [[ "$ARCH" == x86_64 && "$ent" != *"RDSEED ("* && "$ent" != *"RDRAND ("* ]]; then ok=0; fi
      result "rng (virtio entropy device$([[ "$ARCH" == x86_64 ]] && echo ", RDSEED / RDRAND"))" "$ok"
      echo "      $ent"
      grep -a "entropy self-test" "$LOG" | sed 's/^.*\(entropy self-test\)/        \1/' || true
      ;;
    power-button)
      if [[ "$ARCH" != x86_64 ]]; then echo "  [SKIP] power-button (x86_64 only)"; continue; fi
      CASE_TIMEOUT=$(( ${SMOKE_TIMEOUT:-20} + 20 )) PRESS_POWER=1 boot ""
      ok=0
      if has "power button    : ACPI fixed event" && has "power button    : pressed: shutting down" \
        && has "power           : off (ACPI S5)" && [[ ! -e "$LOG.killed" ]] && ! has "PANIC"; then ok=1; fi
      result "power-button (ACPI power button: clean shutdown, QEMU exits)" "$ok"
      tr -d '\r' <"$LOG" | grep -a "power button\|power           : off\|PADT" | sed 's/.*\(power\)/        \1/' || true
      ;;
    power-disk)
      if [[ "$ARCH" != x86_64 || "$BOOT_MODE" != kernel ]]; then echo "  [SKIP] power-disk (x86_64, kernel boot only)"; continue; fi
      cargo build -q --release -p leatstore
      "$CARGO_OUT"/release/leatstore create "$LOG.store" --mib 32 --force >/dev/null
      extra_before="${QEMU_EXTRA:-}"
      export QEMU_STORE="$LOG.store" QEMU_STORE_BUS=ahci QEMU_EXTRA="$extra_before -trace ide_bus_exec_cmd"
      CASE_TIMEOUT=$(( ${SMOKE_TIMEOUT:-20} + 20 )) PRESS_POWER=1 boot ""
      unset QEMU_STORE QEMU_STORE_BUS
      export QEMU_EXTRA="$extra_before"
      # The ATA commands after the press, in order (QEMU's trace on stderr).
      after="$(tr -d '\r' <"$LOG" | sed -n '/power button    : pressed/,$p' | grep -ao 'cmd 0x[0-9a-f]*' | sed 's/cmd 0x//' | tr '\n' ' ' || true)"
      ok=0
      re=' (ea|e7) (.* )?e0 '
      if has "store disk      : cache flushed, standby" && [[ " $after" =~ $re ]] \
        && has "power           : off (ACPI S5)" && [[ ! -e "$LOG.killed" ]] && ! has "PANIC"; then ok=1; fi
      result "power-disk (power button: store disk flushed, then STANDBY IMMEDIATE)" "$ok"
      echo "        ATA commands after the press: ${after:-none}"
      tr -d '\r' <"$LOG" | grep -a "store disk      :" | sed 's/.*\(store disk\)/        \1/' || true
      ;;
    power-disk-nvme)
      if [[ "$ARCH" != x86_64 || "$BOOT_MODE" != kernel ]]; then echo "  [SKIP] power-disk-nvme (x86_64, kernel boot only)"; continue; fi
      cargo build -q --release -p leatstore
      "$CARGO_OUT"/release/leatstore create "$LOG.store" --mib 32 --force >/dev/null
      extra_before="${QEMU_EXTRA:-}"
      export QEMU_STORE="$LOG.store" QEMU_STORE_BUS=nvme \
        QEMU_EXTRA="$extra_before -trace pci_nvme_flush_ns -trace pci_nvme_mmio_shutdown_set -trace pci_nvme_mmio_stopped"
      CASE_TIMEOUT=$(( ${SMOKE_TIMEOUT:-20} + 20 )) PRESS_POWER=1 boot ""
      unset QEMU_STORE QEMU_STORE_BUS
      export QEMU_EXTRA="$extra_before"
      # The traced events after the press, in order.
      after="$(tr -d '\r' <"$LOG" | sed -n '/power button    : pressed/,$p' | grep -aoE 'pci_nvme_(flush_ns|mmio_shutdown_set|mmio_stopped)' \
        | sed 's/pci_nvme_//' | tr '\n' ' ' || true)"
      ok=0
      re='flush_ns (.* )?mmio_shutdown_set $' # last: a reset after it would start the disk again
      if has "store disk      : cache flushed, shutdown notification" && [[ "$after" =~ $re ]] \
        && has "power           : off (ACPI S5)" && [[ ! -e "$LOG.killed" ]] && ! has "PANIC"; then ok=1; fi
      result "power-disk-nvme (power button: NVMe flushed, then the shutdown notification)" "$ok"
      echo "        NVMe events after the press: ${after:-none}"
      tr -d '\r' <"$LOG" | grep -a "store disk      :" | sed 's/.*\(store disk\)/        \1/' || true
      ;;
    efi-files)
      if [[ "$BOOT_MODE" != uefi ]]; then echo "  [SKIP] efi-files (LEATOS_BOOT=uefi only)"; continue; fi
      scripts/build-image.sh --debug --uefi --arch "$ARCH" --cmdline "log=console" --out "$IMG" >/dev/null
      printf 'log=console \377\n' >"$LOG.store"
      for k in cmdline-dir cmdline-binary module-dir control; do
        cp "$IMG" "$LOG.disk"
        fat="$LOG.disk@@1M" want="leatos-efi: .*\\\\boot.*${k%-*}:"
        case "$k" in # a directory of that name: there, but does not read
          cmdline-dir) mdel -i "$fat" ::/boot/cmdline; mmd -i "$fat" ::/boot/cmdline ;;
          cmdline-binary) mcopy -o -i "$fat" "$LOG.store" ::/boot/cmdline ;;
          module-dir) mmd -i "$fat" ::/boot/module ;;
          control) want="leatos: boot ok" ;;
        esac
        LEATOS_ARCH="$ARCH" QEMU_FIRMWARE=uefi QEMU_DISK="$LOG.disk" QEMU_NET=user scripts/qemu-run.sh </dev/null >"$LOG" 2>&1 &
        qpid=$!
        for _ in $(seq 1 "$((SMOKE_TIMEOUT * 2))"); do
          if grep -aqE "$want|leatos: boot ok" "$LOG"; then break; fi
          sleep 0.5
        done
        kill "$qpid" 2>/dev/null || true
        wait "$qpid" 2>/dev/null || true
        ok=0
        if grep -aqE "$want" "$LOG" && { [[ "$k" == control ]] || ! has "bare metal"; }; then ok=1; fi
        result "efi-files $k" "$ok"
      done
      ;;
    qga|qga-virtio)
      if [[ "$ARCH" != x86_64 ]]; then echo "  [SKIP] $c (x86_64 only)"; continue; fi
      rm -f "$LOG.qga"
      if [[ "$c" == qga-virtio ]]; then export QEMU_QGA_TYPE=virtio; chan="virtio-serial"
      else export QEMU_QGA_TYPE=isa; chan="COM2"; fi
      CASE_TIMEOUT=$(( ${SMOKE_TIMEOUT:-20} + 20 )) TALK_QGA=1 boot ""
      unset QEMU_QGA_TYPE
      q="$LOG.qga"; touch "$q"
      ok=0
      if [[ "$c" == qga-virtio ]] && ! has "guest agent     : virtio-serial .*org.qemu.guest_agent.0 on port 1"; then
        :
      elif grep -q '^guest-sync-delimited {"return": 4242}' "$q" && grep -q '^guest-ping {"return": {}}' "$q" \
        && grep -q '^guest-network-get-interfaces .*"name": "wan0"' "$q" \
        && grep -q '^guest-network-get-interfaces .*"ip-address": "10\.0\.2\.15", "ip-address-type": "ipv4"' "$q" \
        && grep -q '^guest-exec .*"class": "GenericError".*disabled' "$q" \
        && has "guest agent     : guest-shutdown: shutting down" && has "power           : off (ACPI S5)" \
        && [[ ! -e "$LOG.killed" ]] && ! has "PANIC"; then ok=1; fi
      result "$c (guest agent on $chan: sync, ping, interfaces, exec refused, guest-shutdown)" "$ok"
      sed 's/^/        /' "$q" | cut -c1-140
      ;;
    image)
      if [[ "$ARCH" != aarch64 || "$BOOT_MODE" != kernel ]]; then echo "  [SKIP] image (aarch64 -kernel boots only)"; continue; fi
      cargo build -p leatos-kernel --target "$TARGET" --features smoke-test --quiet
      objcopy="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-objcopy"
      "$objcopy" -O binary "$KERNEL" "$LOG.arm64"
      python3 -I -c 'import sys,struct; p=sys.argv[1]; b=bytearray(open(p,"rb").read()); assert b[56:60]==b"ARM\x64"; struct.pack_into("<Q",b,8,int(sys.argv[2],0)); open(p,"wb").write(b)' "$LOG.arm64" "${SMOKE_IMAGE_OFFSET:-0x2000000}"
      BOOT_FILE="$LOG.arm64" boot smoke-test
      off="$(grep -a "kernel          :" "$LOG" | head -1 | sed -n 's/.*offset \([-+]0x[0-9a-f]*\)).*/\1/p' || true)"
      ok=0
      if has "leatos: boot ok" && has "net self-test   : ok" && ! has "PANIC" && [[ -n "$off" && "$off" != "+0x0" ]]; then ok=1; fi
      result "image (arm64 Image via QEMU's Linux loader, kernel offset ${off:-?})" "$ok"
      grep -E "firmware        :|kernel          :|  heap            :" "$LOG" | head -3 | sed 's/^/        /' || true
      ;;
    raspi)
      if [[ "$ARCH" != aarch64 || "$BOOT_MODE" != kernel ]]; then echo "  [SKIP] raspi (aarch64 -kernel boots only)"; continue; fi
      QEMU_MACHINE=raspi4b boot smoke-test
      ok=0
      if has "leatos: boot ok" && has "irqchip         : GICv2 up" && has "smp method      : spin-table" \
        && has "smp             : 4 of 4 core(s) online" && has "console         : 0xfe201000" \
        && has "reserved        : 0x0..0x1000 (firmware)" && has "smp self-test   : ok" \
        && ! has "PANIC" && ! has "UNHANDLED" && [[ ! -e "$LOG.killed" ]]; then ok=1; fi
      result "raspi (CM4 device tree: GICv2, spin table, translated console; PM power-off ended QEMU)" "$ok"
      grep -E "console         :|irqchip         : GICv2 up|smp             :|power           :" "$LOG" | sed 's/^/        /' || true
      qv="$("${QEMU_BIN:-qemu-system-aarch64}" --version | sed -n '1s/.*version \([0-9]*\)\.\([0-9]*\).*/\1 \2/p')"
      qmaj="${qv% *}"; qmin="${qv#* }"
      pm_countdown=1
      if [[ -z "$qv" || "$qmaj" -lt 11 || ( "$qmaj" -eq 11 && "$qmin" -lt 2 ) ]]; then pm_countdown=0; fi
      ok=0
      if [[ "$pm_countdown" == 1 ]]; then
        if has "watchdog        : BCM2711 PM 15 s + cross-core check"; then ok=1; fi
        result "  ... the PM watchdog armed (15 s, watchdog_secs cut to its limit)" "$ok"
      else
        if has "hardware timer off: hw_watchdog=0"; then ok=1; fi
        result "  ... QEMU $qmaj.$qmin's PM block resets when armed: hw_watchdog=0, software check only" "$ok"
      fi
      grep -E "watchdog        :" "$LOG" | sed 's/^/        /' || true
      QEMU_MACHINE=raspi4b CASE_TIMEOUT=$(( ${SMOKE_TIMEOUT:-20} + 15 )) boot fault-panic "" 2
      ok=0
      if has "deliberate panic" && has "rebooting in" && [[ "$(boots)" -ge 2 ]]; then ok=1; fi
      result "  ... a panic resets through the PM watchdog ($(boots) boot(s))" "$ok"
      pstore_check "the panic" "ended: fatal error" "!!! KERNEL PANIC"
      if [[ "$pm_countdown" == 1 ]]; then
        QEMU_MACHINE=raspi4b CASE_TIMEOUT=$(( ${SMOKE_TIMEOUT:-20} * 2 + 15 )) boot fault-hang "cores=1 watchdog_secs=10" 2
        ok=0
        if has "watchdog        : BCM2711 PM 10 s" && ! has "WATCHDOG:" && [[ "$(boots)" -ge 2 ]]; then ok=1; fi
        result "  ... a hung single core is reset by the PM watchdog ($(boots) boot(s))" "$ok"
      else
        echo "  [SKIP]   ... the PM watchdog's reset of a hang (QEMU $qmaj.$qmin has no countdown; 11.2 has)"
      fi
      # The IO board's RTC: the first boot had nobody at 0x51.
      QEMU_MACHINE=raspi4b boot smoke-test
      ok=0
      if has "rtc i2c         : bsc 0xfe205000, gpio 44/45 function 5" \
        && has "rtc chip        : none (I2C Nack at 0x51)" && has "leatos: boot ok"; then ok=1; fi
      result "  ... RTC bus from the DTB (I2C0, GPIO 44/45), nobody at 0x51: none, no hang" "$ok"
      ok=0
      if has "emmc            : 0xfe340000 (BCM2711 emmc2)" \
        && has "store           : emmc2: emmc2 init failed: NoCard" && has "leatos: boot ok"; then ok=1; fi
      result "  ... emmc2 from the DTB, no eMMC: no card, no hang" "$ok"
      # The cores' clocks: QEMU's cycle counter always runs at 1000 MHz.
      clocks="$(sed -n 's/.*clock self-test : \[\(.*\)\] MHz.*/\1/p' "$LOG" | tr -d ',')"
      ok=1; cores=0
      for mhz in $clocks; do
        cores=$((cores + 1))
        if [[ "$mhz" -lt 900 || "$mhz" -gt 1100 ]]; then ok=0; fi
      done
      if [[ "$cores" != 4 ]]; then ok=0; fi
      result "  ... every core's cycle counter gives QEMU's 1000 MHz (${clocks:-none})" "$ok"
      # An AT24C04 EEPROM at 0x51 as the PCF85063A: 1-byte register
      # addresses, the 9th address bit from the device address (0x51 reads
      # 0x100 on), so the registers are at 0x000 and 0x100.
      extra_before="${QEMU_EXTRA:-}"
      for flag in ok stopped; do
        python3 -I -c '
import sys
r = bytearray([0, 0, 0, 0, 0x30, 0x45, 0x12, 0x14, 0x01, 0x12, 0x26])
if sys.argv[2] == "stopped":
    r[4] |= 0x80
b = bytearray(512); b[0:11] = r; b[0x100:0x10b] = r
open(sys.argv[1], "wb").write(b)' "$LOG.rtc" "$flag"
        export QEMU_EXTRA="$extra_before -drive if=none,id=rtc,format=raw,file=$LOG.rtc -device at24c-eeprom,bus=i2c-bus.${SMOKE_RTC_BUS:-0},address=0x51,address-size=1,rom-size=512,drive=rtc"
        QEMU_MACHINE=raspi4b boot smoke-test
        export QEMU_EXTRA="$extra_before"
        ok=0
        if [[ "$flag" == ok ]]; then
          if has "rtc chip        : PCF85063A at 0x51, reads 2026-12-14T12:45:30Z" \
            && has "rtc             : 2026-12-14T12:45:30Z (a hint until SNTP"; then ok=1; fi
          result "  ... the RTC read over I2C becomes wallclock's hint" "$ok"
        else
          if has "rtc chip        : PCF85063A at 0x51, its clock stopped" && has "rtc             : none"; then ok=1; fi
          result "  ... its OS flag set: the time is refused" "$ok"
        fi
        grep -E "rtc chip        :|rtc             :" "$LOG" | sed 's/^/        /' || true
      done
      rm -f "$LOG.rtc"
      # The same EEPROM at 0x2f as the EMC2301 fan controller: 256 registers,
      # at 0x100 for an odd address (as above).
      # QEMU 11.2 emulates the CPU's sensor (25.3 °C: the fan at its lowest, 30 %);
      # before it there is no temperature, so the fan must be set to full speed.
      # "other": another product ID, which must not be written to.
      for flag in ok other; do
        python3 -I -c '
import sys
b = bytearray(256)
b[0x20] = 0x40; b[0x32] = 0x2b; b[0x3e] = 0x28; b[0x3f] = 0xf0
b[0xfd] = 0x37 if sys.argv[2] == "ok" else 0x36; b[0xfe] = 0x5d
open(sys.argv[1], "wb").write(b + b)' "$LOG.fan" "$flag"
        export QEMU_EXTRA="$extra_before -drive if=none,id=fan,format=raw,file=$LOG.fan -device at24c-eeprom,bus=i2c-bus.${SMOKE_FAN_BUS:-0},address=0x2f,address-size=1,rom-size=512,drive=fan"
        QEMU_MACHINE=raspi4b boot smoke-test
        export QEMU_EXTRA="$extra_before"
        regs="$(python3 -I -c '
import sys
b = open(sys.argv[1], "rb").read()[0x100:]
print("%02x %02x %02x" % (b[0x20], b[0x32], b[0x30]))' "$LOG.fan")"
        ok=0
        if [[ "$flag" == ok ]]; then
          percent=100 duty=ff why="full speed without a temperature"
          if has "cpu temperature : 25.3"; then percent=30 duty=4d why="30 % at 25.3 °C"; fi
          if has "fan controller  : EMC2301 at 0x2f" && has "fan: turning at 3001 rpm, set to $percent %" \
            && [[ "$regs" == "60 0b $duty" ]]; then ok=1; fi
          result "  ... the fan controller: speed read, $why, its watchdog on ($regs)" "$ok"
        else
          if has "fan controller  : none (a chip at 0x2f with IDs 0x36 0x5d" && [[ "$regs" == "40 2b 00" ]]; then ok=1; fi
          result "  ... another chip at its address is not written to ($regs)" "$ok"
        fi
        grep -E "fan controller  :|fan: " "$LOG" | sed 's/^/        /' || true
      done
      rm -f "$LOG.fan"
      # The CM4's eMMC: QEMU's emmc with a store, on emmc2 (the first
      # generic-sdhci; the second carries raspi4b's own SD card).
      rm -f "$LOG.emmc"
      cargo run -q -p leatstore -- create "$LOG.emmc" --mib 64 >/dev/null
      export QEMU_EXTRA="$extra_before -drive if=none,id=emmc,format=raw,file=$LOG.emmc -device emmc,drive=emmc,bus=${SMOKE_EMMC_BUS:-/generic-sdhci/sd-bus}"
      QEMU_MACHINE=raspi4b boot smoke-test
      export QEMU_EXTRA="$extra_before"
      ok=0
      if has "store           : emmc2 eMMC QEMU!! 64 MiB" && has "store at LBA 2048" \
        && has "config          : defaults (store has no valid config)"; then ok=1; fi
      result "  ... an eMMC on emmc2: read, its store found" "$ok"
      grep -E "store           :" "$LOG" | cut -c1-150 | sed 's/^/        /' || true
      ok=0
      if has "firmware        : Raspberry Pi mailbox, revision 346337"; then ok=1; fi
      result "  ... the firmware's mailbox answers (QEMU's revision 346337)" "$ok"
      # Negative control: QEMU_APPEND=cpu_clock=0.
      ok=0
      if has "cpu clock       : asked the firmware for the full 700 MHz, answer 700 MHz"; then ok=1; fi
      result "  ... the cores' full clock asked for (QEMU's 700 MHz)" "$ok"
      # Upgrades on the Pi (docs/raspberry-pi.md step 8): a release kernel as
      # a trial in the eMMC's store (as on a real router; a debug one does not
      # fit the 32 MiB of `mm::heap::STAGING_SIZE`); the boot partition's kernel enters it
      # while the other cores still wait in the firmware's spin table, the
      # stored one starts them. Booted again, the trial (booted, never
      # confirmed) is rolled back. hw_watchdog=0: loading a kernel under TCG
      # can take longer than the PM watchdog's 15 s, which QEMU counts since
      # 11.2 (the CM4 needs less than a second).
      rm -f "$LOG.emmc"
      cargo build -p leatos-kernel --target "$TARGET" --release --features smoke-test --quiet
      host="$(rustc -vV | sed -n 's/^host: //p')"
      "$(rustc --print sysroot)/lib/rustlib/$host/bin/llvm-objcopy" --strip-all "$CARGO_OUT/$TARGET/release/leatos" "$LOG.elf"
      cargo run -q -p leatstore -- create "$LOG.emmc" --mib 64 >/dev/null
      cargo run -q -p leatstore -- put "$LOG.emmc" images "$LOG.elf" --raw --version 1 --trial >/dev/null
      export QEMU_EXTRA="$extra_before -drive if=none,id=emmc,format=raw,file=$LOG.emmc -device emmc,drive=emmc,bus=/generic-sdhci/sd-bus"
      CASE_TIMEOUT=$(( ${SMOKE_TIMEOUT:-20} * 4 )) QEMU_MACHINE=raspi4b boot smoke-test hw_watchdog=0
      ok=0
      if has "image           : entering the stored kernel (slot A, seq 1, trial)" \
        && has "image           : trial kernel: confirm within" \
        && sed -n '/entering the stored kernel/,$p' "$LOG" | grep -q "smp             : 4 of 4 core(s) online" \
        && has "leatos: boot ok" && ! has "PANIC" && [[ ! -e "$LOG.killed" ]]; then ok=1; fi
      result "  ... a stored trial kernel entered on one core, it starts the others" "$ok"
      grep -E "image           :" "$LOG" | cut -c1-150 | sed 's/^/        /' || true
      CASE_TIMEOUT=$(( ${SMOKE_TIMEOUT:-20} * 2 )) QEMU_MACHINE=raspi4b boot smoke-test hw_watchdog=0
      export QEMU_EXTRA="$extra_before"
      ok=0
      if has "slot A seq 1: trial kernel never confirmed: rolling back" \
        && has "image           : boot partition (no kernel in the store, trial seq 1 rolled back)" \
        && has "smp             : 4 of 4 core(s) online" && has "leatos: boot ok"; then ok=1; fi
      result "  ... booted again: the unconfirmed trial is rolled back" "$ok"
      rm -f "$LOG.emmc" "$LOG.elf"
      # scripts/pi-image.sh: the kernel and arguments its boot partition gives the firmware
      # (which QEMU does not run), the image as the eMMC: the seeded config is loaded. Control:
      # another store_id, so the store is not this image's.
      if command -v mformat >/dev/null; then
        printf 'version = 2\n\n[[network]]\nname = "lan"\nipv4 = "10.44.0.1/24"\n' >"$LOG.toml"
        scripts/pi-image.sh --features smoke-test --debug --config "$LOG.toml" --out "$LOG.emmc" >/dev/null
        mcopy -n -i "$LOG.emmc@@1048576" ::/leatos.img "$LOG.img"
        kargs="$(mtype -i "$LOG.emmc@@1048576" ::/cmdline.txt)"
        named="$(mtype -i "$LOG.emmc@@1048576" ::/config.txt | grep -c '^kernel=leatos.img$' || true)"
        # QEMU wants a power of two.
        dd if=/dev/zero of="$LOG.emmc" bs=1048576 seek=127 count=1 conv=notrunc 2>/dev/null
        export QEMU_EXTRA="$extra_before -drive if=none,id=emmc,format=raw,file=$LOG.emmc -device emmc,drive=emmc,bus=/generic-sdhci/sd-bus"
        for id in image other; do
          [[ "$id" == image ]] || kargs="store_id=0123456789abcdef"
          BOOT_FILE="$LOG.img" QEMU_MACHINE=raspi4b boot smoke-test "$kargs"
          ok=0
          if [[ "$id" == image ]]; then
            if [[ "$named" == 1 ]] && has "config          : stored (slot A, seq 1), lan 10.44.0.1/24" && has "leatos: boot ok"; then ok=1; fi
            result "  ... pi-image.sh's image: its kernel, arguments and seeded config" "$ok"
          else
            if has "config          : defaults (no store)" && has "leatos: boot ok"; then ok=1; fi
            result "  ... control: another store_id, its config is not used" "$ok"
          fi
          grep -E "^  (store|config)  *:" "$LOG" | cut -c1-150 | sed 's/^/        /' || true
        done
        export QEMU_EXTRA="$extra_before"
        rm -f "$LOG.emmc" "$LOG.img" "$LOG.toml"
      else
        echo "  [SKIP] ... pi-image.sh's image (needs mtools: brew install mtools)"
      fi
      ;;
    wdt-hw)
      # 10 s hardware timeout; one core, so no software check can run.
      CASE_TIMEOUT=$(( ${SMOKE_TIMEOUT:-20} * 2 + 15 )) boot fault-hang "cores=1 watchdog_secs=10" 2
      ok=0
      if has "watchdog        : i6300esb 10 s" && ! has "WATCHDOG:" && has "last reset: by the watchdog" && [[ "$(boots)" -ge 2 ]]; then ok=1; fi
      result "wdt-hw (i6300esb resets a hung single core; $(boots) boot(s))" "$ok"
      pstore_check "the hang" "ended: not recorded (hardware watchdog, reset button or firmware)"
      ;;
    *)
      echo "unknown case: $c" >&2
      FAILED=1
      ;;
  esac
done

if [[ "$FAILED" == "0" ]]; then
  echo "SMOKE TEST: PASS"
else
  echo "SMOKE TEST: FAIL" >&2
  exit 1
fi
