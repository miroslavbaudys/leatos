---
name: verify-change
description: >-
  Choose, run and report the right leatos tests for a code change: maps the diff to the project's
  test table, runs the fast checks first, then the QEMU tests in parallel, with negative
  controls. Use after changing code, scripts or the web interface in this repository, before
  calling a change done or committing it, and when asked what to test or to run the tests.
---

# Verify a change

Find the smallest set of tests that covers the change, run it, and report what was and was not
checked. The table of tests per change is [tests-by-change.md](tests-by-change.md); how each test
works is in `docs/lab-tests.md` (long: read only the section you need).

## 1. See what changed

`git status --short` and `git diff HEAD --stat`; for a branch also
`git diff $(git merge-base origin/main HEAD) --stat`. Judge by what the code does, not only by its
path: a change in `crates/fwd` is a datapath change.

- Only documentation or comments: `scripts/doc-check.sh`, nothing else.
- Only the web interface: the table's web row, nothing else.
- In the middle of a larger piece of work: only step 2. Run step 4 once, when it is complete.

## 2. Fast checks

Run those that apply, and fix failures before any QEMU test:

- Kernel or `crates/`: `cargo kcheck-x86`, `cargo kclippy`, `cargo kclippy-x86`.
  Before a commit, both clippy commands also with each `--features` listed in CLAUDE.md
  (Commands).
- `crates/` or `tools/`: `cargo test -p <crate>`, `cargo clippy -p <crate> --all-targets`.
- `efi/`: `cargo kclippy-efi`, `cargo kclippy-efi-a64`.
- Boot arguments, `LAB_*` variables: `scripts/doc-check.sh`.
- `web/` or `mgmt.html`: `scripts/web-check.sh`.

CI denies clippy warnings, so a warning is a failure. CI runs no QEMU tests: those are up to you.

## 3. Choose the QEMU tests

Take every matching row of the table and drop duplicates. If `scripts/matrix/` already has a list
for the feature, start from it. For more than two tests, write a list for
`scripts/test-matrix.sh` (format: its header), under `target/` unless it is worth keeping:

```
# target/verify.txt
smoke-tcg            QEMU_ACCEL=tcg scripts/smoke-test.sh
guest-igb            LAB_SHAPE_KBIT=0 LAB_GUEST=1 QEMU_NIC=igb scripts/lab-test.sh
traffic-off          fails='traffic: ' LAB_SHAPE_KBIT=0 LAB_TRAFFIC=1 LAB_ROUTER_ARGS=traffic=0 scripts/lab-test.sh
lab            solo  scripts/lab-test.sh
```

- `solo`: whatever measures time (plain `lab-test.sh`, `LAB_SWARM`, `LAB_FLOOD`, bufferbloat).
  Other lab modes can run side by side with `LAB_SHAPE_KBIT=0`, which skips shaping: not for a
  change to the qdisc or the shaper.
- `fails=REGEX`: a negative control. It passes only by failing for that reason.
- A new check needs a negative control. Without one it proves nothing.

## 4. Run them

1. `scripts/test-matrix.sh -n target/verify.txt` prints the parsed cases and runs nothing.
2. Say how many cases there are and what they cover. A long list takes tens of minutes, much CPU
   and 2-4 GB of disk per lane: ask first if the user did not expect that.
3. `scripts/test-matrix.sh -j 4 target/verify.txt` in the background; fewer lanes on a small
   machine. Results: `target/matrix/<date-time>/summary.txt` and one log per case.

Do not edit a script or the source while the tests run: bash reads scripts as it goes, and each
lane builds from the working tree.

Then run the fuzz targets of the changed crates (the end of the table's file). A crash becomes a regression test in its crate
before the fix.

## 5. When something fails

- Read the case's log first. `INVALID` means the load or condition never happened: no result,
  neither pass nor fail.
- A timing failure under load: run that case again alone. Any other failure is real until
  explained; do not repeat it until it passes.
- To see whether a failure is older than the change, run the same case on the base commit in a
  separate `git worktree`. Do not stash or reset the user's work.
- Never loosen a check to make it pass.
- A bug that got past the tests listed for its change: the fix also adds a test that catches it, or
  adds the existing one that would have to the table's row. This keeps the table true.

## 6. Report

- What ran, and the result of each: pass, fail, invalid, skipped (tests skip parts when a tool or
  QEMU feature is missing: look for `SKIP` in the logs).
- Which matching rows did **not** run, and why.
- What only real hardware can show (the table says "only on the board"). Never upload to a router
  or reboot one as part of this skill.

## Setup on a fresh clone

- Rust through rustup (`rust-toolchain.toml` picks the toolchain and targets) and QEMU with
  `qemu-system-aarch64` and `qemu-system-x86_64`. Without them only step 2 is possible: say so.
- Image, installer and `raspi` tests: `limine`, `mtools`, `xorriso`. Web: Node >= 20.19 and
  `cd web && npm ci`. Fuzzing: nightly Rust and `cargo-fuzz`.
- The first lab run downloads pinned Alpine files into `lab/cache/`. On a hash mismatch, stop and
  report it; never unpin.
- HVF exists only on Apple Silicon; elsewhere aarch64 runs with TCG, which is slower. Report the
  table's HVF cases as not run there.
