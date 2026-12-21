#!/usr/bin/env bash
# Delete cargo's incremental caches under target/ (and fuzz/target): cargo never removes old
# ones, and each kernel feature, flag and Rust version adds its own (60 GB in a month).
#
#   scripts/target-clean.sh [-n]      # -n: only show their sizes
#
# Costs one slower build. Never use `cargo clean` here: target/ also holds what no build
# brings back (apu4/, cm4/, proxmox/: configs, passwords, backups; patches/, kept/).
set -euo pipefail
cd "$(dirname "$0")/.."

DRY=0
case "${1:-}" in
  "") ;;
  -n) DRY=1 ;;
  *) sed -n '2,8p' "$0" >&2; exit 2 ;;
esac

# Exactly <target>/[lane-N|check/][<triple>/]<debug|release>/incremental.
DIRS=()
for d in target fuzz/target target/lane-* target/check; do
  for p in debug release '*-*-*/debug' '*-*-*/release'; do
    for i in $d/$p/incremental; do
      if [[ -d "$i" && ! -L "$i" ]]; then DIRS+=("$i"); fi
    done
  done
done
if [[ ${#DIRS[@]} -eq 0 ]]; then echo "target-clean: nothing to delete"; exit 0; fi
du -shc "${DIRS[@]}"
[[ $DRY == 0 ]] || exit 0
if pgrep -x "cargo|rustc" >/dev/null || pgrep -f "scripts/test-matrix.sh" >/dev/null; then
  echo "target-clean: a build or test matrix is running, nothing deleted" >&2
  exit 1
fi
rm -rf "${DIRS[@]}"
echo "target-clean: deleted"
