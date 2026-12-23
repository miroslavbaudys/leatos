#!/usr/bin/env bash
# Checks that the references moved out of CLAUDE.md stay complete:
#
#   1. every boot argument the kernel parses has a row in docs/boot-arguments.md
#      (a row starts with "| `name="), and every row names one it still parses;
#   2. every LAB_* variable the lab scripts read is described in the header
#      comment of scripts/lab-test.sh;
#   3. the verify-change skill (.claude/skills/verify-change) names only scripts,
#      docs and test variables that exist;
#   4. its table, tests-by-change.md, names every scripts/*-test.sh (but NO_ROW
#      below) and every fuzz target.
#
# Run from anywhere; exit code 0 = complete. CI runs it (host job).
# Negative control: delete a row from docs/boot-arguments.md (or a LAB_
# line from the header): the check names it and fails. For 3, misspell a script
# or a LAB_ variable in the skill; for 4, add an empty scripts/new-test.sh or
# fuzz/fuzz_targets/new.rs.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

fail=0
doc=docs/boot-arguments.md

# Boot arguments the kernel parses: arg(..., "x"), arg_u64(..., "x"),
# arg_of("x") and literal "x=value" matches (heap=list, panic=halt, ...), in
# the kernel and, for those with a config field, in crates/config; also the
# UEFI loader's options on the same command line (efi/src, literal "x="
# prefixes: efi_base=).
src=(kernel/src crates/config/src/bootargs.rs)
parsed=$(
  {
    grep -rhoE '(^|[^a-z_])(arg|arg_u64)\([^,()]*(\([^)]*\))?[^,()]*, *"[a-z0-9_]+"' "${src[@]}" \
      | grep -oE '"[a-z0-9_]+"$'
    grep -rhoE 'arg_of\("[a-z0-9_]+"' "${src[@]}" | grep -oE '"[a-z0-9_]+"$'
    grep -rhoE '"[a-z][a-z0-9_]*=[a-z0-9_]*"' "${src[@]}" efi/src --include='*.rs' | sed 's/=.*/"/'
  } | tr -d '"' | sort -u
)
if [[ -z "$parsed" ]]; then
  echo "doc-check: found no boot arguments in kernel/src (pattern broken?)"
  exit 1
fi

for a in $parsed; do
  if ! grep -qF "| \`$a=" "$doc"; then
    echo "doc-check: boot argument '$a=' is parsed by the kernel but has no row in $doc"
    fail=1
  fi
done

documented=$(grep -oE '^\| `[a-z0-9_]+=' "$doc" | sed 's/^| `//; s/=$//' | sort -u)
for a in $documented; do
  if ! grep -qx "$a" <<<"$parsed"; then
    echo "doc-check: $doc documents '$a=', which the kernel no longer parses"
    fail=1
  fi
done

# LAB_* variables: the header is the comment block before the first
# non-comment line of scripts/lab-test.sh.
lab=scripts/lab-test.sh
header=$(awk '!/^#/ { exit } { print }' "$lab")
vars=$(cat "$lab" scripts/lab/*.sh scripts/qemu-run.sh | grep -oE 'LAB_[A-Z0-9_]+' | sort -u)
for v in $vars; do
  if ! grep -qE "(^|[^A-Z0-9_])$v([^A-Z0-9_]|$)" <<<"$header"; then
    echo "doc-check: $v is read by the lab scripts but not described in the header of $lab"
    fail=1
  fi
done

# The verify-change skill. Names are compared as whole words (grep -x on a list
# of words), not searched for: `data` would be found in "data partition".
skill=.claude/skills/verify-change
table=$skill/tests-by-change.md
# Test scripts no change asks for: soak-test.sh watches a running router for hours.
NO_ROW="soak-test"

for f in $(cat "$skill"/*.md | grep -oE '[A-Za-z0-9_./-]+' | grep -E '[.](sh|md)$' | sort -u); do
  if [[ ! -e "$f" && ! -e "scripts/$f" && ! -e "$skill/$f" ]]; then
    echo "doc-check: $skill names $f, which does not exist"
    fail=1
  fi
done

# Variables the scripts use, comment lines left out: a name may outlive its use there.
used=$(cat scripts/*.sh scripts/lab/*.sh | grep -vE '^ *#' | grep -oE '[A-Z0-9_]+' | sort -u)
for v in $(cat "$skill"/*.md | grep -oE '[A-Z][A-Z0-9]*_[A-Z0-9_]+' | sort -u); do
  if ! grep -qx "$v" <<<"$used"; then
    echo "doc-check: $skill names the variable $v, which no script uses"
    fail=1
  fi
done

words=$(grep -oE '[a-z0-9-]+' "$table" | sort -u)
tests=0
for f in scripts/*-test.sh; do
  t=$(basename "$f" .sh)
  case " $NO_ROW " in *" $t "*) continue ;; esac
  tests=$((tests + 1))
  if ! grep -qx -e "$t" <<<"$words"; then
    echo "doc-check: $f is not in $table: which changes need it?"
    fail=1
  fi
done

quoted=$(sed -n '/^## Fuzz targets/,$p' "$table" | grep -oE '`[a-z0-9_]+`' | tr -d '`' | sort -u)
targets=0
for f in fuzz/fuzz_targets/*.rs; do
  t=$(basename "$f" .rs)
  targets=$((targets + 1))
  if ! grep -qx "$t" <<<"$quoted"; then
    echo "doc-check: fuzz target '$t' is not in $table (Fuzz targets)"
    fail=1
  fi
done

if [[ "$fail" == 0 ]]; then
  echo "doc-check: $(printf '%s\n' "$parsed" | wc -l | tr -d ' ') boot arguments," \
    "$(printf '%s\n' "$vars" | wc -l | tr -d ' ') LAB_ variables: all documented"
  echo "doc-check: $tests test scripts, $targets fuzz targets: all in $table"
fi
exit "$fail"
