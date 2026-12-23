#!/usr/bin/env bash
# Checks the web interface's sources in web/ (docs/web-ui.md):
#
#   1. the committed page, kernel/src/net/mgmt.html, is what web/src builds
#      (§2.2: the kernel builds without Node, so the built page is committed
#      and must not drift from its sources);
#   2. the sources type-check (tsc, web/tsconfig.json: /api/status and config
#      types in web/src/types);
#   3. the unit tests pass (web/test, node --test with a linkedom DOM).
#
# Needs Node >= 20.19 and web/'s packages (`cd web && npm ci`). Run from
# anywhere; exit code 0 = all three hold. CI runs it (host job).
# Negative controls: edit kernel/src/net/mgmt.html (or web/src without
# rebuilding): 1 names the difference; rename a field in
# web/src/types/status.ts: 2 names every use; break flatten() in
# web/src/config.ts: 3 fails.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

page=kernel/src/net/mgmt.html
if ! command -v node >/dev/null; then
  echo "web-check: node not found (Node >= 20.19 builds web/)"
  exit 1
fi
if [[ ! -d web/node_modules/esbuild || ! -d web/node_modules/typescript || ! -d web/node_modules/linkedom ]]; then
  echo "web-check: web/node_modules missing: run \`cd web && npm ci\`"
  exit 1
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/web-check.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
node web/build.mjs --out "$tmp/mgmt.html"

if ! cmp -s "$tmp/mgmt.html" "$page"; then
  echo "web-check: $page is not what web/src builds:"
  diff -u "$page" "$tmp/mgmt.html" | head -20 || true
  echo "web-check: edit web/src, then run \`cd web && npm run build\`"
  exit 1
fi
echo "web-check: $page matches web/src"

if ! node web/node_modules/typescript/bin/tsc -p web; then
  echo "web-check: web/src does not type-check"
  exit 1
fi
echo "web-check: web/src type-checks"
# TAP asked for: what node prints by default depends on its version.
if ! node web/test/run.mjs --test-reporter=tap > "$tmp/test.log" 2>&1; then
  grep -E '^not ok|error:|^# (pass|fail)' "$tmp/test.log" || cat "$tmp/test.log"
  echo "web-check: web/test failed (cd web && npm test)"
  exit 1
fi
passed=$(sed -n 's/^# pass //p' "$tmp/test.log")
if [[ ! "$passed" =~ ^[1-9][0-9]*$ ]]; then
  echo "web-check: web/test reports no passed tests"
  exit 1
fi
echo "web-check: web/test pass $passed tests"
