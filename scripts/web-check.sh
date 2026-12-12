#!/usr/bin/env bash
# Checks that the committed web page, kernel/src/net/mgmt.html, is what the
# sources in web/ build (docs/web-ui.md §2.2): the kernel builds without Node,
# so the built page is committed and must not drift from its sources.
#
# Builds into a temporary file and compares. Needs Node >= 18 and web/'s
# packages (`cd web && npm ci`). Run from anywhere; exit code 0 = up to date.
# CI runs it (host job).
# Negative control: edit kernel/src/net/mgmt.html (or web/src/ without
# rebuilding): the check names the difference and fails.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

page=kernel/src/net/mgmt.html
if ! command -v node >/dev/null; then
  echo "web-check: node not found (Node >= 18 builds web/)"
  exit 1
fi
if [[ ! -d web/node_modules/esbuild ]]; then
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
