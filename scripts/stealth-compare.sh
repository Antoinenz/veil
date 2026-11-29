#!/usr/bin/env bash
# Compare veil's WebSocket connection with real Chrome's, using veil-harness.
#
#   scripts/stealth-compare.sh [path-to-chrome]
#
# Needs: a release build of `veil` and `veil-harness` in target/release, node with
# `playwright-core` (PLAYWRIGHT_CORE=path if not installed) and a Chromium it can launch
# (CHROME=path or the first argument). Everything runs on
# loopback; nothing leaves the machine. Output: captures in $OUT (default /tmp/veil-stealth)
# and a pass/fail score from `veil-harness diff`.
set -euo pipefail
B=${BIN_DIR:-target/release}
[ -n "${1:-}" ] && export CHROME=$1
ROOT=$(pwd)
OUT=${OUT:-/tmp/veil-stealth}
TLS_PORT=${TLS_PORT:-18443}
PLAIN_PORT=${PLAIN_PORT:-18444}
rm -rf "$OUT"; mkdir -p "$OUT/cfg/veil"; cd "$OUT"
H="$ROOT/$B"

echo "== real Chrome"
"$H/veil-harness" serve --listen 127.0.0.1:$TLS_PORT --plain-listen 127.0.0.1:$PLAIN_PORT --out chrome.jsonl --ca ca.pem 2>serve-chrome.log &
SERVE=$!; sleep 1
node "$ROOT/scripts/chrome-capture.js" "http://127.0.0.1:$PLAIN_PORT/?plain=$PLAIN_PORT&tls=$TLS_PORT" 6
kill $SERVE 2>/dev/null || true

echo "== veil client (wss, current build)"
"$H/veil-harness" serve --listen 127.0.0.1:$TLS_PORT --out veil.jsonl --ca ca.pem 2>serve-veil.log &
SERVE=$!; sleep 1
"$H/veil" keygen --key-file cfg/veil/client.key >/dev/null
printf 'ca_file = "%s/ca.pem"\nurl = "wss://127.0.0.1:%s/ws"\nserver_key = "%064d"\n' "$OUT" "$TLS_PORT" 0 > cfg/veil/client.toml
XDG_CONFIG_HOME="$OUT/cfg" timeout 3 "$H/veil" client >client.log 2>&1 || true
kill $SERVE 2>/dev/null || true

echo; echo "== captures"; "$H/veil-harness" show chrome.jsonl | head -20; "$H/veil-harness" show veil.jsonl | head -6
echo; echo "== diff (chrome vs veil)"; "$H/veil-harness" diff chrome.jsonl veil.jsonl --allow ${ALLOW:-sec-websocket-extensions,origin}
