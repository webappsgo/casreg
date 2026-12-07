#!/bin/sh
set -u

PROJECT_NAME="${PROJECT_NAME:-casreg}"
INTERNAL_NAME="${INTERNAL_NAME:-casreg}"
INTERNAL_ORG="${INTERNAL_ORG:-webappsgo}"
FAILURES=0
SERVER_PID=''
TEST_DIR="$(mktemp -d /test-tmp/checks-XXXXXXXX)"

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  FAILURES=$((FAILURES + 1))
}

pass() {
  printf 'PASS: %s\n' "$1"
}

cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [ -d "$TEST_DIR" ]; then
    rm -r -- "$TEST_DIR"
  fi
}
trap cleanup EXIT INT TERM

apk add --no-cache curl bash file jq tor i2pd tzdata ca-certificates >/dev/null || exit 69

SERVER="/app/$PROJECT_NAME"
CLI="/app/$PROJECT_NAME-cli"
AGENT="/app/$PROJECT_NAME-agent"
if [ ! -x "$SERVER" ]; then
  fail 'server binary is missing or not executable'
  exit 1
fi

check_command() {
  label="$1"
  shift
  if "$@" >"$TEST_DIR/output" 2>&1; then
    pass "$label"
  else
    fail "$label"
  fi
}

check_text() {
  label="$1"
  expected="$2"
  shift 2
  if "$@" >"$TEST_DIR/output" 2>&1 && grep -F "$expected" "$TEST_DIR/output" >/dev/null; then
    pass "$label"
  else
    fail "$label"
  fi
}

printf '%s\n' '=== Server binary checks ==='
check_command 'server version exits successfully' "$SERVER" --version
check_command 'server help exits successfully' "$SERVER" --help
check_command 'server binary is recognized' file "$SERVER"
cp "$SERVER" "$TEST_DIR/renamed-server"
chmod 700 "$TEST_DIR/renamed-server"
check_text 'renamed server help reflects executable name' renamed-server "$TEST_DIR/renamed-server" --help

if [ -x "$CLI" ]; then
  printf '%s\n' '=== CLI binary checks ==='
  check_command 'CLI version exits successfully' "$CLI" --version
  check_command 'CLI help exits successfully' "$CLI" --help
  cp "$CLI" "$TEST_DIR/renamed-cli"
  chmod 700 "$TEST_DIR/renamed-cli"
  check_text 'renamed CLI help reflects executable name' renamed-cli "$TEST_DIR/renamed-cli" --help
else
  fail 'required CLI binary is missing'
fi

if [ -x "$AGENT" ]; then
  printf '%s\n' '=== Agent binary checks ==='
  check_command 'agent version exits successfully' "$AGENT" --version
  check_command 'agent help exits successfully' "$AGENT" --help
else
  printf '%s\n' 'SKIP: no agent binary is defined by this project.' >&2
fi

printf '%s\n' '=== Server endpoint checks ==='
"$SERVER" --port 64580 >"$TEST_DIR/server.log" 2>&1 &
SERVER_PID=$!
ready=0
attempt=0
while [ "$attempt" -lt 30 ]; do
  if curl -q -fsS --max-time 2 -H 'Accept: application/json' \
    http://127.0.0.1:64580/api/v1/server/healthz >"$TEST_DIR/health.json"; then
    ready=1
    break
  fi
  attempt=$((attempt + 1))
  sleep 1
done
if [ "$ready" -eq 1 ]; then
  pass 'server health endpoint answers'
  if jq -e 'type == "object"' "$TEST_DIR/health.json" >/dev/null; then
    pass 'health endpoint returns JSON'
  else
    fail 'health endpoint returns JSON'
  fi
  if curl -q -fsS --max-time 5 \
    http://127.0.0.1:64580/api/v1/server/healthz.txt >"$TEST_DIR/health.txt"; then
    pass 'health .txt endpoint answers'
  else
    fail 'health .txt endpoint answers'
  fi
  if curl -q -fsS --max-time 5 -H 'Accept: text/plain' \
    http://127.0.0.1:64580/server/healthz >"$TEST_DIR/health-plain.txt"; then
    pass 'health content negotiation accepts text/plain'
  else
    fail 'health content negotiation accepts text/plain'
  fi
else
  fail 'server became ready within 30 seconds'
  if kill -0 "$SERVER_PID" 2>/dev/null; then
    printf '%s\n' 'Server exited or did not expose the required health route.' >&2
  fi
  if [ -s "$TEST_DIR/server.log" ]; then
    sed -E 's/(Setup Token: )[[:graph:]]+/\1xxxxx/g' "$TEST_DIR/server.log" >&2
  fi
fi

printf '%s\n' '=== Operator-token contract ==='
if [ "$ready" -eq 1 ]; then
  route=/api/v1/server/healthz
  status="$(curl -q -sS -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:64580$route" || true)"
  if [ "$status" = 200 ]; then
    pass "public health route returns HTTP $status"
  else
    fail "public health route returned HTTP $status"
  fi
fi

if [ "$FAILURES" -gt 0 ]; then
  printf '%s check(s) failed.\n' "$FAILURES" >&2
  exit 1
fi
printf '%s\n' 'All Docker binary checks passed.'
