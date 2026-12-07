#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
PROJECT_NAME="${PROJECT_NAME:-casreg}"
PROJECT_ORG="${PROJECT_ORG:-webappsgo}"
INTERNAL_NAME="${INTERNAL_NAME:-casreg}"
TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}"
GO_CACHE="${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
RUNS_DIR="$PROJECT_TMP_DIR/runs"
RUN_DIR=''
STATE_DIR=''
ARTIFACT_DIR=''
NETWORK=''
CONTAINERS=()

if [[ ! -d "$PROJECT_DIR/.git" ]]; then
  printf '%s\n' 'ERROR: project Git directory is missing.' >&2
  exit 2
fi
for tool in docker timeout; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'ERROR: %s is required for browser E2E testing.\n' "$tool" >&2
    exit 69
  fi
done
if [[ ! -d "$SCRIPT_DIR/e2e" ]]; then
  printf '%s\n' 'ERROR: the required Go browser suite is missing: tests/e2e/.' >&2
  exit 1
fi
if ! grep -Fq -- 'github.com/chromedp/chromedp' "$PROJECT_DIR/go.mod"; then
  printf '%s\n' 'ERROR: tests/e2e requires github.com/chromedp/chromedp in go.mod.' >&2
  exit 69
fi

mkdir -p -- "$PROJECT_TMP_DIR/go/bin" "$GO_CACHE" "$GO_BUILD" "$RUNS_DIR"
chmod 700 "$PROJECT_TMP_DIR" "$PROJECT_TMP_DIR/go" "$PROJECT_TMP_DIR/go/bin" "$GO_CACHE" "$GO_BUILD" "$RUNS_DIR"
RUN_DIR="$(mktemp -d "$RUNS_DIR/${INTERNAL_NAME}-e2e-XXXXXXXX")"
chmod 700 "$RUN_DIR"
STATE_DIR="$RUN_DIR/state"
ARTIFACT_DIR="$RUN_DIR/artifacts"
BUILD_SOURCE="$RUN_DIR/source"
mkdir -p -- "$STATE_DIR" "$ARTIFACT_DIR" "$BUILD_SOURCE"
chmod 700 "$STATE_DIR" "$ARTIFACT_DIR" "$BUILD_SOURCE"
cp -a "$PROJECT_DIR/." "$BUILD_SOURCE/"
if [[ -d "$BUILD_SOURCE/.git" ]]; then rm -r -- "$BUILD_SOURCE/.git"; fi

__random_suffix() { od -An -N4 -tx1 /dev/urandom | tr -d ' \n'; }
__new_container_name() {
  local name
  while :; do
    name="${PROJECT_NAME}-$(__random_suffix)"
    if ! docker container inspect "$name" >/dev/null 2>&1; then
      printf '%s\n' "$name"
      return 0
    fi
  done
}
__new_network_name() {
  local name
  while :; do
    name="${PROJECT_NAME}-$(__random_suffix)"
    if ! docker network inspect "$name" >/dev/null 2>&1; then
      printf '%s\n' "$name"
      return 0
    fi
  done
}
__cleanup() {
  local status=$? name
  trap - EXIT INT TERM
  for name in "${CONTAINERS[@]}"; do docker rm --force --volumes "$name" >/dev/null 2>&1 || true; done
  if [[ -n "$NETWORK" ]]; then docker network rm "$NETWORK" >/dev/null 2>&1 || true; fi
  if [[ -n "$STATE_DIR" && -f "$STATE_DIR/setup-token" ]]; then rm -- "$STATE_DIR/setup-token"; fi
  if [[ -n "$STATE_DIR" && -f "$STATE_DIR/server.log" && "$status" -ne 0 ]]; then
    cp -- "$STATE_DIR/server.log" "$ARTIFACT_DIR/server.log"
  fi
  if [[ -n "$RUN_DIR" && -d "$RUN_DIR" ]]; then
    if [[ "$status" -eq 0 ]]; then
      rm -r -- "$RUN_DIR"
    else
      if [[ -d "$BUILD_SOURCE" ]]; then rm -r -- "$BUILD_SOURCE"; fi
      if [[ -d "$STATE_DIR" ]]; then rm -r -- "$STATE_DIR"; fi
      printf 'E2E failure artifacts retained at %s\n' "$ARTIFACT_DIR" >&2
    fi
  fi
  exit "$status"
}
trap __cleanup EXIT INT TERM

printf '%s\n' 'Building the server binary with the Docker Go toolchain...'
BUILD_CONTAINER="$(__new_container_name)"
CONTAINERS+=("$BUILD_CONTAINER")
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm --name "$BUILD_CONTAINER" \
  --cpus "${DOCKER_CPUS:-2}" --memory "${DOCKER_MEM:-6g}" --no-healthcheck \
  -v "$BUILD_SOURCE:/app:ro" \
  -v "$PROJECT_TMP_DIR/go/bin:/project-tmp/go/bin" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
  -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  casjaysdev/go:latest go build -buildvcs=false -gcflags 'all=-N -l' \
  -o "/project-tmp/go/bin/$PROJECT_NAME" ./src

printf '%s\n' 'Preparing isolated E2E database fixtures...'
FIXTURE_CONTAINER="$(__new_container_name)"
CONTAINERS+=("$FIXTURE_CONTAINER")
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm --name "$FIXTURE_CONTAINER" \
  --cpus "${DOCKER_CPUS:-2}" --memory "${DOCKER_MEM:-6g}" --no-healthcheck \
  -v "$BUILD_SOURCE:/app:ro" -v "$RUN_DIR:/project-tmp/runs" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  -e CONFIG_DIR=/project-tmp/runs/state/config \
  -e DATA_DIR=/project-tmp/runs/state/data \
  -e CACHE_DIR=/project-tmp/runs/state/cache \
  -e DATABASE_DIR=/project-tmp/runs/state/db \
  -e LOG_DIR=/project-tmp/runs/state/log \
  -e BACKUP_DIR=/project-tmp/runs/state/backups \
  -e PID_FILE=/project-tmp/runs/state/casreg.pid \
  -e E2E_SETUP_TOKEN_FILE=/project-tmp/runs/state/setup-token \
  casjaysdev/go:latest go run -tags e2e ./tests/e2e/fixture

mkdir -p -- "$STATE_DIR/config"
cat >"$STATE_DIR/config/server.yml" <<'EOF'
server:
  mode: development
  public_origin: "http://127.0.0.1:64580"
EOF
chmod 600 "$STATE_DIR/config/server.yml"

NETWORK="$(__new_network_name)"
APP_CONTAINER="$(__new_container_name)"
CHROME_CONTAINER="$(__new_container_name)"
CONTAINERS+=("$APP_CONTAINER" "$CHROME_CONTAINER")
docker network create --internal "$NETWORK" >/dev/null

printf '%s\n' 'Starting the application and Chromium sidecar...'
# The variable expands in the container's shell, not in this script's shell.
# shellcheck disable=SC2016
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run -d --rm --name "$APP_CONTAINER" \
  --network "$NETWORK" --network-alias casreg --no-healthcheck \
  --cpus "${DOCKER_CPUS:-2}" --memory "${DOCKER_MEM:-6g}" \
  -v "$PROJECT_TMP_DIR/go/bin:/app:ro" -v "$STATE_DIR:/state" -e PROJECT_NAME="$PROJECT_NAME" \
  -e CONFIG_DIR=/state/config -e DATA_DIR=/state/data -e CACHE_DIR=/state/cache \
  -e DATABASE_DIR=/state/db -e LOG_DIR=/state/log -e BACKUP_DIR=/state/backups \
  -e PID_FILE=/state/casreg.pid -e CASREG_RATE_LIMIT_ENABLED=false \
  -e DOMAIN=registry.example.com,app.localhost \
  alpine:latest sh -c 'exec "/app/$PROJECT_NAME" --debug --port 64580 >>/state/server.log 2>&1' >/dev/null
APP_IP="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$APP_CONTAINER")"
if [[ -z "$APP_IP" ]]; then
  printf '%s\n' 'ERROR: unable to determine the application container address.' >&2
  exit 1
fi
CHROME_COMMAND='socat TCP4-LISTEN:9222,fork TCP4:127.0.0.1:9223 & exec /headless-shell/headless-shell'
CHROME_COMMAND+=' --no-sandbox --use-gl=angle --use-angle=swiftshader'
CHROME_COMMAND+=' --remote-debugging-address=0.0.0.0 --remote-debugging-port=9223'
CHROME_COMMAND+=" --host-resolver-rules='MAP registry.example.com $APP_IP, MAP app.localhost $APP_IP'"
CHROME_COMMAND+=' --user-data-dir=/tmp/casreg-e2e-chrome'
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run -d --rm --name "$CHROME_CONTAINER" \
  --network "container:$APP_CONTAINER" --no-healthcheck \
  --cpus "${DOCKER_CPUS:-2}" --memory "${DOCKER_MEM:-6g}" \
  --entrypoint /bin/bash chromedp/headless-shell:latest -c "$CHROME_COMMAND" >/dev/null

printf '%s\n' 'Running tests/e2e/... (SSR, no-JS, and full browser tiers)...'
chmod 700 "$ARTIFACT_DIR"
E2E_CONTAINER="$(__new_container_name)"
CONTAINERS+=("$E2E_CONTAINER")
OFFLINE_SIGNAL_FILE="$STATE_DIR/offline-signal"
OFFLINE_STOPPED_FILE="$STATE_DIR/offline-stopped"
timeout -k 30 "${CASREG_E2E_TIMEOUT:-3600}" docker run --rm --name "$E2E_CONTAINER" \
  --network "container:$APP_CONTAINER" --no-healthcheck \
  --cpus "${DOCKER_CPUS:-2}" --memory "${DOCKER_MEM:-6g}" \
  -v "$BUILD_SOURCE:/app:ro" \
  -v "$RUN_DIR:/project-tmp/runs" \
  -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
  -v "$GO_BUILD:/usr/local/share/go/cache" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  -e TMPDIR=/project-tmp/runs \
  -e E2E_BASE_URL=http://127.0.0.1:64580 \
  -e E2E_BROWSER_BASE_URL=http://app.localhost:64580 \
  -e E2E_CDP_URL=http://127.0.0.1:9222 \
  -e E2E_OFFLINE_SIGNAL_FILE=/project-tmp/runs/state/offline-signal \
  -e E2E_OFFLINE_STOPPED_FILE=/project-tmp/runs/state/offline-stopped \
  -e E2E_SETUP_TOKEN_FILE=/project-tmp/runs/state/setup-token \
  -e E2E_CONFIG_DIR=/project-tmp/runs/state/config \
  -e E2E_ARTIFACT_DIR=/project-tmp/runs/artifacts \
  casjaysdev/go:latest go test -tags e2e -count=1 -timeout "${CASREG_E2E_GO_TIMEOUT:-50m}" ./tests/e2e/... &
E2E_PID=$!
while kill -0 "$E2E_PID" 2>/dev/null; do
  if [[ -f "$OFFLINE_SIGNAL_FILE" ]]; then
    docker stop --time 1 "$APP_CONTAINER" >/dev/null
    : >"$OFFLINE_STOPPED_FILE"
    rm -- "$OFFLINE_SIGNAL_FILE"
    break
  fi
  sleep 0.1
done
wait "$E2E_PID"
