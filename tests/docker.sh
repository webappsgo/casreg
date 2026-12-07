#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
PROJECT_NAME="${PROJECT_NAME:-casreg}"
PROJECT_ORG="${PROJECT_ORG:-webappsgo}"
INTERNAL_NAME="${INTERNAL_NAME:-casreg}"
INTERNAL_ORG="${INTERNAL_ORG:-webappsgo}"
TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}"
GO_CACHE="${GO_CACHE:-$PROJECT_TMP_DIR/go/mod}"
GO_BUILD="${GO_BUILD:-$PROJECT_TMP_DIR/go/build}"
RUNS_DIR="$PROJECT_TMP_DIR/runs"
RUN_DIR=''
CONTAINERS=()

if [[ ! -d "$PROJECT_DIR/.git" ]]; then
  printf '%s\n' 'ERROR: project Git directory is missing.' >&2
  exit 2
fi
if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' 'ERROR: Docker is required for the basic test tier.' >&2
  exit 69
fi

mkdir -p -- "$PROJECT_TMP_DIR/go/bin" "$GO_CACHE" "$GO_BUILD" "$RUNS_DIR"
chmod 700 "$PROJECT_TMP_DIR" "$PROJECT_TMP_DIR/go" "$PROJECT_TMP_DIR/go/bin" "$GO_CACHE" "$GO_BUILD" "$RUNS_DIR"
RUN_DIR="$(mktemp -d "$RUNS_DIR/${INTERNAL_NAME}-XXXXXXXX")"
chmod 700 "$RUN_DIR"
BUILD_SOURCE="$RUN_DIR/source"
mkdir -p -- "$BUILD_SOURCE"
cp -a "$PROJECT_DIR/." "$BUILD_SOURCE/"
if [[ -d "$BUILD_SOURCE/.git" ]]; then
  rm -r -- "$BUILD_SOURCE/.git"
fi

random_suffix() {
  od -An -N4 -tx1 /dev/urandom | tr -d ' \n'
}

new_container_name() {
  local name
  while :; do
    name="${PROJECT_NAME}-$(random_suffix)"
    if ! docker container inspect "$name" >/dev/null 2>&1; then
      printf '%s\n' "$name"
      return 0
    fi
  done
}

cleanup() {
  local name
  for name in "${CONTAINERS[@]}"; do
    docker rm --force --volumes "$name" >/dev/null 2>&1 || true
  done
  if [[ -n "$RUN_DIR" && -d "$RUN_DIR" ]]; then
    rm -r -- "$RUN_DIR"
  fi
}
trap cleanup EXIT INT TERM

docker_build() {
  local name
  name="$(new_container_name)"
  CONTAINERS+=("$name")
  docker run --rm --name "$name" \
    --cpus "${DOCKER_CPUS:-2}" --memory "${DOCKER_MEM:-6g}" \
    --no-healthcheck \
    -v "$BUILD_SOURCE:/app:ro" \
    -v "$PROJECT_TMP_DIR/go/bin:/project-tmp/go/bin" \
    -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
    -v "$GO_BUILD:/usr/local/share/go/cache" \
    -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
    casjaysdev/go:latest "$@"
}

printf 'Building %s server binary in Docker...\n' "$PROJECT_NAME"
docker_build go build -buildvcs=false -gcflags 'all=-N -l' \
  -o "/project-tmp/go/bin/$PROJECT_NAME" ./src

if [[ -d "$PROJECT_DIR/src/client" ]]; then
  printf 'Building %s client binary in Docker...\n' "$PROJECT_NAME"
  docker_build go build -buildvcs=false -gcflags 'all=-N -l' \
    -o "/project-tmp/go/bin/$PROJECT_NAME-cli" ./src/client
fi

if [[ -d "$PROJECT_DIR/src/agent" ]]; then
  printf 'Building %s agent binary in Docker...\n' "$PROJECT_NAME"
  docker_build go build -buildvcs=false -gcflags 'all=-N -l' \
    -o "/project-tmp/go/bin/$PROJECT_NAME-agent" ./src/agent
fi

chmod 700 "$PROJECT_TMP_DIR/go/bin"
chmod 700 "$PROJECT_TMP_DIR/go/bin/$PROJECT_NAME"
for binary in "$PROJECT_TMP_DIR/go/bin/$PROJECT_NAME-cli" "$PROJECT_TMP_DIR/go/bin/$PROJECT_NAME-agent"; do
  [[ ! -f "$binary" ]] || chmod 700 "$binary"
done

if [[ "${BUILD_ONLY:-0}" == 1 ]]; then
  exit 0
fi

TEST_CONTAINER="$(new_container_name)"
CONTAINERS+=("$TEST_CONTAINER")
printf 'Running binary checks in Alpine...\n'
docker run --rm --name "$TEST_CONTAINER" \
  --cpus "${DOCKER_CPUS:-2}" --memory "${DOCKER_MEM:-6g}" \
  --no-healthcheck \
  -v "$PROJECT_TMP_DIR/go/bin:/app:ro" \
  -v "$RUN_DIR:/test-tmp" \
  -e PROJECT_NAME -e INTERNAL_NAME -e INTERNAL_ORG \
  -i alpine:latest sh -s <"$SCRIPT_DIR/docker_validate.sh"
