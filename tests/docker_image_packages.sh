#!/bin/sh
set -eu

image="${1:?usage: docker_image_packages.sh IMAGE}"
script_dir="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)"
project_name="${PROJECT_NAME:-casreg}"
bootstrap_timeout="${CASREG_TOR_BOOTSTRAP_TIMEOUT:-180}"
suffix="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
container_name="${project_name}-${suffix}"
probe_name="${container_name}-probe"
network_name="${project_name}-${suffix}-health"
network_created=0
# shellcheck disable=SC1091
. "$script_dir/health_json.sh"

# shellcheck disable=SC2329
__cleanup() {
  status=$?
  if [ "$status" -ne 0 ] && docker container inspect "$container_name" >/dev/null 2>&1; then
    printf 'Image health probe diagnostics for %s:\n' "$container_name" >&2
    docker logs --tail 80 "$container_name" 2>&1 | sed -E \
      -e 's/([Tt]oken|[Ss]ecret|[Pp]assword|[Aa]uthorization|[Aa][Pp][Ii][_ -]?[Kk]ey)(["[:space:]]*[:=]["[:space:]]*)[^,[:space:]"}]+/\1\2xxxxx/g' \
      -e 's/[Bb]earer[[:space:]]+[A-Za-z0-9._~+\/-]+/Bearer xxxxx/g' >&2 || true
    docker exec "$container_name" sh -c '
        for file in /data/log/app.log /data/casreg/logs/tor.log; do
            if [ -r "$file" ]; then
                printf "%s\n" "--- $file ---" >&2
                grep -Ei -- "error|fatal|warn|bootstrap|failed" "$file" | tail -n 80 | sed -E \
                  -e '\''s/([Tt]oken|[Ss]ecret|[Pp]assword|[Aa]uthorization|[Aa][Pp][Ii][_ -]?[Kk]ey)(["[:space:]]*[:=]["[:space:]]*)[^,[:space:]"}]+/\1\2xxxxx/g'\'' \
                  -e '\''s/[Bb]earer[[:space:]]+[A-Za-z0-9._~+\/-]+/Bearer xxxxx/g'\'' >&2 || true
            fi
        done
    ' >&2 || true
  fi
  docker rm --force --volumes "$probe_name" >/dev/null 2>&1 || true
  docker rm --force --volumes "$container_name" >/dev/null 2>&1 || true
  if [ "$network_created" -eq 1 ]; then
    docker network rm "$network_name" >/dev/null 2>&1 || true
  fi
  exit "$status"
}
trap __cleanup 0 INT TERM

if [ "${IMAGE_ALREADY_BUILT:-0}" != 1 ]; then
  docker pull "$image"
fi

docker run --rm --name "$container_name" --network none --entrypoint sh "$image" -c \
  'for command in bash curl tor i2pd tini; do command -v "$command" || exit 1; done'

case "$bootstrap_timeout" in
  '' | *[!0-9]*)
    printf 'ERROR: CASREG_TOR_BOOTSTRAP_TIMEOUT must be an integer from 30 through 600.\n' >&2
    exit 2
    ;;
esac
if [ "$bootstrap_timeout" -lt 30 ] || [ "$bootstrap_timeout" -gt 600 ]; then
  printf 'ERROR: CASREG_TOR_BOOTSTRAP_TIMEOUT must be an integer from 30 through 600.\n' >&2
  exit 2
fi

docker network create "$network_name" >/dev/null
network_created=1
docker run --detach --name "$container_name" --network "$network_name" \
  --publish 127.0.0.1::80 --env PORT=80 \
  --memory="${DOCKER_MEM:-6g}" --cpus="${DOCKER_CPUS:-2}" \
  --env "CASREG_TOR_BOOTSTRAP_TIMEOUT=$bootstrap_timeout" "$image" >/dev/null
port_binding="$(docker port "$container_name" 80/tcp)"
host_port="${port_binding##*:}"
docker run --detach --name "$probe_name" --network host --memory=128m --cpus=0.5 \
  --entrypoint sh "$image" -c 'while :; do sleep 30; done' >/dev/null

__read_tor_status() {
  body="$(docker exec "$probe_name" curl -q -fsS --max-time 5 -H 'Accept: application/json' \
    "http://127.0.0.1:$host_port/api/v1/server/healthz" 2>/dev/null)" || return 1
  casreg_tor_status_from_health "$body"
}

startup_deadline=$(awk -v now="$(date +%s)" 'BEGIN { print now + 60 }')
tor_status=''
while [ "$(date +%s)" -lt "$startup_deadline" ]; do
  tor_status="$(__read_tor_status || true)"
  if [ -n "$tor_status" ]; then
    break
  fi
  sleep 2
done
if [ -z "$tor_status" ]; then
  printf 'ERROR: container health endpoint did not return JSON with a Tor status.\n' >&2
  exit 1
fi

if [ "$tor_status" != healthy ]; then
  if docker exec "$container_name" curl -q -sS --connect-timeout 5 --max-time 8 \
    -o /dev/null https://example.com >/dev/null 2>&1; then
    outbound_network=1
  else
    outbound_network=0
  fi

  if [ "$outbound_network" -eq 0 ]; then
    if [ "${REQUIRE_OVERLAY:-0}" = 1 ]; then
      printf 'ERROR: Tor must be healthy when REQUIRE_OVERLAY=1; status is %s.\n' "$tor_status" >&2
      exit 1
    fi
    case "$tor_status" in
      starting | unavailable)
        printf 'SKIP: no outbound network\n' >&2
        exit 0
        ;;
      *)
        printf 'ERROR: Tor status is %s without outbound network; expected starting or unavailable.\n' "$tor_status" >&2
        exit 1
        ;;
    esac
  fi
fi

bootstrap_deadline=$(awk -v now="$(date +%s)" -v timeout="$bootstrap_timeout" 'BEGIN { print now + timeout }')
while [ "$(date +%s)" -lt "$bootstrap_deadline" ]; do
  tor_status="$(__read_tor_status || true)"
  case "$tor_status" in
    healthy)
      printf 'PASS: Tor bootstrapped within %s seconds.\n' "$bootstrap_timeout"
      exit 0
      ;;
    error | disabled | no_provider)
      printf 'ERROR: Tor bootstrap reported %s.\n' "$tor_status" >&2
      exit 1
      ;;
    starting | unavailable)
      sleep 5
      ;;
    '')
      sleep 2
      ;;
    *)
      printf 'ERROR: unexpected Tor health status %s.\n' "$tor_status" >&2
      exit 1
      ;;
  esac
done

printf 'ERROR: Tor did not become healthy within %s seconds (status: %s).\n' \
  "$bootstrap_timeout" "$tor_status" >&2
exit 1
