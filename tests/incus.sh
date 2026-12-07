#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
PROJECT_NAME="${PROJECT_NAME:-casreg}"
PROJECT_ORG="${PROJECT_ORG:-webappsgo}"
INTERNAL_NAME="${INTERNAL_NAME:-casreg}"
INTERNAL_ORG="${INTERNAL_ORG:-$(sed -n 's/^internal_org:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | head -n1 | tr -d '[:space:]')}"
INTERNAL_ORG="${INTERNAL_ORG:-$PROJECT_ORG}"
TMP_ROOT="${TMPDIR:-$HOME/.local/tmp}"
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-$TMP_ROOT/$PROJECT_ORG/$INTERNAL_NAME}"
RUNS_DIR="$PROJECT_TMP_DIR/runs"
INSTANCES=()
MODE="${1:-all}"

case "$MODE" in
  systemd) MODES=(systemd) ;;
  openrc) MODES=(openrc) ;;
  all) MODES=(systemd openrc) ;;
  *)
    printf 'Usage: %s [systemd|openrc|all]\n' "$0" >&2
    exit 2
    ;;
esac
if [[ ! -d "$PROJECT_DIR/.git" ]]; then
  printf '%s\n' 'ERROR: project Git directory is missing.' >&2
  exit 2
fi
for tool in incus docker timeout; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'ERROR: %s is required for Incus testing.\n' "$tool" >&2
    exit 69
  fi
done

mkdir -p -- "$RUNS_DIR"
chmod 700 "$PROJECT_TMP_DIR" "$RUNS_DIR"
RUN_DIR="$(mktemp -d "$RUNS_DIR/${INTERNAL_NAME}-incus-XXXXXXXX")"
chmod 700 "$RUN_DIR"
random_suffix() { od -An -N4 -tx1 /dev/urandom | tr -d ' \n'; }
new_instance_name() {
  local name
  while :; do
    name="${PROJECT_NAME}-$(random_suffix)"
    if ! incus list "$name" --format csv -c n | grep -Fx "$name" >/dev/null; then
      printf '%s\n' "$name"
      return 0
    fi
  done
}
iexec() {
  local seconds="$1" instance="$2"
  shift 2
  timeout "$seconds" incus exec "$instance" -- "$@"
}

install_guest_packages() {
  local instance="$1"
  shift
  local attempt
  for ((attempt = 1; attempt <= 3; attempt++)); do
    if timeout "${INCUS_INSTALL_TIMEOUT:-900}" incus exec "$instance" -- "$@"; then return 0; fi
    if ((attempt < 3)); then
      printf 'WARN: package installation attempt %d failed; retrying in 10 seconds.\n' "$attempt" >&2
      sleep 10
    fi
  done
  return 1
}

check_systemd_active() {
  local instance="$1" attempt
  for ((attempt = 0; attempt < 30; attempt++)); do
    if iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" systemctl is-active --quiet "$INTERNAL_NAME"; then return 0; fi
    sleep 1
  done
  iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" systemctl status --no-pager "$INTERNAL_NAME" || true
  iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" journalctl -u "$INTERNAL_NAME" --no-pager -n 30 || true
  return 1
}

check_openrc_active() {
  local instance="$1" attempt
  for ((attempt = 0; attempt < 30; attempt++)); do
    if iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" rc-service "$INTERNAL_NAME" status; then return 0; fi
    sleep 1
  done
  iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" rc-service "$INTERNAL_NAME" status || true
  iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" tail -n 30 "/var/log/$INTERNAL_ORG/$INTERNAL_NAME/server-error.log" || true
  iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" tail -n 30 "/var/log/$INTERNAL_ORG/$INTERNAL_NAME/server.log" || true
  iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" rc-update show default || true
  iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" ls -la "/run/$INTERNAL_ORG/$INTERNAL_NAME" || true
  iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" cat "/run/$INTERNAL_ORG/$INTERNAL_NAME/$INTERNAL_NAME.pid" || true
  iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" ps -ef || true
  iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" rc-service "$INTERNAL_NAME" start || true
  iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" rc-service "$INTERNAL_NAME" status || true
  iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" tail -n 20 "/var/log/$INTERNAL_ORG/$INTERNAL_NAME/server-error.log" || true
  return 1
}
cleanup() {
  local name
  for name in "${INSTANCES[@]}"; do
    if incus list "$name" --format csv -c n | grep -Fx "$name" >/dev/null; then
      incus delete --force "$name" >/dev/null 2>&1 || true
    fi
  done
  if [[ -d "$RUN_DIR" ]]; then rm -r -- "$RUN_DIR"; fi
}
trap cleanup EXIT INT TERM

printf '%s\n' 'Building host binaries through the Docker toolchain...'
"$SCRIPT_DIR/docker.sh"
SERVER_BIN="$PROJECT_TMP_DIR/go/bin/$PROJECT_NAME"
if [[ ! -x "$SERVER_BIN" ]]; then
  printf 'ERROR: built server binary not found: %s\n' "$SERVER_BIN" >&2
  exit 1
fi

for init_mode in "${MODES[@]}"; do
  if [[ "$init_mode" == systemd ]]; then
    image='images:debian/trixie'
  else
    alpine_release="$(incus image list images: 'alpine/3' --format csv -c l | sed -nE 's|^(alpine/[0-9.]+).*|\1|p' | sort -Vu | tail -n1)"
    if [[ -z "$alpine_release" ]]; then
      printf '%s\n' 'ERROR: no numbered stable Alpine image was found on the images remote.' >&2
      exit 69
    fi
    image="images:$alpine_release"
  fi
  instance="$(new_instance_name)"
  INSTANCES+=("$instance")
  printf 'Starting %s Incus container %s...\n' "$init_mode" "$instance"
  timeout "${INCUS_OP_TIMEOUT:-120}" incus launch "$image" "$instance" \
    --config limits.cpu="${INCUS_CPUS:-2}" \
    --config limits.memory="${INCUS_MEM:-4GiB}" \
    --config boot.autostart=false
  timeout "${INCUS_OP_TIMEOUT:-120}" incus file push "$SERVER_BIN" "$instance/usr/local/bin/$PROJECT_NAME"
  timeout "${INCUS_OP_TIMEOUT:-120}" incus exec "$instance" -- chmod 0755 "/usr/local/bin/$PROJECT_NAME"

  if [[ "$init_mode" == systemd ]]; then
    install_guest_packages "$instance" apt-get update
    install_guest_packages "$instance" apt-get install -y ca-certificates curl file jq tor i2pd
  else
    install_guest_packages "$instance" apk add --no-cache ca-certificates curl file jq tor i2pd
  fi

  iexec "${INCUS_RUN_TIMEOUT:-3600}" "$instance" "/usr/local/bin/$PROJECT_NAME" --version
  iexec "${INCUS_RUN_TIMEOUT:-3600}" "$instance" "/usr/local/bin/$PROJECT_NAME" --help
  if [[ "$init_mode" == systemd ]]; then
    iexec "${INCUS_RUN_TIMEOUT:-3600}" "$instance" "/usr/local/bin/$PROJECT_NAME" --service --install
    iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" getent passwd "$INTERNAL_NAME"
    iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" getent group "$INTERNAL_NAME"
    iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" systemctl is-enabled --quiet "$INTERNAL_NAME"
    main_pid="$(iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" systemctl show -p MainPID --value "$INTERNAL_NAME")"
    [[ "$main_pid" =~ ^[1-9][0-9]*$ ]]
    check_systemd_active "$instance"
    iexec "${INCUS_RUN_TIMEOUT:-3600}" "$instance" "/usr/local/bin/$PROJECT_NAME" --service restart
    check_systemd_active "$instance"
    restart_pid="$(iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" systemctl show -p MainPID --value "$INTERNAL_NAME")"
    [[ "$restart_pid" =~ ^[1-9][0-9]*$ && "$restart_pid" != "$main_pid" ]]
    iexec "${INCUS_RUN_TIMEOUT:-3600}" "$instance" "/usr/local/bin/$PROJECT_NAME" --service stop
    iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" systemctl is-active --quiet "$INTERNAL_NAME" && {
      printf '%s\n' 'ERROR: systemd service remained active after stop.' >&2
      exit 1
    }
    iexec "${INCUS_RUN_TIMEOUT:-3600}" "$instance" "/usr/local/bin/$PROJECT_NAME" --service start
    check_systemd_active "$instance"
  else
    iexec "${INCUS_RUN_TIMEOUT:-3600}" "$instance" "/usr/local/bin/$PROJECT_NAME" --service --install
    iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" getent passwd "$INTERNAL_NAME"
    iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" getent group "$INTERNAL_NAME"
    check_openrc_active "$instance"
    iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" rc-update show default | grep -F "$INTERNAL_NAME" >/dev/null
    run_pid="/run/$INTERNAL_ORG/$INTERNAL_NAME/$INTERNAL_NAME.pid"
    iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" test -s "$run_pid"
    main_pid="$(iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" cat "$run_pid")"
    iexec "${INCUS_RUN_TIMEOUT:-3600}" "$instance" "/usr/local/bin/$PROJECT_NAME" --service restart
    check_openrc_active "$instance"
    restart_pid="$(iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" cat "$run_pid")"
    [[ "$restart_pid" =~ ^[1-9][0-9]*$ && "$restart_pid" != "$main_pid" ]]
    iexec "${INCUS_RUN_TIMEOUT:-3600}" "$instance" "/usr/local/bin/$PROJECT_NAME" --service stop
    iexec "${INCUS_RUN_TIMEOUT:-120}" "$instance" rc-service "$INTERNAL_NAME" status && {
      printf '%s\n' 'ERROR: OpenRC service remained active after stop.' >&2
      exit 1
    }
    iexec "${INCUS_RUN_TIMEOUT:-3600}" "$instance" "/usr/local/bin/$PROJECT_NAME" --service start
    check_openrc_active "$instance"
  fi

  timeout "${INCUS_OP_TIMEOUT:-120}" incus restart "$instance"
  if [[ "$init_mode" == systemd ]]; then
    check_systemd_active "$instance"
  else
    check_openrc_active "$instance"
  fi

  iexec "${INCUS_RUN_TIMEOUT:-3600}" "$instance" "/usr/local/bin/$PROJECT_NAME" --service --disable
  if [[ "$init_mode" == systemd ]]; then
    if iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" systemctl is-enabled --quiet "$INTERNAL_NAME"; then
      printf '%s\n' 'ERROR: disabled systemd service remains enabled.' >&2
      exit 1
    fi
    if iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" systemctl is-active --quiet "$INTERNAL_NAME"; then
      printf '%s\n' 'ERROR: disabled systemd service remains active.' >&2
      exit 1
    fi
    iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" test -f "/etc/systemd/system/$INTERNAL_NAME.service"
  else
    if iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" rc-update show default | grep -F "$INTERNAL_NAME" >/dev/null; then
      printf '%s\n' 'ERROR: disabled OpenRC service remains in the default runlevel.' >&2
      exit 1
    fi
    if iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" rc-service "$INTERNAL_NAME" status; then
      printf '%s\n' 'ERROR: disabled OpenRC service remains active.' >&2
      exit 1
    fi
    iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" test -f "/etc/init.d/$INTERNAL_NAME"
  fi
  iexec "${INCUS_RUN_TIMEOUT:-3600}" "$instance" "/usr/local/bin/$PROJECT_NAME" --service --install
  if [[ "$init_mode" == systemd ]]; then check_systemd_active "$instance"; else check_openrc_active "$instance"; fi
  printf 'y\n' | timeout "${INCUS_RUN_TIMEOUT:-3600}" incus exec --mode=interactive "$instance" -- "/usr/local/bin/$PROJECT_NAME" --service --uninstall
  if [[ "$init_mode" == systemd ]]; then
    if iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" systemctl is-enabled --quiet "$INTERNAL_NAME"; then
      printf '%s\n' 'ERROR: uninstalled systemd service remains enabled.' >&2
      exit 1
    fi
    if iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" test -e "/etc/systemd/system/$INTERNAL_NAME.service"; then
      printf '%s\n' 'ERROR: systemd unit remains after uninstall.' >&2
      exit 1
    fi
  else
    if iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" test -e "/etc/init.d/$INTERNAL_NAME"; then
      printf '%s\n' 'ERROR: OpenRC service file remains after uninstall.' >&2
      exit 1
    fi
  fi
  if iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" getent passwd "$INTERNAL_NAME"; then
    printf '%s\n' 'ERROR: server-created service account remains after uninstall.' >&2
    exit 1
  fi
  iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" test -x "/usr/local/bin/$PROJECT_NAME"
  for directory in "/etc/$INTERNAL_ORG/$INTERNAL_NAME" "/var/lib/$INTERNAL_ORG/$INTERNAL_NAME" "/var/cache/$INTERNAL_ORG/$INTERNAL_NAME" "/var/log/$INTERNAL_ORG/$INTERNAL_NAME"; do
    if iexec "${INCUS_OP_TIMEOUT:-120}" "$instance" test -e "$directory"; then
      printf 'ERROR: service data remains after uninstall: %s\n' "$directory" >&2
      exit 1
    fi
  done
  timeout "${INCUS_OP_TIMEOUT:-120}" incus delete --force "$instance"
  unset 'INSTANCES[-1]'
done

printf '%s\n' 'Incus container checks completed.'
