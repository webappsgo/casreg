#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
PROJECT_ORG="${PROJECT_ORG:-$(sed -n 's/^project_org:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | head -n1 | tr -d '[:space:]')}"
INTERNAL_NAME="${INTERNAL_NAME:-$(sed -n 's/^internal_name:[[:space:]]*//p' "$PROJECT_DIR/IDEA.md" | head -n1 | tr -d '[:space:]')}"
if [[ -z "$PROJECT_ORG" || -z "$INTERNAL_NAME" ]]; then
  printf '%s\n' 'ERROR: project_org and internal_name must be configured in IDEA.md.' >&2
  exit 2
fi
PROJECT_TMP_DIR="${PROJECT_TMP_DIR:-${TMPDIR:-/tmp}/$PROJECT_ORG/$INTERNAL_NAME}"
RUNS_DIR="$PROJECT_TMP_DIR/runs"
mkdir -p -- "$RUNS_DIR"
chmod 700 "$PROJECT_TMP_DIR" "$RUNS_DIR"
RUN_DIR="$(mktemp -d "$RUNS_DIR/${INTERNAL_NAME}-XXXXXX")"
chmod 700 "$RUN_DIR"
trap 'rm -r -- "$RUN_DIR"' EXIT

mkdir -p -- "$RUN_DIR/generated-api"
cd -- "$PROJECT_DIR"
go run ./src/graphql/cmd/snapshot "$RUN_DIR/generated-api/schema.graphql"
go run ./src/swagger/cmd/snapshot "$RUN_DIR/generated-api/openapi.json"
go run ./src/swagger/cmd/drift
cmp src/graphql/schema.graphql "$RUN_DIR/generated-api/schema.graphql"
cmp src/swagger/openapi.json "$RUN_DIR/generated-api/openapi.json"
