#!/bin/sh

casreg_tor_status_from_health() (
  body=$1
  features_data="$(printf '%s' "$body" | tr -d '\n' | sed -n 's/.*"features"[[:space:]]*:[[:space:]]*{\(.*\)}[[:space:]]*,[[:space:]]*"checks".*/\1/p')"
  [ -n "$features_data" ] || return 1
  tor_data="$(printf '%s' "$features_data" | sed -n 's/.*"tor"[[:space:]]*:[[:space:]]*{\([^}]*\)}.*/\1/p')"
  tor_status="$(printf '%s' "$tor_data" | sed -n 's/.*"status"[[:space:]]*:[[:space:]]*"\([a-z_]*\)".*/\1/p')"
  [ -n "$tor_status" ] || return 1
  printf '%s' "$tor_status"
)
