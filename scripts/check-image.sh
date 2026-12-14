#!/usr/bin/env bash
# Configuration gate for the Sanctorum OCI image (ADR-0004, strategy 000).
# Fails if the image runs as root, exposes ANY port, was built with ADD from a
# URL, ships a shell, or fails to execute --version under full hardening flags.
#
# Usage: scripts/check-image.sh <image>
# Uses docker when available (CI), podman otherwise; override with CONTAINER_ENGINE.
set -euo pipefail

(($# == 1)) || { echo "usage: scripts/check-image.sh <image>" >&2; exit 2; }
image="$1"

engine="${CONTAINER_ENGINE:-}"
if [[ -z $engine ]]; then
  if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
    engine=docker
  else
    engine=podman
  fi
fi

failures=0
pass() { printf 'ok   %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1"; failures=$((failures + 1)); }

user="$("$engine" image inspect --format '{{.Config.User}}' "$image")"
case "$user" in
  "" | root | 0 | 0:* | root:*) fail "runs as a non-root user (got '${user:-<empty>}')" ;;
  *) pass "runs as a non-root user ($user)" ;;
esac

ports="$("$engine" image inspect --format '{{range $port, $_ := .Config.ExposedPorts}}{{$port}} {{end}}' "$image" | xargs)"
if [[ -z $ports ]]; then
  pass "exposes zero ports (offline container)"
else
  fail "exposes zero ports (got '$ports')"
fi

if "$engine" image history --no-trunc --format '{{.CreatedBy}}' "$image" | grep -Eiq 'ADD .*https?://'; then
  fail "no ADD from a URL in the build history"
else
  pass "no ADD from a URL in the build history"
fi

run=(
  "$engine" run --rm
  --network=none
  --read-only
  --cap-drop=ALL
  --security-opt no-new-privileges
  --ulimit core=0
  --pids-limit=64
  --memory=256m
)

if "${run[@]}" --entrypoint /bin/sh "$image" -c true >/dev/null 2>&1; then
  fail "has no shell (/bin/sh runs)"
else
  pass "has no shell"
fi

version_out="$("${run[@]}" "$image" --version 2>&1 || true)"
if [[ $version_out == sanctorum\ * ]]; then
  pass "runs hardened binary ($version_out)"
else
  fail "runs hardened binary (got '${version_out:-<empty>}')"
fi

printf '\n%d failed\n' "$failures"
[[ $failures == 0 ]]
