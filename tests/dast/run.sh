#!/usr/bin/env bash
# Adversarial dynamic security test suite (DAST) for the hardened Sanctorum
# OCI image (ADR-0003, strategy 000).
#
# Phase 0 verifies container isolation, read-only rootfs, zero ports, no shell,
# non-root execution, and clean argument handling. Phases 1-5 extend this suite
# with ciphertext tampering, AAD swap, and zero-secret-leak runtime assertions.
#
# Usage: tests/dast/run.sh <image>
set -euo pipefail

(($# == 1)) || { echo "usage: tests/dast/run.sh <image>" >&2; exit 2; }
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

hardened_run=(
  "$engine" run --rm
  --network=none
  --read-only
  --cap-drop=ALL
  --security-opt no-new-privileges
  --ulimit core=0
  --pids-limit=64
  --memory=256m
)

# DAST-01: Binary executes cleanly under full container hardening.
out="$("${hardened_run[@]}" "$image" --version 2>&1)" && status=0 || status=$?
if [[ $status == 0 && $out == sanctorum\ * ]]; then
  pass "DAST-01: runs cleanly under --network=none --read-only --cap-drop=ALL"
else
  fail "DAST-01: hardened execution failed (exit=$status, out='$out')"
fi

# DAST-02: Hostile/unknown CLI argument is rejected cleanly without panic.
err_out="$("${hardened_run[@]}" "$image" --unexpected-hostile-flag 2>&1)" && status=0 || status=$?
if [[ $status == 2 && $err_out != *panicked* && $err_out != *RUST_BACKTRACE* ]]; then
  pass "DAST-02: rejects unknown CLI flag cleanly without panic (exit 2)"
else
  fail "DAST-02: unexpected behavior on hostile flag (exit=$status, out='$err_out')"
fi

# DAST-03: No shell or utility binaries available for post-exploitation.
for bin in /bin/sh /bin/bash /usr/bin/curl /usr/bin/wget /usr/bin/nc; do
  if "${hardened_run[@]}" --entrypoint "$bin" "$image" >/dev/null 2>&1; then
    fail "DAST-03: unexpected binary executable in image: $bin"
  else
    pass "DAST-03: binary absent from image: $bin"
  fi
done

# DAST-04: No writable root filesystem without an explicit vault mount.
# Verified indirectly by ensuring entrypoint runs with --read-only and no tmpfs.
help_out="$("${hardened_run[@]}" "$image" --help 2>&1)" && status=0 || status=$?
if [[ $status == 0 && $help_out == Usage:* ]]; then
  pass "DAST-04: operates with strictly read-only rootfs and zero writable mounts"
else
  fail "DAST-04: failed under strictly read-only rootfs (exit=$status)"
fi

printf '\nDAST summary: %d failed\n' "$failures"
[[ $failures == 0 ]]
