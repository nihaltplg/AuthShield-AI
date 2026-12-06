#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

pids=()
cleanup() {
  if (("${#pids[@]}" > 0)); then
    kill -TERM "${pids[@]}" 2>/dev/null || true
    wait "${pids[@]}" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

export AUTHSHIELD_PORT=5001 DEMO_PORT=5002
./start-local.sh authshield &
pids+=("$!")
./start-local.sh demo &
pids+=("$!")

# If either process exits, shut down its companion and return the exit status.
wait -n "${pids[@]}"
