#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

case "${1:-}" in
  authshield)
    set -a
    source ./.env.team-test
    source ./.env.team-model
    set +a
    test -f instance/team-test.sqlite3
    export DATABASE_URL="sqlite:///$PWD/instance/team-test.sqlite3"
    exec .venv/bin/python run.py
    ;;
  demo)
    set -a
    source ./.env.team-local-demo
    set +a
    export PYTHON_DOTENV_DISABLED=1
    export AUTHSHIELD_ENDPOINT="http://127.0.0.1:${AUTHSHIELD_PORT:-5001}/api/v1/events/login"
    exec .venv/bin/python -m demo_app
    ;;
  *)
    printf 'Usage: %s {authshield|demo}\n' "$0" >&2
    exit 2
    ;;
esac
