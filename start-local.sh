#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

if [[ "${AUTHSHIELD_SAMPLE:-}" == 1 ]]; then
  set -a
  source ./instance/sample-local/local.env
  set +a
  export PYTHON_DOTENV_DISABLED=1 APP_ENV=development FLASK_DEBUG=0
  export AUTHSHIELD_USE_RELEASE_MODEL=1
  export AUTHSHIELD_PUBLIC_API_URL=""
  test -f instance/sample-local/sample.sqlite3
  export DATABASE_URL="sqlite:///$PWD/instance/sample-local/sample.sqlite3"
  case "${1:-}" in
    authshield) exec .venv/bin/python run.py ;;
    demo)
      export AUTHSHIELD_ENDPOINT="http://127.0.0.1:${AUTHSHIELD_PORT:-5001}/api/v1/events/login"
      exec .venv/bin/python -m demo_app
      ;;
  esac
fi

case "${1:-}" in
  authshield)
    export DATABASE_URL="sqlite:///$PWD/instance/authshield.db"
    exec .venv/bin/python run.py
    ;;
  demo)
    if [[ ! -f ./.env.team-local-demo ]]; then
      printf 'Missing .env.team-local-demo; run .venv/bin/python prepare_demo_env.py first.\n' >&2
      exit 1
    fi
    set -a
    source ./.env.team-local-demo
    set +a
    export PYTHON_DOTENV_DISABLED=1
    : "${DEMO_SECRET_KEY:?Missing DEMO_SECRET_KEY in .env.team-local-demo}"
    : "${DEMO_USERNAME:?Missing DEMO_USERNAME in .env.team-local-demo}"
    : "${DEMO_PASSWORD:?Missing DEMO_PASSWORD in .env.team-local-demo}"
    : "${AUTHSHIELD_API_KEY:?Missing AUTHSHIELD_API_KEY in .env.team-local-demo}"
    : "${AUTHSHIELD_ENDPOINT:?Missing AUTHSHIELD_ENDPOINT in .env.team-local-demo}"
    export AUTHSHIELD_ENDPOINT="http://127.0.0.1:${AUTHSHIELD_PORT:-5001}/api/v1/events/login"
    exec .venv/bin/python -m demo_app
    ;;
  *)
    printf 'Usage: %s {authshield|demo}\n' "$0" >&2
    exit 2
    ;;
esac
