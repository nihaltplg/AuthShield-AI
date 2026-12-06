#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

.venv/bin/python setup_sample.py
export AUTHSHIELD_SAMPLE=1
exec ./start.sh
