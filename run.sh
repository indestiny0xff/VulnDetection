#!/usr/bin/env bash
# Launch the VulnDetection server.
#
# Dependencies live in .vendor (created with:
#   python3 -m pip install --target .vendor -r requirements.txt)
# or install them into a normal virtualenv and drop the PYTHONPATH line.
set -euo pipefail
cd "$(dirname "$0")"

HOST="${DETECT_HOST:-127.0.0.1}"
PORT="${DETECT_PORT:-8700}"

export PYTHONPATH="${PYTHONPATH:-}:$(pwd)/.vendor"
exec python3 -m uvicorn app.main:app --host "$HOST" --port "$PORT" "$@"
