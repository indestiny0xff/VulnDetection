#!/usr/bin/env bash
# VulnDetection command line for Linux and macOS.
#
#   ./vulndetection.sh --help
#   ./vulndetection.sh kev list --search fortinet
#
# The first run creates a virtualenv in .venv and installs the dependencies.
# Set VULNDETECTION_PYTHON to choose the Python interpreter (3.12 or newer).
set -eu

ROOT="$(cd "$(dirname "$0")" && pwd)"
VENV="$ROOT/.venv"
STAMP="$VENV/.deps-installed"

find_python() {
  if [ -n "${VULNDETECTION_PYTHON:-}" ]; then
    echo "$VULNDETECTION_PYTHON"
    return
  fi
  for candidate in python3.13 python3.12 python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
      "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' 2>/dev/null; then
      echo "$candidate"
      return
    fi
  done
}

if [ -x "$VENV/bin/python" ]; then
  PY="$VENV/bin/python"
elif [ -x "$VENV/Scripts/python.exe" ]; then
  PY="$VENV/Scripts/python.exe"
else
  BASE_PY="$(find_python)"
  if [ -z "$BASE_PY" ]; then
    echo "error: Python 3.12 or newer was not found. Install it, or set VULNDETECTION_PYTHON." >&2
    exit 1
  fi
  echo "First run: creating the virtualenv in .venv ..." >&2
  "$BASE_PY" -m venv "$VENV"
  if [ -x "$VENV/bin/python" ]; then PY="$VENV/bin/python"; else PY="$VENV/Scripts/python.exe"; fi
fi

if [ ! -f "$STAMP" ] || [ "$ROOT/requirements.txt" -nt "$STAMP" ]; then
  echo "Installing dependencies (once) ..." >&2
  "$PY" -m pip install --quiet --disable-pip-version-check -r "$ROOT/requirements.txt" >&2
  touch "$STAMP"
fi

export PYTHONPATH="$ROOT"
exec "$PY" -m app.cli "$@"
