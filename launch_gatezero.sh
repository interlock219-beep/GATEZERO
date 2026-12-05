#!/usr/bin/env bash
# GateZero Lite (Free Edition) one-click offline launcher for macOS and Linux.
set -euo pipefail
cd "$(dirname "$0")"

if command -v python3 >/dev/null 2>&1; then
  PY=python3
elif command -v python >/dev/null 2>&1; then
  PY=python
else
  echo "Python 3 was not found on PATH. Install Python 3.10+ and try again." >&2
  exit 1
fi

if ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info[0] >= 3 else 1)' >/dev/null 2>&1; then
  echo "Python 3.10+ is required." >&2
  exit 1
fi

if ! "$PY" -c 'import numpy' >/dev/null 2>&1; then
  echo "NumPy is missing; installing it for the current user..."
  "$PY" -m pip install --user numpy
fi

printf '\nStarting GateZero Lite (Free Edition) offline app.\n'
printf 'It opens on 127.0.0.1 only. Press Ctrl+C to stop.\n\n'
exec "$PY" cyber_shield/app.py
