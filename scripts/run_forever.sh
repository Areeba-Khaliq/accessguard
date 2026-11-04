#!/usr/bin/env bash
# Local stand-in for systemd's Restart=always: restarts uvicorn 2 s after it exits
# (needed to see the crash-and-resume demo on a laptop). On the VM, systemd does this.
set -u
cd "$(dirname "$0")/.." || exit 1
PY="${PYTHON:-.venv/bin/python}"
PORT="${PORT:-8000}"
while true; do
  "$PY" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT" --workers 1 --proxy-headers
  echo "[run_forever] uvicorn exited with code $?; restarting in 2 s" >&2
  sleep 2
done
