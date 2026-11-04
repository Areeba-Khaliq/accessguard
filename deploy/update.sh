#!/usr/bin/env bash
# Pull the latest code, refresh dependencies and restart AccessGuard. Keeps .env and data.
#   sudo bash /opt/accessguard/deploy/update.sh
set -euo pipefail
APP_DIR=/opt/accessguard
BRANCH="${BRANCH:-main}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root: sudo bash $0" >&2
  exit 1
fi

git -C "${APP_DIR}" pull --ff-only origin "${BRANCH}"
"${APP_DIR}/.venv/bin/pip" install --quiet -r "${APP_DIR}/requirements.txt"
install -m 644 "${APP_DIR}/deploy/accessguard.service" /etc/systemd/system/accessguard.service
systemctl daemon-reload
systemctl restart accessguard
for _ in $(seq 1 20); do
  if curl -fsS --max-time 2 http://127.0.0.1:8000/health; then
    echo
    exit 0
  fi
  sleep 1
done
echo "AccessGuard did not become healthy; check: journalctl -u accessguard -n 100" >&2
exit 1
