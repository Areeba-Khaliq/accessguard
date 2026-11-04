#!/usr/bin/env bash
# AccessGuard: one-shot, idempotent setup for a fresh Vultr Cloud Compute VM (Ubuntu 24.04).
#
#   curl -fsSL https://raw.githubusercontent.com/areeba-khaliq/accessguard/main/deploy/setup_vm.sh -o setup_vm.sh
#   sudo bash setup_vm.sh
#
# Optional environment overrides:
#   REPO_URL   git URL to clone      (default: https://github.com/areeba-khaliq/accessguard.git)
#   BRANCH     branch to deploy      (default: main)
#   APP_HOST   public hostname       (default: <public-ip-with-dashes>.sslip.io)
# Safe to re-run: it pulls the latest code and keeps your existing .env and data.
set -euo pipefail

REPO_URL="${REPO_URL:-https://github.com/areeba-khaliq/accessguard.git}"
BRANCH="${BRANCH:-main}"
APP_DIR=/opt/accessguard
SERVICE_USER=accessguard

log() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root: sudo bash $0" >&2
  exit 1
fi

log "Installing system packages (python3-venv, git, ufw, curl)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y python3-venv python3-pip git ufw curl gnupg debian-keyring debian-archive-keyring \
  apt-transport-https openssl

if ! command -v caddy >/dev/null 2>&1; then
  log "Installing Caddy from the official repository"
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
    | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
    > /etc/apt/sources.list.d/caddy-stable.list
  apt-get update -y
  apt-get install -y caddy
fi

log "Creating service user '${SERVICE_USER}'"
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --home-dir "${APP_DIR}" --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

log "Fetching code into ${APP_DIR}"
if [[ -d "${APP_DIR}/.git" ]]; then
  git -C "${APP_DIR}" fetch --quiet origin "${BRANCH}"
  git -C "${APP_DIR}" checkout --quiet "${BRANCH}"
  git -C "${APP_DIR}" pull --ff-only --quiet origin "${BRANCH}"
else
  git clone --quiet --branch "${BRANCH}" "${REPO_URL}" "${APP_DIR}"
fi

log "Creating virtualenv and installing Python dependencies"
python3 -m venv "${APP_DIR}/.venv"
"${APP_DIR}/.venv/bin/pip" install --quiet --upgrade pip
"${APP_DIR}/.venv/bin/pip" install --quiet -r "${APP_DIR}/requirements.txt"

log "Preparing data directory"
mkdir -p "${APP_DIR}/data"
chown -R "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}/data"
chmod 750 "${APP_DIR}/data"

PUBLIC_IP="$(curl -fsS --max-time 5 https://api.ipify.org || hostname -I | awk '{print $1}')"
APP_HOST="${APP_HOST:-${PUBLIC_IP//./-}.sslip.io}"

ENV_FILE="${APP_DIR}/.env"
if [[ ! -f "${ENV_FILE}" ]]; then
  log "Creating ${ENV_FILE} from .env.example"
  cp "${APP_DIR}/.env.example" "${ENV_FILE}"
  sed -i "s|^SECRET_KEY=.*|SECRET_KEY=$(openssl rand -hex 32)|" "${ENV_FILE}"
  sed -i "s|^DEMO_PASSWORD=.*|DEMO_PASSWORD=$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 16)|" "${ENV_FILE}"
  sed -i "s|^COOKIE_SECURE=.*|COOKIE_SECURE=1|" "${ENV_FILE}"
  sed -i "s|^DATA_DIR=.*|DATA_DIR=${APP_DIR}/data|" "${ENV_FILE}"
  NEW_ENV=1
else
  NEW_ENV=0
fi
chown "root:${SERVICE_USER}" "${ENV_FILE}"
chmod 640 "${ENV_FILE}"

log "Installing systemd unit"
install -m 644 "${APP_DIR}/deploy/accessguard.service" /etc/systemd/system/accessguard.service
systemctl daemon-reload
systemctl enable accessguard >/dev/null
systemctl restart accessguard

log "Configuring Caddy for https://${APP_HOST}"
sed "s|203-0-113-10.sslip.io|${APP_HOST}|" "${APP_DIR}/deploy/Caddyfile.example" > /etc/caddy/Caddyfile
systemctl enable caddy >/dev/null
systemctl restart caddy

log "Configuring firewall (allow 22, 80, 443 only)"
ufw allow 22/tcp >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
ufw --force enable >/dev/null

log "Checking the app"
for _ in $(seq 1 20); do
  if curl -fsS --max-time 2 http://127.0.0.1:8000/health >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS http://127.0.0.1:8000/health || echo "(health check failed: see 'journalctl -u accessguard -n 50')"
echo

cat <<MSG

AccessGuard is installed.
  Public URL:     https://${APP_HOST}   (the certificate can take a minute on first start)
  Demo users:     admin, reviewer, auditor
  Demo password:  sudo grep '^DEMO_PASSWORD=' ${ENV_FILE}
MSG
if [[ "${NEW_ENV}" == "1" ]]; then
  cat <<MSG

NEXT STEP: add your Vultr Serverless Inference key, then restart:
  sudo nano ${ENV_FILE}          # set VULTR_INFERENCE_API_KEY=...
  sudo systemctl restart accessguard
  sudo -u ${SERVICE_USER} ${APP_DIR}/.venv/bin/python ${APP_DIR}/scripts/check_llm.py
Without a key the app runs fully on template text.
MSG
fi
