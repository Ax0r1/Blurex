#!/bin/sh
# BLOREX Alpha install (Ubuntu Server LTS, PEP 668 safe venv).
# Run with sudo from anywhere: sudo sh deploy/install.sh
set -eu
[ "$(id -u)" = "0" ] || { echo "run with sudo" >&2; exit 1; }
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,11) else 1)' || {
  echo "Python >= 3.11 required" >&2; exit 1; }
python3 -m venv --help >/dev/null 2>&1 || {
  echo "python3-venv missing: sudo apt install python3-venv" >&2; exit 1; }
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(dirname "$SCRIPT_DIR")
id blorex >/dev/null 2>&1 || useradd --system --home /var/lib/blorex --shell /usr/sbin/nologin blorex
install -d -o blorex -g blorex -m 0700 /var/lib/blorex /var/log/blorex
install -d -o root -g blorex -m 0750 /etc/blorex
install -d -m 0755 /opt/blorex
if [ ! -x /opt/blorex/venv/bin/python ]; then
  python3 -m venv /opt/blorex/venv || {
    echo "python3-venv missing: sudo apt install python3-venv" >&2; exit 1; }
fi
/opt/blorex/venv/bin/pip install --upgrade pip setuptools wheel
/opt/blorex/venv/bin/pip install "$REPO_DIR"
chmod -R a+rX /opt/blorex/venv
for cmd in blurex blorexctl blorexd blorex-dashboard; do
  ln -sf "/opt/blorex/venv/bin/$cmd" "/usr/local/bin/$cmd"
done
install -m 0644 "$SCRIPT_DIR/systemd/blorexd.service" /etc/systemd/system/blorexd.service
chmod 0644 /etc/systemd/system/blorexd.service
if [ ! -f /etc/blorex/blorex.toml ]; then
  install -o root -g blorex -m 0640 "$REPO_DIR/examples/blorex.toml" /etc/blorex/blorex.toml
fi
chown root:blorex /etc/blorex/blorex.toml; chmod 0640 /etc/blorex/blorex.toml
# Pre-upgrade backup of data+config
if [ -d /var/lib/blorex ] && [ -n "$(ls -A /var/lib/blorex 2>/dev/null)" ]; then
  tar -czf "/var/backups/blorex-pre-upgrade-$(date +%Y%m%d%H%M%S).tar.gz" \
    /var/lib/blorex /etc/blorex 2>/dev/null || true
fi
systemctl daemon-reload
systemctl try-restart blorexd 2>/dev/null || true
echo "Installed. Start: sudo systemctl enable --now blorexd"
echo "Verify: blorexctl status --data-dir /var/lib/blorex"
