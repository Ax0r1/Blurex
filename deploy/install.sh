#!/bin/sh
# BLOREX Alpha install (Ubuntu Server LTS, PEP 668 safe venv).
# Run with sudo from anywhere: sudo sh deploy/install.sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(dirname "$SCRIPT_DIR")
id blorex >/dev/null 2>&1 || useradd --system --home /var/lib/blorex --shell /usr/sbin/nologin blorex
install -d -o blorex -g blorex -m 0700 /var/lib/blorex /var/log/blorex
install -d -m 0755 /etc/blorex /opt/blorex
if [ ! -x /opt/blorex/venv/bin/python ]; then
  python3 -m venv /opt/blorex/venv || {
    echo "python3-venv missing: sudo apt install python3-venv" >&2; exit 1; }
fi
/opt/blorex/venv/bin/pip install --upgrade pip setuptools wheel
/opt/blorex/venv/bin/pip install "$REPO_DIR"
for cmd in blurex blorexctl blorexd blorex-dashboard; do
  ln -sf "/opt/blorex/venv/bin/$cmd" "/usr/local/bin/$cmd"
done
sed 's|/usr/local/bin/blorexd|/opt/blorex/venv/bin/blorexd|' \
  "$SCRIPT_DIR/systemd/blorexd.service" > /etc/systemd/system/blorexd.service
chmod 0644 /etc/systemd/system/blorexd.service
[ -f /etc/blorex/blorex.toml ] || cp "$REPO_DIR/examples/blorex.toml" /etc/blorex/blorex.toml
systemctl daemon-reload
echo "Installed. Start: sudo systemctl enable --now blorexd"
echo "Verify: blorexctl status --data-dir /var/lib/blorex"
