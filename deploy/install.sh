#!/bin/sh
# BLOREX Alpha install (Ubuntu Server LTS). Run with sudo.
set -eu
id blorex >/dev/null 2>&1 || useradd --system --home /var/lib/blorex --shell /usr/sbin/nologin blorex
install -d -o blorex -g blorex -m 0700 /var/lib/blorex /var/log/blorex
install -d -m 0755 /etc/blorex
python3 -m pip install --no-build-isolation .
install -m 0644 deploy/systemd/blorexd.service /etc/systemd/system/blorexd.service
[ -f /etc/blorex/blorex.toml ] || cp examples/blorex.toml /etc/blorex/blorex.toml
systemctl daemon-reload
echo "Installed. Start with: sudo systemctl enable --now blorexd"
echo "Verify with: blorexctl status --data-dir /var/lib/blorex"
