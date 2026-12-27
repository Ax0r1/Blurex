#!/bin/sh
# Upgrade: backup, install new version, restart, health check.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
tar -czf "/var/backups/blorex-pre-upgrade-$(date +%Y%m%d%H%M%S).tar.gz" \
  /var/lib/blorex /etc/blorex /opt/blorex 2>/dev/null || true
sh "$SCRIPT_DIR/install.sh"
systemctl restart blorexd
sleep 3
systemctl is-active blorexd
blorexctl health --config /etc/blorex/blorex.toml >/dev/null
echo "Upgrade OK. Rollback: restore /var/backups tarball, reinstall previous release, restart."
