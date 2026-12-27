#!/bin/sh
# BLOREX uninstall. Data kept unless --purge-data.
set -eu
systemctl disable --now blorexd 2>/dev/null || true
rm -f /etc/systemd/system/blorexd.service
systemctl daemon-reload || true
rm -f /usr/local/bin/blurex /usr/local/bin/blorexctl \
      /usr/local/bin/blorexd /usr/local/bin/blorex-dashboard
rm -rf /opt/blorex
if [ "${1:-}" = "--purge-data" ]; then
  rm -rf /var/lib/blorex /var/log/blorex /etc/blorex
  echo "Data purged."
else
  echo "Data kept in /var/lib/blorex (use --purge-data to remove)."
fi
