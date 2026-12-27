#!/bin/sh
# BLOREX uninstall: stops service, removes unit+package.
# Evidence/data in /var/lib/blorex is KEPT unless --purge-data is given.
set -eu
systemctl disable --now blorexd 2>/dev/null || true
rm -f /etc/systemd/system/blorexd.service
systemctl daemon-reload
python3 -m pip uninstall -y blurex || true
if [ "${1:-}" = "--purge-data" ]; then
  rm -rf /var/lib/blorex /var/log/blorex /etc/blorex
  echo "Data purged."
else
  echo "Data kept in /var/lib/blorex (use --purge-data to remove)."
fi
