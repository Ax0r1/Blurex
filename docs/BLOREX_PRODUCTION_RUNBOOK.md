# BLOREX Production Runbook
Install: sudo sh deploy/install.sh && sudo systemctl enable --now blorexd
Verify: systemctl status blorexd; blorexctl health --config /etc/blorex/blorex.toml
Dashboard: blorex-dashboard (loopback; /healthz for monitoring)
Upgrade: sudo sh deploy/upgrade.sh (backs up first, health-checks)
Backup: blorexctl backup /path (keys excluded; back up keys separately, encrypted, off-host)
Restore: stop daemon, blorexctl restore /path --force, restore keys, start, verify
Response execution: OFF by default. Enable only deliberately in config
(response_execution_enabled=true); actions need bound human approval,
are single-use, admin/system targets refused, quarantine rollbackable.
Endpoint: off by default; enabling needs AF_INET/AF_INET6 override and
key via environment/owner-only file, never plaintext config.
Logs: journalctl -u blorexd. Data: /var/lib/blorex (0700, blorex user).
