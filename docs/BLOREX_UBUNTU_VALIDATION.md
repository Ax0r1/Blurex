# BLOREX Ubuntu / systemd Validation

Environment: Ubuntu 24.04.5 LTS, systemd running as PID 1.
- systemd-analyze verify on deploy/systemd/blorexd.service: only
  warning is the not-yet-installed /usr/local/bin/blorexd path.
  (Phase 1.1 hardening keys had been appended after [Install] and
  were ignored; unit fixed and re-verified.)
- Real runtime test: transient unit with DynamicUser=yes,
  NoNewPrivileges, ProtectSystem=strict, ProtectHome, PrivateTmp,
  PrivateDevices, ProtectKernelTunables, ProtectControlGroups,
  CapabilityBoundingSet=, RestrictAddressFamilies=AF_UNIX,
  UMask=0077, StateDirectory. First run failed honestly:
  ProtectHome blocked the source path, then Path.home() crashed for
  a user with no home (real bug, fixed). After installing the
  package outside /home, blorexd --once ran successfully under
  systemd, created state files owner-only (0600), and stopped clean.
- NOT TESTED: full dedicated `blorex` user install on a separate
  Ubuntu Server VM, reboot persistence, adm-group auth-log access
  under systemd. Do not claim those.
