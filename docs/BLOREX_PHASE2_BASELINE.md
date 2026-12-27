# BLOREX Phase 2 — Baseline Report (Task 0)

Date: 2026-12-27, before any Phase 2 change.

- Backup: `~/workspace/backups/Blurex-pre-Phase2-20261227.tar.gz`
  sha256 `255ef2b35386348d5ccc00d155aba382359944e55d6cfae916dd65fdcf3ae56c`
- Baseline tests: `PYTHONPATH=src python3 -m unittest discover -s tests`
  → **380 tests OK** in 30.646 s.
- Structure: 39 Python source files, 21 test files; platform layer in
  `src/blurex/platform/`; docs BLOREX_GAP_ANALYSIS / PHASE1 / PHASE1_1 /
  SECURITY_AUDIT / RISK_REGISTER present and read.
- Git: local checkout has **no `.git`**; history recovery to be
  attempted from the public GitHub repository (Task 5).
- Environment: Ubuntu 24.04.5 LTS, systemd running as PID 1,
  `systemd-analyze` available. First unit check found a real defect:
  Phase 1.1 hardening keys had been appended after `[Install]` and
  were ignored by systemd. Unit rewritten with keys in `[Service]`
  and re-verified in Task 6.
- Known open conditions entering Phase 2: unauthenticated event
  source/actor (R2), analysis endpoint gate (R4), no git/push (R6),
  systemd not yet runtime-verified (R5).
