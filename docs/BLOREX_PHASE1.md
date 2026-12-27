# BLOREX Phase 1 — Core, Sentinel, Event Schema, Storage, Policy Engine

Status: implemented and unit/integration tested locally (2026-12-27).
Not published, not independently audited, not production-validated.
Phase 2+ modules are TODO and are never reported as active.

## Architecture

```
Sentinel (observe-only host agent)
   |  SecurityEvent (schema v1)
   v
Core ----> Storage (SQLite + hash-chained JSONL evidence)
   |
   +----> Policy Engine (L0-L3, records decision, executes nothing)
```

- `src/blurex/platform/events.py` — Event Schema v1: module, category,
  title, risk score, confidence, L0–L3 level, actor, subject, evidence
  (secret-redacted, size-capped), source (`local` / `ai_advisory` /
  `external`). Event text is data, never a command.
- `src/blurex/platform/sentinel.py` — reads `/proc` processes
  (pid/ppid/uid/exe/cmdline with secret arguments redacted), watched
  file SHA-256 baselines, readable auth-log failed-login counts, and
  load/memory resources. New processes, deleted executables,
  executables running from world-writable directories, watched-file
  changes and failed-login bursts become evidence events. What it
  cannot read (e.g. auth log without permission) is reported as
  unavailable, never claimed as monitored.
- `src/blurex/platform/storage.py` — SQLite (`events`,
  `policy_decisions`, `module_state`, `file_baseline`) plus append-only
  JSONL where each line hash-chains to the previous one;
  `blorexctl verify` detects tampering. Owner-only file permissions.
  Configurable SQLite retention; the JSONL evidence log is never
  silently truncated.
- `src/blurex/platform/policy_engine.py` — final decision authority.
  L0 observe, L1 alert, L2 temporary reversible restriction, L3
  quarantine recommendation (serious + confirmed only). AI advisory
  output is downgraded to alert and is never executable. Dangerous
  actions and anything restricting an admin/recovery actor always
  require human approval. Every decision has id, reason, evidence
  digest, policy version and expiry. **Phase 1 executes nothing.**
- `src/blurex/platform/core.py` — module lifecycle, health/status,
  event pipeline. Fully offline; no AI endpoint, no internet, no
  firewall interaction of any kind.
- `src/blurex/platform/config.py` — TOML config, safe defaults,
  `/var/lib/blorex` system layout with user-install fallback to
  `~/.local/share/blorex`.
- `src/blurex/platform/cli.py` — `blorexctl` and `blorexd`.

Existing Blurex capabilities (33 agents, WAF, geo-fence, blue team,
audit, BYOK) are unchanged. The platform layer is additive.

## Install and run (standalone, Ubuntu Server LTS first)

```bash
cd Blurex
python3 -m pip install .          # provides blurex, blorexctl, blorexd

blorexctl init                    # data dir + example config
blorexctl scan --watch-file /etc/passwd --watch-file /etc/ssh/sshd_config
blorexctl status
blorexctl events --min-level L1
blorexctl decisions
blorexctl verify                  # evidence hash-chain check
blorexctl policy-check --score 95 --confidence 0.95

# Same commands without installing:
PYTHONPATH=src python3 -m blurex platform scan

# Daemon (foreground; systemd unit in deploy/systemd/blorexd.service):
blorexd --config /etc/blorex/blorex.toml
```

System install layout: config `/etc/blorex/blorex.toml`
(see `examples/blorex.toml`), data `/var/lib/blorex`, logs
`/var/log/blorex`, dedicated unprivileged `blorex` user, `adm` group
only if auth-log reading is wanted.

## Rollback

Phase 1 is additive; removing it does not affect the existing product:

```bash
# Restore the exact pre-upgrade tree from the backup taken 2026-12-27:
tar -xzf ~/workspace/backups/Blurex-pre-BLOREX-upgrade-20261227-1218.tar.gz -C ~/workspace
# Or delete only the new layer:
rm -rf src/blurex/platform tests/test_platform_phase1.py \
       docs/BLOREX_GAP_ANALYSIS.md docs/BLOREX_PHASE1.md \
       deploy/systemd examples/blorex.toml
# and revert the two wiring edits in src/blurex/cli.py and pyproject.toml
```

## Honest limits / TODO

- Observe-only: no process is killed, no session revoked, no file
  quarantined, no firewall rule read or changed in Phase 1.
- Sentinel sees processes/files/logs visible to its user; external AI
  agents that never touch this host are invisible to it (AgentGuard,
  Phase 4, must state the same limit).
- No eBPF/Linux Audit yet; polling `/proc` at the configured interval
  can miss very short-lived processes.
- Analysis commands from the earlier product still require a model
  endpoint (documented conflict in `BLOREX_GAP_ANALYSIS.md`); the WAF
  and this platform core do not.
- Rust core/Sentinel: TODO. No Rust toolchain exists in the build
  environment, and a rewrite without necessity would break the
  verified Python product. Revisit with a toolchain + migration plan.
- Not pushed to GitHub: this local checkout has no `.git` directory.
