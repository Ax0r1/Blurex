# BLOREX Phase 1.1 — Security Hardening & Verification

Scope honoured: no existing capability removed, no new autonomous
defence activated, Sentinel observe-only, firewall untouched, AI has
no execution authority, no TODO reported as implemented, no test
deleted or weakened, all security tests in a controlled lab
(temp dirs, fake `/proc`, blocked sockets).

## What changed

- Storage: flock-serialised writers, sequence numbers, HMAC
  checkpoint (`checkpoint.json` + owner-only `checkpoint.key`)
  detecting tail truncation and full rewrite, symlink refusal with
  `O_NOFOLLOW`, duplicate-id evidence protection, fail-closed append
  on corrupt chain, SQLite/JSONL consistency reporting, WAL
  checkpointing, O(1) append fast path with full re-verify on any
  external change. New admin command: `blorexctl checkpoint`
  (anchors a pre-1.1 log; refuses a corrupt chain).
- Events: secret-value redaction in free text (token=/password=,
  Bearer, URL credentials, AWS keys, PEM blocks) across title, actor,
  subject and evidence.
- Sentinel: process identity (starttime+exe+uid+comm) catching PID
  reuse and execve changes, collection-race detection, watched-file
  statuses (missing/unreadable/too-large/not-a-file), baseline
  corruption reporting, inode-replacement detection, symlink
  reporting, auth-log inode+offset tracking with rotation detection
  and no re-alerting, explicit resource-unavailable events, broader
  cmdline secret redaction.
- Policy: admin normalisation (`root` = `uid=0`), decision expiry
  validation, evidence-digest binding verification. Still executes
  nothing.
- Daemon/CLI/config: single-instance daemon lock, world-writable
  config refused, unsafe data directories refused, systemd unit
  hardened further (no capabilities, AF_UNIX only, UMask=0077,
  StateDirectory/LogsDirectory).
- Tests: `tests/security/` (16) and `tests/integration/` (6) added.

## Evidence

Full audit, findings F1–F17, capability statuses, commands and
measured performance: `docs/BLOREX_SECURITY_AUDIT.md`.
Residual risks R1–R11: `docs/BLOREX_RISK_REGISTER.md`.
Regression: 380 tests OK (was 358; +22 new, none weakened).

## Readiness for Phase 2

**Ready with conditions** for Phase 2 (Intelligence + full Policy
Engine) as a non-executing analysis layer, because: the event
pipeline is integrity-protected and concurrency-safe, policy cannot
execute anything, offline operation is proven, and regression is
green.

Conditions that must be addressed inside Phase 2, before any
Phase 3 response work:
1. Authenticate event source/module identity (R2) — Intelligence
   must not trust self-asserted actors.
2. Decide the analysis endpoint-gate conflict (R4).
3. Restore `.git`, push, and verify CI (R6) so the work is durable.
4. Verify the systemd unit on a real Ubuntu host (R5) before any
   deployment claim.

Not ready for: autonomous response, production deployment claims,
or tamper-proof evidence claims (R1, R11).
