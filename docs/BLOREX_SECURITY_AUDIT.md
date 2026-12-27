# BLOREX Phase 1.1 — Security Audit

Date: 2026-12-27. Scope: `src/blurex/platform/` (events, sentinel,
storage, policy_engine, core, config, cli), platform tests,
`pyproject.toml`, systemd unit, config examples. Method: code review
plus reproduction scripts in a lab (temp dirs, fake `/proc`) before
fixing; every finding below was reproduced first, then re-tested.
No Phase 2 capability was activated; Sentinel remains observe-only;
no firewall rules are read or changed; AI has no execution authority.

## Findings (all reproduced before fixing)

| # | Severity | Finding | Status |
|---|---|---|---|
| F1 | High | Tail truncation of `events.jsonl` was NOT detected (chain verified OK after deleting last records) | FIXED: HMAC checkpoint (count+head) |
| F2 | High | Full JSONL rewrite with a fresh self-consistent chain was NOT detected | FIXED vs checkpoint; see residual risk R1 |
| F3 | High | Concurrent writers forked the chain (`prev_hash mismatch`) because each store cached the head | FIXED: flock + head re-read under lock |
| F4 | High | Symlinked `events.jsonl` was followed and the target file overwritten | FIXED: symlinked storage files refused, `O_NOFOLLOW` |
| F5 | Medium | Admin protection ineffective for Sentinel events: admin `root` never matched actor `uid=0` | FIXED: actor normalisation root↔uid=0 |
| F6 | Medium | Duplicate `event_id` silently replaced stored evidence (`INSERT OR REPLACE`) | FIXED: conflicting duplicate refused |
| F7 | Medium | Partial last line (crash mid-write) would be merged into the next append | FIXED: append fails closed on corrupt chain |
| F8 | Medium | Secrets in free text (title/evidence values, `token=...`, Bearer, URL credentials, AWS keys) were stored verbatim | FIXED: value-pattern redaction; verified absent from SQLite+JSONL bytes |
| F9 | Medium | Concurrent first-start crashed (`FileExistsError`, `database is locked`, empty key read) | FIXED: race-tolerant init, busy-timeout, retries |
| F10 | Medium | Auth-log failures re-alerted every scan forever (whole tail recounted); rotation invisible | FIXED: inode+offset tracking, rotation flagged |
| F11 | Low | Watched-file failures were one vague message; baseline corruption would silently re-baseline; inode replacement invisible | FIXED: distinct statuses, corruption reported, inode tracked |
| F12 | Low | Execve image change under same PID+starttime was invisible | FIXED: identity = (starttime, exe, uid, comm) |
| F13 | Low | Resource snapshot claimed success when `/proc` data was unavailable | FIXED: explicit unavailable event |
| F14 | Low | Two daemons could run on one data directory | FIXED: daemon lock, second instance refused (exit 2) |
| F15 | Low | World-writable config was accepted; unsafe data dirs (`/etc` etc.) accepted | FIXED: both refused |
| F16 | Perf | Ingest was O(n²): full chain re-read per append (1000 events = 10.73 s) | FIXED: size-checked fast path, full re-verify on any external change (1000 events = 0.43 s) |
| F17 | Perf | WAL grew unbounded between checkpoints (4.1 MB at 1000 events) | FIXED: autocheckpoint + truncate on close |

## Documented-but-not-executing (honest inventory)

- Policy actions `temporary_restrict` / `quarantine_recommended` are
  decision records only. Nothing restricts or quarantines anything.
- `autonomous=true` changes only whether L3 asks for a human; it
  executes nothing in Phase 1/1.1.
- Modules intelligence, response, forensics, agentguard, identity,
  webguard, firewall_observer, endpoint, api, human: TODO, reported
  as TODO in `status`, never active.
- Earlier product analysis commands still require a model endpoint
  (pre-existing design, conflicts with the master spec; owner
  decision pending). WAF and platform core work offline.
- systemd unit is hardened on paper (no capabilities, `AF_UNIX` only,
  `UMask=0077`, ProtectSystem=strict...) but NOT tested under a real
  systemd/Ubuntu host in this environment.

## Capability status

| Capability | Status |
|---|---|
| Event Schema v1 + redaction | IMPLEMENTED AND TESTED |
| Hash chain (tamper/delete/reorder) | IMPLEMENTED AND TESTED |
| Checkpoint vs truncation/rewrite | IMPLEMENTED AND TESTED (residual R1) |
| Concurrent writers | IMPLEMENTED AND TESTED |
| Storage permissions/symlink/path safety | IMPLEMENTED AND TESTED |
| Sentinel processes/files/auth/resources | IMPLEMENTED AND TESTED (lab + real /proc scan) |
| Sentinel short-lived process capture | NOT IMPLEMENTED (polling; needs eBPF/audit) |
| Policy L0–L3, AI never executable, admin protection | IMPLEMENTED AND TESTED |
| Decision expiry / evidence binding | IMPLEMENTED AND TESTED |
| Daemon single-instance, restart recovery | IMPLEMENTED AND TESTED |
| systemd hardening on real Ubuntu | IMPLEMENTED BUT NOT FULLY VERIFIED |
| Offline operation (no net/endpoint/firewall/auth log) | IMPLEMENTED AND TESTED |
| Firewall Observer | NOT IMPLEMENTED (Phase 5, observe-only) |
| Autonomous response | NOT IMPLEMENTED (by design, Phase 3) |
| Independent audit / pen test | NOT TESTED (requires external party) |

## Test evidence (commands actually run)

```
PYTHONPATH=src python3 -m unittest discover -s tests/security
  Ran 16 tests OK
PYTHONPATH=src python3 -m unittest discover -s tests/integration
  Ran 6 tests OK
PYTHONPATH=src python3 -m unittest tests.test_platform_phase1
  Ran 18 tests OK
PYTHONPATH=src python3 -m unittest discover -s tests
  Ran 380 tests in 30.065s OK   (358 before 1.1; no test weakened)
```

## Performance (measured, this container: Python 3.12.3, 4 CPU,
few visible processes — not a production host claim)

- Real `/proc` scan: median 3.0 ms (2 events/scan here)
- Ingest 1000 events through Core: 0.43 s wall, median latency
  0.41 ms, p95 0.67 ms (includes fsync + checkpoint per event)
- Storage at ~1000 events: JSONL ≈470 KB (≈470 B/event), SQLite
  ≈1.1 MB, WAL ≈1.1 MB before close-checkpoint
- Peak RSS of benchmark process: 28.6 MiB
- False positives: 5 repeated benign lab scans produced zero
  L2/L3 events (integration test). This is a lab result, not a
  measured production false-positive rate.

## Residual risks

See `BLOREX_RISK_REGISTER.md` (R1 checkpoint key on same host,
R2 unauthenticated event source/actor, R3 polling blind spot,
R4 analysis endpoint gate, R5 no real-systemd verification,
R6 local checkout has no `.git`, nothing pushed).
