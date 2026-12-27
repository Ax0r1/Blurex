# BLOREX Phase 2 — Intelligence, Policy, Source Authentication

Implemented 2026-12-27. No response execution; Sentinel observe-only;
firewall untouched; AI advisory only; offline-first.

## Architecture
Sentinel --HMAC-signed local events--> Core (trust assignment)
External --signed envelope (nonce+expiry, replay-checked)--> Core
IPC client --Unix socket, SO_PEERCRED peer identity--> Core
Core -> Storage (SQLite + hash-chained JSONL + HMAC checkpoint)
Core -> Intelligence (local correlation/anomaly/risk, explainable)
Core -> Policy Engine v2 (L0-L3 proposals, trust caps, auditable)
Endpoint Gateway (optional, off default) -> AI advisory event only

## Status
| Capability | Status |
|---|---|
| Event schema v2 + claimed vs authenticated identity | IMPLEMENTED AND TESTED |
| Local module HMAC authentication | IMPLEMENTED AND TESTED |
| External signed envelope + replay/expiry | IMPLEMENTED AND TESTED |
| IPC SO_PEERCRED peer identity | IMPLEMENTED AND TESTED |
| AI advisory separation | IMPLEMENTED AND TESTED |
| Intelligence correlation/anomaly/risk/explainability | IMPLEMENTED AND TESTED |
| Policy v2 trust caps + auditable decisions | IMPLEMENTED AND TESTED |
| Endpoint gateway (optional/secure/fallback) | IMPLEMENTED AND TESTED (fake transport; no live provider call) |
| Ubuntu 24.04 + systemd runtime (DynamicUser, hardening) | IMPLEMENTED AND TESTED (transient unit in this environment; full dedicated-user install NOT TESTED) |
| Git history recovery | IMPLEMENTED AND TESTED (remote history located; see BLOREX_GIT_RELEASE.md for push status) |
| Autonomous response | NOT IMPLEMENTED (Phase 3) |
| AgentGuard/WebGuard/Firewall Observer/dashboard | NOT IMPLEMENTED (later phases) |

## Evidence
Baseline 380 tests OK; after Phase 2: 392 tests OK.
Intelligence benchmark (this container): 10 events 0.1ms,
1000 events 3.1ms, 10000 events 31.1ms median; peak RSS 34.0 MiB.
