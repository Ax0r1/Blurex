# BLOREX Master Upgrade — Gap Analysis (Phase 0 audit)

Audit date: 2026-12-27. Basis: full local source inventory of
`~/workspace/Blurex` before any change, its test suite, docs and
deployment files. README claims were not treated as evidence.
Backup taken before changes:
`~/workspace/backups/Blurex-pre-BLOREX-upgrade-20261227-1218.tar.gz`
(sha256 `797216ce72f4d20a978f59c5bdb4b0509f45e79f8a2c16513913641df586c008`).

## Naming note (needs owner confirmation)

The existing public project, GitHub repository, package and console are
named **Blurex**. The master specification says **BLOREX**. Phase 1 keeps
the existing public name and package (`blurex`) so links, installs and
the published repository do not break, and uses the specification's
module names inside it. A public rename to BLOREX is a separate owner
decision; it has NOT been done.

## What exists today (verified)

- Language: Python >=3.11, zero third-party runtime dependencies
  (`pyproject.toml`, MIT licence). No Rust/Go/TypeScript code exists;
  no Rust toolchain is installed in this environment, so a Rust rewrite
  could not be built or tested here.
- Baseline test run before changes: **340 tests, OK** (~30 s,
  `PYTHONPATH=src python3 -m unittest discover -s tests`).
- 33-agent heuristic fleet (`agents/`), counter-agent duel 2-to-1
  (`duel.py`, `adversary.py`, `artex_counter.py`), 12-agent senior blue
  team hardening audit (`blueteam.py`, `audit.py`).
- Deterministic WAF/reverse proxy (`waf.py`, ~2,182 lines) that already
  protects with **no LLM endpoint and no internet**, operating modes
  MONITOR/DETECTION/CONTROLLED_ENFORCEMENT/ENFORCEMENT and a traceable
  rule registry (`policy.py`, BX-WAF-001..045).
- Geo-fence + VPN confidence (`geofence.py`), ban store with verified
  identity separation (`guard.py`), agent identity/provenance
  (`agent_identity.py`), deny-by-default tool authorization (`authz.py`),
  correlation (`correlation.py`), offline STIX threat intel
  (`threat_intel.py`, advisory only), rule lifecycle with human approval
  (`rule_lifecycle.py`), privacy/redaction (`privacy.py`), structured
  logging/metrics (`observability.py`), SSRF policy (`ssrf.py`),
  archive/file inspection (`file_scan.py`).
- BYOK LLM layer (`llm.py`): OpenAI/Claude/Gemini/OpenAI-compatible,
  keys from environment only, evidence redacted before sending.
- Deployment artefacts: Dockerfile, compose, k8s, nginx/Coraza
  reference configs (not runtime-validated in this environment).

## Gaps against the master specification

| Spec module | Status before Phase 1 | Evidence / gap |
|---|---|---|
| Core | PARTIAL | `orchestrator.py` coordinates agents only; no module lifecycle, health, config, event bus or offline service core |
| Sentinel | MISSING | No host agent: no process/login/file/service/resource monitoring of the server itself |
| Intelligence | PARTIAL | Heuristic agents + correlation exist for supplied evidence/WAF traffic; no host-behaviour anomaly engine |
| AgentGuard | PARTIAL | Agent identity, tool authorization and duel exist as libraries; no runtime observation of agents/tools on the host, no quarantine |
| WebGuard | PARTIAL | WAF covers HTTP in front of one site; no web-file integrity, session or app-behaviour monitoring |
| Identity | PARTIAL | WAF identity/bans exist; no OS user/session management, no session revocation |
| Policy Engine | PARTIAL | WAF offence→allow/block policy exists; no L0–L3 risk levels, no versioned general policy, no expiry/approval model |
| Response Engine | PARTIAL | WAF block/ban only; no general reversible response actions with audit records |
| Forensics | PARTIAL | Decision traces + bounded in-memory event ring; no durable tamper-evident evidence store or timeline |
| Firewall Observer | MISSING | No firewall detection/reading. (Blurex also never changes firewall rules today — that invariant already holds.) |
| Endpoint Manager | PARTIAL | BYOK exists; no encrypted key store, cost budget, or full-disable switch; analysis commands still refuse to run without an endpoint (conflicts with spec principle 6/7 for those commands; the WAF already complies) |
| Storage | MISSING | No SQLite/JSONL/TOML platform storage; state is JSON ban file + in-memory |
| API | MISSING | No management API |
| Human Interface | PARTIAL | Static SOC console page + CLI; no live dashboard, approvals or reports |
| Executables | PARTIAL | `blurex` CLI only; no `blorexd` daemon, no `blorexctl`, no dashboard service |
| Standalone install | PARTIAL | pip package + container artefacts; no systemd unit, no `/etc` `/var/lib` `/var/log` layout, no Ubuntu LTS installer |

## Security / architecture problems found

1. Analysis commands (`analyze`, `demo`, `battle`, `rules`) are
   fail-closed on a model endpoint. That was an earlier deliberate
   design, but it conflicts with the new spec: detection core must work
   offline and endpoint loss must not stop defence. The WAF already
   complies. Changing the analysis gate is a behaviour change for the
   owner to approve; Phase 1 does not silently change it, and the new
   platform core is offline-first from the start.
2. HTTP layer is stdlib `BaseHTTPRequestHandler`, not a mature parser;
   production still needs Nginx/HAProxy/Envoy + Coraza/CRS and TLS
   termination (already documented, still true).
3. Single-node state only: no shared/HA state, no multi-tenancy.
4. No independent audit, no live-ARTEX-traffic test; lab simulations
   only. Nothing here is production-validated.
5. Local checkout has no `.git` directory, so local changes cannot be
   pushed from this copy until the repository is re-cloned or `.git`
   restored. Phase 1 work is local until then.

## Phase 1 decision

Per spec section 23 (do not rewrite without necessity, preserve existing
capabilities) and because no Rust toolchain exists here to build/test a
rewrite, Phase 1 is implemented in the existing Python codebase as a new
modular platform layer (`src/blurex/platform/`), zero new dependencies,
stdlib only (SQLite, TOML via `tomllib`, JSONL). Rust remains a possible
future port of Sentinel/Core once a toolchain and a migration plan
exist; it is recorded as TODO, not claimed.

Phase 1 scope, exactly as ordered: **Core + Sentinel + Event Schema +
Storage + initial Policy Engine**, with tests. No automatic response
actions, no firewall changes, no dashboard, no AgentGuard runtime yet.
Policy decisions in Phase 1 are records/recommendations only; nothing
executes against the host.
