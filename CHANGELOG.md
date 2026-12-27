# Changelog

## Unreleased — Final mission corrections

- Intelligence trust isolation v2 + timestamp NameError fix +
  replay dedup; endpoint SSRF pinned transport; IPC in daemon
  lifecycle; blorex-dashboard entry; venv/PEP668 install;
  AgentGuard/Identity/WebGuard wired into Core. 406 tests green.

## Unreleased — BLOREX Master Completion (Alpha)

- Phase 2.1: intelligence trust isolation, IPC module restriction,
  strict endpoint URL validation + no redirects, key rotation/revocation.
- Phase 3: Response simulation with bound human approval, Forensics.
- Phase 4: AgentGuard tool validation, Identity tracker.
- Phase 5: WebGuard log analysis, read-only Firewall Observer.
- Phase 6: loopback dashboard (real data), completed CLI,
  backup/restore-verify, install/uninstall scripts, SBOM.
- Rust contracts/test vectors (toolchain absent, not claimed).
- 403 tests green.

## Unreleased — BLOREX Phase 2

- Event source authentication: schema v2 claimed vs authenticated
  identity, local HMAC module signing, external signed envelopes with
  replay/expiry rejection, Unix-socket IPC with SO_PEERCRED peer
  identity, AI advisory separation.
- Local Intelligence Engine: correlation, behaviour chains, baseline
  anomaly detection, trust-weighted risk, explainable output, offline.
- Policy Engine v2: trust caps (unverified/AI cannot earn restrictive
  proposals), auditable decisions. Still executes nothing.
- Optional Endpoint Gateway: off by default, env/file key only,
  timeout/retry, prompt-injection flagging, offline fallback.
- systemd unit fixed (hardening keys were after [Install]) and
  runtime-tested on Ubuntu 24.04 with DynamicUser; no-home crash fixed.
- 392 tests green (baseline 380).

## Unreleased — BLOREX Phase 1.1 security hardening

- Audit with reproduced findings F1-F17 (docs/BLOREX_SECURITY_AUDIT.md):
  HMAC checkpoint vs truncation/rewrite, flock-serialised writers,
  symlink refusal, admin uid normalisation, duplicate-evidence
  protection, secret-value redaction, auth-log rotation tracking,
  PID-reuse/exec detection, single-instance daemon, ingest O(n^2) fix.
- tests/security (16) + tests/integration (6); 380 tests green.
- Risk register R1-R11; Phase 2 ready with conditions, autonomous
  response still not implemented.

## Unreleased — BLOREX master upgrade, Phase 1

- Gap analysis of the existing product against the master
  specification (`docs/BLOREX_GAP_ANALYSIS.md`); pre-upgrade backup
  taken before any change.
- New platform layer (`src/blurex/platform/`): Core lifecycle,
  observe-only Sentinel (processes, watched-file hashes, auth-log
  failures, resources), Event Schema v1 with secret redaction,
  SQLite + hash-chained JSONL storage with tamper verification, and
  an initial L0–L3 Policy Engine that records decisions and executes
  nothing. AI advisory output is never executable; admin/recovery
  actors are never auto-restricted; firewall rules are never touched.
- `blorexctl` / `blorexd` entry points, `blurex platform ...` CLI,
  TOML config example and a least-privilege systemd unit.
- 18 new platform tests. Intelligence, Response, Forensics,
  AgentGuard, Identity, WebGuard, Firewall Observer, Endpoint
  Manager, API and dashboard remain TODO (Phases 2–6), not claimed.

## Unreleased — engineering specification completion pass

- Multipart limits and honest body-inspection coverage policy (256 KiB
  full-inspection default; oversize reject/allow-partial; never bans).
- Hardened deployment artefacts: Dockerfile, compose, Kubernetes,
  Nginx + Coraza reference architecture, TLS/air-gapped/HA docs.
- Multi-agent correlation graph, signed agent identity/provenance,
  tool execution authorization gate, structured JSON logging and
  Prometheus metrics with health/readiness.
- Offline STIX 2.1 threat intel (advisory only), rule lifecycle with
  human approval and regression gate, privacy/retention controls.
- Fuzz/property tests, CycloneDX SBOM generator, reproducible WAF
  benchmark and lab detection-quality evaluation.
- Fixes: malformed URL authority and malformed LLM provider responses
  now fail safely instead of raising unexpected exceptions.
- Seven security fixes: verified-only identity headers, bounded
  campaign memory, validated trusted-proxy forwarding, pinned-IP
  SSRF/DNS-rebinding defence, strict HTTP framing isolation,
  archive/file inspection pipeline, BanStore/Strike lifecycle.
- 340 tests green. Independent audit, pen test, certification,
  multi-tenancy, distributed state and signed releases remain
  NOT_IMPLEMENTED and are not claimed.
