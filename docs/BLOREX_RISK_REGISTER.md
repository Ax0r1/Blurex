# BLOREX Risk Register (Phase 1.1)

| ID | Risk | Severity | Mitigation in place | Remaining exposure / next step |
|---|---|---|---|---|
| R1 | Attacker with write access to the whole data directory (incl. `checkpoint.key`) can forge JSONL + checkpoint. Hash chain is tamper-evident, NOT tamper-proof | High | HMAC checkpoint, 0600 key, 0700 dir, symlink refusal | Copy checkpoint hash off-host regularly (admin habit or Phase 3 forensics export); consider append-only remote anchor later |
| R2 | Event source authentication implemented in Phase 2 (local HMAC, external envelopes, SO_PEERCRED); residual: compromised key / lying authenticated source can send false events | Medium | Trust caps, AI separation, nothing executable | Key rotation/revocation procedure; mandatory review before Phase 3 response |
| R3 | Polling Sentinel misses short-lived processes between scans | Medium | Configurable interval, exec-change + PID-reuse detection | eBPF / Linux Audit integration (later phase); do not claim full process visibility |
| R4 | Earlier analysis commands still refuse to run without a model endpoint, conflicting with offline-first principle | Medium | WAF + platform core fully offline; conflict documented | Owner decision: relax analysis gate or keep fail-closed |
| R5 | systemd hardening not verified on a real Ubuntu host; `RestrictAddressFamilies=AF_UNIX` etc. could interact with Python runtime | Medium | Unit reviewed, least-privilege defaults | Test on Ubuntu Server LTS VM before any production claim |
| R6 | Local checkout has no `.git`; Phase 1/1.1 exist only locally + backups | Medium | Pre-upgrade and pre-1.1 tar backups with hashes | Re-clone repo, apply changes, push, verify CI |
| R7 | SQLite/JSONL can diverge if crash lands between JSONL append and SQLite commit | Low | `consistency()` reported in status; JSONL is evidence source of truth | Phase 3 forensics: reconciliation/repair tool |
| R8 | Retention pruning SQLite makes counts diverge from JSONL by design | Low | JSONL never truncated; divergence explicit in status | Documented behaviour; admin awareness |
| R9 | Auth-log reading needs group permission (`adm`); without it login monitoring is unavailable | Low | Reported unavailable, never claimed | Grant `adm` group in deployment if wanted |
| R10 | Public name Blurex vs spec name BLOREX unresolved | Low | Existing name kept to avoid breaking links | Owner decision |
| R11 | No independent audit, pen test, or live-ARTEX test | High for claims | Nothing claimed production-validated | External evaluation before marketing/production claims |
