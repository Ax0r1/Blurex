# Blurex Security Gap Analysis

Audit basis: full source inventory of `src/blurex` (20 modules),
tests, CI, docs and deployment files, reviewed against the 45-section
engineering specification. README claims were not treated as evidence.

## Fixed in this P0 stage

1. **WAF depended on LLM availability** — `blurex waf` refused to start
   without a validated model endpoint. Now the deterministic core runs
   with no endpoint; the model is optional/advisory.
2. **No operating modes** — added MONITOR / DETECTION /
   CONTROLLED_ENFORCEMENT / ENFORCEMENT with a traceable rule registry
   (id, severity, confidence, category, validated flag).
3. **Ambiguous HTTP framing forwarded** — duplicate/conflicting
   Content-Length, CL+TE, invalid header names, over-long targets now
   rejected; chunked request bodies refused instead of forwarded.
4. **Unbounded resources** — rate-limiter keys, campaign/session state,
   duel/event logs and concurrent connections are now capped; socket
   and upstream timeouts tightened to 10s.
5. **Ban identity conflation** — a fingerprint ban also matched by IP,
   punishing unrelated users on shared exits. Scopes are separated.
6. **Silent bad proxy config** — invalid trusted-proxy/owner networks
   were ignored; they now fail startup loudly.
7. **SSRF gaps** — LLM endpoint DNS failure failed open and metadata
   addresses were not explicit; unified `ssrf` policy now covers LLM
   endpoints and the audit webhook, fail-closed.
8. **No tool authorization component** — added deny-by-default
   `authz.ToolAuthorizer` with impact classes and human approval.
9. **Missing detection categories** — command injection, SSTI,
   LFI/RFI, XXE, malformed/over-deep JSON, parameter/path limits.

## Remaining gaps (honest)

### P0 remainder
- HTTP layer is stdlib `BaseHTTPRequestHandler`, not a mature parser.
  No Coraza/CRS or Nginx/HAProxy/Envoy integration, no differential
  smuggling tests against a real origin chain. Do not claim
  smuggling-proof production behaviour.
- Body inspection is 256 KiB by default with explicit oversize and
  full-inspection policies; multipart/archive limits are implemented.
  Unsupported file formats remain explicitly uninspected unless the
  operator requires full inspection, which rejects them without a ban.
- No TLS termination in Blurex itself; deploy behind a TLS terminator.
- Rate limiting/bans/events are single-node in-memory/file state; no
  Redis/shared backend, no HA, no graceful-shutdown testing.
- Secure default deployment artefacts (container hardening, k8s)
  do not exist yet.

### P1
- Multi-agent correlation is heuristic campaign tracking, not a temporal
  event graph; agent identity/provenance is not cryptographically
  verifiable; tool authorizer is a library, not wired to a runtime.
- No threat-intel feed integration (STIX/TAXII/MISP), no tamper-evident
  audit storage, no structured JSON log shipping, no metrics/tracing.
- No multi-tenancy (single-tenant limitation), no enterprise IdP/RBAC
  for management (owner token only), no fuzzing, no SBOM/signing,
  no performance benchmarks, detection quality unmeasured on real
  traffic (no precision/recall evidence).

### P2
- HA/failover, air-gapped packaging, disaster recovery, independent
  penetration test and architecture review, formal verification,
  long-term support process. None started; none claimed.

## Repository / supply chain

CI runs the full unittest suite on Python 3.11/3.12 plus a secret scan.
No runtime dependencies (stdlib only), which removes dependency risk
but also means no mature WAF/parser libraries. Branch protection,
CODEOWNERS, Dependabot, CodeQL, signed releases and SBOM are not
configured — several require repository-owner settings.

## Seven-fix closure (identity, memory, proxy, SSRF, parser, files, bans)

1. Client-supplied account/fingerprint headers are stripped and never
   mint identity; only trusted-code verified account/session/device ids
   can match or earn strong-identity bans, with provenance/confidence.
2. Campaign ids/ips/paths and global collections have independent caps,
   timestamped expiry and `campaign_stats()` monitoring.
3. Origin `X-Forwarded-For` is the validated client IP from trusted-proxy
   resolution; untrusted forwarding/internal headers are overwritten.
4. LLM/webhook outbound calls resolve once and connect only to a
   validated pinned IP, preserving Host/SNI; redirects are refused or
   revalidated per hop. The operator-origin audit fetcher is separate.
5. The stdlib handler is isolated behind strict framing rejection and
   differential socket tests, but is still NOT a mature production
   parser; production topology remains Nginx/HAProxy/Envoy + Coraza.
6. Multipart/archive inspection records fully/partially/uninspected
   coverage; archive expansion, entries, nesting, traversal and parser
   time are bounded, with an explicit full-inspection reject policy.
7. BanStore/Strike storage is bounded, expired records are removed,
   persistence is validated, and lifecycle audit events are recorded.

Remaining honest limits: single-node state, no independent audit/pen
test/certification, deployment artefacts not runtime-validated here,
unsupported archive/file formats are uninspected by design unless the
full-inspection policy rejects them.
