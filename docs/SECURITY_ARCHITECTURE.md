# Blurex Security Architecture

Status labels follow the engineering specification: a capability is
only as strong as its evidence. See `IMPLEMENTATION_STATUS.md` for the
per-feature classification and `SECURITY_GAP_ANALYSIS.md` for gaps.
Nothing in this document claims production validation, independent
audit, or certification.

## Layers (current code)

| Layer | Module(s) | Trust boundary / notes |
|---|---|---|
| HTTP edge / reverse proxy | `waf.make_handler`, `_BoundedServer` | Untrusted network input. Ambiguous framing rejected; chunked bodies refused (411); connection cap 128; 10s socket timeout; generic errors, no internals leaked. Built on stdlib `BaseHTTPRequestHandler` — **not** a mature production parser (see gap analysis). |
| Deterministic WAF core | `waf.inspect_request`, `waf.Shield` | No LLM dependency. Method/path/query/header/body inspection, multi-layer decoding, hard size/count limits, behaviour correlation with bounded state. |
| Policy / modes | `policy.WafMode`, `policy.decide`, rule registry | Detection and enforcement are separate. MONITOR/DETECTION never block; CONTROLLED_ENFORCEMENT blocks only validated rules; ENFORCEMENT is the previous default. Every verdict carries event id + rule ids/severity/confidence. |
| Identity | `waf.resolve_client_ip`, `guard.fingerprint` | Forwarding headers honoured only from configured trusted proxies; malformed chains fall back to peer IP. Invalid trusted-proxy config fails startup loudly. |
| Bans | `guard.BanStore` | Identity types separated: fingerprint bans match only fingerprint, account only account, IP only IP. IP-only bans expire in 1h (shared exits); owner IPs never banned; owner token constant-time compared. |
| Rate limiting | `waf.RateLimiter` | Sliding window per client + global; key count capped (10,000) with expiry pruning and oldest-key eviction. Single-node only — no distributed backend. |
| Geo-fence | `geofence.GeoFence` | Owner-enabled, owner-supplied IP feed; foreign/unknown → plain 404, no ban. VPN confidence from independent signals; not proof of location. |
| Agent fleet | `agents/*`, `orchestrator` | 33 heuristic evidence analysers, consensus score 0–100, evidence per point. Heuristics, not measured real-world accuracy. |
| Counter-agent | `adversary`, `duel`, `artex_counter` | Profiles attackers from observable evidence only; 2-to-1 defender assignment; irreversible actions flagged for operator approval, never auto-executed. |
| Rule discovery | `discovery.RuleBook` | AI/evidence-proposed rules are inert until operator approval; corrupt status values reset to pending. |
| Tool authorization | `authz.ToolAuthorizer` | Deny-by-default allowlists per agent/tenant, impact classes, named human approval for high impact, revocation, bounded audit log. Library component; not yet wired into an agent runtime (none exists). |
| SSRF policy | `ssrf.validate_outbound_url` | Scheme allowlist, no URL credentials, private/reserved/link-local/metadata destinations refused, DNS answers validated, optional host allowlist. Used by LLM endpoints and audit webhook. Resolve-once pinned-IP connection with original Host/SNI; redirects refused or revalidated per hop. |
| LLM layer | `llm` | BYOK from environment only, redaction before sending, no redirects, response cap, timeouts, SSRF-validated endpoints. Advisory only; WAF does not depend on it. Analysis commands still require an endpoint by owner policy. |
| Site audit / blue team | `audit`, `blueteam` | Read-only checks of the owner's own site, virtual patching at the edge, bilingual report, webhook (SSRF-checked) / email / file delivery. Not a penetration test. |
| CLI | `cli` | `agents`, `models`, `waf` run without a model key; `analyze`, `demo`, `battle`, `rules`, `audit`, `blueteam` require the operator endpoint. Ban management requires owner token. |

## Data flow

Client → (optional trusted proxy) → Blurex edge → deterministic
inspection → policy decision (mode) → allow to origin / block / plain
404. Blocked sources are profiled for the 2-to-1 duel log. Security
events are kept in a bounded in-memory ring (1,000) with rule traces;
there is no external telemetry and no log shipping yet.

## Secrets

Keys come only from environment variables, are never written to code,
logs, reports or errors, and evidence is redacted before any provider
call. CI runs a secret-pattern scan on every push.

## Deployment honesty

Single-node reverse proxy. Reference production architecture (spec
section 39) puts a hardened Nginx/HAProxy/Envoy + Coraza/CRS in front
and Blurex behind it, starting in MONITOR mode. That integration is
**not implemented** yet; see the gap analysis.
