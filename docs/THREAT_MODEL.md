# Blurex Threat Model

Scope: the Blurex WAF edge, deterministic core, agent fleet, LLM
integration, audit/blue-team tooling and CLI, as implemented today.
Defensive only: Blurex never scans, exploits or contacts attacker
systems, and reads attacker intent only from observable evidence.

## Assets

- Protected origin availability and integrity; legitimate visitor access
  (owner red line: never block legitimate visitors).
- Operator secrets (model keys, owner token), ban/audit data, evidence.
- Decision integrity: blocks must be traceable to named rules.

## Adversaries

- Multi-agent AI hacking frameworks (planner + workers, proxy rotation,
  low-and-slow enumeration, OAST callbacks, prompt injection).
- Traditional web attackers (SQLi/XSS/traversal/scanners/credential abuse).
- Malicious or compromised AI agents abusing tools and identities.
- Network attackers spoofing forwarding headers, framing requests
  ambiguously, exhausting connections/memory/keys.
- Poisoned inputs: jailbreak text, malicious tool output, hostile DNS,
  corrupt local state files.

## Threats and current mitigations

| Threat | Mitigation in code | Residual risk |
|---|---|---|
| LLM outage disables protection | Deterministic WAF core; `waf` needs no endpoint; modes separate detection/enforcement | Analysis commands still endpoint-gated by policy |
| Request smuggling / desync | Conflicting/duplicate Content-Length, CL+TE, non-chunked TE rejected; chunked bodies refused (411); invalid header names rejected | Stdlib parser; no differential tests vs origin; not production-parser grade |
| Header/body/parameter exhaustion | Hard caps: path 8KB, headers 60/32KB, params 200, body 1MB, JSON depth 32, inspect window 256 KiB default | Oversize/partial inspection is explicit policy, never claimed full; archive scan limits apply |
| Connection exhaustion / slowloris | 128-connection cap with 503, 10s socket timeout, bounded queues/state | Single node; no L3/L4 DDoS protection |
| Rate-limit key proliferation | Limiter key cap + pruning/eviction; global limiter | In-memory only; multi-instance limits not shared |
| X-Forwarded-For spoofing | Trusted-proxy model, right-to-left chain walk, malformed chain → peer IP | Correctness depends on operator configuring real proxy CIDRs |
| Ban collateral damage | Identity-separated bans; IP bans expire 1h; owner allowlist | Shared-IP attacker still affects same-IP users during the hour |
| SSRF via provider/webhook | `ssrf` policy: scheme, credentials, private/reserved/metadata, DNS validation, allowlist option; pinned-IP connect, SNI preserved, redirects refused/revalidated | Operator-origin fetcher is separate; custom transports remain caller responsibility |
| Prompt injection / jailbreak | Normalised pattern detection, instant ban in enforcement, redaction, advisory-only model output | Pattern-based; cannot catch every injection |
| AI tool abuse | `authz` deny-by-default, impact classes, human approval, revocation, audit | Not wired to a live agent runtime (none exists yet) |
| AI rules self-activating | Proposed rules inert until operator approval; corrupt status → pending | Approval is a single operator action; no quorum |
| Secret leakage | Env-only keys, redaction, no-redirect transport, secret scan in CI, generic errors | Operator must protect their own environment |
| Geo/VPN bypass | Multi-signal confidence, plain 404, fail-closed unknown country | Residential in-country proxy with matching locale may pass |
| False positives harming visitors | MONITOR/DETECTION modes, controlled enforcement, density checks for enumeration, missing-UA never blocks alone | Heuristics unmeasured on real traffic |

## Out of scope / not claimed

L3/L4 volumetric DDoS, TLS interception, endpoint security, identity
provider, multi-tenancy, high availability, compliance certification,
100% detection of any attack class.
