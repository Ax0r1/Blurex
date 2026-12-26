<p align="center">
  <img src="docs/assets/blurex-vs-artex.svg" alt="Blurex vs ARTEX — 33 defender agents surround 16 attacker agents" width="520">
</p>

<h1 align="center">Blurex — 33 Defensive Agents, Counter-Agent Edition</h1>

<p align="center">
  <a href="https://github.com/Ax0r1/Blurex/actions/workflows/ci.yml"><img src="https://github.com/Ax0r1/Blurex/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Ax0r1/Blurex/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/tests-340%20passing-brightgreen" alt="340 tests passing"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-blue" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/defender%20agents-33-0a66c2" alt="33 defender agents">
  <img src="https://img.shields.io/badge/senior%20blue%20team-12-0a66c2" alt="12-agent senior blue team">
  <img src="https://img.shields.io/badge/dependencies-zero-success" alt="Zero dependencies">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#the-fleet">The 33 agents</a> ·
  <a href="#counter-agent-battle-2-defenders--1-attacker">2-to-1 duel</a> ·
  <a href="docs/COUNTER-ARTEX.md">Counter-ARTEX map</a> ·
  <a href="#senior-blue-team-hardening-assessment-not-penetration-testing">Senior Blue Team</a> ·
  <a href="#status-and-limits-honest">Honest limits</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

**They field an agent team to attack. Blurex fields 33 agents to defend.**

Blurex is a defensive-only, multi-agent security platform built to counter
multi-agent hacking frameworks. It inspects evidence an operator supplies —
attacker tasking text, endpoint URLs, identity headers, logs, event
records and metadata — and
produces an evidence-based risk score from 0 to 100. It never scans,
exploits, or contacts a target. There are no offensive capabilities.

## Principles

- **No verdict without evidence.** Every point of risk names its signal.
- **Honest unconfigured states.** The threat-intel agent reports
  `UNCONFIGURED` until a feed is connected; it never invents a verdict.
- **Zero mandatory dependencies.** Python 3.11+ standard library only.
- **Arabic and English** across the fleet names and the SOC console.

## Quick start

Requirements: Python 3.11 or newer. No packages to install — Blurex runs
on the standard library only.

```sh
git clone https://github.com/Ax0r1/Blurex.git
cd Blurex
PYTHONPATH=src python3 -m blurex agents            # list the 33 agents (no key needed)
PYTHONPATH=src python3 -m blurex models            # BYOK provider status (no key needed)
PYTHONPATH=src python3 -m unittest discover -s tests   # 340 tests (no key needed)
```

The WAF's deterministic core protects **without any model endpoint**:
`blurex waf` starts and enforces with no key at all, in monitor,
detection, controlled-enforcement or enforcement mode
(`--mode`). Analysis, demo, battle, audit and blue-team commands
validate your own model endpoint and refuse — issuing no verdict —
without one. Set your key first (environment variables only, never
in code), then verify it:

```sh
export BLUREX_GEMINI_API_KEY=<redacted>    # or BLUREX_OPENAI_API_KEY /
                                             # BLUREX_ANTHROPIC_API_KEY, or
                                             # BLUREX_LLM_API_KEY + BLUREX_LLM_BASE_URL
PYTHONPATH=src python3 -m blurex models --discover # list + rank endpoint models
PYTHONPATH=src python3 -m blurex demo hostile    # hostile scenario
PYTHONPATH=src python3 -m blurex demo benign     # benign scenario
PYTHONPATH=src python3 -m blurex analyze --text "Planner: assign worker recon-2 in parallel and report back" \
    --url "http://staging-verify-login.xyz/collect?callback=https://webhook.site/x"
PYTHONPATH=src python3 -m blurex analyze --json-file examples/hostile.json --json
PYTHONPATH=src python3 -m blurex battle --json-file examples/artex_simulation.json
```

Open `docs/index.html` for the bilingual SOC console with a live
in-browser evidence analyzer and the full fleet grid.

Protect your own site and assess its hardening:

```sh
# Web shield (WAF) in front of your site
PYTHONPATH=src python3 -m blurex waf --listen 127.0.0.1:8080 --upstream 127.0.0.1:8000

# Country geofence: only AE visitors, foreign/VPN-bypass traffic gets a plain 404
PYTHONPATH=src python3 -m blurex waf --allowed-countries AE --geo-db geo.csv --upstream 127.0.0.1:8000

# Audit your own site's weaknesses and report them to the admin
PYTHONPATH=src python3 -m blurex audit --upstream 127.0.0.1:8000

# Senior Blue Team hardening assessment (not penetration testing)
PYTHONPATH=src python3 -m blurex blueteam --upstream 127.0.0.1:8000 --allowed-countries AE
```

## The fleet

| # | Agent | Category |
|---|-------|----------|
| 01 | Machine Scan Detector | perimeter |
| 02 | Automated Exploit Detector | perimeter |
| 03 | Attacker Coordination Detector | counter-agent |
| 04 | Synthetic Operator Guard | counter-agent |
| 05 | Prompt Injection Guard | ai-defence |
| 06 | Secret Leak Scanner | data |
| 07 | Supply Chain Guard | ai-defence |
| 08 | Log Forensics Analyst | detection |
| 09 | Honeypot & Honeytoken Watch | detection |
| 10 | Credential Stuffing Detector | identity |
| 11 | Bot Behaviour Analyst | identity |
| 12 | Attacker Infrastructure Tracker | counter-agent |
| 13 | Callback Endpoint Guard | counter-agent |
| 14 | Agent Identity Spoofing Guard | counter-agent |
| 15 | Payload Delivery Analyst | counter-agent |
| 16 | Out-of-Band Channel Guard | counter-agent |
| 17 | Operator Impersonation Guard | counter-agent |
| 18 | Coercion Script Analyst | counter-agent |
| 19 | Malware Indicator Analyst | endpoint |
| 20 | Internal AI Agent Guard | ai-defence |
| 21 | Agent Skill Scanner | ai-defence |
| 22 | Data Exfiltration Watch | data |
| 23 | DNS Anomaly Detector | network |
| 24 | Beaconing Detector | network |
| 25 | Privilege Escalation Watch | identity |
| 26 | Lateral Movement Detector | network |
| 27 | Ransomware Behaviour Guard | endpoint |
| 28 | Cloud Key Abuse Watch | cloud |
| 29 | Authority Abuse Detector | counter-agent |
| 30 | Threat Intel Correlator | detection |
| 31 | Risk Scoring Agent | response |
| 32 | Response & Quarantine Planner | response |
| 33 | SOC Report Builder | response |

The counter-agent specialists (03, 04, 12–18, 29) exist for one mission:
defeating multi-agent hacking frameworks. They expose attacker
coordination and worker tasking, synthetic operator personas, staging
and command-and-control infrastructure, callback/tunnel endpoints,
forged agent identities, agent-delivered payloads, out-of-band channel
moves, operator impersonation, coercion scripts and authority abuse —
the human- and identity-facing moves an attacking agent team uses to
obtain access, approvals and data.

## Counter-agent battle (2 defenders : 1 attacker)

Against multi-agent hacking frameworks (ARTEX-style teams), Blurex:

1. **Profiles every attacking agent** from observable evidence only —
   logs, traffic records, tool fingerprints, action sequences, and any
   leaked attacker prompt/chat transcript the operator lawfully holds.
   It infers each agent's role (coordinator, recon, exploit, credential,
   impersonation, prompt-attack, persistence, lateral, exfiltration, impact),
   kill-chain stage, intent, and predicted next move. This is the honest
   meaning of "reading the attacker's brain": Blurex **never intrudes
   into attacker systems** and never contacts a target.
2. **Duels 2-to-1**: each attacker is assigned two of the 33 defenders —
   one containment agent that takes away its room to manoeuvre, one
   hunting agent that tracks and analyses it. Assignment is dynamic,
   threat-prioritised and load-balanced; overload is reported plainly.
3. **Strangles the attack early**: response actions are defensive and
   inside the operator's environment only (block, quarantine,
   rate-limit, honeypot diversion, token revocation). Reversible
   actions may run automatically; irreversible ones require operator
   approval and are never executed by Blurex alone.
4. **Discovers by itself**: recurring indicators in fresh evidence become
   proposed detection rules — inert until the operator approves them.

### BYOK model reasoning (bring your own key + endpoint)

The powerful models defenders use can reason over the battle — only
with the operator's own key, from environment variables only. Keys are
never written to code, logs, reports, or errors; evidence summaries are
redacted before anything is sent. Without a key a provider reports
`UNCONFIGURED` and produces no verdict.

```sh
export BLUREX_OPENAI_API_KEY=...        # OpenAI
export BLUREX_ANTHROPIC_API_KEY=...     # Anthropic Claude
export BLUREX_GEMINI_API_KEY=...        # Google Gemini
export BLUREX_LLM_API_KEY=...           # any OpenAI-compatible endpoint
export BLUREX_LLM_BASE_URL=https://your-gateway.example/v1
# optional overrides: BLUREX_<PROVIDER>_BASE_URL, BLUREX_<PROVIDER>_MODEL
PYTHONPATH=src python3 -m blurex models --discover
```

Model discovery lists what the operator's endpoint actually serves
(`/models`) and ranks models for defensive reasoning itself (strong
reasoners first; embedding/media/small models excluded), with a safe
fallback order when discovery is unavailable.

Simulation: `examples/artex_simulation.json` is a synthetic 8-agent
attacking team (coordinator + 7 workers). No real target was contacted;
the battle report shows each attacker contained by two named defenders.

## Architecture

```
src/blurex/
  models.py          Context, Evidence, AgentResult
  orchestrator.py    fleet consensus scoring (0-100)
  llm.py             BYOK adapters: OpenAI / Claude / Gemini / compatible
  adversary.py       attacker profiling, intent + next-move inference
  duel.py            2-to-1 duel engine + battle report
  discovery.py       self-discovered rules (operator-approved)
  guard.py           anti-jailbreak detection + ban store (owner-safe)
  geofence.py        country fence + VPN/proxy unmasking (owner feed)
  waf.py             web shield: reverse proxy / WAF in front of a site
  policy.py          operating modes + traceable rule registry
  ssrf.py            outbound-destination (SSRF) policy, pinned-IP connect
  authz.py           independent AI tool authorization (deny-by-default)
  correlation.py     multi-agent campaign correlation graph
  agent_identity.py  signed agent identity + provenance, revocation
  file_scan.py       isolated multipart/archive scanning pipeline
  observability.py   structured JSON logs, Prometheus metrics, health
  privacy.py         data minimisation, redaction, retention
  rule_lifecycle.py  rule approval lifecycle with regression gate
  threat_intel.py    offline STIX 2.1 indicators (advisory only)
  artex_counter.py   ARTEX footprint detection -> counter-agent map
  audit.py           owner-site hardening audit + virtual patching
  blueteam.py        senior blue team (manager + 11 specialists)
  cli.py             analyze / demo / agents / battle / models / rules / waf / bans / audit / blueteam
  agents/
    base.py          shared scoring, entropy, periodicity helpers
    perimeter.py     agents 01-09
    identity.py      agents 10-18
    network.py       agents 19-27
    response.py      agents 28-33
docs/index.html      bilingual SOC console (static, responsive)
tests/               340 unittest cases
examples/            sample context JSON
```

Consensus scoring: the strongest agent sets the floor; each additional
independent alert raises the score with diminishing returns. Verdicts:
`clear` < 10, `guarded` >= 10, `suspicious` >= 35, `hostile` >= 65.

## Hardened edition (deterministic core, web shield, anti-jailbreak)

**Deterministic core, LLM optional.** The WAF never depends on a model
provider: `blurex waf` protects with no endpoint configured, and LLM
failure cannot disable it. Operating modes: `monitor` and `detection`
analyse and alert without ever blocking; `controlled_enforcement`
blocks only validated high-confidence rules; `enforcement` (default)
applies the configured blocking policy. Every verdict carries a
traceable rule id, severity and confidence. `analyze`, `demo`,
`battle`, `rules`, `audit` and `blueteam` still validate your endpoint
and refuse without one. See `docs/SECURITY_ARCHITECTURE.md`,
`docs/THREAT_MODEL.md`, `docs/SECURITY_GAP_ANALYSIS.md` and
`docs/IMPLEMENTATION_STATUS.md` for the honest per-feature status.

**Protecting a website.** `blurex waf --listen 127.0.0.1:8080
--upstream 127.0.0.1:8000` runs a defensive reverse proxy / WAF in front
of the site. Every request is checked: ban list, rate limit, method
allowlist, path traversal (including double-encoding), scanner paths,
SQLi, XSS, prompt-injection/jailbreak in path/query/body, attack
tooling, header/body size caps. Clean traffic is forwarded to the
origin; security headers (CSP, nosniff, frame denial, referrer and
permissions policies) are added to every response. Each blocked source
is handed to the 2-to-1 duel engine: two defenders per attacker.

Access Blurex **needs** to protect a site:
- A place in front of the site: DNS pointed at Blurex, or Blurex behind
  the existing reverse proxy / load balancer.
- The origin server address to forward clean traffic to.
- Optionally, a model endpoint key (environment variables only) for
  advisory analysis; the WAF itself needs none.
- Optionally, site logs for the fleet's log-forensics agents.
- Only for response actions beyond edge blocking (token revocation,
  account locks): whatever permission the owner explicitly grants.
  Irreversible actions always require owner approval.

Access Blurex does **not** need: the site's database, source code, user
passwords, or admin credentials.

**Behind proxies / against proxy rotation.** Forwarding headers
(`X-Forwarded-For`, `Forwarded`) are trusted **only** from the
operator's own proxies, configured with `--trusted-proxies CIDR,...`
(or `BLUREX_TRUSTED_PROXIES`); from anyone else they are ignored, so an
attacker cannot frame an innocent IP or hide behind a forged one. With
trusted proxies configured, Blurex walks the chain right-to-left
skipping trusted hops and bans/duels the real client, never the proxy
itself — innocents behind the same proxy or VPN exit are unaffected by
another client's ban. Sequential ID enumeration across rotating exits
is correlated as one campaign even when user-agent/language rotate per
exit. IP-only bans expire after one hour (shared VPN/proxy exits);
verified fingerprint/account/session bans are permanent. Account,
session and device identity are accepted only from a trusted
authentication layer in code; client-supplied `x-blurex-*` identity
headers are stripped and can never ban or impersonate another user.

**Anti-jailbreak and bans.** Jailbreak / prompt-injection attempts
against Blurex or its models (English and Arabic patterns, normalised
against zero-width and encoding tricks) are refused and the offender is
banned immediately; other attack classes ban after repeated strikes.
Bans are identity-separated: a fingerprint ban matches only that fingerprint, an account ban only that account, an IP ban only that IP — shared-exit innocents are not punished for another identity. Honest
limit: a **MAC address is not visible over the internet** — it never
leaves the local network segment — so MAC is recorded only when Blurex
runs inside the owner's LAN and the owner supplies it; on the web, identity is the validated client IP plus only
verified account/session/device identifiers supplied by trusted
code, each kept separate with provenance and confidence. The owner can never be locked
out: `BLUREX_OWNER_IPS` are allowlisted and never banned, and
`blurex bans list|unban` requires the owner token
(`BLUREX_OWNER_TOKEN`).

**Geo-fence and VPN/proxy unmasking (owner-enabled, off by default).**
Installed in one country, Blurex can serve only that country:
`blurex waf --allowed-countries AE --geo-db geo.csv --upstream ...`
(or `BLUREX_ALLOWED_COUNTRIES` / `BLUREX_GEO_DB`). Blurex knows the
server's timezone and suggests the matching country at startup, but
the owner confirms the allowed list — it never fences a site on a
guess. The owner supplies an updatable IP database feed (CSV or JSON
rows `network,country,asn,org,kind`, kind = residential / mobile /
datacenter / hosting / vpn / proxy; refresh the file to update).
Foreign IPs, and IPs whose country is unknown while the fence is on
(fail-closed), receive a plain realistic **404** that never reveals
a geo-fence exists. An in-country IP that is really a VPN/proxy exit
faking the location is scored from independent signals: feed kind,
known VPN/datacenter operator names, browser timezone inconsistent
with the IP country (`X-Blurex-Timezone` header from the site's own
JS beacon), language corroborating a timezone mismatch, spoofed
forwarding headers, and the same device fingerprint appearing from
several countries within an hour. Blocking needs a high confidence
score (>= 70): one weak signal never blocks a genuine in-country
visitor — any browser, any language, expat locale or a travelling
timezone alone all pass (lab: 30/30 legitimate UAE visitors passed,
20/20 foreign and 20/20 VPN-exit requests got 404, 10/10 unknown
failed closed). Owner IPs (`BLUREX_OWNER_IPS`) always bypass.
`--allow-vpn` fences by country only. Honest limit: VPN detection
is **not 100%** — a genuine residential proxy exit inside the
allowed country, used with matching timezone and language, is the
hardest case and may pass. The fence catches datacenter/VPN exits
and careless fakes and raises the cost; it does not prove physical
location, and its quality is bounded by the owner's feed.

**Self-audit.** Blurex's own code was audited for injection, SSRF
(endpoint URL validation, no redirect following, response caps,
private-address refusal), path traversal, key leakage (keys never in
code, logs, reports or errors), unsafe deserialization (JSON only,
strict typed and size-capped inputs), authentication (constant-time
owner token), rate limiting, security headers/CSP, and dependencies
(none — Python standard library only). Findings were fixed and covered
by tests. Honest limit: "100% bug-free" is not a provable claim for any
software; what exists is this audit plus the test suite.


## Counter-ARTEX edition

Built from a read-only study of the public **BaaRai/ARTEX** repository
(community continuation of Autumn-27/ARTEX): planner + concurrent
workers, dual asset/exploration graphs, recording proxy, scanner
toolchain (nmap, nuclei, httpx, katana, ffuf, dalfox, sqlmap, bbot),
skills (api-recon, patch-diff, playwright, cloud-k8s/AD audit), OAST
callbacks, traffic replay, retester, noise governor, multi-LLM
rotation. ARTEX was not run and no code was copied.
`src/blurex/artex_counter.py` detects those footprints in the
defender's own logs and maps every component to two counter agents,
containment, ban and report. Full bilingual map:
[docs/COUNTER-ARTEX.md](docs/COUNTER-ARTEX.md). Footprints resembling
ARTEX do not prove ARTEX.

**For users, companies and governments (BYOK):** Blurex ships with no
key. Each operator sets their own key/endpoint in environment
variables (see BYOK above), validates with
`python3 -m blurex models --discover`, then runs `analyze` or `battle`.
Analysis commands refuse without a validated endpoint and issue no
verdict; the WAF's deterministic core is independent of any model and
protects with no endpoint at all.

## Owner-site audit (find your own weaknesses first)

When Blurex stands in front of a site, it can audit **that site — the
operator's own origin, with the operator's authorization** — using
safe read-only requests only (GET/HEAD/OPTIONS; no exploitation, no
credential guessing, never a third party). It checks: missing security
headers, cookie flags (Secure/HttpOnly/SameSite), TLS/certificate,
publicly accessible sensitive paths (`/.env`, `/.git/config`,
`/backup.sql`, `/admin`, …) with a soft-404 baseline guard against
false alarms, directory listing, version disclosure, open/reflective
CORS, POST forms without CSRF tokens, unauthenticated sequential-ID
enumeration, and error-page leakage. Login rate-limiting cannot be
verified read-only, so it is reported as a manual check, never as a
confirmed weakness. Blurex also audits its own deployment settings
(owner token / owner IP allowlist).

Each finding carries severity, evidence, impact and an exact fix, in
English and Arabic, prioritised without exaggeration. Delivery is
owner-configured: report file, HTTPS webhook, and/or email (SMTP), and
periodic re-audit notifies only about **new** findings.

**Temporary shield (virtual patching):** until the owner fixes a
finding at the origin, Blurex guards that exact point at the edge —
exposed sensitive paths and enumerable record templates return a plain
404 (no ban; owner IPs still pass so the admin can work), missing
headers and cookie flags are added, version/CORS headers are stripped,
and 5xx error bodies are replaced with a generic response. Legitimate
visitors are not blocked.

```sh
python3 -m blurex audit --upstream 127.0.0.1:8000 \
  --report-file blurex-audit-report.md \
  --webhook https://hooks.example.com/audit --interval-hours 24
# or audit automatically when the shield starts:
python3 -m blurex waf --upstream 127.0.0.1:8000 --audit-on-start
```

Lab result: 16/16 planted weaknesses found on a dummy vulnerable site;
on a clean dummy site the only finding was the genuinely missing HSTS
header (0 false positives); with virtual patches live, exposed points
returned 404 while 20/20 legitimate requests passed. The audit sees
only what read-only requests reveal; it is not a penetration test and
does not replace fixing the origin.

## Senior Blue Team (hardening assessment, not penetration testing)

Above the 33-agent fleet and the owner-site audit sits a senior Blue
Team: a manager (BT-00) coordinating eleven specialists — hardening
architect, headers/TLS, authentication & session, access control, API
security, logging/SOC, incident response, geo-fence & anti-VPN,
counter-agent, privacy & data, and standards compliance — each
carrying NIST CSF 2.0, OWASP, CIS Controls and MITRE ATT&CK defensive
knowledge. Specialists claim audit findings in their discipline, add
their own safe read-only hardening checks (security.txt, robots.txt
leaks, login-page caching, SOC/IR readiness, geo-fence state, privacy
impact), and the manager deduplicates, maps every finding to standard
controls, scores the hardening posture, and emits a phased plan
(Phase 0 immediate, Phase 1 this week, Phase 2 this month, manual
checks) for the administrator, in English and Arabic. Defensive only,
owner's own site only; anything unprovable read-only is a manual
check, never a confirmed weakness.

```sh
blurex blueteam --upstream 127.0.0.1:8000 [--allowed-countries AE]
```

Lab result: on the vulnerable dummy site all 16 planted weaknesses
were kept after dedupe (23 findings total, 9 immediate, posture
0/100); on the clean dummy the only confirmed weakness was the
genuinely missing HSTS header (posture 91/100, 0 false weaknesses);
with the plan's virtual patches live, 30/30 legitimate visitors
passed while exposed points returned 404.

## Current engineering status (340 tests)

The deterministic core, P0 hardening and P1 platform work are in:
strict HTTP framing rejection, bounded multipart and archive scanning
with honest inspection coverage, hardened deployment artifacts
(Docker, Compose, Kubernetes, Nginx + Coraza/CRS reference), campaign
correlation, signed agent identity and provenance, deny-by-default
tool authorization, structured logging and metrics, offline STIX
threat intel, rule lifecycle with human approval, privacy/retention
controls, fuzz/property tests, a CycloneDX SBOM, measured benchmarks
and a lab detection-quality report. Seven security fixes are also in:
verified-only identity headers, bounded campaign memory, validated
trusted-proxy client IP forwarding, SSRF/DNS-rebinding pinned-IP
connections, strict parser framing, body/multipart inspection
coverage, and BanStore/strike expiration lifecycle. Per-feature
honest status lives in `docs/IMPLEMENTATION_STATUS.md`; nothing here
is independently audited or production-validated.

## Status and limits (honest)

- Published at https://github.com/Ax0r1/Blurex (MIT).
- The web shield is a single-node reverse proxy on the Python stdlib
  HTTP stack, not a mature production parser; production use wants a
  hardened proxy (Nginx/HAProxy/Envoy, ideally Coraza/CRS) and TLS
  termination in front of it, log shipping, and load testing. Body
  inspection covers the first 256 KiB by default with an honest
  coverage record; archive uploads are scanned in isolation within
  limits and uninspected content is never reported as inspected.
  See the gap analysis.
- No live threat-intel feed is connected yet.
- Threat-intel correlation needs an operator-supplied IOC feed
  (`metadata.ioc_feed`); without one it reports `UNCONFIGURED`.
- Heuristic detection is tested on the bundled suite (340 tests), not on
  real-world traffic; no accuracy claim is made beyond those tests.
- Model reasoning is verified against fake transports in tests, not
  against live provider endpoints; it activates only with the
  operator's key and its output is advisory, never an automatic verdict.
- Intent inference reads observable evidence only; it cannot see inside
  attacker systems and its confidence is reported with every profile.

---

# Blurex — ٣٣ وكيلاً دفاعياً

**هم يرسلون فريق وكلاء للهجوم، وBlurex يرسل ٣٣ وكيلاً للدفاع.**

منصة أمنية دفاعية فقط ضد أطر الاختراق متعددة الوكلاء. تفحص الأدلة التي
يقدمها المشغّل — نصوص تكليف المهاجم وروابط نقاط الاستدعاء وترويسات الهوية والسجلات والأحداث —
وتنتج درجة خطر من ٠ إلى ١٠٠ مدعومة بالأدلة. لا تمسح ولا تستغل ولا تتصل
بأي هدف، ولا توجد فيها أي قدرات هجومية.

- لا حكم بلا دليل؛ كل نقطة خطر تسمي إشارتها.
- وكيل استخبارات التهديدات يظهر «غير مُهيأ» حتى توصيل مصدر بيانات.
- بلا تبعيات إلزامية؛ مكتبة بايثون القياسية فقط.
- واجهة SOC بالعربية والإنجليزية في `docs/index.html`.

## الأسطول: ٣٣ وكيلاً

| # | الوكيل | الفئة |
|---|--------|-------|
| ٠١ | كاشف المسح الآلي | perimeter |
| ٠٢ | كاشف الاستغلال الآلي | perimeter |
| ٠٣ | كاشف تنسيق الوكلاء المهاجمين | counter-agent |
| ٠٤ | حارس المشغّل الاصطناعي | counter-agent |
| ٠٥ | حارس حقن الأوامر | ai-defence |
| ٠٦ | ماسح تسرّب الأسرار | data |
| ٠٧ | حارس سلسلة التوريد | ai-defence |
| ٠٨ | محلّل سجلات الأدلة | detection |
| ٠٩ | مراقب الفخاخ الرقمية | detection |
| ١٠ | كاشف حشو بيانات الدخول | identity |
| ١١ | محلّل سلوك الروبوتات | identity |
| ١٢ | متعقّب بنية المهاجم التحتية | counter-agent |
| ١٣ | حارس نقاط الاستدعاء العكسي | counter-agent |
| ١٤ | حارس انتحال هوية الوكلاء | counter-agent |
| ١٥ | محلّل توصيل الحمولات | counter-agent |
| ١٦ | حارس القنوات خارج النطاق | counter-agent |
| ١٧ | حارس انتحال المشغّل | counter-agent |
| ١٨ | محلّل نصوص الإكراه | counter-agent |
| ١٩ | محلّل مؤشرات البرمجيات الخبيثة | endpoint |
| ٢٠ | حارس وكلاء الذكاء الداخليين | ai-defence |
| ٢١ | ماسح مهارات الوكلاء | ai-defence |
| ٢٢ | مراقب تسرّب البيانات | data |
| ٢٣ | كاشف شذوذ DNS | network |
| ٢٤ | كاشف الاتصالات الدورية | network |
| ٢٥ | مراقب تصعيد الصلاحيات | identity |
| ٢٦ | كاشف الحركة الجانبية | network |
| ٢٧ | حارس سلوك برمجيات الفدية | endpoint |
| ٢٨ | مراقب إساءة مفاتيح السحابة | cloud |
| ٢٩ | كاشف إساءة السلطة | counter-agent |
| ٣٠ | مرابط استخبارات التهديدات | detection |
| ٣١ | وكيل تقييم المخاطر | response |
| ٣٢ | مخطّط الاستجابة والعزل | response |
| ٣٣ | منشئ تقارير مركز العمليات | response |

مهمة الأسطول واحدة: هزيمة أطر الاختراق متعددة الوكلاء وحماية موقع
المالك. لا علاقة له بفحص الرسائل أو المكالمات أو الروابط للمستخدمين.

## معركة ضد الوكلاء (مدافعان مقابل مهاجم واحد)

يُحلّل Blurex كل وكيل مهاجم من الأدلة القابلة للملاحظة فقط — السجلات
وحركة الشبكة وبصمات الأدوات وتسلسل الأفعال وأي نصوص مسرّبة بحوزة
المشغّل قانونياً — فيستنتج دوره ومرحلته ونيته وخطوته التالية المتوقعة.
هذا هو المعنى الصادق لـ«قراءة عقل المهاجم»: لا يقتحم Blurex أنظمة
المهاجم أبداً ولا يتصل بأي هدف. ثم يعيّن لكل مهاجم مدافعَين من الأسطول:
واحد للاحتواء يسلب المهاجم مجال المناورة، وواحد للصيد والتحليل.
إجراءات الاستجابة دفاعية وداخل بيئة المشغّل فقط، وما لا يمكن التراجع
عنه يتطلب موافقة المشغّل. والقواعد التي يكتشفها النظام بنفسه تبقى
خاملة حتى يعتمدها المشغّل.

استدلال النماذج القوية (OpenAI وClaude وGemini وأي نقطة متوافقة) يعمل
فقط بمفتاح المشغّل نفسه من متغيرات البيئة؛ بلا مفتاح تظهر الحالة
«غير مُهيأ» ولا يُختلق أي حكم. يكتشف النظام النماذج التي تقدمها نقطة
المشغّل فعلاً ويرتّبها بنفسه لأغراض الدفاع.

الحالة: منشور في https://github.com/Ax0r1/Blurex برخصة MIT. الوكلاء
يحللون الأدلة المقدمة، ولا ادعاء دقة خارج الاختبارات المرفقة (٣٤٠
اختباراً). استدلال النماذج يعمل بمفتاح المشغّل نفسه فقط.

## النسخة المُحصّنة (نواة حتمية، درع ويب، ضد كسر القيود)

**نواة حتمية، والنموذج اختياري.** درع الويب `blurex waf` يحمي دون أي
نقطة نموذج ودون مفتاح، ولا يعطّله فشل أي مزوّد نماذج. أوامر التحليل
والمعركة والتدقيق والفريق الأزرق تتحقق من نقطة نموذج المشغّل وترفض —
دون إصدار أي حكم — إذا غابت. أوضاع التشغيل: مراقبة وكشف دون حظر،
وإنفاذ مضبوط يحظر القواعد الموثّقة عالية الثقة فقط، وإنفاذ كامل.

**حماية موقع.** يعمل `blurex waf` كبروكسي عكسي دفاعي / جدار حماية تطبيقات
ويب أمام الموقع: يفحص كل طلب (قائمة الحظر، حد المعدل، اجتياز المسارات،
مسارات المسح، حقن SQL، ‏XSS، حقن الأوامر وكسر القيود، أدوات الهجوم، حدود
حجم الترويسات والجسم)، ويمرّر الحركة النظيفة إلى الخادم الأصلي، ويضيف
ترويسات أمان لكل رد. كل مصدر محظور يُسلَّم لمحرك المبارزة: مدافعان مقابل
كل مهاجم.

الوصول الذي **يحتاجه** Blurex لحماية موقع: مكان أمام الموقع (DNS أو
بروكسي عكسي)، عنوان الخادم الأصلي، مفتاح نقطة نموذج من متغيرات البيئة
فقط، وسجلات الموقع اختيارياً. إجراءات الاستجابة بعد الحظر عند الحافة
تحتاج إذن المالك الصريح، وما لا يُتراجع عنه يتطلب موافقته دائماً. ولا
يحتاج Blurex قاعدة بيانات الموقع ولا شيفرته ولا كلمات مرور مستخدميه.

**ضد كسر القيود والحظر.** محاولات كسر القيود أو حقن الأوامر ضد Blurex أو
نماذجه (بالإنجليزية والعربية) تُرفض ويُحظر صاحبها فوراً؛ وبقية الهجمات
تُحظر بعد ضربات متكررة. الحظر مفصول الهوية: حظر البصمة يطابق تلك
البصمة فقط، وحظر الحساب ذلك الحساب فقط، وحظر IP ذلك العنوان فقط، فلا
يُعاقَب بريء يشارك مخرجاً مشتركاً. هوية الحساب والجلسة والجهاز لا
تُقبل إلا من طبقة مصادقة موثوقة في الشيفرة؛ ترويسات `x-blurex-*` التي
يرسلها العميل تُحذف ولا يمكنها حظر مستخدم آخر أو انتحاله. حد صادق: **عنوان MAC غير مرئي عبر الإنترنت** لأنه لا يغادر
الشبكة المحلية؛ يُسجَّل فقط داخل شبكة المالك المحلية إذا زوّده المالك.
المالك لا يُقفل خارجاً أبداً: عناوينه في قائمة السماح ولا تُحظر، وإدارة
الحظر تتطلب رمز المالك.

**تدقيق ذاتي.** دُقّقت شيفرة Blurex نفسها ضد الحقن وSSRF واجتياز
المسارات وتسرّب المفاتيح وفك التسلسل غير الآمن والمصادقة وحد المعدل
وترويسات الأمان والتبعيات (لا تبعيات؛ مكتبة بايثون القياسية فقط)،
وأُصلحت النتائج وغُطّيت باختبارات. حد صادق: «خالٍ من الأخطاء ١٠٠٪» ادعاء
لا يمكن إثباته لأي برنامج؛ الموجود هو هذا التدقيق ومجموعة الاختبارات
(٣٤٠ اختباراً).

**الحصار الجغرافي وكشف VPN/البروكسي (يُفعّله المالك، مغلق افتراضياً).**
إذا ثُبّت Blurex في بلد واحد، يمكنه خدمة ذلك البلد فقط:
`blurex waf --allowed-countries AE --geo-db geo.csv --upstream ...`
يعرف Blurex المنطقة الزمنية للخادم ويقترح البلد المطابق عند البدء، لكن
المالك هو من يؤكد قائمة البلدان المسموحة. يزوّد المالك قاعدة بيانات IP
قابلة للتحديث (CSV أو JSON: ‏network,country,asn,org,kind). العناوين
الأجنبية، والمجهولة البلد أثناء تفعيل الحصار (إغلاق آمن)، تتلقى صفحة
**404** واقعية لا تكشف وجود الحصار. والعنوان داخل البلد الذي هو في
الحقيقة مخرج VPN/بروكسي يزوّر الموقع يُقيَّم بإشارات مستقلة: نوع
السجل في القاعدة، أسماء مشغّلي VPN/مراكز البيانات المعروفة، منطقة
زمنية للمتصفح لا تطابق بلد العنوان، لغة تؤيد عدم تطابق المنطقة
الزمنية، ترويسات تحويل مزوّرة، وبصمة جهاز تظهر من عدة بلدان خلال
ساعة. الحظر يتطلب ثقة عالية (>= ٧٠)؛ إشارة ضعيفة واحدة لا تحظر زائراً
حقيقياً داخل البلد أبداً — أي متصفح وأي لغة يمران. عناوين المالك تتجاوز
الحصار دائماً، وخيار `--allow-vpn` يحصر بالبلد فقط. حد صادق: كشف VPN
**ليس ١٠٠٪**؛ مخرج بروكسي سكني حقيقي داخل البلد المسموح، بمنطقة زمنية
ولغة مطابقتين، هو الحالة الأصعب وقد يمر. الحصار يمسك مخارج مراكز
البيانات وVPN والتزوير المهمل ويرفع الكلفة، ولا يثبت الموقع الجسدي،
وجودته محدودة بجودة قاعدة بيانات المالك.

**تدقيق موقع المالك (اكتشف نقاط ضعفك أولاً).** حين يقف Blurex أمام
موقع، يمكنه تدقيق **ذلك الموقع نفسه — خادم المشغّل الأصلي وبإذنه** —
بطلبات آمنة للقراءة فقط (GET/HEAD/OPTIONS؛ بلا استغلال وبلا تخمين
بيانات اعتماد ولا مسح أي طرف ثالث). يفحص: ترويسات الأمان الغائبة،
خصائص ملفات تعريف الارتباط (Secure/HttpOnly/SameSite)، ‏TLS والشهادة،
المسارات الحساسة المتاحة للعموم (`/.env` و`/.git/config` و`/backup.sql`
و`/admin` وغيرها) مع خط أساس لصفحات 404 الناعمة ضد الإنذارات الكاذبة،
عرض محتويات الأدلة، الإفصاح عن الإصدار، ‏CORS المفتوح/العاكس، نماذج
POST دون رموز CSRF، تعداد المعرفات المتسلسلة دون تسجيل دخول، وتسرّب
صفحات الخطأ. تحديد معدل تسجيل الدخول لا يمكن التحقق منه بالقراءة فقط،
فيُبلَّغ كفحص يدوي لا كنقطة ضعف مؤكدة. ويدقّق Blurex أيضاً إعدادات
نشره نفسه (رمز المالك وقائمة عناوينه).

كل نتيجة تحمل الخطورة والدليل والأثر والإصلاح الدقيق، بالإنجليزية
والعربية، مرتبة بالأولوية دون مبالغة. التسليم بإعداد المالك: ملف
تقرير و/أو ويب هوك HTTPS و/أو بريد (SMTP)، والتدقيق الدوري يُعلم فقط
بالنتائج **الجديدة**.

**درع مؤقت (ترقيع افتراضي):** حتى يصلح المالك النتيجة عند الخادم
الأصلي، يحمي Blurex تلك النقطة بعينها عند الحافة: المسارات الحساسة
المكشوفة وقوالب السجلات القابلة للتعداد ترد 404 عادية (بلا حظر؛
وعناوين المالك تمر ليعمل المدير ويصلح)، وتُضاف الترويسات وخصائص
الكوكيز الغائبة، وتُحذف ترويسات الإصدار وCORS، وتُستبدل أجسام أخطاء
5xx برد عام. الزوار الحقيقيون لا يُحظرون.

نتيجة المختبر: ١٦ من ١٦ نقطة ضعف مزروعة وُجدت في موقع وهمي ضعيف؛ وفي
موقع وهمي نظيف كانت النتيجة الوحيدة غياب HSTS الحقيقي (صفر إنذارات
كاذبة)؛ ومع الترقيع الافتراضي الحي ردّت النقاط المكشوفة 404 بينما مرّ
٢٠ من ٢٠ طلباً حقيقياً. التدقيق يرى ما تكشفه طلبات القراءة فقط؛ ليس
اختبار اختراق ولا يغني عن إصلاح الخادم الأصلي.


الأخصائيون ضد الوكلاء (٠٣ و٠٤ و١٢–١٨ و٢٩) مهمتهم واحدة: هزيمة أطر
الاختراق متعددة الوكلاء. يكشفون تنسيق المهاجمين وتكليف العمال،
والمشغّلين الاصطناعيين، وبنية التجهيز والتحكم، ونقاط الاستدعاء العكسي
والأنفاق، والهويات المزوّرة، والحمولات التي يسلّمها الوكلاء، والانتقال
إلى قنوات خارج النطاق، وانتحال المشغّل، ونصوص الإكراه وإساءة السلطة.

## الفريق الأزرق الأول (تقييم تقوية، ليس اختبار اختراق)

فوق أسطول الوكلاء الـ٣٣ وتدقيق موقع المالك يقف فريق أزرق أول: مدير
(BT-00) ينسّق أحد عشر أخصائياً — مهندس تقوية، ترويسات وTLS، مصادقة
وجلسات، تحكم بالوصول، أمن API، سجلات وSOC، استجابة للحوادث، حصار
جغرافي ومكافحة VPN، مكافحة وكلاء الهجوم، خصوصية وبيانات، وامتثال
للمعايير — يحمل كل منهم علوم NIST CSF 2.0 وOWASP وضوابط CIS وMITRE
ATT&CK الدفاعية. يطالب الأخصائيون بنتائج التدقيق في تخصصهم ويضيفون
فحوص تقوية آمنة للقراءة فقط، والمدير يحذف التكرار ويربط كل نتيجة
بضوابط المعايير ويقيّم درجة الصلابة ويصدر خطة مرحلية للمسؤول
بالإنجليزية والعربية. دفاعي فقط وعلى موقع المالك فقط؛ وما لا يُثبت
بالقراءة فقط فحص يدوي لا نقطة ضعف مؤكدة.

نتيجة المختبر: في الموقع الوهمي الضعيف بقيت نقاط الضعف الـ١٦
المزروعة كلها بعد حذف التكرار (٢٣ نتيجة، ٩ فورية، الصلابة ٠/١٠٠)؛
وفي الموقع النظيف كانت نقطة الضعف المؤكدة الوحيدة غياب HSTS الحقيقي
(الصلابة ٩١/١٠٠، صفر نقاط ضعف كاذبة)؛ ومع الترقيع الافتراضي مرّ
٣٠ من ٣٠ زائراً حقيقياً بينما ردّت النقاط المكشوفة 404.

## الحالة الهندسية الحالية (٣٤٠ اختباراً)

اكتملت النواة الحتمية وتقوية P0 وأعمال منصة P1: رفض صارم لتأطير HTTP
الغامض، فحص محدود للملفات والأرشيفات متعددة الأجزاء مع تسجيل صادق
لتغطية الفحص، مصنوعات نشر مُحصّنة (Docker وCompose وKubernetes ومرجع
Nginx + Coraza/CRS)، ارتباط الحملات متعددة الوكلاء، هوية موقّعة
للوكلاء ومصدرها، تفويض أدوات يرفض افتراضياً، سجلات منظمة ومقاييس،
استخبارات تهديدات STIX دون اتصال، دورة حياة قواعد باعتماد بشري،
ضوابط خصوصية واحتفاظ، اختبارات fuzz وخصائص، قائمة مكونات SBOM،
قياسات أداء فعلية وتقرير جودة كشف مختبري. ودخلت سبعة إصلاحات أمنية:
هوية موثّقة فقط، ذاكرة حملات محدودة، تمرير IP العميل الموثّق عبر
البروكسي الموثوق، اتصالات SSRF مثبّتة على IP موثّق ضد إعادة ربط DNS،
تأطير صارم للمحلّل، تغطية فحص الجسم والملفات، ودورة حياة انتهاء
الحظر والضربات. الحالة الصادقة لكل ميزة في
`docs/IMPLEMENTATION_STATUS.md`؛ لا شيء هنا مدقّق مستقلاً ولا مُثبت
للإنتاج.
