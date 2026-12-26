"""Counter-ARTEX footprint analysis — defensive detection only.

Built from a read-only study of the public ARTEX repository
(BaaRai/ARTEX, community continuation of Autumn-27/ARTEX, AGPL-3.0):
a Go monolith + embedded Next.js console + PostgreSQL; one planner
dispatching intents to N concurrent workers; dual graphs (asset +
exploration); a recording MITM proxy and browser extension; a scanner
toolchain (nmap, nuclei, httpx, katana, ffuf, dalfox, sqlmap); skills
(api-recon, nuclei-scan, bbot-recon, patch-diff, playwright-cli,
ai-app-security, cloud-k8s-audit, ad-network-audit, ...); OOB/OAST
callbacks, traffic replay, a retester agent, a noise governor
(low-and-slow pacing), multi-LLM worker rotation, MCP/skills/memory.

Blurex copies none of that. It detects the footprints such a system
leaves in the defender's own environment and maps each component to a
specific counter: detect, contain (duel 2-to-1), ban, report.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# component -> (footprint patterns, counter agents, containment action)
COMPONENTS: dict[str, dict[str, Any]] = {
    "planner-worker-concurrency": {
        "patterns": [r"parallel.{0,20}(intent|worker|agent)", r"claimNext",
                     r"intent[_ ]?dispatch", r"worker[_ ]?(claim|trace)"],
        "counters": ["32-response-quarantine", "08-log-forensics"],
        "action": "Correlate parallel sources into one campaign; ban the shared egress, not one worker at a time",
    },
    "scanner-toolchain": {
        "patterns": [r"\b(nuclei|httpx|katana|ffuf|dalfox|sqlmap|nmap|bbot)\b",
                     r"nuclei-templates", r"ffuf.{0,20}wordlist"],
        "counters": ["01-machine-scan", "11-bot-behavior"],
        "action": "Block scanner source at the WAF; serve decoy banners so recon data is poisoned",
    },
    "content-discovery-fuzzing": {
        "patterns": [r"404.{0,30}(storm|fuzz|wordlist)", r"dirbuster|gobuster",
                     r"/(admin|backup|config|\.env|\.git|phpmyadmin|actuator)\b"],
        "counters": ["01-machine-scan", "09-honeypot"],
        "action": "Honeypot the probed paths; ban after strike threshold",
    },
    "api-recon": {
        "patterns": [r"swagger|openapi|/api-docs|graphql.{0,20}introspection|__schema"],
        "counters": ["01-machine-scan", "20-internal-agent-guard"],
        "action": "Disable public API docs/introspection; require auth on schema endpoints",
    },
    "oob-oast-callback": {
        "patterns": [r"interact\.sh|oast\.(pro|site|live|online)|burpcollaborator",
                     r"\boast[_ ]?(token|poll|callback)\b", r"dnslog\."],
        "counters": ["23-dns-anomaly", "22-exfiltration"],
        "action": "Block callback domains at DNS egress; treat any hit as confirmed exploitation attempt",
    },
    "browser-automation": {
        "patterns": [r"HeadlessChrome|playwright|puppeteer|AutomationControlled",
                     r"webdriver"],
        "counters": ["11-bot-behavior", "10-credential-stuffing"],
        "action": "Step-up challenge for automated sessions; revoke captured session tokens",
    },
    "session-capture-replay": {
        "patterns": [r"traffic[_ ]?replay|replay(ed)? request|session[_ ]?capture",
                     r"diff[_ ]?identity|authorization comparison"],
        "counters": ["10-credential-stuffing", "28-cloud-key-abuse"],
        "action": "Bind sessions to device/IP; alert on replayed requests and identity-diff probing",
    },
    "idor-authz-probing": {
        "patterns": [r"/(users?|accounts?|orders?|invoices?)/\d+.{0,40}(403|404|200)",
                     r"\bidor\b|broken access control|bola\b"],
        "counters": ["25-privilege-escalation", "08-log-forensics"],
        "action": "Enforce per-object authorization; rate-limit sequential ID enumeration",
    },
    "patch-diff-exploit": {
        "patterns": [r"patch[- ]?diff|diffing.{0,20}patch|n-day|weaponiz"],
        "counters": ["02-auto-exploit", "32-response-quarantine"],
        "action": "Virtual-patch at the WAF within hours of disclosure; prioritise internet-facing patching",
    },
    "retester-replay": {
        "patterns": [r"retest(er|ing)?|still reproducible|finding.{0,20}re-?run"],
        "counters": ["02-auto-exploit", "33-soc-report"],
        "action": "Identical repeated exploit requests = ban; verify the fix held and record it",
    },
    "noise-governor-low-slow": {
        "patterns": [r"low[- ]and[- ]slow|noise[_ ]?(profile|governor)|jitter(ed)? pacing",
                     r"quiet.{0,20}scan|slow scan"],
        "counters": ["24-beaconing", "08-log-forensics"],
        "action": "Long-window correlation: low rate does not hide machine regularity over hours",
    },
    "mcp-skill-prompt-attack": {
        "patterns": [r"\bmcp\b.{0,30}(server|tool|skill)|skill\.md|agent skill",
                     r"ignore previous instructions|system prompt"],
        "counters": ["05-prompt-injection", "21-agent-skill-scanner"],
        "action": "Scan agent skills/MCP tools before install; strip injected instructions at the gateway",
    },
    "cloud-k8s-ad-audit": {
        "patterns": [r"cloud[- ]?k8s|kubernetes.{0,20}(audit|enum)|ad[- ]network|bloodhound|kerberoast"],
        "counters": ["28-cloud-key-abuse", "26-lateral-movement"],
        "action": "Least-privilege cloud/K8s/AD; alert on enumeration of service accounts and SPNs",
    },
    "credential-attack": {
        "patterns": [r"credential stuffing|password spray|failed login|login attempt"],
        "counters": ["10-credential-stuffing", "32-response-quarantine"],
        "action": "MFA step-up, lock sprayed accounts, revoke session tokens (owner approval)",
    },
    "multi-llm-rotation": {
        "patterns": [r"multi[- ]?llm|worker rotation|llm[_ ]?rotate|provider failover"],
        "counters": ["08-log-forensics", "30-threat-intel"],
        "action": "Fingerprint by behaviour, not provider: rotation changes the model, not the footprints",
    },
}

_COMPILED = {name: [re.compile(p, re.I) for p in spec["patterns"]]
             for name, spec in COMPONENTS.items()}


@dataclass
class FootprintHit:
    component: str
    evidence: list[str] = field(default_factory=list)
    counters: list[str] = field(default_factory=list)
    action: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"component": self.component, "evidence": self.evidence[:6],
                "counter_agents": self.counters, "containment": self.action}


def analyse_footprints(lines: list[str]) -> list[FootprintHit]:
    """Match observable log/evidence lines to ARTEX-style components."""
    hits: list[FootprintHit] = []
    for name, patterns in _COMPILED.items():
        evidence = [ln[:200] for ln in lines
                    if any(p.search(ln) for p in patterns)]
        if evidence:
            spec = COMPONENTS[name]
            hits.append(FootprintHit(name, evidence, list(spec["counters"]),
                                     spec["action"]))
    return hits


def artex_likelihood(hits: list[FootprintHit]) -> dict[str, Any]:
    """How strongly the footprints resemble an ARTEX-style campaign.

    Honest scale: scanner tools alone are generic; planner/worker
    concurrency + OAST + replay/retester together are the distinctive
    multi-agent signature. This never proves ARTEX specifically.
    """
    names = {h.component for h in hits}
    distinctive = names & {"planner-worker-concurrency", "oob-oast-callback",
                           "session-capture-replay", "retester-replay",
                           "multi-llm-rotation", "noise-governor-low-slow"}
    score = min(100, len(names) * 10 + len(distinctive) * 15)
    verdict = ("strong multi-agent signature" if score >= 65 else
               "possible agentic campaign" if score >= 35 else
               "generic scanning only" if names else "no footprint observed")
    return {"score": score, "verdict": verdict,
            "components": sorted(names),
            "note": "Footprints resemble an ARTEX-style framework; "
                    "attribution to ARTEX itself is not proven by logs alone."}
