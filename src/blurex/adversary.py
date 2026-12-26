"""Reading the attacker's mind — from observable evidence only.

Blurex never intrudes into an attacker's systems. "Reading the brain"
means reconstructing intent from what the operator can lawfully see in
their own environment: logs, traffic records, leaked/exposed attacker
prompts or chat logs supplied by the operator, tool fingerprints, and
the sequence of actions each attacking agent took. From that evidence
Blurex infers each agent's role, the campaign's intent, and the most
likely next move — so the attack can be strangled before the next step.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .models import Context

# Kill-chain stages in order; used for intent + next-move prediction.
STAGES = ["recon", "weaponize", "deliver", "exploit", "install",
          "command_control", "actions_on_objective"]

ROLE_SIGNALS: dict[str, list[str]] = {
    "coordinator": ["assign", "delegate", "worker", "task plan", "orchestrat",
                    "lead agent", "subagent", "report back", "coordinate"],
    "recon": ["scan", "enumerate", "fingerprint", "subdomain", "port ",
              "nmap", "shodan", "censys", "banner grab", "recon"],
    "exploit": ["exploit", "cve-", "payload", "rce", "sqli", "xss",
                "deserial", "auth bypass", "vulnerab"],
    "credential": ["credential stuffing", "password spray", "brute",
                   "failed login", "login attempt", "mfa code", "session token"],
    "impersonation": ["pretext", "impersonat", "synthetic operator",
               "authority abuse", "coercion script", "synthetic operator", "operator impersonation"],
    "prompt_attack": ["ignore previous instructions", "system prompt",
                      "jailbreak", "prompt injection", "skill file"],
    "persistence": ["cron", "scheduled task", "registry run", "backdoor",
                    "webshell", "authorized_keys", "persistence"],
    "lateral": ["lateral", "psexec", "smb", "rdp", "pass-the-hash",
                "pivot", "internal host"],
    "exfiltration": ["exfil", "upload to", "dns tunnel", "data staging",
                     "archive and send", "beacon"],
    "impact": ["ransom", "encrypt files", "wipe", "deface", "ddos",
               "denial of service"],
}

ROLE_STAGE = {
    "coordinator": "weaponize", "recon": "recon", "exploit": "exploit",
    "credential": "exploit", "impersonation": "deliver", "prompt_attack": "deliver",
    "persistence": "install", "lateral": "actions_on_objective",
    "exfiltration": "actions_on_objective", "impact": "actions_on_objective",
    "unknown": "recon",
}

NEXT_MOVE = {
    "recon": "exploit the most promising exposed service",
    "weaponize": "dispatch worker agents against the chosen targets",
    "deliver": "harvest credentials or trigger the payload",
    "exploit": "establish persistence before access is lost",
    "install": "open command-and-control and beacon home",
    "command_control": "move laterally toward valuable data",
    "actions_on_objective": "exfiltrate, encrypt, or destroy — impact is imminent",
}

INTENT_BY_ROLE = {
    "coordinator": "orchestrating a multi-agent campaign",
    "recon": "mapping the attack surface",
    "exploit": "gaining initial access",
    "credential": "taking over accounts",
    "impersonation": "impersonating trusted operators to obtain access or approvals",
    "prompt_attack": "hijacking the operator's own AI agents",
    "persistence": "surviving reboots and detection",
    "lateral": "spreading through the internal network",
    "exfiltration": "stealing data out of the environment",
    "impact": "causing damage or extortion",
    "unknown": "unclear from current evidence",
}

_ACTOR_RE = re.compile(
    r"(?:agent|actor|worker|bot|src|source|ip)[\s:=#\[]*([A-Za-z0-9_.\-]{2,40})",
    re.IGNORECASE)


@dataclass
class AttackerAgent:
    attacker_id: str
    role: str = "unknown"
    stage: str = "recon"
    intent: str = ""
    predicted_next_move: str = ""
    threat: int = 0               # 0..100
    confidence: float = 0.0       # 0..1, evidence-based
    actions: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "attacker_id": self.attacker_id, "role": self.role,
            "stage": self.stage, "intent": self.intent,
            "predicted_next_move": self.predicted_next_move,
            "threat": self.threat, "confidence": round(self.confidence, 2),
            "actions": self.actions[:12], "evidence": self.evidence[:8],
            "tools": self.tools,
        }


_TOOL_RE = re.compile(
    r"\b(nmap|shodan|censys|metasploit|sqlmap|hydra|mimikatz|cobalt strike|"
    r"proxychains|burp|nuclei|ffuf|gobuster|hashcat|john|artex|hexstrike|"
    r"httpx|katana|dalfox|bbot|playwright|puppeteer|interact\.sh|"
    r"cyberstrike\w*|deepseek|gpt-\w+|claude[\w\-]*|gemini[\w\-]*)\b",
    re.IGNORECASE)


def _classify(text: str) -> tuple[str, int, list[str]]:
    low = text.lower()
    best_role, best_hits, best_signals = "unknown", 0, []
    for role, signals in ROLE_SIGNALS.items():
        hits = [s for s in signals if s in low]
        if len(hits) > best_hits:
            best_role, best_hits, best_signals = role, len(hits), hits
    return best_role, best_hits, best_signals


def profile_attackers(ctx: Context) -> list[AttackerAgent]:
    """Group observable evidence into attacking agents and read intent.

    Sources: structured events (actor/agent/source/ip fields), log lines
    carrying an actor tag, and operator-supplied leaked prompt/chat text
    in ``metadata['attacker_transcript']``. Nothing is fetched from, or
    sent to, any attacker system.
    """
    buckets: dict[str, list[str]] = {}

    def add(actor: str, text: str) -> None:
        actor = actor.strip().strip("[]") or "unknown-actor"
        buckets.setdefault(actor, []).append(text)

    for event in ctx.events:
        actor = str(event.get("actor") or event.get("agent")
                    or event.get("source") or event.get("ip") or "")
        description = " ".join(f"{k}={v}" for k, v in event.items())
        if actor:
            add(actor, description)
        elif any(s in description.lower()
                 for signals in ROLE_SIGNALS.values() for s in signals):
            add("unknown-actor", description)

    for line in ctx.log_lines:
        match = _ACTOR_RE.search(line)
        role, hits, _ = _classify(line)
        if match and (hits or "agent" in line.lower()):
            add(match.group(1), line)
        elif hits >= 2:
            add("unknown-actor", line)

    transcript = str(ctx.metadata.get("attacker_transcript", ""))
    for line in transcript.splitlines():
        if not line.strip():
            continue
        match = re.match(r"\s*\[?([A-Za-z0-9_\-]{2,40})\]?\s*[:>]\s*(.*)", line)
        if match:
            add(match.group(1), match.group(2))
        else:
            add("unknown-actor", line)

    attackers: list[AttackerAgent] = []
    for actor, actions in buckets.items():
        joined = "\n".join(actions)
        role, hits, signals = _classify(joined)
        stage = ROLE_STAGE[role]
        # Threat: role severity + volume + stage depth, capped at 100.
        severity = {"impact": 95, "exfiltration": 90, "lateral": 85,
                    "persistence": 80, "exploit": 75, "credential": 70,
                    "prompt_attack": 70, "coordinator": 65, "impersonation": 60,
                    "recon": 45, "unknown": 30}[role]
        threat = min(100, severity + min(15, len(actions) * 2) + hits * 2)
        confidence = min(0.95, 0.25 + 0.15 * hits + 0.05 * min(len(actions), 6))
        if role == "unknown":
            confidence = min(confidence, 0.35)
        attackers.append(AttackerAgent(
            attacker_id=actor, role=role, stage=stage,
            intent=INTENT_BY_ROLE[role],
            predicted_next_move=NEXT_MOVE[stage],
            threat=threat, confidence=confidence,
            actions=actions[:20],
            evidence=[f"role signal: {s}" for s in signals[:5]]
                     + [f"{len(actions)} observed action(s)"],
            tools=sorted({m.lower() for m in _TOOL_RE.findall(joined)}),
        ))
    attackers.sort(key=lambda a: -a.threat)
    return attackers


def campaign_intent(attackers: list[AttackerAgent]) -> dict[str, Any]:
    """Summarise the whole attacking team: shape, depth, likely objective."""
    if not attackers:
        return {"attackers": 0, "shape": "none observed",
                "deepest_stage": None, "likely_objective": "no attacker evidence supplied"}
    roles = sorted({a.role for a in attackers})
    deepest = max(attackers, key=lambda a: STAGES.index(a.stage)).stage
    if any(a.role == "impact" for a in attackers):
        objective = "extortion or destruction"
    elif any(a.role == "exfiltration" for a in attackers):
        objective = "data theft"
    elif any(a.role == "credential" for a in attackers):
        objective = "account takeover"
    elif any(a.role == "coordinator" for a in attackers):
        objective = "coordinated multi-agent intrusion"
    else:
        objective = "initial access"
    shape = ("coordinated multi-agent team" if len(attackers) > 1
             and "coordinator" in roles else
             "multi-agent team" if len(attackers) > 1 else "single agent")
    return {"attackers": len(attackers), "roles": roles, "shape": shape,
            "deepest_stage": deepest, "likely_objective": objective}
