"""The 2-to-1 duel engine: two Blurex defenders per attacking agent.

For every attacking agent identified from observable evidence, Blurex
assigns TWO of its 33 defenders: one containment agent that takes away
the attacker's room to manoeuvre, and one hunting agent that analyses
and tracks it. Assignment is dynamic — matched by role affinity,
prioritised by threat, and load-balanced across the fleet so no
defender is silently overloaded; if attackers outnumber half the
fleet, defenders take a second duel and the report says so plainly.

Every response action is defensive and inside the operator's own
environment (block, quarantine, rate-limit, honeypot diversion, token
revocation). Reversible actions may run automatically; anything
irreversible is flagged as requiring operator approval and is never
executed by Blurex on its own.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .adversary import AttackerAgent, campaign_intent, profile_attackers
from .agents import build_fleet
from .llm import DEFENCE_SYSTEM_PROMPT, LLMProvider, providers_from_env, redact
from .models import Context

# Which defenders contain (take away manoeuvre) and which hunt (analyse)
# each attacker role. IDs refer to the 33-agent fleet.
CONTAINMENT: dict[str, list[str]] = {
    "coordinator": ["03-coordination", "32-response-quarantine", "09-honeypot"],
    "recon": ["01-machine-scan", "09-honeypot", "11-bot-behavior"],
    "exploit": ["02-auto-exploit", "32-response-quarantine", "19-malware-indicators"],
    "credential": ["10-credential-stuffing", "28-cloud-key-abuse", "32-response-quarantine"],
    "impersonation": ["17-operator-impersonation", "29-authority-abuse", "18-coercion-script"],
    "prompt_attack": ["05-prompt-injection", "21-agent-skill-scanner", "20-internal-agent-guard"],
    "persistence": ["25-privilege-escalation", "19-malware-indicators", "32-response-quarantine"],
    "lateral": ["26-lateral-movement", "32-response-quarantine", "25-privilege-escalation"],
    "exfiltration": ["22-exfiltration", "23-dns-anomaly", "32-response-quarantine"],
    "impact": ["27-ransomware-behavior", "32-response-quarantine", "22-exfiltration"],
    "unknown": ["11-bot-behavior", "08-log-forensics", "32-response-quarantine"],
}
HUNTING: dict[str, list[str]] = {
    "coordinator": ["08-log-forensics", "30-threat-intel", "33-soc-report"],
    "recon": ["08-log-forensics", "12-attacker-infrastructure", "30-threat-intel"],
    "exploit": ["08-log-forensics", "06-secret-leak", "30-threat-intel"],
    "credential": ["08-log-forensics", "06-secret-leak", "28-cloud-key-abuse"],
    "impersonation": ["13-callback-endpoint", "14-identity-spoofing", "04-synthetic-operator"],
    "prompt_attack": ["21-agent-skill-scanner", "20-internal-agent-guard", "08-log-forensics"],
    "persistence": ["08-log-forensics", "19-malware-indicators", "30-threat-intel"],
    "lateral": ["08-log-forensics", "24-beaconing", "30-threat-intel"],
    "exfiltration": ["24-beaconing", "23-dns-anomaly", "08-log-forensics"],
    "impact": ["08-log-forensics", "33-soc-report", "30-threat-intel"],
    "unknown": ["08-log-forensics", "30-threat-intel", "31-risk-scoring"],
}

# Defensive actions per attacker role: (action, reversible, manoeuvre denied)
ACTIONS: dict[str, list[tuple[str, bool, str]]] = {
    "coordinator": [
        ("Divert worker traffic into honeypot segment", True, "cannot reach real targets"),
        ("Rate-limit coordination channels at the edge", True, "cannot re-task workers at machine speed"),
    ],
    "recon": [
        ("Block scanner source at WAF/firewall", True, "cannot enumerate further"),
        ("Serve decoy banners and honeypot services", True, "recon data becomes poisoned"),
    ],
    "exploit": [
        ("Virtual-patch the targeted vulnerability (WAF rule)", True, "exploit path closed"),
        ("Quarantine the targeted host segment", True, "no foothold to expand from"),
    ],
    "credential": [
        ("Force MFA step-up and lock sprayed accounts", True, "stolen passwords become useless"),
        ("Revoke active session tokens for targeted users", False, "existing sessions die"),
    ],
    "impersonation": [
        ("Block impersonation infrastructure and forged identities at the gateways", True, "impersonation stops arriving"),
        ("Warn targeted staff with the exact coercion pattern", True, "targets recognise the trick"),
    ],
    "prompt_attack": [
        ("Strip injected instructions at the agent gateway", True, "cannot hijack internal agents"),
        ("Disable the poisoned agent skill pending review", True, "malicious skill cannot run"),
    ],
    "persistence": [
        ("Remove persistence mechanism and snapshot for forensics", False, "cannot survive reboot"),
        ("Isolate host from network except SOC jump host", True, "backdoor unreachable"),
    ],
    "lateral": [
        ("Micro-segment the affected hosts", True, "cannot pivot further"),
        ("Disable compromised service accounts", False, "stolen identity stops working"),
    ],
    "exfiltration": [
        ("Block egress to attacker destinations and DNS tunnels", True, "data cannot leave"),
        ("Throttle and inspect bulk outbound transfers", True, "slow theft becomes visible"),
    ],
    "impact": [
        ("Isolate encrypting hosts immediately", True, "encryption cannot spread"),
        ("Freeze backups read-only and verify restore points", True, "ransom leverage removed"),
    ],
    "unknown": [
        ("Place source under enhanced logging and rate-limit", True, "every move is recorded"),
        ("Divert to honeypot until intent is clear", True, "real assets stay untouched"),
    ],
}


@dataclass
class DuelAssignment:
    attacker: AttackerAgent
    containment_defender: str
    hunting_defender: str
    actions: list[dict[str, Any]] = field(default_factory=list)
    manoeuvres_denied: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "attacker": self.attacker.to_dict(),
            "defenders": {"containment": self.containment_defender,
                          "hunting": self.hunting_defender},
            "ratio": "2 defenders : 1 attacker",
            "actions": self.actions,
            "manoeuvres_denied": self.manoeuvres_denied,
        }


@dataclass
class BattleReport:
    campaign: dict[str, Any]
    assignments: list[DuelAssignment]
    fleet_size: int = 33
    defenders_engaged: int = 0
    overloaded_defenders: list[str] = field(default_factory=list)
    model_analysis: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": "Blurex counter-agent battle",
            "campaign": self.campaign,
            "fleet_size": self.fleet_size,
            "attackers": len(self.assignments),
            "defenders_engaged": self.defenders_engaged,
            "ratio": "2:1" if self.assignments else "n/a",
            "overloaded_defenders": self.overloaded_defenders,
            "assignments": [a.to_dict() for a in self.assignments],
            "model_analysis": self.model_analysis,
        }


def _pick(preferred: list[str], load: dict[str, int], exclude: str) -> str:
    """Least-loaded preferred defender (never the same agent twice)."""
    candidates = [d for d in preferred if d != exclude] or preferred
    return min(candidates, key=lambda d: load.get(d, 0))


def assign_duels(attackers: list[AttackerAgent]) -> BattleReport:
    """Assign two defenders to every attacker, highest threat first."""
    fleet_ids = {a.agent_id for a in build_fleet()}
    load: dict[str, int] = {}
    assignments: list[DuelAssignment] = []
    for attacker in sorted(attackers, key=lambda a: -a.threat):
        containment = _pick([d for d in CONTAINMENT[attacker.role] if d in fleet_ids],
                            load, exclude="")
        hunting = _pick([d for d in HUNTING[attacker.role] if d in fleet_ids],
                        load, exclude=containment)
        load[containment] = load.get(containment, 0) + 1
        load[hunting] = load.get(hunting, 0) + 1
        actions = [{
            "action": action,
            "reversible": reversible,
            "requires_operator_approval": not reversible,
            "scope": "operator environment only",
        } for action, reversible, _ in ACTIONS[attacker.role]]
        assignments.append(DuelAssignment(
            attacker=attacker,
            containment_defender=containment,
            hunting_defender=hunting,
            actions=actions,
            manoeuvres_denied=[denied for _, _, denied in ACTIONS[attacker.role]],
        ))
    overloaded = sorted(d for d, n in load.items() if n > 1)
    return BattleReport(
        campaign=campaign_intent(attackers),
        assignments=assignments,
        defenders_engaged=len(load),
        overloaded_defenders=overloaded,
    )


def battle(ctx: Context, env: dict[str, str] | None = None,
           providers: list[LLMProvider] | None = None,
           use_models: bool = True) -> BattleReport:
    """Full counter-agent battle: profile, duel, optional model reasoning.

    Model reasoning runs only when the operator configured a key; the
    evidence summary sent is redacted first. Without a key the report
    states UNCONFIGURED and the deterministic fleet still fights.
    """
    attackers = profile_attackers(ctx)
    report = assign_duels(attackers)
    if not use_models:
        report.model_analysis = {"status": "disabled by operator"}
        return report
    providers = providers if providers is not None else providers_from_env(env)
    configured = [p for p in providers if p.config.configured]
    if not configured:
        report.model_analysis = {
            "status": "UNCONFIGURED",
            "detail": "No BYOK model key set; deterministic 33-agent fleet only. "
                      "Set BLUREX_OPENAI_API_KEY / BLUREX_ANTHROPIC_API_KEY / "
                      "BLUREX_GEMINI_API_KEY / BLUREX_LLM_API_KEY (+ endpoint) "
                      "to enable model reasoning.",
        }
        return report
    summary = redact(_evidence_summary(ctx, report))
    analyses = []
    for provider in configured:
        choice = provider.choose_model()
        if choice is None:
            analyses.append({"provider": provider.config.name,
                             "status": "no usable model discovered"})
            continue
        try:
            text = provider.chat(DEFENCE_SYSTEM_PROMPT, summary, model=choice.model)
            analyses.append({"provider": provider.config.name,
                             "model": choice.model, "model_source": choice.source,
                             "analysis": text})
        except Exception as exc:  # ProviderError already scrubbed of keys
            analyses.append({"provider": provider.config.name,
                             "model": choice.model, "status": f"failed: {exc}"})
    report.model_analysis = {"status": "configured", "analyses": analyses}
    return report


def _evidence_summary(ctx: Context, report: BattleReport) -> str:
    lines = [f"Campaign: {report.campaign}"]
    for assignment in report.assignments:
        a = assignment.attacker
        lines.append(
            f"Attacker {a.attacker_id}: role={a.role} stage={a.stage} "
            f"intent={a.intent} predicted_next={a.predicted_next_move} "
            f"threat={a.threat} tools={','.join(a.tools) or 'none'} "
            f"evidence={'; '.join(a.evidence)}")
    if ctx.log_lines:
        lines.append("Sample log lines:\n" + "\n".join(ctx.log_lines[:20]))
    if ctx.text:
        lines.append("Message evidence:\n" + ctx.text[:1000])
    return "\n".join(lines)
