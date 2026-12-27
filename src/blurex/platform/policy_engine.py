"""BLOREX Policy Engine, initial version (Phase 1).

This is the final authority for whether an action may happen. In
Phase 1 it only *decides and records*; it executes nothing against the
host. Broad autonomous response is explicitly out of scope until
Phase 1 is approved and tested (master spec, final instruction).

Rules that cannot be configured away:
- AI advisory output is never directly executable.
- Dangerous actions always require human approval.
- The administrator / recovery path is never locked out.
- Every decision carries id, reason, evidence reference, policy
  version and an expiry; restrictions are temporary and reversible.
"""
from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .events import SecurityEvent

POLICY_VERSION = 2
POLICY_ID = "blorex-policy"

# Actions the engine may recommend. None of them execute in Phase 1.
ACTIONS = (
    "observe",                    # L0: normal activity
    "alert",                      # L1: unusual, needs review
    "temporary_restrict",         # L2: suspicious, reversible limit
    "quarantine_recommended",     # L3: serious + confirmed
    "human_approval_required",    # dangerous / admin-affecting
)
DANGEROUS_ACTIONS = {
    "stop_critical_service", "delete_file", "mass_permission_change",
    "lock_admin", "disable_firewall", "change_firewall_rules",
}
_DEFAULT_TTL = {"observe": 0, "alert": 3600, "temporary_restrict": 900,
                "quarantine_recommended": 3600,
                "human_approval_required": 3600}


@dataclass
class PolicyDecision:
    event_id: str
    level: str
    action: str
    reason: str
    decision_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: float = field(default_factory=time.time)
    policy_version: int = POLICY_VERSION
    requires_human: bool = False
    executable: bool = False        # Phase 2: still always False
    expires_at: float = 0.0
    evidence_ref: str = ""          # event digest
    policy_id: str = POLICY_ID
    source_trust: str = "unverified"
    risk_score: int = 0
    confidence: float = 0.0
    event_refs: list = field(default_factory=list)
    decision_status: str = "proposed"  # proposed|expired (computed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "level": self.level,
            "action": self.action,
            "reason": self.reason,
            "policy_version": self.policy_version,
            "requires_human": self.requires_human,
            "executable": self.executable,
            "expires_at": self.expires_at,
            "evidence_ref": self.evidence_ref,
            "reversible": True,
            "policy_id": self.policy_id,
            "source_trust": self.source_trust,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "event_refs": self.event_refs or [self.event_id],
            "approval_required": self.requires_human,
            "decision_status": (
                "expired" if self.expires_at
                and self.expires_at <= time.time()
                else self.decision_status),
        }


def _normalise_actor(actor: str) -> set[str]:
    """All spellings of one actor: 'root' and 'uid=0' are the same.
    Sentinel reports uid=N, humans write names; both must match."""
    value = (actor or "").strip().lower()
    forms = {value} if value else set()
    match = re.search(r"uid=(\d+)", value)
    if match:
        forms.add(f"uid={match.group(1)}")
        if match.group(1) == "0":
            forms.add("root")
    if value == "root":
        forms.add("uid=0")
    return forms


def is_valid_decision(decision: dict, now: float | None = None) -> bool:
    """An expired decision is not valid authorisation for anything."""
    expires = float(decision.get("expires_at") or 0)
    if decision.get("action") == "observe":
        return True
    return expires > (time.time() if now is None else now)


def verify_evidence(decision: dict, event: SecurityEvent) -> bool:
    """Decision must be bound to this exact event's digest."""
    return (decision.get("event_id") == event.event_id
            and decision.get("evidence_ref") == event.digest())


class PolicyEngine:
    def __init__(self, admin_actors: set[str] | None = None,
                 autonomous: bool = False) -> None:
        # Actors that must never be locked/restricted (admin + recovery).
        self.admin_actors: set[str] = set()
        for actor in (admin_actors or set()):
            self.admin_actors |= _normalise_actor(actor)
        # autonomous = admin absent, pre-approved policies may act.
        # Phase 1 records decisions either way; execution is Phase 3.
        self.autonomous = bool(autonomous)

    def decide(self, event: SecurityEvent,
               requested_action: str | None = None) -> PolicyDecision:
        level = event.level
        is_admin = bool((_normalise_actor(event.actor)
                         | _normalise_actor(event.claimed_actor)
                         | _normalise_actor(event.authenticated_actor))
                        & self.admin_actors)

        if requested_action in DANGEROUS_ACTIONS:
            return self._make(
                event, "human_approval_required",
                f"dangerous action {requested_action!r} always needs "
                "human approval", requires_human=True)

        if event.source == "ai_advisory" and level in ("L2", "L3"):
            # Model output is an analyst suggestion, never a command.
            return self._make(
                event, "alert",
                "AI advisory downgraded to alert: model output is not "
                "executable without local evidence",
                requires_human=(level == "L3"))

        if is_admin and level in ("L2", "L3"):
            return self._make(
                event, "human_approval_required",
                "administrator/recovery actor is never auto-restricted; "
                "human review required", requires_human=True)

        if event.trust_status in ("unverified", "rejected") \
                and level in ("L2", "L3"):
            # Unverified source + high score is not enough for a
            # restrictive proposal; alert a human instead.
            return self._make(
                event, "alert",
                "unverified source capped at alert: claimed identity "
                "and score alone cannot justify restriction",
                requires_human=(level == "L3"))
        if level == "L3":
            return self._make(
                event, "quarantine_recommended",
                "serious confirmed threat (high score + high "
                "confidence); reversible quarantine recommended",
                requires_human=not self.autonomous)
        if level == "L2":
            return self._make(
                event, "temporary_restrict",
                "suspicious behaviour with sufficient evidence; "
                "temporary reversible restriction")
        if level == "L1":
            return self._make(event, "alert",
                              "unusual behaviour, needs review")
        return self._make(event, "observe", "normal activity")

    def _make(self, event: SecurityEvent, action: str, reason: str,
              requires_human: bool = False) -> PolicyDecision:
        now = time.time()
        ttl = _DEFAULT_TTL.get(action, 3600)
        return PolicyDecision(
            event_id=event.event_id, level=event.level, action=action,
            reason=reason, timestamp=now, requires_human=requires_human,
            executable=False,  # Phase 2 executes nothing, by design
            expires_at=(now + ttl) if ttl else 0.0,
            evidence_ref=event.digest(),
            source_trust=event.trust_status,
            risk_score=event.risk_score, confidence=event.confidence,
            event_refs=[event.event_id])
