"""Deterministic WAF policy: operating modes and traceable rules.

This module is the decision layer between detection (offence labels
produced by the inspectors) and enforcement (allow / block / ban).
It has no LLM dependency: protection must never depend on a model
provider being reachable (spec section 2, principle 1; section 5).

Modes (spec section 8):
- MONITOR: analyse and record events, never block.
- DETECTION: alert with risk evidence, never block.
- CONTROLLED_ENFORCEMENT: block only validated, high-confidence rules.
- ENFORCEMENT: apply configured blocking policies (previous behaviour).

Every rule carries an id, severity, confidence and category so each
blocking decision is traceable to a named rule (principle 2).
"""
from __future__ import annotations

import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class WafMode(str, Enum):
    MONITOR = "monitor"
    DETECTION = "detection"
    CONTROLLED_ENFORCEMENT = "controlled_enforcement"
    ENFORCEMENT = "enforcement"

    @classmethod
    def parse(cls, value: str | "WafMode" | None) -> "WafMode":
        if isinstance(value, cls):
            return value
        if not value:
            return cls.ENFORCEMENT
        key = str(value).strip().lower().replace("-", "_")
        for mode in cls:
            if mode.value == key:
                return mode
        raise ValueError(
            f"unknown WAF mode {value!r}; expected one of "
            + ", ".join(m.value for m in cls))


@dataclass(frozen=True)
class Rule:
    rule_id: str
    offence: str
    description: str
    severity: str          # low | medium | high | critical
    confidence: float      # 0..1, detection confidence, not severity
    category: str
    validated: bool = False  # approved for CONTROLLED_ENFORCEMENT
    version: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {"rule_id": self.rule_id, "offence": self.offence,
                "description": self.description, "severity": self.severity,
                "confidence": self.confidence, "category": self.category,
                "validated": self.validated, "version": self.version}


# Validated = high-confidence, low false-positive rules that may block
# even in CONTROLLED_ENFORCEMENT. Behavioural/heuristic offences stay
# alert-only there, protecting legitimate visitors (owner red line).
_RULES = [
    Rule("BX-WAF-001", "jailbreak", "Prompt-injection / jailbreak attempt",
         "critical", 0.95, "ai-defence", validated=True),
    Rule("BX-WAF-002", "sqli", "SQL injection pattern",
         "critical", 0.90, "injection", validated=True),
    Rule("BX-WAF-003", "xss", "Cross-site scripting pattern",
         "high", 0.90, "injection", validated=True),
    Rule("BX-WAF-004", "path-traversal", "Path traversal / null byte",
         "high", 0.95, "path", validated=True),
    Rule("BX-WAF-005", "scanner-path", "Known scanner / sensitive file path",
         "high", 0.95, "recon", validated=True),
    Rule("BX-WAF-006", "oast-callback", "Out-of-band callback (OAST) indicator",
         "high", 0.90, "exfiltration", validated=True),
    Rule("BX-WAF-007", "body-too-large", "Request body over hard limit",
         "medium", 1.00, "resource", validated=True),
    Rule("BX-WAF-008", "method-not-allowed", "HTTP method not allowlisted",
         "medium", 1.00, "protocol", validated=True),
    Rule("BX-WAF-009", "header-abuse", "Header count/size over hard limit",
         "medium", 1.00, "resource", validated=True),
    Rule("BX-WAF-010", "protocol-anomaly", "Ambiguous/malformed HTTP framing",
         "high", 1.00, "protocol", validated=True),
    Rule("BX-WAF-011", "command-injection", "OS command injection pattern",
         "critical", 0.85, "injection", validated=True),
    Rule("BX-WAF-012", "xxe", "XML external entity declaration",
         "critical", 0.95, "injection", validated=True),
    Rule("BX-WAF-013", "ssti", "Server-side template injection pattern",
         "high", 0.80, "injection"),
    Rule("BX-WAF-014", "lfi-rfi", "Local/remote file inclusion pattern",
         "high", 0.85, "path"),
    Rule("BX-WAF-015", "malformed-json", "Malformed or over-deep JSON body",
         "medium", 1.00, "protocol"),
    Rule("BX-WAF-016", "attack-tooling", "Known attack-tool user agent",
         "medium", 0.80, "recon"),
    Rule("BX-WAF-017", "api-recon", "API documentation / introspection probe",
         "medium", 0.75, "recon"),
    Rule("BX-WAF-018", "sensitive-path-probe", "Sensitive path probe",
         "medium", 0.70, "recon"),
    Rule("BX-WAF-019", "rate-limit", "Per-client rate limit exceeded",
         "medium", 1.00, "abuse"),
    Rule("BX-WAF-020", "session-replay", "Session seen from new IP and UA",
         "high", 0.80, "identity"),
    Rule("BX-WAF-021", "distributed-enumeration",
         "Sequential ID enumeration across sources", "high", 0.80, "abuse"),
    Rule("BX-WAF-022", "distributed-probing",
         "Distributed sensitive-path probing", "high", 0.75, "recon"),
    Rule("BX-WAF-023", "banned", "Source under an active ban",
         "high", 1.00, "identity", validated=True),
    Rule("BX-WAF-024", "geo-fence", "Country fence / VPN-bypass verdict",
         "medium", 0.85, "network"),
    Rule("BX-WAF-025", "virtual-patch", "Audit-confirmed exposed point",
         "high", 0.95, "hardening", validated=True),
    Rule("BX-WAF-026", "missing-user-agent", "Missing User-Agent header",
         "low", 0.40, "anomaly"),
    Rule("BX-WAF-027", "request-too-large", "Request line/headers over limit",
         "medium", 1.00, "resource", validated=True),
    Rule("BX-WAF-028", "too-many-parameters", "Parameter count over limit",
         "medium", 1.00, "resource"),
    Rule("BX-WAF-029", "body-too-large", "Body over size limit",
         "medium", 1.00, "resource", validated=True),
    Rule("BX-WAF-030", "body-inspection-limit",
         "Body beyond full-inspection limit", "medium", 1.00,
         "resource", validated=True),
    Rule("BX-WAF-031", "multipart-missing-boundary",
         "Multipart body without boundary", "medium", 1.00,
         "protocol", validated=True),
    Rule("BX-WAF-032", "multipart-invalid-boundary",
         "Invalid multipart boundary", "medium", 1.00, "protocol",
         validated=True),
    Rule("BX-WAF-033", "multipart-malformed", "Malformed multipart body",
         "medium", 1.00, "protocol", validated=True),
    Rule("BX-WAF-034", "multipart-nested", "Nested multipart body",
         "medium", 1.00, "protocol", validated=True),
    Rule("BX-WAF-035", "multipart-too-many-parts",
         "Multipart part count over limit", "medium", 1.00, "resource",
         validated=True),
    Rule("BX-WAF-036", "multipart-field-too-large",
         "Multipart text field over limit", "medium", 1.00, "resource",
         validated=True),
    Rule("BX-WAF-037", "multipart-file-too-large",
         "Multipart file part over limit", "medium", 1.00, "resource",
         validated=True),
    Rule("BX-WAF-038", "multipart-part-header-too-large",
         "Multipart part headers over limit", "medium", 1.00,
         "resource", validated=True),
    Rule("BX-WAF-039", "multipart-filename-traversal",
         "Multipart filename path traversal", "high", 0.95, "protocol",
         validated=True),
    Rule("BX-WAF-040", "inspection-incomplete",
         "Content not fully inspected under full-inspection policy",
         "medium", 1.00, "resource", validated=True),
    Rule("BX-WAF-041", "archive-malformed",
         "Malformed archive upload", "medium", 1.00, "protocol",
         validated=True),
    Rule("BX-WAF-042", "archive-path-traversal",
         "Archive entry path traversal", "high", 0.95, "path",
         validated=True),
    Rule("BX-WAF-043", "archive-expansion-abuse",
         "Archive expansion over limit", "medium", 1.00, "resource",
         validated=True),
    Rule("BX-WAF-044", "archive-entry-limit",
         "Archive entry count over limit", "medium", 1.00, "resource",
         validated=True),
    Rule("BX-WAF-045", "archive-nesting-limit",
         "Archive nesting over limit", "medium", 1.00, "resource",
         validated=True),
]
RULES: dict[str, Rule] = {r.offence: r for r in _RULES}


def rule_for(offence: str) -> Rule:
    return RULES.get(offence, Rule(
        "BX-WAF-999", offence, "Unregistered offence label",
        "medium", 0.50, "unknown"))


@dataclass
class Decision:
    action: str                 # allow | block
    would_block: bool           # detection said block, mode may allow
    mode: WafMode
    offences: list[str]
    enforced_offences: list[str] = field(default_factory=list)
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: float = field(default_factory=time.time)

    def trace(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "mode": self.mode.value,
            "action": self.action,
            "would_block": self.would_block,
            "rules": [rule_for(o).to_dict() for o in self.offences],
            "enforced_rules": [rule_for(o).rule_id
                               for o in self.enforced_offences],
        }


def decide(mode: WafMode, offences: list[str]) -> Decision:
    """Map detected offences to an enforcement decision for the mode."""
    hard = [o for o in offences if o != "missing-user-agent"]
    if not hard:
        return Decision("allow", False, mode, list(offences))
    if mode in (WafMode.MONITOR, WafMode.DETECTION):
        return Decision("allow", True, mode, list(offences))
    if mode is WafMode.CONTROLLED_ENFORCEMENT:
        enforced = [o for o in hard if rule_for(o).validated]
        if not enforced:
            return Decision("allow", True, mode, list(offences))
        return Decision("block", True, mode, list(offences), enforced)
    return Decision("block", True, mode, list(offences), list(hard))


class EventLog:
    """Bounded in-memory security-event ring (spec: bounded resources)."""

    def __init__(self, capacity: int = 1000) -> None:
        self.capacity = max(1, capacity)
        self._events: deque[dict[str, Any]] = deque(maxlen=self.capacity)

    def record(self, event: dict[str, Any]) -> dict[str, Any]:
        self._events.append(event)
        return event

    def recent(self, limit: int = 100) -> list[dict[str, Any]]:
        return list(self._events)[-max(0, limit):]

    def __len__(self) -> int:
        return len(self._events)
