"""BLOREX Event Schema v1 (Phase 1).

Every module speaks this schema. Events are data, never commands: text
inside an event (including prompt-injection attempts) cannot change
policy or trigger execution. Secrets are redacted before storage.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

SCHEMA_VERSION = 2
SUPPORTED_SCHEMA_VERSIONS = (1, 2)
TRUST_STATUSES = ("unverified", "authenticated", "trusted_local",
                  "ai_advisory", "rejected")
MODULES = {
    "core", "sentinel", "intelligence", "agentguard", "webguard",
    "identity", "policy", "response", "forensics",
    "firewall_observer", "endpoint", "storage", "api", "human",
    "waf", "external",
}
CATEGORIES = {
    "process", "login", "file", "service", "resource", "network",
    "web", "api", "agent", "identity", "policy", "system", "health",
}
# Risk levels from the master specification, section 11.
LEVELS = ("L0", "L1", "L2", "L3")

_SECRET_KEY = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|authorization|cookie|"
    r"private[_-]?key|credential)", re.IGNORECASE)
_MAX_STR = 4096
_SECRET_VALUE = re.compile(
    r"((?:password|passwd|secret|token|api[_-]?key|authorization)"
    r"\s*[=:]\s*)\S+", re.IGNORECASE)
_BEARER = re.compile(r"(Bearer\s+)\S+", re.IGNORECASE)
_URL_CRED = re.compile(r"(://[^:/@\s]+:)[^@\s]+(@)")
_AWS_KEY = re.compile(r"AKIA[0-9A-Z]{16}")
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL)


def redact_text(text: str) -> str:
    """Redact secret-looking values inside free text (titles, cmdlines)."""
    text = _PEM.sub("[redacted private key]", text)
    text = _SECRET_VALUE.sub(r"\1[redacted]", text)
    text = _BEARER.sub(r"\1[redacted]", text)
    text = _URL_CRED.sub(r"\1[redacted]\2", text)
    return _AWS_KEY.sub("[redacted]", text)
_MAX_EVIDENCE_KEYS = 64


def redact(value: Any, _depth: int = 0) -> Any:
    """Recursively redact secret-looking keys and cap sizes."""
    if _depth > 6:
        return "[truncated]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in list(value.items())[:_MAX_EVIDENCE_KEYS]:
            name = str(key)[:200]
            out[name] = "[redacted]" if _SECRET_KEY.search(name) \
                else redact(item, _depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [redact(v, _depth + 1) for v in list(value)[:128]]
    if isinstance(value, str):
        return redact_text(value)[:_MAX_STR]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:_MAX_STR]


def level_for_score(score: int, confidence: float) -> str:
    """Map risk score + evidence confidence to L0..L3.

    L3 (serious, confirmed) requires both a high score and high
    confidence; a loud but unconfirmed signal stays L2 so it can only
    ever earn a temporary, reversible restriction.
    """
    score = max(0, min(100, int(score)))
    confidence = max(0.0, min(1.0, float(confidence)))
    if score >= 85 and confidence >= 0.8:
        return "L3"
    if score >= 60 and confidence >= 0.5:
        return "L2"
    if score >= 25:
        return "L1"
    return "L0"


@dataclass
class SecurityEvent:
    module: str
    category: str
    title: str
    risk_score: int = 0                 # 0..100
    confidence: float = 0.5             # 0..1 evidence confidence
    actor: str = ""                     # user / process / agent identity
    subject: str = ""                   # what was acted on
    evidence: dict[str, Any] = field(default_factory=dict)
    source: str = "local"               # local | ai_advisory | external
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: float = field(default_factory=time.time)
    schema_version: int = SCHEMA_VERSION
    # Schema v2 identity/trust (Phase 2). Claimed identity is what the
    # sender says; authenticated identity is set ONLY by Core after
    # verification. Incoming values of the authenticated/trust fields
    # are never trusted (Core resets them on ingest).
    claimed_actor: str = ""
    authenticated_actor: str = ""
    source_id: str = ""
    source_type: str = ""               # local_module|external|ai|unknown
    trust_status: str = "unverified"
    authentication_method: str = "none"
    integrity_status: str = "unchecked"
    received_at: float = 0.0

    def __post_init__(self) -> None:
        if self.module not in MODULES:
            raise ValueError(f"unknown module {self.module!r}")
        if self.category not in CATEGORIES:
            raise ValueError(f"unknown category {self.category!r}")
        if self.source not in ("local", "ai_advisory", "external"):
            raise ValueError(f"unknown source {self.source!r}")
        self.title = redact_text(str(self.title))[:512]
        self.actor = redact_text(str(self.actor))[:512]
        self.subject = redact_text(str(self.subject))[:1024]
        self.risk_score = max(0, min(100, int(self.risk_score)))
        self.confidence = max(0.0, min(1.0, float(self.confidence)))
        if not isinstance(self.evidence, dict):
            raise ValueError("evidence must be an object")
        self.evidence = redact(self.evidence)
        if not self.claimed_actor:
            self.claimed_actor = self.actor
        self.claimed_actor = redact_text(str(self.claimed_actor))[:512]
        self.authenticated_actor = redact_text(
            str(self.authenticated_actor))[:512]
        self.source_id = str(self.source_id)[:256]
        if self.trust_status not in TRUST_STATUSES:
            raise ValueError(f"unknown trust_status {self.trust_status!r}")
        if not self.source_type:
            self.source_type = {"local": "local_module",
                                "ai_advisory": "ai",
                                "external": "external"}[self.source]
        if not self.received_at:
            self.received_at = self.timestamp

    @property
    def level(self) -> str:
        return level_for_score(self.risk_score, self.confidence)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "module": self.module,
            "category": self.category,
            "title": self.title,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "level": self.level,
            "actor": self.actor,
            "subject": self.subject,
            "evidence": self.evidence,
            "source": self.source,
            "claimed_actor": self.claimed_actor,
            "authenticated_actor": self.authenticated_actor,
            "source_id": self.source_id,
            "source_type": self.source_type,
            "trust_status": self.trust_status,
            "authentication_method": self.authentication_method,
            "integrity_status": self.integrity_status,
            "received_at": self.received_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SecurityEvent":
        if not isinstance(data, dict):
            raise ValueError("event must be a JSON object")
        if int(data.get("schema_version", 1)) not in \
                SUPPORTED_SCHEMA_VERSIONS:
            raise ValueError("unsupported event schema_version")
        return cls(
            module=str(data.get("module", "")),
            category=str(data.get("category", "")),
            title=str(data.get("title", "")),
            risk_score=int(data.get("risk_score", 0)),
            confidence=float(data.get("confidence", 0.5)),
            actor=str(data.get("actor", "")),
            subject=str(data.get("subject", "")),
            evidence=data.get("evidence", {}) or {},
            source=str(data.get("source", "local")),
            event_id=str(data.get("event_id") or uuid.uuid4().hex),
            timestamp=float(data.get("timestamp") or time.time()),
            claimed_actor=str(data.get("claimed_actor")
                              or data.get("actor", "")),
            authenticated_actor=str(data.get("authenticated_actor", "")),
            source_id=str(data.get("source_id", "")),
            source_type=str(data.get("source_type", "")),
            trust_status=str(data.get("trust_status", "unverified")),
            authentication_method=str(
                data.get("authentication_method", "none")),
            integrity_status=str(data.get("integrity_status",
                                          "unchecked")),
            received_at=float(data.get("received_at") or 0),
        )

    def digest(self) -> str:
        """Content digest. Trust/receipt fields are excluded: they are
        assigned by Core after verification and must not invalidate a
        sender signature over the event content."""
        data = self.to_dict()
        for key in ("trust_status", "authenticated_actor",
                    "authentication_method", "integrity_status",
                    "received_at", "source_id", "source_type"):
            data.pop(key, None)
        canonical = json.dumps(data, sort_keys=True,
                               ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
