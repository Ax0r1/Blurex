"""Core data models for Blurex.

Blurex is a defensive-only multi-agent platform. Agents inspect evidence
supplied by the operator (text, URLs, identity headers, logs, event records and
metadata). They never scan, exploit, or contact a target.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class Evidence:
    """One concrete, checkable reason behind a score."""

    signal: str
    detail: str
    weight: int  # points this signal contributes, 0..100

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AgentResult:
    agent_id: str
    name_en: str
    name_ar: str
    category: str
    score: int  # 0..100 risk
    verdict: str  # clear | guarded | suspicious | hostile | unconfigured
    evidence: list[Evidence] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    configured: bool = True

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


def verdict_for(score: int) -> str:
    if score >= 65:
        return "hostile"
    if score >= 35:
        return "suspicious"
    if score >= 10:
        return "guarded"
    return "clear"


@dataclass
class Context:
    """Everything an operator may hand to the agent fleet.

    All fields are optional; an agent that receives no relevant input
    reports score 0 with an explicit "no input" evidence line instead of
    pretending it verified anything.
    """

    text: str = ""                       # tasking / transcript / evidence text
    url: str = ""
    identity_headers: dict[str, str] = field(default_factory=dict)
    log_lines: list[str] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Context":
        """Strict, size-capped construction from untrusted JSON."""
        if not isinstance(data, dict):
            raise ValueError("context must be a JSON object")
        def text(key: str, cap: int) -> str:
            value = data.get(key, "")
            if not isinstance(value, str):
                raise ValueError(f"{key} must be a string")
            return value[:cap]
        headers = data.get("identity_headers", {})
        if not isinstance(headers, dict) or len(headers) > 100:
            raise ValueError("identity_headers must be an object of <=100 entries")
        logs = data.get("log_lines", [])
        if not isinstance(logs, list) or len(logs) > 10000 or \
                not all(isinstance(x, str) for x in logs):
            raise ValueError("log_lines must be a list of <=10000 strings")
        events = data.get("events", [])
        if not isinstance(events, list) or len(events) > 5000 or \
                not all(isinstance(x, dict) for x in events):
            raise ValueError("events must be a list of <=5000 objects")
        metadata = data.get("metadata", {})
        if not isinstance(metadata, dict):
            raise ValueError("metadata must be an object")
        return cls(
            text=text("text", 100000), url=text("url", 8192),
            identity_headers={str(k)[:200]: str(v)[:4096]
                           for k, v in headers.items()},
            log_lines=[x[:4096] for x in logs], events=events,
            metadata=metadata)

    def all_text(self) -> str:
        parts = [self.text, self.url]
        parts.extend(self.log_lines)
        parts.extend(str(v) for v in self.identity_headers.values())
        return "\n".join(p for p in parts if p)
