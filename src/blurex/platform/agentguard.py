"""BLOREX AgentGuard (Phase 4): observable AI-agent activity only.

Agents register identity/origin and allowed tools; tool calls are
validated before execution at this integration point. Agents with
no integration point are unobservable and reported as such -- no
complete-visibility claim. Being an agent is not a threat.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from .events import SecurityEvent

SENSITIVE_TOOLS = {"shell", "exec", "file_write", "file_delete",
                   "network_send", "credential_read"}


@dataclass
class AgentRecord:
    agent_id: str
    origin: str
    allowed_tools: set[str]
    registered_at: float = field(default_factory=time.time)
    calls: int = 0
    denied: int = 0


class AgentGuard:
    def __init__(self) -> None:
        self.agents: dict[str, AgentRecord] = {}
        self.history: list[dict[str, Any]] = []

    def register(self, agent_id: str, origin: str,
                 allowed_tools: set[str]) -> AgentRecord:
        record = AgentRecord(agent_id, origin, set(allowed_tools))
        self.agents[agent_id] = record
        return record

    def validate_tool_call(self, agent_id: str, tool: str,
                           context: str = "") -> tuple[bool, str, SecurityEvent]:
        record = self.agents.get(agent_id)
        if record is None:
            allowed, reason, risk = False, "unregistered agent", 60
        elif tool not in record.allowed_tools:
            allowed, reason, risk = False, "tool not in allowlist", 55
            record.denied += 1
        elif tool in SENSITIVE_TOOLS:
            allowed, reason, risk = True, "sensitive tool, allowed+logged", 35
            record.calls += 1
        else:
            allowed, reason, risk = True, "allowed", 5
            record.calls += 1
        self.history.append({"agent_id": agent_id, "tool": tool,
                             "allowed": allowed, "reason": reason,
                             "at": time.time()})
        event = SecurityEvent(
            module="agentguard", category="agent",
            title=f"Agent tool call {'allowed' if allowed else 'DENIED'}: {tool}",
            risk_score=risk, confidence=0.95, actor=agent_id,
            subject=tool,
            evidence={"agent_id": agent_id, "tool": tool,
                      "reason": reason, "context": context[:500],
                      "origin": record.origin if record else "unknown",
                      "visibility": "integration point only"})
        return allowed, reason, event

    def status(self) -> dict[str, Any]:
        return {"registered_agents": len(self.agents),
                "tool_calls_seen": len(self.history),
                "visibility": "only agents integrated with AgentGuard; "
                              "external agents are unobservable"}
