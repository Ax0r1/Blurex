"""Independent authorization for AI-agent tool actions (spec 16).

An LLM or agent never authorizes its own tool use. Every tool action
is checked here, outside the model: deny by default, per-agent and
per-tenant allowlists, impact classification, explicit human approval
for high-impact/irreversible actions, bounded timeouts, and an audit
record for every decision (allowed or denied).
"""
from __future__ import annotations

import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Any

# Impact classes. Anything not listed is treated as high impact.
LOW_IMPACT = {"read", "search", "list", "analyse", "analyze", "report",
              "notify", "rate_limit", "block_ip_temporary"}
MEDIUM_IMPACT = {"quarantine", "revoke_session", "revoke_token",
                 "block_ip", "open_ticket", "isolate_host_temporary"}
HIGH_IMPACT = {"delete", "delete_data", "modify_production",
               "change_permissions", "disable_security_control",
               "execute_privileged", "export_sensitive", "financial",
               "unban", "approve_rule", "deploy"}


def impact_of(action: str) -> str:
    name = (action or "").strip().lower()
    if name in LOW_IMPACT:
        return "low"
    if name in MEDIUM_IMPACT:
        return "medium"
    return "high"  # unknown actions are high impact until classified


@dataclass
class ToolRequest:
    agent_id: str
    tool: str
    action: str
    tenant: str = ""
    target: str = ""
    timeout_seconds: float = 30.0
    human_approved: bool = False
    approver: str = ""


@dataclass
class AuthzDecision:
    allowed: bool
    reason: str
    impact: str
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {"allowed": self.allowed, "reason": self.reason,
                "impact": self.impact, "event_id": self.event_id,
                "timestamp": self.timestamp}


class ToolAuthorizer:
    """Deny-by-default tool authorization with bounded audit log."""

    def __init__(self, allowlist: dict[str, set[str]] | None = None,
                 tenant_allowlist: dict[str, set[str]] | None = None,
                 max_timeout: float = 120.0,
                 audit_capacity: int = 1000) -> None:
        # agent_id -> allowed tools; "*" agent key applies to all agents
        self.allowlist = {k: set(v) for k, v in (allowlist or {}).items()}
        self.tenant_allowlist = {k: set(v) for k, v in
                                 (tenant_allowlist or {}).items()}
        self.max_timeout = max_timeout
        self._audit: deque[dict[str, Any]] = deque(
            maxlen=max(1, audit_capacity))
        self._revoked_tools: set[str] = set()
        self._revoked_agents: set[str] = set()

    def revoke_tool(self, tool: str) -> None:
        self._revoked_tools.add(tool)

    def revoke_agent(self, agent_id: str) -> None:
        self._revoked_agents.add(agent_id)

    def authorize(self, request: ToolRequest) -> AuthzDecision:
        impact = impact_of(request.action)
        decision = self._decide(request, impact)
        self._audit.append({
            "event_id": decision.event_id, "timestamp": decision.timestamp,
            "agent_id": request.agent_id, "tool": request.tool,
            "action": request.action, "tenant": request.tenant,
            "target": request.target[:200], "impact": impact,
            "allowed": decision.allowed, "reason": decision.reason,
            "approver": request.approver if request.human_approved else "",
        })
        return decision

    def _decide(self, req: ToolRequest, impact: str) -> AuthzDecision:
        if not req.agent_id or not req.tool or not req.action:
            return AuthzDecision(False, "missing agent/tool/action", impact)
        if req.agent_id in self._revoked_agents:
            return AuthzDecision(False, "agent revoked", impact)
        if req.tool in self._revoked_tools:
            return AuthzDecision(False, "tool revoked", impact)
        if req.timeout_seconds <= 0 or req.timeout_seconds > self.max_timeout:
            return AuthzDecision(False, "timeout outside allowed bounds",
                                 impact)
        agent_tools = self.allowlist.get(req.agent_id, set()) | \
            self.allowlist.get("*", set())
        if req.tool not in agent_tools:
            return AuthzDecision(False, "tool not allowlisted for agent",
                                 impact)
        if self.tenant_allowlist:
            tenant_tools = self.tenant_allowlist.get(req.tenant, set())
            if req.tool not in tenant_tools:
                return AuthzDecision(False, "tool not allowlisted for tenant",
                                     impact)
        if impact == "high" and not (req.human_approved and req.approver):
            return AuthzDecision(
                False, "high-impact action requires named human approval",
                impact)
        return AuthzDecision(True, "allowlisted; impact policy satisfied",
                             impact)

    def audit_log(self, limit: int = 100) -> list[dict[str, Any]]:
        return list(self._audit)[-max(0, limit):]
