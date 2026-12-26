"""Independent authorization for AI-agent tool actions (spec 16).

An LLM or agent never authorizes its own tool use. Every tool action
is checked here, outside the model: deny by default, per-agent and
per-tenant allowlists, impact classification, explicit human approval
for high-impact/irreversible actions, bounded timeouts, and an audit
record for every decision (allowed or denied).
"""
from __future__ import annotations

import functools
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable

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


# --------------------------------------------------------------------------
# Runtime enforcement layer.
#
# ToolAuthorizer above only *decides*. The gate below is what runtime code
# (duel/response executors, tool dispatchers) must call so that no tool
# action can run before an allow decision exists: deny by default, the
# wrapped callable is never invoked on a denial, and -- when an identity
# authority is configured -- a signed agent assertion must verify and
# match the request's agent/tenant/tool. Self-asserted identity (a plain
# dict/header claim) is rejected by the authority and therefore here.
# --------------------------------------------------------------------------

class AuthorizationDenied(Exception):
    """Raised before execution when a tool action is not authorized."""

    def __init__(self, decision: AuthzDecision) -> None:
        super().__init__(f"tool action denied: {decision.reason}")
        self.decision = decision


@dataclass
class ExecutionResult:
    decision: AuthzDecision
    value: Any = None
    duration_seconds: float = 0.0
    exceeded_timeout: bool = False


# Free-text duel/response actions mapped to classified authz actions.
# Anything unmapped stays unknown -> high impact -> human approval needed.
_RESPONSE_ACTION_MAP = (
    ("rate-limit", "rate_limit"), ("rate limit", "rate_limit"),
    ("honeypot", "rate_limit"), ("decoy", "rate_limit"),
    ("warn", "notify"), ("notify", "notify"), ("report", "report"),
    ("strip injected", "quarantine"), ("disable the poisoned", "quarantine"),
    ("quarantine", "quarantine"), ("virtual-patch", "quarantine"),
    ("micro-segment", "isolate_host_temporary"),
    ("isolate", "isolate_host_temporary"),
    ("freeze backups", "quarantine"),
    ("force mfa", "revoke_session"), ("revoke", "revoke_token"),
    ("block", "block_ip"), ("throttle", "rate_limit"),
    ("enhanced logging", "report"),
)


def classify_response_action(action_text: str) -> str:
    """Map a duel/response action sentence to an impact-classified verb."""
    text = (action_text or "").strip().lower()
    for needle, verb in _RESPONSE_ACTION_MAP:
        if needle in text:
            return verb
    return "unclassified_response_action"  # high impact until classified


class ToolExecutionGate:
    """Authorize-then-execute wrapper; the only sanctioned tool path.

    ``identity_authority`` is duck-typed (``verify(assertion, ...)`` from
    blurex.agent_identity). When set, every execution must present a
    signed assertion whose agent/tenant/tool match the request; a
    missing, forged, expired or revoked assertion denies execution.
    """

    def __init__(self, authorizer: ToolAuthorizer | None = None,
                 identity_authority: Any = None,
                 require_identity: bool = False) -> None:
        # No authorizer supplied -> empty allowlists -> deny everything.
        self.authorizer = authorizer or ToolAuthorizer()
        self.identity_authority = identity_authority
        self.require_identity = require_identity or \
            identity_authority is not None

    def authorize_or_raise(self, request: ToolRequest,
                           assertion: str | None = None) -> AuthzDecision:
        if self.require_identity:
            if self.identity_authority is None:
                raise AuthorizationDenied(AuthzDecision(
                    False, "identity required but no authority configured",
                    impact_of(request.action)))
            try:
                self.identity_authority.verify(
                    assertion, expected_agent=request.agent_id,
                    expected_tenant=request.tenant,
                    expected_tool=request.tool)
            except Exception as exc:  # IdentityError; reason only
                raise AuthorizationDenied(AuthzDecision(
                    False, f"identity assertion rejected: {exc}",
                    impact_of(request.action))) from None
        decision = self.authorizer.authorize(request)
        if not decision.allowed:
            raise AuthorizationDenied(decision)
        return decision

    def execute(self, request: ToolRequest, fn: Callable[..., Any],
                *args: Any, assertion: str | None = None,
                **kwargs: Any) -> ExecutionResult:
        """Run ``fn`` only after an allow decision; never on denial."""
        decision = self.authorize_or_raise(request, assertion=assertion)
        started = time.monotonic()
        value = fn(*args, **kwargs)
        duration = time.monotonic() - started
        return ExecutionResult(
            decision=decision, value=value, duration_seconds=duration,
            exceeded_timeout=duration > request.timeout_seconds)

    def guarded(self, agent_id: str, tool: str, action: str,
                tenant: str = "", target: str = "",
                timeout_seconds: float = 30.0,
                human_approved: bool = False, approver: str = ""):
        """Decorator form: the wrapped function is a gated tool action.

        A call may pass ``assertion=...`` (consumed by the gate, not
        forwarded) when identity verification is configured.
        """
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            @functools.wraps(fn)
            def wrapper(*args: Any, assertion: str | None = None,
                        **kwargs: Any) -> Any:
                request = ToolRequest(
                    agent_id=agent_id, tool=tool, action=action,
                    tenant=tenant, target=target,
                    timeout_seconds=timeout_seconds,
                    human_approved=human_approved, approver=approver)
                return self.execute(request, fn, *args,
                                    assertion=assertion, **kwargs).value
            return wrapper
        return decorator


def execute_response_actions(
        actions: list[dict[str, Any]], executor: Callable[[dict], Any],
        gate: ToolExecutionGate, agent_id: str, tool: str = "response",
        tenant: str = "", target: str = "",
        human_approved: bool = False, approver: str = "",
        assertion: str | None = None) -> list[dict[str, Any]]:
    """Execute duel/response actions through the gate, one by one.

    A denied action is skipped and reported -- it never reaches
    ``executor`` and never aborts the remaining (possibly legitimate,
    reversible) actions. Irreversible actions additionally require the
    named human approval the authorizer already enforces for high
    impact; without it they are reported as awaiting approval.
    """
    outcomes: list[dict[str, Any]] = []
    for item in actions:
        text = str(item.get("action", ""))
        verb = classify_response_action(text)
        reversible = bool(item.get("reversible", False))
        approved = human_approved and bool(approver)
        request = ToolRequest(
            agent_id=agent_id, tool=tool, action=verb, tenant=tenant,
            target=target or text[:200],
            human_approved=approved if not reversible else human_approved,
            approver=approver)
        if not reversible and not approved:
            outcomes.append({"action": text, "verb": verb,
                             "executed": False,
                             "reason": "irreversible action awaiting "
                                       "named operator approval"})
            continue
        try:
            result = gate.execute(request, executor, item,
                                  assertion=assertion)
        except AuthorizationDenied as denied:
            outcomes.append({"action": text, "verb": verb,
                             "executed": False,
                             "reason": denied.decision.reason})
            continue
        outcomes.append({"action": text, "verb": verb, "executed": True,
                         "reason": result.decision.reason,
                         "value": result.value})
    return outcomes
