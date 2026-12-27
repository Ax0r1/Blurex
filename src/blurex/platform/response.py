"""BLOREX Response Engine (Phase 3): simulation + approval workflow.

The only component allowed to execute approved state-changing
actions -- and in this Alpha it executes NONE: every action is
simulated, validated, approval-bound, expiring and audited.
Real execution stays disabled by default and is not implemented
for dangerous actions. Rollback plans are produced and validated
as plans, never silently applied.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

ALLOWED_ACTIONS = ("observe", "alert", "propose_restrict",
                   "propose_quarantine", "preserve_evidence")
DANGEROUS = ("delete_file", "stop_critical_service", "broad_permission_change",
             "block_admin", "change_firewall")


@dataclass
class ResponseAction:
    action: str
    target: str
    decision_id: str
    reason: str
    level: str = "L1"
    action_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + 900)
    status: str = "proposed"  # proposed|approved|simulated|rejected|expired
    rollback_plan: str = ""

    def binding_digest(self) -> str:
        payload = json.dumps(
            {"action": self.action, "target": self.target,
             "decision_id": self.decision_id, "level": self.level,
             "expires_at": self.expires_at},
            sort_keys=True).encode()
        return hashlib.sha256(payload).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {**self.__dict__, "binding_digest": self.binding_digest(),
                "executable": False, "mode": "simulation"}


@dataclass
class Approval:
    action_id: str
    binding_digest: str
    approver: str
    approved_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + 900)


class ResponseEngine:
    def __init__(self, admin_targets: set[str] | None = None) -> None:
        self.admin_targets = {a.lower() for a in (admin_targets or {"root"})}
        self.actions: dict[str, ResponseAction] = {}
        self.approvals: dict[str, Approval] = {}
        self.audit: list[dict[str, Any]] = []

    def _log(self, kind: str, detail: dict) -> None:
        self.audit.append({"kind": kind, "at": time.time(), **detail})

    def propose(self, action: str, target: str, decision: dict,
                reason: str) -> ResponseAction:
        if action in DANGEROUS:
            raise ValueError(f"dangerous action {action!r} is never "
                             "available to the response engine")
        if action not in ALLOWED_ACTIONS:
            raise ValueError(f"unknown action {action!r}")
        if decision.get("executable"):
            raise ValueError("decision claims executability; refused")
        level = str(decision.get("level", "L1"))
        item = ResponseAction(
            action=action, target=target,
            decision_id=str(decision.get("decision_id", "")),
            reason=reason, level=level,
            rollback_plan=(f"simulation only; if ever executed, revert "
                           f"{action} on {target} and verify admin "
                           "access before closing"))
        self.actions[item.action_id] = item
        self._log("proposed", {"action_id": item.action_id,
                               "action": action, "target": target})
        return item

    def requires_approval(self, item: ResponseAction) -> bool:
        return (item.level in ("L2", "L3")
                or item.target.lower() in self.admin_targets
                or item.action.startswith("propose_"))

    def approve(self, action_id: str, approver: str,
                binding_digest: str) -> Approval:
        item = self.actions[action_id]
        if time.time() > item.expires_at:
            item.status = "expired"
            raise ValueError("action expired; approval refused")
        if binding_digest != item.binding_digest():
            raise ValueError("approval not bound to this exact action/"
                             "target/parameters")
        if not approver or approver.lower() in ("ai", "ai_advisory",
                                                "model"):
            raise ValueError("approver must be an authenticated human")
        approval = Approval(action_id, binding_digest, approver)
        self.approvals[action_id] = approval
        item.status = "approved"
        self._log("approved", {"action_id": action_id,
                               "approver": approver})
        return approval

    def simulate(self, action_id: str) -> dict[str, Any]:
        item = self.actions[action_id]
        if time.time() > item.expires_at:
            item.status = "expired"
            return {"action_id": action_id, "result": "expired",
                    "executed": False}
        if self.requires_approval(item):
            approval = self.approvals.get(action_id)
            if approval is None or time.time() > approval.expires_at \
                    or approval.binding_digest != item.binding_digest():
                return {"action_id": action_id,
                        "result": "approval_required", "executed": False}
        if item.target.lower() in self.admin_targets and \
                item.action != "alert":
            return {"action_id": action_id,
                    "result": "admin_target_protected", "executed": False}
        item.status = "simulated"
        result = {"action_id": action_id, "result": "simulated_ok",
                  "executed": False, "mode": "simulation",
                  "rollback_plan": item.rollback_plan,
                  "note": "no system state was changed"}
        self._log("simulated", {"action_id": action_id})
        return result
