"""BLOREX Core: module lifecycle + authenticated event pipeline.

Phase 2: every event's trust is assigned by Core after verification
(local HMAC, external signed envelope, IPC peer credentials, or
unverified/AI-advisory). Sender-supplied trust fields are ignored.
Intelligence analysis is local/offline. Policy decisions are records
only; nothing executes and firewall rules are never touched.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable

from .auth import Authenticator, SourceKeys
from .config import PlatformConfig
from .agentguard import AgentGuard
from .endpoint_gateway import EndpointConfig, EndpointGateway
from .firewall_observer import observe as _observe_firewall
from .identity import IdentityTracker
from .response import ResponseEngine
from .events import SecurityEvent
from .intelligence import IntelligenceEngine
from .policy_engine import PolicyEngine
from .sentinel import Sentinel
from .storage import EventStore

MODULE_VERSIONS = {
    "core": "2.0.0", "sentinel": "1.0.0", "storage": "1.1.0",
    "policy": "2.0.0", "intelligence": "2.0.0",
    "endpoint": "2.0.0 (optional, off by default)",
    "response": "3.0.0 (simulation only)",
    "forensics": "3.0.0", "agentguard": "4.0.0",
    "identity": "4.0.0", "webguard": "5.0.0",
    "firewall_observer": "5.0.0 (read-only)",
    "human": "6.0.0 (local dashboard)", "api": "6.0.0 (local IPC/HTTP)",
}


class Core:
    def __init__(self, config: PlatformConfig | None = None,
                 store: EventStore | None = None,
                 sentinel: Sentinel | None = None) -> None:
        self.config = config or PlatformConfig()
        self.config.validate()
        self.store = store or EventStore(self.config.resolved_data_dir())
        self.keys = SourceKeys(self.store.data_dir)
        self.auth = Authenticator(self.keys, store=self.store)
        self.policy = PolicyEngine(
            admin_actors=set(self.config.admin_actors),
            autonomous=self.config.autonomous)
        self.intelligence = IntelligenceEngine()
        self.response = ResponseEngine(
            admin_targets=set(self.config.admin_actors) | {"root"},
            execution_enabled=self.config.response_execution_enabled,
            quarantine_dir=Path(self.config.data_dir) / "quarantine")
        self.agentguard = AgentGuard()
        self.identity = IdentityTracker(
            admin_actors=set(self.config.admin_actors))
        self.endpoint = EndpointGateway(EndpointConfig(
            enabled=self.config.endpoint_enabled,
            base_url=self.config.endpoint_base_url,
            model=self.config.endpoint_model,
            api_key_env=self.config.endpoint_api_key_env,
            api_key_file=self.config.endpoint_api_key_file,
            timeout_seconds=self.config.endpoint_timeout_seconds,
            max_retries=self.config.endpoint_max_retries))
        self.sentinel = sentinel or Sentinel(
            watch_files=self.config.watch_files, store=self.store)
        if self.sentinel.store is None:
            self.sentinel.store = self.store
        self._started_at: float | None = None
        self._handlers: list[Callable[[SecurityEvent, dict], None]] = []

    # -- lifecycle ------------------------------------------------------
    def start(self) -> None:
        self._started_at = time.time()
        for module in MODULE_VERSIONS:
            self.store.set_module_state(
                module, "running", f"version {MODULE_VERSIONS[module]}")
        event = SecurityEvent(
            module="core", category="health", title="BLOREX Core started",
            risk_score=0, confidence=1.0, subject="core",
            evidence={"offline_capable": True,
                      "endpoint_enabled": self.config.endpoint_enabled,
                      "autonomous": self.config.autonomous,
                      "firewall_changes": "never (observe-only design)"})
        self.ingest(event, proof=self.auth.sign_local(event, "core"))

    def stop(self) -> None:
        for module in MODULE_VERSIONS:
            self.store.set_module_state(module, "stopped", "")
        self._started_at = None

    def close(self) -> None:
        self.store.close()

    # -- pipeline ---------------------------------------------------------
    def on_decision(self, handler: Callable[[SecurityEvent, dict], None]) -> None:
        self._handlers.append(handler)

    def ingest(self, event: SecurityEvent,
               proof: dict | None = None) -> dict[str, Any]:
        """Verify trust, store, decide, record. Sender trust fields
        in the event object are reset by assign_trust."""
        self.auth.assign_trust(event, proof=proof)
        self.identity.observe(event)
        self.store.record_event(event)
        decision = self.policy.decide(event).to_dict()
        self.store.record_decision(decision)
        for handler in self._handlers:
            handler(event, decision)
        return decision

    def ingest_external(self, envelope: dict) -> dict[str, Any]:
        """Signed external envelope; failures are recorded, not trusted."""
        event, reason = self.auth.verify_external(envelope)
        if event is None:
            failure = SecurityEvent(
                module="core", category="identity",
                title="External event authentication failed",
                risk_score=45, confidence=0.9,
                actor=str(envelope.get("source_id", "unknown"))[:128],
                evidence={"reason": reason})
            decision = self.ingest(
                failure, proof=self.auth.sign_local(failure, "core"))
            return {"accepted": False, "reason": reason,
                    "decision": decision}
        self.auth.assign_trust(
            event, external_source_id=str(envelope["source_id"]))
        self.store.record_event(event)
        decision = self.policy.decide(event).to_dict()
        self.store.record_decision(decision)
        return {"accepted": True, "decision": decision}

    def ipc_handler(self, message: dict, peer: dict) -> dict:
        """Unix-socket submission; identity from SO_PEERCRED peer."""
        try:
            event = SecurityEvent.from_dict(message)
        except (ValueError, TypeError) as exc:
            return {"accepted": False, "reason": f"invalid event: {exc}"}
        # Least privilege: IPC peers may not impersonate core/policy
        # or submit policy/system control events.
        if event.module in ("core", "policy") or \
                event.category in ("policy",):
            return {"accepted": False,
                    "reason": "module/category not permitted via IPC"}
        event.authenticated_actor = (
            f"uid={peer['uid']} pid={peer['pid']} (ipc peer)")
        event.source_type = "local_module"
        event.source_id = f"ipc:uid={peer['uid']}"
        event.trust_status = "authenticated"
        event.authentication_method = "so_peercred"
        event.integrity_status = "peer_verified"
        event.received_at = time.time()
        if event.source == "ai_advisory":
            event.trust_status = "ai_advisory"
            event.authenticated_actor = ""
        self.store.record_event(event)
        decision = self.policy.decide(event).to_dict()
        self.store.record_decision(decision)
        return {"accepted": True, "decision": decision,
                "peer": peer}

    def scan_once(self) -> list[dict[str, Any]]:
        """One Sentinel pass; events HMAC-signed as local:sentinel."""
        decisions = []
        for event in self.sentinel.scan():
            proof = self.auth.sign_local(event, "sentinel") \
                if event.module == "sentinel" else None
            decisions.append(self.ingest(event, proof=proof))
        return decisions

    def analyze_recent(self, limit: int = 200) -> dict[str, Any]:
        """Local Intelligence over recent stored events (offline)."""
        rows = self.store.recent_events(limit=limit)
        events = []
        for row in rows:
            try:
                events.append(SecurityEvent.from_dict(row))
            except (ValueError, TypeError):
                continue
        return self.intelligence.analyze(events).to_dict()

    def advise(self, evidence_summary: str) -> dict[str, Any]:
        """Optional AI advisory; failure never stops Core."""
        result = self.endpoint.advise(evidence_summary)
        if result.ok and result.event is not None:
            decision = self.ingest(result.event)
            return {"ok": True, "decision": decision,
                    "usage": result.usage}
        failure = SecurityEvent(
            module="core", category="health",
            title="Endpoint advisory unavailable",
            risk_score=0, confidence=1.0,
            evidence={"error": result.error,
                      "note": "local defence continues offline"})
        self.ingest(failure,
                    proof=self.auth.sign_local(failure, "core"))
        return {"ok": False, "error": result.error,
                "usage": result.usage}

    def validate_agent_tool_call(self, agent_id: str, tool: str,
                                 context: str = "") -> dict[str, Any]:
        allowed, reason, event = self.agentguard.validate_tool_call(
            agent_id, tool, context)
        decision = self.ingest(
            event, proof=self.auth.sign_local(event, "agentguard"))
        return {"allowed": allowed, "reason": reason,
                "decision": decision}

    def analyze_web_log(self, text: str) -> dict[str, Any]:
        from .webguard import analyze_requests, parse_access_log
        summary, events = analyze_requests(parse_access_log(text))
        decisions = [self.ingest(
            event, proof=self.auth.sign_local(event, "webguard"))
            for event in events]
        return {"summary": summary, "decisions": decisions}

    def firewall_status(self) -> dict[str, Any]:
        return _observe_firewall()

    def status(self) -> dict[str, Any]:
        ok, lines, problem = self.store.verify_chain()
        return {
            "running": self._started_at is not None,
            "started_at": self._started_at,
            "data_dir": str(self.store.data_dir),
            "events_stored": self.store.event_count(),
            "evidence_chain_ok": ok,
            "evidence_lines": lines,
            "evidence_problem": problem,
            "storage_consistency": self.store.consistency(),
            "modules": MODULE_VERSIONS,
            "module_states": self.store.module_states(),
            "endpoint_enabled": self.config.endpoint_enabled,
            "endpoint_usage": self.endpoint.usage,
            "autonomous": self.config.autonomous,
            "response_execution": "simulation only (no state changes)",
            "firewall": "never modified (observe-only design)",
        }
