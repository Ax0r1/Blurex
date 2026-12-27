"""BLOREX platform layer (Phase 1).

Core + Sentinel + Event Schema + Storage + initial Policy Engine.
Offline-first, observe-only, no firewall changes, no response
execution. Later modules are TODO and are never claimed active.
"""
from .auth import Authenticator, SourceKeys
from .config import PlatformConfig, load_config
from .endpoint_gateway import EndpointConfig, EndpointGateway
from .agentguard import AgentGuard
from .forensics import incident_report
from .identity import IdentityTracker
from .intelligence import Baseline, IntelligenceEngine, evaluate
from .response import ResponseEngine
from .webguard import analyze_requests, parse_access_log
from .core import Core, MODULE_VERSIONS
from .events import SecurityEvent, level_for_score
from .policy_engine import PolicyDecision, PolicyEngine
from .sentinel import Sentinel
from .storage import EventStore

__all__ = [
    "Core", "MODULE_VERSIONS", "PlatformConfig", "load_config",
    "SecurityEvent", "level_for_score", "PolicyDecision",
    "PolicyEngine", "Sentinel", "EventStore",
    "Authenticator", "SourceKeys", "EndpointConfig", "EndpointGateway",
    "Baseline", "IntelligenceEngine", "evaluate",
    "AgentGuard", "IdentityTracker", "ResponseEngine",
    "incident_report", "analyze_requests", "parse_access_log",
]
