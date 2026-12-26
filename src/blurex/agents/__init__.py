"""The Blurex fleet: 33 defensive counter-agent agents."""
from .base import Agent
from .identity import (
    AttackerInfrastructureAgent, BotBehaviorAgent, CallbackEndpointAgent,
    CoercionScriptAgent, CredentialStuffingAgent, IdentitySpoofingAgent,
    OperatorImpersonationAgent, OutOfBandChannelAgent, PayloadDeliveryAgent,
)
from .network import (
    AgentSkillScannerAgent, BeaconingAgent, DataExfiltrationAgent,
    DnsAnomalyAgent, InternalAgentGuard, LateralMovementAgent,
    MalwareIndicatorAgent, PrivilegeEscalationAgent, RansomwareBehaviorAgent,
)
from .perimeter import (
    AttackerCoordinationAgent, AutomatedExploitAgent, HoneypotAgent,
    LogForensicsAgent, MachineScanAgent, PromptInjectionAgent,
    SecretLeakAgent, SupplyChainAgent, SyntheticOperatorAgent,
)
from .response import (
    AuthorityAbuseAgent, CloudKeyAbuseAgent, ResponseQuarantineAgent,
    RiskScoringAgent, SocReportAgent, ThreatIntelAgent,
)

AGENT_CLASSES: list[type[Agent]] = [
    MachineScanAgent, AutomatedExploitAgent, AttackerCoordinationAgent,
    SyntheticOperatorAgent, PromptInjectionAgent, SecretLeakAgent,
    SupplyChainAgent, LogForensicsAgent, HoneypotAgent,
    CredentialStuffingAgent, BotBehaviorAgent, AttackerInfrastructureAgent,
    CallbackEndpointAgent, IdentitySpoofingAgent, PayloadDeliveryAgent,
    OutOfBandChannelAgent, OperatorImpersonationAgent, CoercionScriptAgent,
    MalwareIndicatorAgent, InternalAgentGuard, AgentSkillScannerAgent,
    DataExfiltrationAgent, DnsAnomalyAgent, BeaconingAgent,
    PrivilegeEscalationAgent, LateralMovementAgent, RansomwareBehaviorAgent,
    CloudKeyAbuseAgent, AuthorityAbuseAgent, ThreatIntelAgent,
    RiskScoringAgent, ResponseQuarantineAgent, SocReportAgent,
]

assert len(AGENT_CLASSES) == 33, f"Blurex fleet must be 33 agents, got {len(AGENT_CLASSES)}"


def build_fleet() -> list[Agent]:
    return [cls() for cls in AGENT_CLASSES]
