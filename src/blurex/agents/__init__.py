"""The Blurex fleet: 33 defensive agents."""
from .base import Agent
from .identity import (
    AttachmentAgent, BotBehaviorAgent, CallerIdSpoofAgent,
    CredentialStuffingAgent, DomainReputationAgent, EmailAuthAgent,
    QrQuishingAgent, UrlAnalysisAgent, VishingTranscriptAgent,
)
from .network import (
    AgentSkillScannerAgent, BeaconingAgent, DataExfiltrationAgent,
    DnsAnomalyAgent, InternalAgentGuard, LateralMovementAgent,
    MalwareIndicatorAgent, PrivilegeEscalationAgent, RansomwareBehaviorAgent,
)
from .perimeter import (
    AiPhishingAgent, AutomatedExploitAgent, DeepfakeAgent, HoneypotAgent,
    LogForensicsAgent, MachineScanAgent, PromptInjectionAgent,
    SecretLeakAgent, SupplyChainAgent,
)
from .response import (
    CloudKeyAbuseAgent, ResponseQuarantineAgent, RiskScoringAgent,
    SocialEngineeringAgent, SocReportAgent, ThreatIntelAgent,
)

AGENT_CLASSES: list[type[Agent]] = [
    MachineScanAgent, AutomatedExploitAgent, AiPhishingAgent, DeepfakeAgent,
    PromptInjectionAgent, SecretLeakAgent, SupplyChainAgent, LogForensicsAgent,
    HoneypotAgent, CredentialStuffingAgent, BotBehaviorAgent,
    DomainReputationAgent, UrlAnalysisAgent, EmailAuthAgent, AttachmentAgent,
    QrQuishingAgent, CallerIdSpoofAgent, VishingTranscriptAgent,
    MalwareIndicatorAgent, InternalAgentGuard, AgentSkillScannerAgent,
    DataExfiltrationAgent, DnsAnomalyAgent, BeaconingAgent,
    PrivilegeEscalationAgent, LateralMovementAgent, RansomwareBehaviorAgent,
    CloudKeyAbuseAgent, SocialEngineeringAgent, ThreatIntelAgent,
    RiskScoringAgent, ResponseQuarantineAgent, SocReportAgent,
]

assert len(AGENT_CLASSES) == 33, f"Blurex fleet must be 33 agents, got {len(AGENT_CLASSES)}"


def build_fleet() -> list[Agent]:
    return [cls() for cls in AGENT_CLASSES]
