"""Blurex — 33 defensive agents against multi-agent hacking frameworks.

They bring an agent team to attack. Blurex fields 33 agents to defend,
two defenders for every attacking agent. Defensive only: no scanning,
no exploitation, no target contact. BYOK model reasoning (OpenAI,
Claude, Gemini, any OpenAI-compatible endpoint) activates only with
the operator's own key and endpoint.
"""
from .adversary import AttackerAgent, campaign_intent, profile_attackers
from .discovery import ProposedRule, RuleBook, propose_rules
from .duel import BattleReport, assign_duels, battle
from .guard import Ban, BanStore, detect_jailbreak
from .llm import (EndpointRequired, LLMProvider, model_status,
                  providers_from_env, rank_models, redact, require_endpoint)
from .blueteam import (MANAGER, SPECIALISTS, BlueFinding, HardeningPlan,
                       render_blue_report, run_blue_team)
from .waf import Shield, inspect_request
from .models import AgentResult, Context, Evidence
from .orchestrator import FleetReport, Orchestrator

__version__ = "1.2.0"
__all__ = ["AgentResult", "Context", "Evidence", "FleetReport", "Orchestrator",
           "AttackerAgent", "profile_attackers", "campaign_intent",
           "BattleReport", "assign_duels", "battle",
           "LLMProvider", "providers_from_env", "model_status", "rank_models",
           "redact", "ProposedRule", "RuleBook", "propose_rules",
           "EndpointRequired", "require_endpoint", "Ban", "BanStore",
           "detect_jailbreak", "Shield", "inspect_request",
           "MANAGER", "SPECIALISTS", "BlueFinding", "HardeningPlan",
           "run_blue_team", "render_blue_report", "__version__"]
