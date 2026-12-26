"""Fleet orchestration and consensus risk scoring."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .agents import build_fleet
from .models import AgentResult, Context, verdict_for


@dataclass
class FleetReport:
    risk_score: int
    verdict: str
    agents_run: int
    agents_alerting: int
    results: list[AgentResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": "Blurex",
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "agents_run": self.agents_run,
            "agents_alerting": self.agents_alerting,
            "results": [r.to_dict() for r in self.results],
        }


class Orchestrator:
    """Runs all 33 agents and combines their evidence-based scores.

    Consensus model: the strongest agent sets the floor, and every
    additional independent alert raises the score with diminishing
    returns. Unconfigured agents never contribute and are reported as
    unconfigured, never as safe.
    """

    def __init__(self) -> None:
        self.fleet = build_fleet()

    def analyze(self, ctx: Context) -> FleetReport:
        results = [agent.analyze(ctx) for agent in self.fleet]
        configured = [r for r in results if r.configured]
        alerting = [r for r in configured if r.score >= 35]
        if configured:
            remaining = 100.0
            for r in sorted(configured, key=lambda x: -x.score):
                # Only agents with real evidence move the needle.
                if r.score > 0:
                    remaining *= 1.0 - (r.score / 100.0) * 0.55
            risk = int(round(100.0 - remaining))
            strongest = max(r.score for r in configured)
            risk = max(risk, int(strongest * 0.9))
            risk = min(100, risk)
        else:
            risk = 0
        return FleetReport(
            risk_score=risk,
            verdict=verdict_for(risk),
            agents_run=len(results),
            agents_alerting=len(alerting),
            results=results,
        )
