"""Base class and shared helpers for the 33 defensive agents."""
from __future__ import annotations

import math
import re
from collections import Counter

from ..models import AgentResult, Context, Evidence, verdict_for


class Agent:
    agent_id = "agent"
    name_en = "Agent"
    name_ar = "وكيل"
    category = "general"
    weight = 1.0  # relative weight in the fleet risk score

    def analyze(self, ctx: Context) -> AgentResult:  # pragma: no cover
        raise NotImplementedError

    # -- helpers ---------------------------------------------------------
    def result(
        self,
        evidence: list[Evidence],
        recommendations: list[str] | None = None,
        configured: bool = True,
        score_override: int | None = None,
    ) -> AgentResult:
        if score_override is not None:
            score = max(0, min(100, score_override))
        else:
            # Diminishing returns: independent signals compound but a
            # single weak signal can never max out the score.
            remaining = 100.0
            for ev in evidence:
                remaining *= 1.0 - (max(0, min(95, ev.weight)) / 100.0)
            score = int(round(100.0 - remaining)) if evidence else 0
        verdict = verdict_for(score) if configured else "unconfigured"
        return AgentResult(
            agent_id=self.agent_id,
            name_en=self.name_en,
            name_ar=self.name_ar,
            category=self.category,
            score=score,
            verdict=verdict,
            evidence=evidence,
            recommendations=recommendations or [],
            configured=configured,
        )

    def no_input(self, what: str) -> AgentResult:
        return self.result(
            [Evidence("no_input", f"No {what} supplied; nothing verified.", 0)],
            score_override=0,
        )


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def find_all(pattern: str, text: str, flags: int = re.IGNORECASE) -> list[str]:
    return re.findall(pattern, text, flags)


def regularity(intervals: list[float]) -> float:
    """1.0 = perfectly periodic (machine-like), 0.0 = irregular."""
    if len(intervals) < 3:
        return 0.0
    mean = sum(intervals) / len(intervals)
    if mean <= 0:
        return 0.0
    variance = sum((x - mean) ** 2 for x in intervals) / len(intervals)
    cv = math.sqrt(variance) / mean  # coefficient of variation
    return max(0.0, 1.0 - min(1.0, cv))
