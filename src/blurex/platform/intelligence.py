"""BLOREX Intelligence Engine (Phase 2, Task 2): local, offline.

Deterministic behaviour analysis, correlation, anomaly detection and
risk assessment over events Sentinel actually observed. No internet,
no AI endpoint required. A sudden change is a hypothesis with
evidence and limitations, never a declared confirmed attack.
Unverified events contribute less and can never alone produce a
high-risk conclusion.
"""
from __future__ import annotations

import hashlib
import re
import statistics
import time
import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from .events import SecurityEvent

TRUST_WEIGHT = {"trusted_local": 1.0, "authenticated": 0.85,
                "unverified": 0.4, "ai_advisory": 0.25, "rejected": 0.0}
_PID = re.compile(r"pid=(\d+)")
_UID = re.compile(r"uid=(\d+)")


def _event_key(event: SecurityEvent) -> dict[str, str]:
    pid = _PID.search(event.subject or "")
    uid = _UID.search(event.claimed_actor or event.actor or "")
    return {"pid": pid.group(1) if pid else "",
            "uid": uid.group(1) if uid else "",
            "actor": event.authenticated_actor or event.claimed_actor,
            "subject": event.subject}


@dataclass
class Correlation:
    correlation_id: str
    event_ids: list[str]
    reason: str
    confidence: float
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"correlation_id": self.correlation_id,
                "event_ids": self.event_ids, "reason": self.reason,
                "confidence": round(self.confidence, 3),
                "limitations": self.limitations}


@dataclass
class Analysis:
    hypothesis: str
    risk_score: int
    confidence: float
    source_trust: str
    evidence_refs: list[str]
    reasoning: str
    limitations: list[str]
    correlations: list[Correlation] = field(default_factory=list)
    anomalies: list[dict[str, Any]] = field(default_factory=list)
    policy_version: int = 2
    timestamp: float = field(default_factory=time.time)
    analysis_id: str = field(default_factory=lambda: uuid.uuid4().hex)

    def to_dict(self) -> dict[str, Any]:
        return {"analysis_id": self.analysis_id,
                "timestamp": self.timestamp,
                "threat_hypothesis": self.hypothesis,
                "risk_score": self.risk_score,
                "confidence": round(self.confidence, 3),
                "source_trust": self.source_trust,
                "evidence_refs": self.evidence_refs,
                "reasoning_summary": self.reasoning,
                "known_limitations": self.limitations,
                "policy_version": self.policy_version,
                "correlations": [c.to_dict() for c in self.correlations],
                "anomalies": self.anomalies,
                "executable": False}


class Baseline:
    """Reviewable local baseline: event counts per (category,title)."""

    def __init__(self, counts: dict[str, float] | None = None) -> None:
        self.counts = dict(counts or {})

    @classmethod
    def learn(cls, events: list[SecurityEvent],
              windows: int = 1) -> "Baseline":
        # Poisoning guard: only trusted, non-elevated behaviour may
        # become baseline; suspicious activity never silently normalises.
        safe = [e for e in events
                if e.trust_status in ("trusted_local", "authenticated")
                and e.risk_score < 45]
        counter = Counter(f"{e.category}:{e.title}" for e in safe)
        return cls({k: v / max(1, windows) for k, v in counter.items()})

    def to_dict(self) -> dict[str, float]:
        return dict(self.counts)


class IntelligenceEngine:
    def __init__(self, baseline: Baseline | None = None,
                 window_seconds: float = 3600) -> None:
        self.baseline = baseline or Baseline()
        self.window_seconds = window_seconds

    # -- correlation ------------------------------------------------------
    def correlate(self, events: list[SecurityEvent]) -> list[Correlation]:
        if any(e.timestamp <= 0 or e.timestamp > time.time() + 86400
               for e in events):
            limitations.append("invalid/future timestamps present; "
                               "ordering of those events is unreliable")
        ordered = sorted(events, key=lambda e: e.timestamp)
        groups: dict[str, list[SecurityEvent]] = defaultdict(list)
        for event in ordered:
            key = _event_key(event)
            if key["pid"]:
                groups[f"process pid={key['pid']}"].append(event)
            if key["uid"]:
                groups[f"user uid={key['uid']}"].append(event)
        correlations: list[Correlation] = []
        for name, group in groups.items():
            risky = [e for e in group if e.risk_score >= 25]
            if len(group) >= 2 and risky:
                cid = hashlib.sha256(
                    (name + "".join(e.event_id for e in group))
                    .encode()).hexdigest()[:16]
                correlations.append(Correlation(
                    correlation_id=cid,
                    event_ids=[e.event_id for e in group],
                    reason=f"{len(group)} events share {name} "
                           f"({len(risky)} with elevated risk)",
                    confidence=min(0.9, 0.5 + 0.1 * len(risky)),
                    limitations=[
                        "shared pid/uid is association, not proof of "
                        "causation",
                        "pid reuse can merge unrelated processes"]))
        # Behaviour chain: failed logins -> new/suspicious process ->
        # watched file change, in time order within the window.
        chain_kinds = []
        for event in ordered:
            if event.category == "login" and event.risk_score >= 45:
                chain_kinds.append(("failed-login burst", event))
            elif event.category == "process" and event.risk_score >= 40:
                chain_kinds.append(("suspicious process", event))
            elif event.category == "file" and event.risk_score >= 60:
                chain_kinds.append(("watched file change", event))
        kinds = [k for k, _ in chain_kinds]
        if len(set(kinds)) >= 2 and chain_kinds:
            span = chain_kinds[-1][1].timestamp - chain_kinds[0][1].timestamp
            if span <= self.window_seconds:
                correlations.append(Correlation(
                    correlation_id=hashlib.sha256(
                        "".join(e.event_id for _, e in chain_kinds)
                        .encode()).hexdigest()[:16],
                    event_ids=[e.event_id for _, e in chain_kinds],
                    reason="behaviour chain in time order: "
                           + " -> ".join(kinds),
                    confidence=0.75 if len(set(kinds)) == 3 else 0.6,
                    limitations=[
                        "temporal sequence does not prove one actor",
                        "polling may miss short-lived steps"]))
        return correlations

    # -- anomaly ------------------------------------------------------------
    def anomalies(self, events: list[SecurityEvent]) -> list[dict[str, Any]]:
        counter = Counter(f"{e.category}:{e.title}" for e in events)
        out: list[dict[str, Any]] = []
        for name, count in counter.items():
            expected = self.baseline.counts.get(name)
            if expected is None:
                if count >= 10:
                    out.append({"signal": name, "count": count,
                                "baseline": None,
                                "note": "no baseline; frequent new "
                                        "behaviour, not proof of attack"})
            elif count > max(3 * expected, expected + 10):
                out.append({"signal": name, "count": count,
                            "baseline": expected,
                            "note": "sudden increase vs local baseline"})
        # Repetition burst regardless of baseline.
        by_actor = Counter(_event_key(e)["actor"] for e in events
                           if e.risk_score >= 45)
        for actor, count in by_actor.items():
            if actor and count >= 5:
                out.append({"signal": f"repeated elevated events by {actor}",
                            "count": count, "baseline": None,
                            "note": "repetition raises risk; identity "
                                    "may be claimed, not authenticated"})
        return out

    # -- risk + explainability ---------------------------------------------
    def analyze(self, events: list[SecurityEvent]) -> Analysis:
        limitations = [
            "analysis covers only events Sentinel could observe; "
            "unobserved activity is not monitored",
            "polling can miss short-lived processes",
            "authentication proves sender, not truth of content",
        ]
        if not events:
            return Analysis(
                hypothesis="no events to analyse", risk_score=0,
                confidence=0.5, source_trust="unverified",
                evidence_refs=[], reasoning="empty input window",
                limitations=limitations + ["no data is not proof of "
                                           "safety"])
        ordered = sorted(events, key=lambda e: e.timestamp)
        # Deduplicate by event id (duplicate delivery != repetition).
        unique = list({e.event_id: e for e in ordered}.values())
        if len(unique) != len(ordered):
            limitations.append(
                f"{len(ordered) - len(unique)} duplicate events ignored")
        correlations = self.correlate(unique)
        anomalies = self.anomalies(unique)
        trusts = [TRUST_WEIGHT.get(e.trust_status, 0.4) for e in unique]
        weighted = [e.risk_score * e.confidence * t
                    for e, t in zip(unique, trusts)]
        peak = max(weighted) if weighted else 0
        elevated = [e for e in unique if e.risk_score >= 45]
        repetition_bonus = min(15, 3 * max(0, len(elevated) - 1))
        correlation_bonus = 10 if any(
            "behaviour chain" in c.reason for c in correlations) else \
            5 if correlations else 0
        anomaly_bonus = min(10, 5 * len(anomalies))
        risk = int(max(0, min(100, peak + repetition_bonus
                              + correlation_bonus + anomaly_bonus)))
        # Unverified/AI-only input can never reach high risk alone.
        # Trust isolation (2.1): only trust of ELEVATED evidence counts.
        # An unrelated trusted normal event must not lift unverified
        # hostile-looking evidence; AI advisory never lifts trust.
        elevated_trusts = [TRUST_WEIGHT.get(e.trust_status, 0.4)
                           for e in elevated]
        best_trust = max(elevated_trusts) if elevated_trusts else 0
        trust_kinds = {e.trust_status for e in unique}
        if len(trust_kinds) > 1:
            limitations.append(
                "mixed-trust evidence: " + ", ".join(sorted(trust_kinds))
                + "; trust assessed per event/chain, never inherited")
        if elevated and best_trust <= TRUST_WEIGHT["unverified"]:
            risk = min(risk, 59)
            limitations.append(
                "risk capped: no authenticated/trusted source in window")
        confidence = round(
            min(0.95, statistics.mean(
                [e.confidence * t for e, t in zip(unique, trusts)])
                + 0.05 * len(correlations)), 3) if unique else 0.5
        source_trust = (max(elevated, key=lambda e: TRUST_WEIGHT.get(
            e.trust_status, 0)).trust_status if elevated else
            "unverified")
        top = max(unique, key=lambda e: e.risk_score)
        if risk >= 75:
            hypothesis = ("possible multi-step hostile behaviour "
                          f"(strongest signal: {top.title})")
        elif risk >= 45:
            hypothesis = f"suspicious behaviour needing review ({top.title})"
        elif risk >= 25:
            hypothesis = f"unusual behaviour, likely benign or incomplete data ({top.title})"
        else:
            hypothesis = "no significant hostile behaviour in observed events"
        reasoning = (
            f"{len(unique)} unique events, {len(elevated)} elevated, "
            f"{len(correlations)} correlations, {len(anomalies)} "
            f"anomalies; peak trust-weighted signal {peak:.0f}, "
            f"repetition +{repetition_bonus}, correlation "
            f"+{correlation_bonus}, anomaly +{anomaly_bonus}. "
            "Confidence is evidence quality, not proof of threat.")
        return Analysis(
            hypothesis=hypothesis, risk_score=risk,
            confidence=confidence, source_trust=source_trust,
            evidence_refs=[e.event_id for e in unique],
            reasoning=reasoning, limitations=limitations,
            correlations=correlations, anomalies=anomalies)


def evaluate(engine: IntelligenceEngine,
             cases: list[tuple[list[SecurityEvent], bool]],
             threshold: int = 60) -> dict[str, Any]:
    """Lab FP/FN measurement on labelled synthetic cases."""
    tp = fp = tn = fn = 0
    for events, hostile in cases:
        flagged = engine.analyze(events).risk_score >= threshold
        if flagged and hostile:
            tp += 1
        elif flagged:
            fp += 1
        elif hostile:
            fn += 1
        else:
            tn += 1
    total = max(1, tp + fp + tn + fn)
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "false_positive_rate": round(fp / max(1, fp + tn), 4),
            "false_negative_rate": round(fn / max(1, fn + tp), 4),
            "accuracy": round((tp + tn) / total, 4),
            "note": "synthetic lab cases only; not a production rate"}
