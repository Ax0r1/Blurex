"""Temporal multi-agent correlation graph (defensive, evidence-first).

Events supplied by the operator (identity / session / IP / tool / source)
are linked when they share attributes inside a bounded time window. The
graph is deliberately conservative:

* Original evidence strings are preserved verbatim (size-capped copies);
  correlation never rewrites or summarises them away.
* Weak links alone -- a shared IP (NAT, shared egress) or a shared tool
  name -- never merge events into one campaign and never produce an
  adverse classification. Legitimate users behind one address stay
  unblocked: the strongest output here is "requires review".
* There is no automatic "malicious" verdict. Without enough independent
  evidence the assessment is ``insufficient_evidence`` and the suggested
  action is ``observe`` / ``no_action``.
* Everything is bounded: event store, node count and edge count all have
  hard caps, and truncation is reported instead of happening silently.
"""
from __future__ import annotations

import hashlib
import json
import math
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Iterable

_MAX_FIELD = 256
_MAX_EVIDENCE_ITEMS = 50
_MAX_EVIDENCE_LEN = 4096

# Attribute link strengths. Identity/session are strong; a shared IP or
# tool is weak on its own (many legitimate users share both).
_LINK_WEIGHTS = {"identity": 4, "session": 4, "execution": 3,
                 "source": 2, "ip": 1, "tool": 1}
_STRONG_WEIGHT = 3  # an edge at/above this may join a cluster


def _clean(value: Any, cap: int = _MAX_FIELD) -> str:
    if value is None:
        return ""
    return str(value).strip()[:cap]


@dataclass(frozen=True)
class CorrelationEvent:
    """One observed event. ``evidence`` is the original, unedited record."""

    timestamp: float
    identity: str = ""
    session_id: str = ""
    execution_id: str = ""
    ip: str = ""
    tool: str = ""
    source: str = ""
    kind: str = ""
    event_id: str = ""
    evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if isinstance(self.timestamp, bool) or \
                not isinstance(self.timestamp, (int, float)) or \
                not math.isfinite(float(self.timestamp)):
            raise ValueError("timestamp must be a finite number")
        object.__setattr__(self, "timestamp", float(self.timestamp))
        for name in ("identity", "session_id", "execution_id", "ip",
                     "tool", "source", "kind", "event_id"):
            object.__setattr__(self, name, _clean(getattr(self, name)))
        raw = self.evidence
        if isinstance(raw, str):
            raw = (raw,)
        items = tuple(str(item)[:_MAX_EVIDENCE_LEN]
                      for item in list(raw)[:_MAX_EVIDENCE_ITEMS])
        object.__setattr__(self, "evidence", items)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CorrelationEvent":
        if not isinstance(data, dict):
            raise ValueError("event must be an object")
        evidence = data.get("evidence", ())
        if isinstance(evidence, str):
            evidence = (evidence,)
        elif isinstance(evidence, (list, tuple)):
            evidence = tuple(str(x) for x in evidence)
        else:
            raise ValueError("evidence must be a string or list of strings")
        return cls(
            timestamp=data.get("timestamp", 0),
            identity=data.get("identity", data.get("agent_id", "")),
            session_id=data.get("session_id", data.get("session", "")),
            execution_id=data.get("execution_id", ""),
            ip=data.get("ip", data.get("source_ip", "")),
            tool=data.get("tool", ""),
            source=data.get("source", ""),
            kind=data.get("kind", data.get("action", "")),
            event_id=data.get("event_id", data.get("id", "")),
            evidence=evidence,
        )

    def dedup_key(self) -> str:
        if self.event_id:
            return "id:" + self.event_id
        payload = json.dumps(
            [self.timestamp, self.identity, self.session_id,
             self.execution_id, self.ip, self.tool, self.source,
             self.kind, list(self.evidence)],
            ensure_ascii=False, sort_keys=True)
        return "hash:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def attributes(self) -> dict[str, str]:
        return {"identity": self.identity, "session": self.session_id,
                "execution": self.execution_id, "ip": self.ip,
                "tool": self.tool, "source": self.source}

    def to_dict(self) -> dict[str, Any]:
        return {"event_id": self.event_id, "timestamp": self.timestamp,
                "identity": self.identity, "session_id": self.session_id,
                "execution_id": self.execution_id, "ip": self.ip,
                "tool": self.tool, "source": self.source,
                "kind": self.kind, "evidence": list(self.evidence)}


@dataclass
class CorrelationReport:
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    clusters: list[dict[str, Any]] = field(default_factory=list)
    assessment: str = "insufficient_evidence"
    suggested_action: str = "no_action"
    reasons: list[str] = field(default_factory=list)
    events_considered: int = 0
    duplicates_ignored: int = 0
    expired_event_ids: list[str] = field(default_factory=list)
    truncated: bool = False
    window_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "assessment": self.assessment,
            "suggested_action": self.suggested_action,
            "reasons": self.reasons,
            "window_seconds": self.window_seconds,
            "events_considered": self.events_considered,
            "duplicates_ignored": self.duplicates_ignored,
            "expired_event_ids": self.expired_event_ids,
            "truncated": self.truncated,
            "nodes": self.nodes,
            "edges": self.edges,
            "clusters": self.clusters,
        }


class CorrelationEngine:
    """Bounded, deduplicating, time-windowed correlation graph."""

    def __init__(self, window_seconds: float = 3600.0,
                 max_events: int = 5000, max_nodes: int = 2000,
                 max_edges: int = 10000,
                 min_events_for_review: int = 3,
                 min_identities_for_review: int = 2) -> None:
        if not (0 < float(window_seconds) <= 7 * 24 * 3600):
            raise ValueError("window_seconds outside allowed bounds")
        self.window_seconds = float(window_seconds)
        self.max_events = max(1, int(max_events))
        self.max_nodes = max(1, int(max_nodes))
        self.max_edges = max(1, int(max_edges))
        self.min_events_for_review = max(2, int(min_events_for_review))
        self.min_identities_for_review = max(
            1, int(min_identities_for_review))
        self._events: "OrderedDict[str, CorrelationEvent]" = OrderedDict()
        self._duplicates = 0
        self._evicted = 0
        self._lock = threading.Lock()

    # -- ingestion ----------------------------------------------------
    def add(self, event: CorrelationEvent | dict[str, Any]) -> bool:
        """Add one event. Returns False for an exact duplicate."""
        if isinstance(event, dict):
            event = CorrelationEvent.from_dict(event)
        if not isinstance(event, CorrelationEvent):
            raise ValueError("event must be a CorrelationEvent or dict")
        key = event.dedup_key()
        with self._lock:
            if key in self._events:
                self._duplicates += 1
                return False
            self._events[key] = event
            while len(self._events) > self.max_events:
                self._events.popitem(last=False)  # oldest first
                self._evicted += 1
            return True

    def add_many(self, events: Iterable[CorrelationEvent | dict]) -> int:
        return sum(1 for event in events if self.add(event))

    def __len__(self) -> int:
        with self._lock:
            return len(self._events)

    # -- correlation --------------------------------------------------
    def correlate(self, now: float | None = None) -> CorrelationReport:
        with self._lock:
            stored = list(self._events.values())
            duplicates = self._duplicates
            evicted = self._evicted
        report = CorrelationReport(
            duplicates_ignored=duplicates,
            window_seconds=self.window_seconds,
            truncated=evicted > 0)
        if not stored:
            report.reasons.append("no events supplied")
            return report

        anchor = float(now) if now is not None else max(
            e.timestamp for e in stored)
        if not math.isfinite(anchor):
            raise ValueError("now must be a finite number")
        cutoff = anchor - self.window_seconds
        in_window = [e for e in stored if cutoff <= e.timestamp <= anchor]
        in_ids = {id(e) for e in in_window}
        report.expired_event_ids = [
            e.event_id for e in stored
            if id(e) not in in_ids and e.event_id][:1000]
        in_window.sort(key=lambda e: (e.timestamp, e.dedup_key()))
        report.events_considered = len(in_window)
        if not in_window:
            report.reasons.append("no events inside the time window")
            return report

        # Nodes: one per event, original evidence preserved.
        nodes = in_window
        if len(nodes) > self.max_nodes:
            nodes = nodes[-self.max_nodes:]
            report.truncated = True
        index = {id(e): i for i, e in enumerate(nodes)}
        report.nodes = [dict(e.to_dict(), node=i)
                        for i, e in enumerate(nodes)]

        # Edges: shared attribute values, both events inside the window.
        by_value: dict[tuple[str, str], list[CorrelationEvent]] = {}
        for event in nodes:
            for attr, value in event.attributes().items():
                if value:
                    by_value.setdefault((attr, value), []).append(event)
        pair_reasons: dict[tuple[int, int], dict[str, int]] = {}
        for (attr, _value), group in by_value.items():
            if len(group) > 200:  # one huge shared value proves little
                group = group[-200:]
                report.truncated = True
            for a in range(len(group)):
                for b in range(a + 1, len(group)):
                    i, j = sorted((index[id(group[a])], index[id(group[b])]))
                    pair_reasons.setdefault((i, j), {})[attr] = \
                        _LINK_WEIGHTS[attr]
        edges = []
        for (i, j), reasons in sorted(pair_reasons.items()):
            weight = sum(reasons.values())
            edges.append({"from": i, "to": j, "weight": weight,
                          "shared": sorted(reasons),
                          "strong": weight >= _STRONG_WEIGHT})
        edges.sort(key=lambda e: (-e["weight"], e["from"], e["to"]))
        if len(edges) > self.max_edges:
            edges = edges[:self.max_edges]
            report.truncated = True
        report.edges = edges

        # Clusters: union-find over strong edges only, so a shared IP or
        # tool alone can never fuse unrelated legitimate users together.
        parent = list(range(len(nodes)))

        def find(x: int) -> int:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        for edge in edges:
            if edge["strong"]:
                ri, rj = find(edge["from"]), find(edge["to"])
                if ri != rj:
                    parent[max(ri, rj)] = min(ri, rj)
        groups: dict[int, list[int]] = {}
        for i in range(len(nodes)):
            groups.setdefault(find(i), []).append(i)
        for members in sorted(groups.values(), key=lambda m: m[0]):
            if len(members) < 2:
                continue
            events = [nodes[i] for i in members]
            report.clusters.append({
                "nodes": members,
                "event_ids": [e.event_id for e in events],
                "identities": sorted({e.identity for e in events
                                      if e.identity}),
                "sessions": sorted({e.session_id for e in events
                                    if e.session_id}),
                "ips": sorted({e.ip for e in events if e.ip}),
                "tools": sorted({e.tool for e in events if e.tool}),
                "sources": sorted({e.source for e in events if e.source}),
                "first_seen": min(e.timestamp for e in events),
                "last_seen": max(e.timestamp for e in events),
                "evidence": [item for e in events for item in e.evidence],
            })

        self._assess(report, nodes)
        return report

    def _assess(self, report: CorrelationReport,
                nodes: list[CorrelationEvent]) -> None:
        """Conservative assessment: review at most, never auto-malicious."""
        biggest = max(report.clusters, key=lambda c: len(c["nodes"]),
                      default=None)
        if biggest is None:
            report.assessment = "insufficient_evidence"
            report.suggested_action = "no_action"
            report.reasons.append(
                "no strong links (shared identity/session/execution) "
                "inside the window; weak links alone are not evidence")
            return
        identities = len(biggest["identities"])
        evidence_items = len(biggest["evidence"])
        enough = (len(biggest["nodes"]) >= self.min_events_for_review
                  and identities >= self.min_identities_for_review
                  and evidence_items >= 2)
        if not enough:
            report.assessment = "insufficient_evidence"
            report.suggested_action = "observe"
            report.reasons.append(
                "correlated events exist but independent evidence is "
                "below the review threshold; no adverse classification")
            return
        # Even here the output is a review request with named evidence,
        # not a malicious verdict and not an automatic block.
        report.assessment = "correlated_activity_requires_review"
        report.suggested_action = "human_review"
        report.reasons.append(
            f"{len(biggest['nodes'])} strongly linked events across "
            f"{identities} identities with {evidence_items} preserved "
            "evidence items inside the window")
