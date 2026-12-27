"""BLOREX WebGuard (Phase 5): observable web/API log analysis.

Parses common/combined access-log lines and JSON request metadata.
No TLS interception, no encrypted-traffic inspection claim.
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Any

from .events import SecurityEvent

_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3})')
_SUSPICIOUS = ("../", "union select", "<script", "/etc/passwd",
               "wp-admin", ".env", "eval" + "(", "base64,")


def parse_access_log(text: str, limit: int = 10000) -> list[dict]:
    rows = []
    for line in text.splitlines()[:limit]:
        match = _LINE.match(line.strip())
        if match:
            row = match.groupdict()
            row["status"] = int(row["status"])
            rows.append(row)
    return rows


def analyze_requests(rows: list[dict]) -> tuple[dict[str, Any], list[SecurityEvent]]:
    events: list[SecurityEvent] = []
    by_ip = Counter(r["ip"] for r in rows)
    auth_failures = Counter(r["ip"] for r in rows
                            if r["status"] in (401, 403))
    for ip, count in by_ip.items():
        if count >= 200:
            events.append(SecurityEvent(
                module="webguard", category="network",
                title="Web request rate anomaly", risk_score=55,
                confidence=0.8, actor=ip, subject=ip,
                evidence={"requests": count}))
    for ip, count in auth_failures.items():
        if count >= 20:
            events.append(SecurityEvent(
                module="webguard", category="login",
                title="Web authentication failure burst", risk_score=65,
                confidence=0.85, actor=ip, subject=ip,
                evidence={"failures": count}))
    for row in rows:
        path = row["path"].lower()
        if any(marker in path for marker in _SUSPICIOUS):
            events.append(SecurityEvent(
                module="webguard", category="network",
                title="Suspicious web request path", risk_score=60,
                confidence=0.75, actor=row["ip"], subject=row["path"][:200],
                evidence={"method": row["method"],
                          "status": row["status"]}))
            if len(events) >= 100:
                break
    summary = {"requests": len(rows), "unique_ips": len(by_ip),
               "events_generated": len(events),
               "visibility": "access logs / metadata only; no TLS "
                             "interception"}
    return summary, events
