"""BLOREX Identity (Phase 4): sessions/users from observed events."""
from __future__ import annotations

from collections import Counter
from typing import Any

from .events import SecurityEvent


class IdentityTracker:
    def __init__(self, admin_actors: set[str] | None = None) -> None:
        self.admin_actors = {a.lower() for a in (admin_actors or {"root"})}
        self.sessions: dict[str, dict[str, Any]] = {}

    def observe(self, event: SecurityEvent) -> None:
        actor = event.authenticated_actor or event.claimed_actor or "unknown"
        session = self.sessions.setdefault(actor, {
            "actor": actor, "events": 0, "elevated": 0,
            "first_seen": event.timestamp, "last_seen": event.timestamp,
            "authenticated": bool(event.authenticated_actor),
            "is_admin": actor.lower() in self.admin_actors
                        or actor == "uid=0"})
        session["events"] += 1
        session["elevated"] += 1 if event.risk_score >= 45 else 0
        session["last_seen"] = max(session["last_seen"], event.timestamp)

    def summary(self, events: list[SecurityEvent] | None = None) -> dict:
        if events:
            for event in events:
                self.observe(event)
        return {"identities": list(self.sessions.values()),
                "note": "claimed identity is not authenticated identity; "
                        "restrictions require Policy+Response path"}
