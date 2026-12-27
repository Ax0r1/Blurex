"""BLOREX Forensics (Phase 3): timeline + incident report export."""
from __future__ import annotations

import json
import time
from typing import Any


def incident_report(store, limit: int = 500) -> dict[str, Any]:
    events = list(reversed(store.recent_events(limit=limit)))
    decisions = store.recent_decisions(limit=limit)
    ok, lines, problem = store.verify_chain()
    timeline = [{
        "timestamp": e.get("timestamp"), "module": e.get("module"),
        "category": e.get("category"), "title": e.get("title"),
        "risk_score": e.get("risk_score"), "level": e.get("level"),
        "claimed_actor": e.get("claimed_actor"),
        "authenticated_actor": e.get("authenticated_actor"),
        "trust_status": e.get("trust_status"),
        "event_id": e.get("event_id"),
    } for e in events]
    return {
        "generated_at": time.time(),
        "evidence_chain": {"ok": ok, "lines": lines, "problem": problem,
                           "note": "tamper-evident, not tamper-proof "
                                   "if attacker controls data+key"},
        "storage_consistency": store.consistency(),
        "timeline": timeline,
        "decisions": decisions,
        "summary": {
            "events": len(events),
            "elevated": sum(1 for e in events
                            if (e.get("risk_score") or 0) >= 45),
            "decisions": len(decisions),
        },
    }


def report_json(store, limit: int = 500) -> str:
    return json.dumps(incident_report(store, limit), indent=2,
                      ensure_ascii=False)
