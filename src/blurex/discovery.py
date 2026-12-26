"""Self-discovery: defenders learn patterns from fresh evidence.

The fleet mines operator-supplied hostile evidence for recurring
indicators (paths, tool fingerprints, phrases, sequences) and proposes
new detection rules. A proposed rule is INERT until the operator
approves it — Blurex never silently arms a rule it invented itself.
Approved rules then match future evidence and report their hits with
the same no-verdict-without-evidence standard as the built-in agents.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Context

_STOP = set("the and for with from this that http https www com get post "
            "200 403 404 500 user agent".split())
_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-./]{4,60}")


@dataclass
class ProposedRule:
    rule_id: str
    pattern: str          # literal substring, matched case-insensitively
    kind: str             # path | tool | phrase | token
    support: int          # how many evidence lines contained it
    examples: list[str] = field(default_factory=list)
    status: str = "pending"   # pending | approved | rejected

    def to_dict(self) -> dict[str, Any]:
        return {"rule_id": self.rule_id, "pattern": self.pattern,
                "kind": self.kind, "support": self.support,
                "examples": self.examples[:3], "status": self.status}


def _kind(token: str) -> str:
    if token.startswith("/") or "/" in token:
        return "path"
    if any(t in token.lower() for t in ("nmap", "sqlmap", "hydra", "nuclei",
                                        "metasploit", "mimikatz", "artex")):
        return "tool"
    return "token"


def propose_rules(ctx: Context, min_support: int = 3,
                  max_rules: int = 20) -> list[ProposedRule]:
    """Mine recurring indicators from evidence; all rules start pending."""
    lines = list(ctx.log_lines)
    lines += [" ".join(str(v) for v in e.values()) for e in ctx.events]
    if ctx.text:
        lines.append(ctx.text)
    if ctx.url:
        lines.append(ctx.url)
    counts: Counter[str] = Counter()
    examples: dict[str, list[str]] = {}
    for line in lines:
        seen = set()
        for token in _TOKEN_RE.findall(line):
            low = token.lower().strip("-").rstrip("./")
            if len(low) < 4 or low in _STOP or low in seen:
                continue
            seen.add(low)
            counts[low] += 1
            examples.setdefault(low, []).append(line[:160])
    rules = []
    for token, support in counts.most_common():
        if support < min_support or len(rules) >= max_rules:
            continue
        # Skip pure numbers and ultra-common words: they make bad rules.
        if token.isdigit() or support > max(10, len(lines) * 0.9):
            continue
        rule_id = "rule-" + hashlib.sha256(token.encode()).hexdigest()[:10]
        rules.append(ProposedRule(rule_id, token, _kind(token), support,
                                  examples[token][:3]))
    return rules


class RuleBook:
    """Operator-approved learned rules, optionally persisted as JSON."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self.rules: dict[str, ProposedRule] = {}
        if self.path and self.path.exists():
            for item in json.loads(self.path.read_text(encoding="utf-8")):
                if not isinstance(item, dict):
                    continue
                clean = {k: item[k] for k in
                         ("rule_id", "pattern", "kind", "support",
                          "examples", "status") if k in item}
                if clean.get("status") not in ("pending", "approved", "rejected"):
                    clean["status"] = "pending"  # never arm on corrupt data
                rule = ProposedRule(**clean)
                self.rules[rule.rule_id] = rule

    def add_proposals(self, proposals: list[ProposedRule]) -> int:
        added = 0
        for rule in proposals:
            if rule.rule_id not in self.rules:
                self.rules[rule.rule_id] = rule
                added += 1
        self._save()
        return added

    def approve(self, rule_id: str) -> bool:
        return self._set_status(rule_id, "approved")

    def reject(self, rule_id: str) -> bool:
        return self._set_status(rule_id, "rejected")

    def _set_status(self, rule_id: str, status: str) -> bool:
        rule = self.rules.get(rule_id)
        if rule is None:
            return False
        rule.status = status
        self._save()
        return True

    def match(self, ctx: Context) -> list[dict[str, Any]]:
        """Hits from APPROVED rules only; pending rules never fire."""
        haystack = ctx.all_text().lower()
        hits = []
        for rule in self.rules.values():
            if rule.status != "approved":
                continue
            count = haystack.count(rule.pattern.lower())
            if count:
                hits.append({"rule_id": rule.rule_id, "pattern": rule.pattern,
                             "kind": rule.kind, "hits": count})
        return hits

    def _save(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(
                [r.to_dict() for r in self.rules.values()],
                ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, self.path)
