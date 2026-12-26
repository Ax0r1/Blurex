"""Detection-rule lifecycle: discovery to retirement, human-gated.

A rule moves through explicit stages and can only enforce traffic in
the ACTIVE stage::

    discovery -> draft -> in_review -> shadow -> approved -> active
                     \\-> rejected            active -> deprecated
                                                deprecated -> retired

Safety invariants (the owner's red line: never block a legitimate
visitor on an unproven rule):

- AI-proposed rules are born inactive and stay inactive until a human
  approves them; an AI origin can never approve or activate itself,
  and nobody can approve their own rule.
- Activation requires a passed regression gate: labelled benign cases
  must produce zero matches and labelled malicious cases must meet the
  recall threshold. No regression run, no activation.
- SHADOW rules match and report but never enforce, so a rule can be
  observed against real traffic before it may block anything.
- Every change is versioned with an audit history; rollback restores
  an earlier version's content as a new version and re-enters the
  gates instead of silently re-arming it.
- Corrupt persisted state fails closed: unknown stages load as draft
  (inactive), never as active.

Standard library only. Matching is a literal case-insensitive
substring, the same inert-by-default model as blurex.discovery.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable


class Stage(str, Enum):
    DISCOVERY = "discovery"
    DRAFT = "draft"
    IN_REVIEW = "in_review"
    SHADOW = "shadow"
    APPROVED = "approved"
    ACTIVE = "active"
    DEPRECATED = "deprecated"
    RETIRED = "retired"
    REJECTED = "rejected"

    @classmethod
    def parse(cls, value: Any) -> "Stage":
        for stage in cls:
            if stage.value == value:
                return stage
        return cls.DRAFT  # fail closed on corrupt/unknown state


class Origin(str, Enum):
    HUMAN = "human"
    AI = "ai"
    IMPORTED = "imported"
    BUILTIN = "builtin"

    @classmethod
    def parse(cls, value: Any) -> "Origin":
        for origin in cls:
            if origin.value == value:
                return origin
        return cls.AI  # unknown provenance gets the strictest treatment


_ALLOWED: dict[Stage, set[Stage]] = {
    Stage.DISCOVERY: {Stage.DRAFT, Stage.REJECTED},
    Stage.DRAFT: {Stage.IN_REVIEW, Stage.REJECTED},
    Stage.IN_REVIEW: {Stage.SHADOW, Stage.APPROVED, Stage.DRAFT,
                      Stage.REJECTED},
    Stage.SHADOW: {Stage.APPROVED, Stage.DRAFT, Stage.REJECTED},
    Stage.APPROVED: {Stage.ACTIVE, Stage.DRAFT, Stage.DEPRECATED},
    Stage.ACTIVE: {Stage.DEPRECATED, Stage.DRAFT},
    Stage.DEPRECATED: {Stage.RETIRED, Stage.DRAFT},
    Stage.RETIRED: set(),
    Stage.REJECTED: {Stage.DRAFT},
}


class LifecycleError(ValueError):
    """A transition or gate was refused; the rule is unchanged."""


@dataclass
class RegressionResult:
    passed: bool
    benign_total: int
    benign_false_positives: int
    malicious_total: int
    malicious_detected: int
    recall_threshold: float
    version: int
    ran_at: float
    failures: list[str] = field(default_factory=list)

    @property
    def recall(self) -> float:
        if not self.malicious_total:
            return 0.0
        return self.malicious_detected / self.malicious_total

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "benign_total": self.benign_total,
            "benign_false_positives": self.benign_false_positives,
            "malicious_total": self.malicious_total,
            "malicious_detected": self.malicious_detected,
            "recall": round(self.recall, 4),
            "recall_threshold": self.recall_threshold,
            "version": self.version, "ran_at": self.ran_at,
            "failures": list(self.failures),
        }

    @classmethod
    def from_dict(cls, data: Any) -> "RegressionResult | None":
        if not isinstance(data, dict):
            return None
        try:
            return cls(
                passed=bool(data["passed"]),
                benign_total=int(data["benign_total"]),
                benign_false_positives=int(data["benign_false_positives"]),
                malicious_total=int(data["malicious_total"]),
                malicious_detected=int(data["malicious_detected"]),
                recall_threshold=float(data["recall_threshold"]),
                version=int(data["version"]), ran_at=float(data["ran_at"]),
                failures=[str(x)[:200] for x in data.get("failures", [])],
            )
        except (KeyError, TypeError, ValueError):
            return None


@dataclass
class RuleRecord:
    rule_id: str
    name: str
    pattern: str               # literal substring, case-insensitive
    description: str = ""
    origin: Origin = Origin.HUMAN
    author: str = ""
    stage: Stage = Stage.DISCOVERY
    version: int = 1
    approver: str = ""
    approved_version: int = 0   # version the human approval covers
    regression: RegressionResult | None = None
    history: list[dict[str, Any]] = field(default_factory=list)
    snapshots: list[dict[str, Any]] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    @property
    def enforcing(self) -> bool:
        return self.stage is Stage.ACTIVE

    @property
    def approved(self) -> bool:
        return bool(self.approver) and self.approved_version == self.version

    @property
    def regression_passed(self) -> bool:
        return bool(self.regression and self.regression.passed
                    and self.regression.version == self.version)

    def matches(self, text: str) -> bool:
        return bool(self.pattern) and \
            self.pattern.lower() in text.lower()

    def snapshot(self) -> dict[str, Any]:
        return {
            "version": self.version, "name": self.name,
            "pattern": self.pattern, "description": self.description,
            "stage": self.stage.value, "approver": self.approver,
            "approved_version": self.approved_version,
            "regression": self.regression.to_dict()
            if self.regression else None,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id, "name": self.name,
            "pattern": self.pattern, "description": self.description,
            "origin": self.origin.value, "author": self.author,
            "stage": self.stage.value, "version": self.version,
            "approver": self.approver,
            "approved_version": self.approved_version,
            "regression": self.regression.to_dict()
            if self.regression else None,
            "history": list(self.history),
            "snapshots": list(self.snapshots),
            "created_at": self.created_at, "updated_at": self.updated_at,
            "enforcing": self.enforcing,
        }


class RuleLifecycle:
    """Owns rule records and enforces every gate between stages."""

    def __init__(self, path: str | Path | None = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.path = Path(path) if path else None
        self._clock = clock
        self.rules: dict[str, RuleRecord] = {}
        if self.path and self.path.exists():
            self._load()

    # -- creation ------------------------------------------------------
    def create(self, name: str, pattern: str, *, author: str,
               origin: Origin | str = Origin.HUMAN,
               description: str = "") -> RuleRecord:
        """Register a discovered rule. Always born inactive: AI and
        imported rules start at DISCOVERY, human rules at DRAFT."""
        if not name.strip() or not pattern.strip():
            raise LifecycleError("a rule needs a name and a pattern")
        if len(pattern) > 500:
            raise LifecycleError("pattern exceeds 500 characters")
        if not author.strip():
            raise LifecycleError("a rule needs a named author")
        origin = Origin.parse(origin.value if isinstance(origin, Origin)
                              else origin)
        digest = hashlib.sha256(
            f"{name}|{pattern}|{author}|{self._clock()}".encode()
        ).hexdigest()[:12]
        rule = RuleRecord(
            rule_id=f"rule-{digest}", name=name.strip()[:200],
            pattern=pattern, description=description[:1000],
            origin=origin, author=author.strip(),
            stage=Stage.DRAFT if origin is Origin.HUMAN
            else Stage.DISCOVERY,
            created_at=self._clock(), updated_at=self._clock())
        self._log(rule, "created", author,
                  f"origin={origin.value} stage={rule.stage.value}")
        self.rules[rule.rule_id] = rule
        self._save()
        return rule

    def get(self, rule_id: str) -> RuleRecord:
        rule = self.rules.get(rule_id)
        if rule is None:
            raise LifecycleError(f"unknown rule {rule_id!r}")
        return rule

    # -- transitions ---------------------------------------------------
    def _log(self, rule: RuleRecord, action: str, actor: str,
             detail: str = "") -> None:
        rule.updated_at = self._clock()
        rule.history.append({
            "action": action, "actor": actor, "detail": detail,
            "stage": rule.stage.value, "version": rule.version,
            "at": rule.updated_at,
        })
        rule.history = rule.history[-200:]

    def _transition(self, rule: RuleRecord, target: Stage, actor: str,
                    detail: str = "") -> RuleRecord:
        if target not in _ALLOWED[rule.stage]:
            raise LifecycleError(
                f"{rule.rule_id}: {rule.stage.value} -> {target.value} "
                "is not an allowed transition")
        rule.stage = target
        self._log(rule, f"stage:{target.value}", actor, detail)
        self._save()
        return rule

    def submit_for_review(self, rule_id: str, actor: str) -> RuleRecord:
        rule = self.get(rule_id)
        if rule.stage is Stage.DISCOVERY:
            self._transition(rule, Stage.DRAFT, actor, "triaged")
        return self._transition(rule, Stage.IN_REVIEW, actor)

    def enter_shadow(self, rule_id: str, actor: str) -> RuleRecord:
        """Observe-only mode: matches are reported, never enforced."""
        return self._transition(self.get(rule_id), Stage.SHADOW, actor,
                                "shadow: report only, no enforcement")

    def approve(self, rule_id: str, approver: str, *,
                human: bool = True) -> RuleRecord:
        """Human approval. AI/imported rules cannot be approved by
        their author, and a non-human actor can approve nothing."""
        rule = self.get(rule_id)
        if not human:
            raise LifecycleError("only a human can approve a rule")
        if not approver.strip():
            raise LifecycleError("approval needs a named human approver")
        if approver.strip() == rule.author:
            raise LifecycleError(
                "the author cannot approve their own rule")
        self._transition(rule, Stage.APPROVED, approver, "human approval")
        rule.approver = approver.strip()
        rule.approved_version = rule.version
        self._log(rule, "approved", approver,
                  f"version {rule.version}")
        self._save()
        return rule

    def reject(self, rule_id: str, actor: str,
               reason: str = "") -> RuleRecord:
        return self._transition(self.get(rule_id), Stage.REJECTED,
                                actor, reason)

    # -- regression gate -------------------------------------------------
    def run_regression(self, rule_id: str, benign: list[str],
                       malicious: list[str], *,
                       recall_threshold: float = 0.8,
                       actor: str = "regression-gate") -> RegressionResult:
        """Labelled-case gate: zero benign matches, recall threshold.

        An empty benign or malicious set can never pass: a gate with
        nothing to check proves nothing.
        """
        rule = self.get(rule_id)
        if not 0.0 < recall_threshold <= 1.0:
            raise LifecycleError("recall_threshold must be in (0, 1]")
        failures: list[str] = []
        false_positives = [c for c in benign if rule.matches(c)]
        detected = [c for c in malicious if rule.matches(c)]
        for case in false_positives[:10]:
            failures.append(f"benign case matched: {case[:120]!r}")
        for case in malicious:
            if not rule.matches(case) and len(failures) < 20:
                failures.append(f"malicious case missed: {case[:120]!r}")
        recall = len(detected) / len(malicious) if malicious else 0.0
        passed = bool(benign) and bool(malicious) \
            and not false_positives and recall >= recall_threshold
        result = RegressionResult(
            passed=passed, benign_total=len(benign),
            benign_false_positives=len(false_positives),
            malicious_total=len(malicious),
            malicious_detected=len(detected),
            recall_threshold=recall_threshold, version=rule.version,
            ran_at=self._clock(), failures=failures)
        rule.regression = result
        self._log(rule, "regression", actor,
                  f"passed={passed} fp={len(false_positives)}/"
                  f"{len(benign)} recall={recall:.2f}")
        self._save()
        return result

    def activate(self, rule_id: str, actor: str, *,
                 human: bool = True) -> RuleRecord:
        """Arm a rule. Requires human approval of the current version
        AND a passed regression gate for the current version."""
        rule = self.get(rule_id)
        if not human:
            raise LifecycleError("only a human can activate a rule")
        if rule.stage is not Stage.APPROVED:
            raise LifecycleError(
                f"{rule_id} is {rule.stage.value}; only an approved "
                "rule can be activated (AI rules stay inactive until "
                "a human approves them)")
        if not rule.approved:
            raise LifecycleError(
                "current version has no human approval")
        if not rule.regression_passed:
            raise LifecycleError(
                "regression gate has not passed for the current "
                "version; activation refused")
        return self._transition(rule, Stage.ACTIVE, actor, "activated")

    def deprecate(self, rule_id: str, actor: str,
                  reason: str = "") -> RuleRecord:
        return self._transition(self.get(rule_id), Stage.DEPRECATED,
                                actor, reason)

    def retire(self, rule_id: str, actor: str,
               reason: str = "") -> RuleRecord:
        rule = self.get(rule_id)
        if rule.stage is Stage.ACTIVE:
            self._transition(rule, Stage.DEPRECATED, actor,
                             "deprecated before retirement")
        return self._transition(rule, Stage.RETIRED, actor, reason)

    # -- versioning / rollback -------------------------------------------
    def revise(self, rule_id: str, *, actor: str,
               pattern: str | None = None, name: str | None = None,
               description: str | None = None) -> RuleRecord:
        """New version of a rule. Any edit deactivates it and voids the
        previous approval and regression result for the new version."""
        rule = self.get(rule_id)
        if rule.stage is Stage.RETIRED:
            raise LifecycleError("a retired rule cannot be revised")
        if pattern is not None and (not pattern.strip()
                                    or len(pattern) > 500):
            raise LifecycleError("invalid pattern")
        rule.snapshots.append(rule.snapshot())
        rule.snapshots = rule.snapshots[-50:]
        rule.version += 1
        if pattern is not None:
            rule.pattern = pattern
        if name is not None:
            rule.name = name.strip()[:200]
        if description is not None:
            rule.description = description[:1000]
        rule.approver, rule.approved_version = "", 0
        rule.regression = None
        rule.stage = Stage.DRAFT
        self._log(rule, "revised", actor,
                  f"now version {rule.version}; inactive until "
                  "re-approved and regression-tested")
        self._save()
        return rule

    def rollback(self, rule_id: str, to_version: int, *,
                 actor: str, human: bool = True) -> RuleRecord:
        """Restore an earlier version's content as a NEW version.

        The restored content re-enters the gates: it lands in DRAFT
        with no approval, so rollback can never silently re-arm a
        rule. The human then approves and regression-tests it again.
        """
        rule = self.get(rule_id)
        if not human:
            raise LifecycleError("only a human can roll back a rule")
        snap = next((s for s in rule.snapshots
                     if s.get("version") == to_version), None)
        if snap is None:
            raise LifecycleError(
                f"no snapshot of version {to_version} for {rule_id}")
        rule.snapshots.append(rule.snapshot())
        rule.version += 1
        rule.name = str(snap["name"])[:200]
        rule.pattern = str(snap["pattern"])
        rule.description = str(snap.get("description", ""))[:1000]
        rule.approver, rule.approved_version = "", 0
        rule.regression = None
        rule.stage = Stage.DRAFT
        self._log(rule, "rollback", actor,
                  f"restored v{to_version} content as v{rule.version}; "
                  "inactive until re-approved")
        self._save()
        return rule

    # -- evaluation --------------------------------------------------------
    def evaluate(self, text: str) -> list[dict[str, Any]]:
        """Match text against rules. Only ACTIVE rules enforce; SHADOW
        rules report would-match; every other stage is silent."""
        out = []
        for rule in self.rules.values():
            if rule.stage not in (Stage.ACTIVE, Stage.SHADOW):
                continue
            if rule.matches(text):
                out.append({
                    "rule_id": rule.rule_id, "name": rule.name,
                    "version": rule.version, "stage": rule.stage.value,
                    "enforced": rule.enforcing,
                    "would_match": True,
                })
        return out

    def active_rules(self) -> list[RuleRecord]:
        return [r for r in self.rules.values() if r.enforcing]

    # -- persistence ---------------------------------------------------------
    def _save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(
            [r.to_dict() for r in self.rules.values()],
            ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def _load(self) -> None:
        try:
            items = json.loads(self.path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return  # corrupt store: start empty, arm nothing
        if not isinstance(items, list):
            return
        for item in items[:10000]:
            if not isinstance(item, dict):
                continue
            try:
                rule = RuleRecord(
                    rule_id=str(item["rule_id"])[:100],
                    name=str(item["name"])[:200],
                    pattern=str(item["pattern"])[:500],
                    description=str(item.get("description", ""))[:1000],
                    origin=Origin.parse(item.get("origin")),
                    author=str(item.get("author", ""))[:200],
                    stage=Stage.parse(item.get("stage")),
                    version=max(1, int(item.get("version", 1))),
                    approver=str(item.get("approver", ""))[:200],
                    approved_version=int(item.get("approved_version", 0)),
                    regression=RegressionResult.from_dict(
                        item.get("regression")),
                    history=[h for h in item.get("history", [])
                             if isinstance(h, dict)][-200:],
                    snapshots=[s for s in item.get("snapshots", [])
                               if isinstance(s, dict)][-50:],
                )
            except (KeyError, TypeError, ValueError):
                continue
            # Fail closed: an ACTIVE record without matching human
            # approval and a passed gate for its version is demoted.
            if rule.stage is Stage.ACTIVE and not (
                    rule.approved and rule.regression_passed):
                rule.stage = Stage.DRAFT
            self.rules[rule.rule_id] = rule
