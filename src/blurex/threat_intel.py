"""Offline STIX 2.1 threat-intelligence import/export (advisory only).

Blurex never fetches a feed from here: an operator supplies a STIX 2.1
bundle file they obtained through their own channel (which also makes
this usable in air-gapped deployments), and Blurex validates it
strictly before anything is stored:

- malformed records, revoked indicators, unsupported pattern types and
  expired indicators are rejected with a named reason, never guessed;
- every accepted indicator keeps its source, provenance chain,
  confidence and validity window;
- a match is an *advisory signal only*. It is never conclusive
  evidence and can never block a visitor on its own: corroborating
  evidence from the deterministic inspectors is always required. This
  protects legitimate visitors from a stale or poisoned feed entry.

Supported STIX patterns (single-observable equality only)::

    [ipv4-addr:value = '203.0.113.7']
    [ipv6-addr:value = '2001:db8::1']
    [domain-name:value = 'example.invalid']
    [url:value = 'https://example.invalid/x']
    [email-addr:value = 'a@example.invalid']
    [file:hashes.'SHA-256' = '<64 hex>']   (also MD5 / SHA-1)

Standard library only; no network access anywhere in this module.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

MAX_BUNDLE_BYTES = 10_000_000
MAX_OBJECTS = 100_000
#: Hard cap on the score an intel match may contribute, however
#: confident the feed claims to be. Intel alone can never reach a
#: blocking threshold.
MAX_ADVISORY_WEIGHT = 25

_OBSERVABLE_TYPES = ("ipv4", "ipv6", "domain", "url", "email",
                     "sha256", "sha1", "md5")

_PATTERN_RE = re.compile(
    r"^\[\s*(?P<obj>[a-z0-9-]+):(?P<prop>[A-Za-z0-9_.\-']+)\s*=\s*"
    r"'(?P<value>(?:[^'\\]|\\.)*)'\s*\]$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
_HASH_LEN = {"sha256": 64, "sha1": 40, "md5": 32}
_STIX_HASH_NAME = {"sha256": "SHA-256", "sha1": "SHA-1", "md5": "MD5"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None  # STIX timestamps carry a timezone; refuse to guess
    return parsed.astimezone(timezone.utc)


def _format_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def normalise_observable(kind: str, value: str) -> str:
    """Canonical form of one observable; ValueError if it is invalid."""
    if kind not in _OBSERVABLE_TYPES:
        raise ValueError(f"unsupported observable type {kind!r}")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("observable value must be a non-empty string")
    text = value.strip()
    if kind in ("ipv4", "ipv6"):
        addr = ipaddress.ip_address(text)  # raises ValueError if invalid
        if (kind == "ipv4") != (addr.version == 4):
            raise ValueError(f"{text!r} is not an {kind} address")
        return str(addr)
    if kind == "domain":
        text = text.lower().rstrip(".")
        if not _DOMAIN_RE.match(text):
            raise ValueError(f"invalid domain {value!r}")
        return text
    if kind == "email":
        text = text.lower()
        local, sep, domain = text.partition("@")
        if not sep or not local or len(local) > 64:
            raise ValueError(f"invalid email address {value!r}")
        normalise_observable("domain", domain)
        return text
    if kind == "url":
        if len(text) > 8192 or any(c.isspace() for c in text):
            raise ValueError("invalid URL")
        scheme, sep, rest = text.partition("://")
        if scheme.lower() not in ("http", "https") or not sep or not rest:
            raise ValueError(f"unsupported URL {value!r}")
        host = rest.split("/", 1)[0].split("?", 1)[0]
        host = host.rsplit("@", 1)[-1].split(":", 1)[0].strip("[]")
        if not host:
            raise ValueError(f"URL without host {value!r}")
        return scheme.lower() + "://" + rest
    # hashes
    text = text.lower()
    if len(text) != _HASH_LEN[kind] or not re.fullmatch(r"[0-9a-f]+", text):
        raise ValueError(f"invalid {kind} hash {value!r}")
    return text


def _unescape(value: str) -> str:
    return value.replace("\\'", "'").replace("\\\\", "\\")


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def parse_pattern(pattern: Any) -> tuple[str, str]:
    """Parse one supported STIX pattern into (kind, normalised value)."""
    if not isinstance(pattern, str):
        raise ValueError("pattern must be a string")
    match = _PATTERN_RE.match(pattern.strip())
    if not match:
        raise ValueError("unsupported STIX pattern shape")
    obj, prop = match.group("obj"), match.group("prop")
    raw = _unescape(match.group("value"))
    mapping = {("ipv4-addr", "value"): "ipv4",
               ("ipv6-addr", "value"): "ipv6",
               ("domain-name", "value"): "domain",
               ("url", "value"): "url",
               ("email-addr", "value"): "email"}
    if (obj, prop) in mapping:
        kind = mapping[(obj, prop)]
        return kind, normalise_observable(kind, raw)
    if obj == "file" and prop.startswith("hashes."):
        name = prop[len("hashes."):].strip("'").upper().replace("-", "")
        kind = {"SHA256": "sha256", "SHA1": "sha1", "MD5": "md5"}.get(name)
        if kind:
            return kind, normalise_observable(kind, raw)
    raise ValueError(f"unsupported STIX pattern {obj}:{prop}")


def build_pattern(kind: str, value: str) -> str:
    value = normalise_observable(kind, value)
    if kind in _STIX_HASH_NAME:
        return f"[file:hashes.'{_STIX_HASH_NAME[kind]}' = '{_escape(value)}']"
    obj = {"ipv4": "ipv4-addr", "ipv6": "ipv6-addr",
           "domain": "domain-name", "url": "url",
           "email": "email-addr"}[kind]
    return f"[{obj}:value = '{_escape(value)}']"


@dataclass
class Indicator:
    """One validated intel indicator with provenance and expiry."""

    kind: str
    value: str
    source: str
    confidence: int                 # 0..100, as claimed by the source
    valid_from: datetime
    valid_until: datetime
    provenance: list[dict[str, Any]] = field(default_factory=list)
    labels: list[str] = field(default_factory=list)
    name: str = ""
    stix_id: str = ""

    def __post_init__(self) -> None:
        self.value = normalise_observable(self.kind, self.value)
        if not isinstance(self.confidence, int) or \
                isinstance(self.confidence, bool) or \
                not 0 <= self.confidence <= 100:
            raise ValueError("confidence must be an integer in 0..100")
        if self.valid_until <= self.valid_from:
            raise ValueError("valid_until must be after valid_from")
        if not self.source.strip():
            raise ValueError("indicator needs a named source")
        if not self.stix_id:
            digest = hashlib.sha256(
                f"{self.kind}|{self.value}|{self.source}".encode()).hexdigest()
            self.stix_id = "indicator--" + str(uuid.UUID(digest[:32]))

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.kind, self.value, self.source)

    def is_live(self, at: datetime | None = None) -> bool:
        at = at or _now()
        return self.valid_from <= at < self.valid_until

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind, "value": self.value, "source": self.source,
            "confidence": self.confidence,
            "valid_from": _format_time(self.valid_from),
            "valid_until": _format_time(self.valid_until),
            "provenance": list(self.provenance),
            "labels": list(self.labels), "name": self.name,
            "stix_id": self.stix_id,
        }


@dataclass
class Rejection:
    object_id: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"object_id": self.object_id, "reason": self.reason}


@dataclass
class ImportReport:
    accepted: list[Indicator] = field(default_factory=list)
    rejected: list[Rejection] = field(default_factory=list)
    skipped_non_indicator: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": len(self.accepted),
            "rejected": [r.to_dict() for r in self.rejected],
            "skipped_non_indicator": self.skipped_non_indicator,
        }


@dataclass
class AdvisorySignal:
    """A feed match. Advisory by construction, never a verdict."""

    indicator: Indicator
    conclusive: bool = False
    can_block_alone: bool = False
    requires_corroboration: bool = True

    @property
    def weight(self) -> int:
        """Capped score contribution, however confident the feed is."""
        return min(MAX_ADVISORY_WEIGHT, self.indicator.confidence // 4)

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal": "threat-intel-match",
            "kind": self.indicator.kind, "value": self.indicator.value,
            "source": self.indicator.source,
            "confidence": self.indicator.confidence,
            "weight": self.weight,
            "valid_until": _format_time(self.indicator.valid_until),
            "conclusive": self.conclusive,
            "can_block_alone": self.can_block_alone,
            "requires_corroboration": self.requires_corroboration,
            "detail": ("advisory feed match only; corroborating "
                       "deterministic evidence is required before any "
                       "enforcement"),
        }


def _indicator_from_stix(obj: dict[str, Any], identities: dict[str, str],
                         default_source: str, at: datetime) -> Indicator:
    if obj.get("spec_version") not in (None, "2.1"):
        raise ValueError(f"unsupported spec_version {obj.get('spec_version')!r}")
    stix_id = obj.get("id", "")
    if not isinstance(stix_id, str) or not stix_id.startswith("indicator--"):
        raise ValueError("id must be an indicator--<uuid> STIX id")
    try:
        uuid.UUID(stix_id[len("indicator--"):])
    except ValueError:
        raise ValueError("indicator id is not a valid UUID") from None
    if obj.get("revoked") is True:
        raise ValueError("revoked indicator")
    if obj.get("pattern_type") not in (None, "stix"):
        raise ValueError(f"unsupported pattern_type {obj.get('pattern_type')!r}")
    kind, value = parse_pattern(obj.get("pattern"))
    confidence = obj.get("confidence", 50)
    if not isinstance(confidence, int) or isinstance(confidence, bool) \
            or not 0 <= confidence <= 100:
        raise ValueError("confidence must be an integer in 0..100")
    valid_from = _parse_time(obj.get("valid_from")) or \
        _parse_time(obj.get("created"))
    valid_until = _parse_time(obj.get("valid_until"))
    if valid_from is None:
        raise ValueError("missing/invalid valid_from (or created) timestamp")
    if valid_until is None:
        raise ValueError("missing/invalid valid_until: expiry is required")
    if valid_until <= valid_from:
        raise ValueError("valid_until is not after valid_from")
    if valid_until <= at:
        raise ValueError("expired indicator")
    if valid_from > at + timedelta(days=1):
        raise ValueError("indicator is not yet valid")
    source_ref = obj.get("created_by_ref", "")
    source = identities.get(source_ref, "") or default_source
    if not source:
        raise ValueError("no source: created_by_ref does not resolve and "
                         "no default source was given")
    provenance: list[dict[str, Any]] = [{
        "step": "stix-import", "source": source,
        "created_by_ref": source_ref or None,
        "created": obj.get("created"), "modified": obj.get("modified"),
    }]
    refs = obj.get("external_references")
    if isinstance(refs, list):
        for ref in refs[:20]:
            if isinstance(ref, dict):
                provenance.append({
                    "step": "external-reference",
                    "source_name": str(ref.get("source_name", ""))[:200],
                    "url": str(ref.get("url", ""))[:500],
                    "description": str(ref.get("description", ""))[:500],
                })
    labels = obj.get("labels") or obj.get("indicator_types") or []
    if not isinstance(labels, list) or \
            not all(isinstance(x, str) for x in labels):
        raise ValueError("labels must be a list of strings")
    return Indicator(
        kind=kind, value=value, source=source, confidence=confidence,
        valid_from=valid_from, valid_until=valid_until,
        provenance=provenance, labels=[x[:100] for x in labels[:20]],
        name=str(obj.get("name", ""))[:200], stix_id=stix_id)


def import_bundle(data: Any, *, default_source: str = "",
                  at: datetime | None = None) -> ImportReport:
    """Validate a STIX 2.1 bundle (dict, JSON str or bytes) offline.

    Bad records are rejected individually with a reason; one corrupt
    object never poisons the rest, and nothing rejected is stored.
    """
    at = at or _now()
    if isinstance(data, (str, bytes)):
        raw = data.encode() if isinstance(data, str) else data
        if len(raw) > MAX_BUNDLE_BYTES:
            raise ValueError("bundle exceeds size cap")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f"bundle is not valid JSON: {exc}") from None
    if not isinstance(data, dict) or data.get("type") != "bundle":
        raise ValueError("expected a STIX bundle object")
    objects = data.get("objects")
    if not isinstance(objects, list):
        raise ValueError("bundle.objects must be a list")
    if len(objects) > MAX_OBJECTS:
        raise ValueError("bundle exceeds object cap")
    identities: dict[str, str] = {}
    for obj in objects:
        if isinstance(obj, dict) and obj.get("type") == "identity" and \
                isinstance(obj.get("id"), str) and \
                isinstance(obj.get("name"), str) and obj["name"].strip():
            identities[obj["id"]] = obj["name"].strip()[:200]
    report = ImportReport()
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            report.skipped_non_indicator += 1
            continue
        try:
            report.accepted.append(
                _indicator_from_stix(obj, identities, default_source, at))
        except ValueError as exc:
            report.rejected.append(
                Rejection(str(obj.get("id", "<no-id>"))[:120], str(exc)))
    return report


def import_bundle_file(path: str | Path, *, default_source: str = "",
                       at: datetime | None = None) -> ImportReport:
    """Import from a local file the operator supplied. No network."""
    raw = Path(path).read_bytes()
    if len(raw) > MAX_BUNDLE_BYTES:
        raise ValueError("bundle file exceeds size cap")
    return import_bundle(raw, default_source=default_source, at=at)


class ThreatIntelStore:
    """Validated indicators, deduplicated, expiry-aware, advisory-only."""

    def __init__(self) -> None:
        self._by_key: dict[tuple[str, str, str], Indicator] = {}

    def __len__(self) -> int:
        return len(self._by_key)

    def add(self, indicator: Indicator, at: datetime | None = None) -> bool:
        """Store one indicator; expired ones are refused. On a duplicate
        (kind, value, source) the higher-confidence / longer-lived wins."""
        if not indicator.is_live(at):
            return False
        existing = self._by_key.get(indicator.key)
        if existing is None or (indicator.confidence, indicator.valid_until) \
                >= (existing.confidence, existing.valid_until):
            self._by_key[indicator.key] = indicator
        return True

    def add_report(self, report: ImportReport,
                   at: datetime | None = None) -> int:
        return sum(1 for ind in report.accepted if self.add(ind, at))

    def purge_expired(self, at: datetime | None = None) -> int:
        at = at or _now()
        dead = [k for k, v in self._by_key.items() if not v.is_live(at)]
        for key in dead:
            del self._by_key[key]
        return len(dead)

    def indicators(self, at: datetime | None = None) -> list[Indicator]:
        at = at or _now()
        return sorted((i for i in self._by_key.values() if i.is_live(at)),
                      key=lambda i: (i.kind, i.value, i.source))

    def match(self, kind: str, value: str,
              at: datetime | None = None) -> list[AdvisorySignal]:
        """Advisory matches for one observable. Invalid input matches
        nothing (never an exception on the request path, never a block)."""
        at = at or _now()
        try:
            normalised = normalise_observable(kind, value)
        except ValueError:
            return []
        return [AdvisorySignal(ind) for ind in self.indicators(at)
                if ind.kind == kind and ind.value == normalised]

    def assess(self, observables: Iterable[tuple[str, str]],
               at: datetime | None = None) -> dict[str, Any]:
        """Summarise advisory signals for a set of observables.

        The result states explicitly that intel alone is not a verdict:
        ``conclusive`` and ``can_block_alone`` are always False, and the
        total weight is capped however many feeds agree.
        """
        signals: list[AdvisorySignal] = []
        for kind, value in observables:
            signals.extend(self.match(kind, value, at))
        return {
            "signals": [s.to_dict() for s in signals],
            "total_weight": min(MAX_ADVISORY_WEIGHT,
                                sum(s.weight for s in signals)),
            "conclusive": False,
            "can_block_alone": False,
            "requires_corroboration": True,
        }


def export_bundle(indicators: Iterable[Indicator], *,
                  producer: str = "Blurex",
                  at: datetime | None = None) -> dict[str, Any]:
    """Export live indicators as a STIX 2.1 bundle (deterministic ids).

    Provenance travels with each indicator as external references so a
    downstream consumer can see where the claim came from; expiry and
    confidence are preserved, never upgraded.
    """
    at = at or _now()
    live = [i for i in indicators if i.is_live(at)]
    sources = sorted({i.source for i in live})
    objects: list[dict[str, Any]] = []
    identity_ids: dict[str, str] = {}
    for source in sources:
        ident_id = "identity--" + str(uuid.uuid5(
            uuid.NAMESPACE_URL, f"blurex-intel-source:{source}"))
        identity_ids[source] = ident_id
        objects.append({
            "type": "identity", "spec_version": "2.1", "id": ident_id,
            "created": _format_time(at), "modified": _format_time(at),
            "name": source, "identity_class": "organization",
        })
    for ind in sorted(live, key=lambda i: (i.kind, i.value, i.source)):
        refs = [{"source_name": str(p.get("source_name") or producer)[:200],
                 "url": str(p["url"])[:500],
                 "description": str(p.get("description", ""))[:500]}
                for p in ind.provenance
                if p.get("step") == "external-reference" and p.get("url")]
        objects.append({
            "type": "indicator", "spec_version": "2.1", "id": ind.stix_id,
            "created": _format_time(ind.valid_from),
            "modified": _format_time(at),
            "created_by_ref": identity_ids[ind.source],
            "name": ind.name or f"{ind.kind} indicator from {ind.source}",
            "pattern": build_pattern(ind.kind, ind.value),
            "pattern_type": "stix",
            "valid_from": _format_time(ind.valid_from),
            "valid_until": _format_time(ind.valid_until),
            "confidence": ind.confidence,
            "labels": list(ind.labels),
            "external_references": refs,
            "x_blurex_advisory_only": True,
        })
    bundle_id = "bundle--" + str(uuid.uuid5(
        uuid.NAMESPACE_URL,
        "blurex-bundle:" + ",".join(sorted(i.stix_id for i in live))))
    return {"type": "bundle", "id": bundle_id, "objects": objects}


def export_bundle_file(store: ThreatIntelStore, path: str | Path,
                       at: datetime | None = None) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(export_bundle(store.indicators(at), at=at),
                              indent=2, sort_keys=True), encoding="utf-8")
    return out
