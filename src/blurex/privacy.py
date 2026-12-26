"""Privacy controls for security events: classify, retain, redact,
export safely, and erase on request.

Blurex events can contain client IPs, user agents, paths and account
identifiers. This module is the single place that decides what may be
kept, for how long, and what may leave the machine:

- every field is classified (public / internal / confidential /
  personal / secret);
- secrets are never stored or exported, in any mode, for any purpose;
- retention is per-category and expired events are purged, not kept
  "just in case";
- exports are redacted by default; personal data is included only
  when the operator explicitly asks and names a purpose, and the
  export carries a manifest of what was removed;
- erasure removes a subject's events and returns a certificate with
  counts only -- the erased values are not copied into the receipt.

Standard library only. Pseudonymisation uses HMAC-SHA256 with an
operator-supplied salt; without a salt it refuses, because an unsalted
hash of an IP or email is trivially reversible by dictionary attack.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable

from .llm import redact as _redact_secret_shapes


class DataCategory(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    PERSONAL = "personal"
    SECRET = "secret"


_SECRET_FIELDS = {
    "password", "passwd", "pwd", "token", "access_token", "refresh_token",
    "api_key", "apikey", "secret", "authorization", "cookie", "set-cookie",
    "session", "session_id", "otp", "pin", "cvv", "private_key",
    "x-api-key", "auth", "credential", "credentials",
}
_PERSONAL_FIELDS = {
    "email", "phone", "mobile", "name", "full_name", "username",
    "user_id", "account", "account_id", "client_ip", "ip", "peer_ip",
    "remote_addr", "x-forwarded-for", "user_agent", "user-agent",
    "device_id", "address", "national_id", "passport",
}
_CONFIDENTIAL_FIELDS = {
    "path", "url", "query", "referer", "referrer", "body", "headers",
    "fingerprint", "fp", "host", "origin",
}
_INTERNAL_FIELDS = {
    "event_id", "timestamp", "mode", "action", "would_block", "rules",
    "enforced_rules", "offences", "status", "reason", "severity",
    "confidence", "category", "rule_id", "version", "country",
}

#: Default retention in days per category. SECRET = 0: never stored.
#: None = no automatic expiry (public material only). Operators may
#: shorten these; lengthening personal-data retention is their legal
#: responsibility and must be a deliberate configuration change.
DEFAULT_RETENTION_DAYS: dict[DataCategory, int | None] = {
    DataCategory.SECRET: 0,
    DataCategory.PERSONAL: 30,
    DataCategory.CONFIDENTIAL: 90,
    DataCategory.INTERNAL: 180,
    DataCategory.PUBLIC: None,
}

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_RE = re.compile(r"^\+?[\d\s\-()]{7,20}$")


def classify_field(name: str, value: Any = None) -> DataCategory:
    """Classify one field by name, with value-shape checks as backstop."""
    key = str(name).strip().lower().replace("-", "_")
    if key in _SECRET_FIELDS or any(
            token in key for token in
            ("password", "secret", "token", "api_key", "private_key")):
        return DataCategory.SECRET
    if key in _PERSONAL_FIELDS:
        return DataCategory.PERSONAL
    if key in _CONFIDENTIAL_FIELDS:
        return DataCategory.CONFIDENTIAL
    if key in _INTERNAL_FIELDS:
        return DataCategory.INTERNAL
    if isinstance(value, str):
        if _EMAIL_RE.match(value.strip()):
            return DataCategory.PERSONAL
        try:
            ipaddress.ip_address(value.strip())
            return DataCategory.PERSONAL
        except ValueError:
            pass
    return DataCategory.INTERNAL


def classify_event(event: dict[str, Any]) -> dict[str, DataCategory]:
    return {str(k): classify_field(str(k), v) for k, v in event.items()}


def event_category(event: dict[str, Any]) -> DataCategory:
    """The strictest category present in an event."""
    order = [DataCategory.PUBLIC, DataCategory.INTERNAL,
             DataCategory.CONFIDENTIAL, DataCategory.PERSONAL,
             DataCategory.SECRET]
    found = classify_event(event).values()
    return max(found, key=order.index) if found else DataCategory.INTERNAL


# -- redaction -----------------------------------------------------------

def mask_ip(value: str) -> str:
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return "[REDACTED-IP]"
    if addr.version == 4:
        parts = str(addr).split(".")
        return ".".join(parts[:3] + ["0"])
    return str(addr).split(":")[0] + "::/16-masked"


def mask_email(value: str) -> str:
    local, sep, domain = value.partition("@")
    if not sep:
        return "[REDACTED-EMAIL]"
    return (local[:1] + "***@" + domain) if local else "***@" + domain


def _redact_url(value: str) -> str:
    """Strip credentials and sensitive query parameters from a URL."""
    try:
        parts = urllib.parse.urlsplit(value)
    except ValueError:
        return "[REDACTED-URL]"
    if not parts.scheme:
        path, _, query = value.partition("?")
        if not query:
            return value
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        safe = [(k, "[REDACTED]" if classify_field(k) in
                 (DataCategory.SECRET, DataCategory.PERSONAL) else v)
                for k, v in pairs]
        return path + "?" + urllib.parse.urlencode(safe)
    host = parts.hostname or ""
    netloc = host + (f":{parts.port}" if parts.port else "")
    pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    safe = [(k, "[REDACTED]" if classify_field(k) in
             (DataCategory.SECRET, DataCategory.PERSONAL) else v)
            for k, v in pairs]
    return urllib.parse.urlunsplit(
        (parts.scheme, netloc, parts.path,
         urllib.parse.urlencode(safe), ""))


def redact_value(name: str, value: Any) -> Any:
    category = classify_field(name, value)
    if category is DataCategory.SECRET:
        return "[REDACTED-SECRET]"
    if isinstance(value, dict):
        return {str(k): redact_value(str(k), v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(name, item) for item in value]
    if not isinstance(value, str):
        return value
    key = str(name).strip().lower()
    if key in ("client_ip", "ip", "peer_ip", "remote_addr",
               "x-forwarded-for"):
        return mask_ip(value)
    if key == "email" or _EMAIL_RE.match(value.strip()):
        return mask_email(value)
    if key in ("url", "path", "referer", "referrer"):
        value = _redact_url(value)
    if category is DataCategory.PERSONAL:
        return "[REDACTED-PERSONAL]"
    return _redact_secret_shapes(value)


def redact_event(event: dict[str, Any]) -> dict[str, Any]:
    """Deep-redacted copy; the input is never mutated."""
    return {str(k): redact_value(str(k), v) for k, v in event.items()}


def pseudonymise(value: str, salt: str) -> str:
    """Stable pseudonym for correlation without storing the raw value.

    Requires an operator salt (kept outside the event store). Rotating
    the salt deliberately breaks linkability with older events.
    """
    if not salt or len(salt) < 16:
        raise ValueError(
            "pseudonymisation requires an operator salt of >=16 chars")
    digest = hmac.new(salt.encode(), value.encode(),
                      hashlib.sha256).hexdigest()
    return "pseudo-" + digest[:24]


# -- minimisation & retention ---------------------------------------------

#: Fields an event needs for security analysis. Anything else is
#: dropped at ingest unless the operator extends the allowlist.
DEFAULT_EVENT_FIELDS = frozenset({
    "event_id", "timestamp", "mode", "action", "would_block", "rules",
    "enforced_rules", "offences", "status", "reason", "client_ip",
    "country", "rule_id", "severity", "category",
})


def minimise_event(event: dict[str, Any],
                   allowed: Iterable[str] | None = None) -> dict[str, Any]:
    """Keep only allowlisted fields and strip secrets unconditionally."""
    keep = set(allowed) if allowed is not None else set(DEFAULT_EVENT_FIELDS)
    return {str(k): v for k, v in event.items()
            if str(k) in keep
            and classify_field(str(k), v) is not DataCategory.SECRET}


@dataclass
class RetentionPolicy:
    days: dict[DataCategory, int | None] = field(
        default_factory=lambda: dict(DEFAULT_RETENTION_DAYS))

    def retention_for(self, category: DataCategory) -> int | None:
        return self.days.get(category, 30)

    def is_expired(self, event: dict[str, Any],
                   now: float | None = None) -> bool:
        """Expired by the strictest category the event contains.

        An event with no usable timestamp is treated as expired:
        undated personal data must not be kept forever by accident.
        """
        now = time.time() if now is None else now
        category = event_category(event)
        limit = self.retention_for(category)
        if limit is None:
            return False
        if limit <= 0:
            return True
        stamp = event.get("timestamp")
        if not isinstance(stamp, (int, float)) or isinstance(stamp, bool):
            return True
        return stamp < now - limit * 86400

    def purge_expired(self, events: list[dict[str, Any]],
                      now: float | None = None) -> tuple[list[dict[str, Any]], int]:
        kept = [e for e in events if not self.is_expired(e, now)]
        return kept, len(events) - len(kept)


# -- safe export -------------------------------------------------------------

def export_events(events: Iterable[dict[str, Any]], *, purpose: str,
                  include_personal: bool = False,
                  now: float | None = None) -> dict[str, Any]:
    """Export events with a manifest. Secrets never leave, ever.

    Personal data is redacted unless ``include_personal`` is set AND a
    purpose is named; the manifest records the choice either way so an
    auditor can see what left the machine and why.
    """
    if include_personal and not purpose.strip():
        raise ValueError(
            "including personal data in an export requires a named purpose")
    now = time.time() if now is None else now
    exported: list[dict[str, Any]] = []
    removed = {"secret": 0, "personal_redacted": 0}
    for event in events:
        out: dict[str, Any] = {}
        for key, value in event.items():
            category = classify_field(str(key), value)
            if category is DataCategory.SECRET:
                removed["secret"] += 1
                continue  # dropped entirely, not even a placeholder value
            if category is DataCategory.PERSONAL and not include_personal:
                removed["personal_redacted"] += 1
                out[str(key)] = redact_value(str(key), value)
            elif isinstance(value, (dict, list)):
                out[str(key)] = redact_value(str(key), value) \
                    if not include_personal else _strip_secrets(value)
            elif isinstance(value, str):
                # Confidential strings (paths/URLs) still get query
                # credentials stripped even when personal data is
                # explicitly included.
                out[str(key)] = redact_value(str(key), value) \
                    if category is DataCategory.CONFIDENTIAL \
                    else _redact_secret_shapes(value)
            else:
                out[str(key)] = value
        exported.append(out)
    return {
        "manifest": {
            "exported_at": now, "purpose": purpose.strip(),
            "event_count": len(exported),
            "include_personal": include_personal,
            "secrets_removed": removed["secret"],
            "personal_fields_redacted": removed["personal_redacted"],
            "note": ("secrets are never exported; personal data is "
                     "redacted unless include_personal was explicitly "
                     "set with a named purpose"),
        },
        "events": exported,
    }


def _strip_secrets(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): (redact_value(str(k), v)
                         if classify_field(str(k), v)
                         is DataCategory.CONFIDENTIAL
                         else _strip_secrets(v))
                for k, v in value.items()
                if classify_field(str(k), v) is not DataCategory.SECRET}
    if isinstance(value, list):
        return [_strip_secrets(item) for item in value]
    if isinstance(value, str):
        return _redact_secret_shapes(value)
    return value


# -- erasure -------------------------------------------------------------------

_SUBJECT_FIELDS = ("client_ip", "ip", "peer_ip", "email", "account",
                   "account_id", "user_id", "username", "device_id")


def erase_subject(events: list[dict[str, Any]], identifiers: Iterable[str],
                  *, now: float | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Remove every event belonging to a subject.

    Matching is exact on subject fields (IP, email, account, ...).
    Returns the remaining events and a deletion certificate carrying
    counts and method only -- never the erased identifiers themselves.
    """
    wanted = {str(i).strip().lower() for i in identifiers if str(i).strip()}
    if not wanted:
        raise ValueError("erasure needs at least one subject identifier")
    now = time.time() if now is None else now
    kept, erased = [], 0
    for event in events:
        hit = any(str(event.get(f, "")).strip().lower() in wanted
                  for f in _SUBJECT_FIELDS)
        if hit:
            erased += 1
        else:
            kept.append(event)
    certificate = {
        "erased_events": erased,
        "remaining_events": len(kept),
        "method": "exact-match removal on subject fields",
        "fields_checked": list(_SUBJECT_FIELDS),
        "completed_at": now,
        "note": ("identifiers are not recorded in this certificate; "
                 "backups must be rotated on the operator's schedule "
                 "for erasure to reach them"),
    }
    return kept, certificate
