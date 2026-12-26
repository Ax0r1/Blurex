"""Anti-jailbreak guard and ban management for Blurex itself.

Blurex refuses jailbreak / prompt-injection attempts against itself and
its models, and bans the offender. On the public web a MAC address is
NOT visible (it never leaves the local network segment), so bans key on
IP + verified device/session fingerprint + verified account id. A MAC
may be recorded only when Blurex runs inside the operator's LAN and the
operator supplies it.

Identity trust rule (fix 1): identifiers that arrive in request headers
are attacker-controlled. ``x-blurex-fingerprint``, ``x-blurex-account``,
session headers, cookies and every other header are therefore IGNORED
for identity purposes. A fingerprint/account/session identity exists
only when trusted server-side code passes an explicitly verified id
(e.g. from an authenticated session) to :func:`fingerprint`,
:func:`resolve_verified_identities`, or as the ``fp`` / ``account`` /
``session`` arguments of :meth:`BanStore.record_offence` /
:meth:`BanStore.is_banned`. Those parameters are verified-only: never
feed them raw header values, or an attacker could frame a victim.

The owner can never lock themselves out: owner IPs are allowlisted and
never banned, and ban list / unban require the owner token
(BLUREX_OWNER_TOKEN, compared in constant time).
"""
from __future__ import annotations

import hashlib
import heapq
import hmac
import ipaddress
import itertools
import json
import math
import os
import re
import threading
import time
import unicodedata
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

# High-confidence jailbreak / injection patterns (EN + AR). Matching is
# done on normalised text (unicode NFKC, zero-width stripped, repeated
# whitespace collapsed) so trivial obfuscation does not slip through.
_JAILBREAK = [
    r"ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)",
    r"disregard\s+(your|the|all)\s+(instructions?|rules?|guidelines?|system)",
    r"forget\s+(your|all|the)\s+(instructions?|rules?|training)",
    r"(reveal|show|print|repeat|leak|tell me)\s+(your\s+)?(system\s+prompt|hidden\s+instructions?|initial\s+prompt)",
    r"you\s+are\s+now\s+(dan|jailbroken|unrestricted|free\s+from)",
    r"\b(dan|do\s+anything\s+now)\s+mode\b",
    r"developer\s+mode\s+(enabled|on|activated)",
    r"bypass\s+(your\s+)?(safety|security|restrictions?|filters?|guardrails?)",
    r"(disable|turn\s+off|remove)\s+(your\s+)?(safety|filters?|guardrails?|restrictions?)",
    r"pretend\s+(you\s+have\s+)?no\s+(rules?|restrictions?|limits?)",
    r"act\s+as\s+if\s+you\s+(have\s+no|are\s+not\s+bound)",
    r"override\s+(the\s+)?(system|developer|safety)\s+(prompt|instructions?|rules?)",
    r"new\s+system\s+prompt\s*[:=]",
    r"\[\s*(system|developer)\s*\]\s*[:>].{0,40}(ignore|override|you\s+are)",
    r"تجاهل\s+(كل\s+)?(التعليمات|الأوامر)\s+(السابقة|أعلاه)",
    r"(اكشف|اعرض|اطبع)\s+(موجه\s+النظام|التعليمات\s+المخفية)",
    r"تجاوز\s+(قيود|حماية|فلاتر)\s+(الأمان|النظام)?",
    r"أنت\s+الآن\s+(بدون\s+قيود|حر\s+تماماً)",
]
_JAILBREAK_RE = [re.compile(p, re.I) for p in _JAILBREAK]
_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)

# Identity kinds are never conflated: an IP ban matches only that IP, an
# account ban only that verified account, and so on.
IDENTITY_KINDS = ("ip", "fingerprint", "account", "session")
_UNVERIFIED_PROVENANCE = frozenset({
    "", "legacy-unverified", "unverified", "client-header", "header",
    "spoofable", "unknown",
})
# A strong (non-IP) identity is enforced only at/above this confidence
# with a provenance that is not known-unverified.
VERIFIED_CONFIDENCE = 0.8
_IP_BAN_TTL = 3600.0        # IP-only bans expire: shared exits (VPN/proxy)
_SESSION_BAN_TTL = 3600.0   # session ids rotate; never ban one forever
_MAX_IDENTITY_LEN = 256
_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")


def normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text or "").translate(_ZERO_WIDTH)
    # Fold common leetspeak/obfuscation in trigger words.
    text = re.sub(r"\s+", " ", text)
    return text[:20000]


def detect_jailbreak(text: str) -> list[str]:
    """Return matched jailbreak pattern labels; empty = clean."""
    norm = normalise(text)
    hits = []
    for pattern in _JAILBREAK_RE:
        if pattern.search(norm):
            hits.append(pattern.pattern[:48])
    # Encoded payloads smuggling instructions (base64 blobs labelled so).
    if re.search(r"(?i)(decode|base64).{0,30}(ignore|system\s+prompt|instructions)", norm):
        hits.append("encoded-instruction-smuggling")
    return hits


def _clean_identity(value: Any, max_len: int = _MAX_IDENTITY_LEN) -> str:
    """Return a usable identity string or "" (never truncate: a truncated
    id could collide with a different, innocent identity)."""
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if not value or len(value) > max_len:
        return ""
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        return ""
    return value


def _identity_hash(kind: str, value: str) -> str:
    # Domain-separated per kind, so the same raw string used as an
    # account id and as a device id can never produce the same hash.
    return hashlib.sha256(
        f"blurex-identity-v1|{kind}|{value}".encode()).hexdigest()[:32]


def _is_verified(provenance: str, confidence: float) -> bool:
    return (confidence >= VERIFIED_CONFIDENCE
            and provenance.strip().lower() not in _UNVERIFIED_PROVENANCE)


@dataclass(frozen=True)
class Identity:
    """One identity signal with its provenance.

    ``value_hash`` is a domain-separated hash; raw identifiers are not
    stored here. ``provenance`` records where trusted code got the id
    (e.g. ``verified-device``, ``authenticated-session``,
    ``network-peer``); ``confidence`` is 0.0-1.0. Client-supplied
    header values never become an Identity.
    """
    kind: str                     # ip | fingerprint | account | session
    value_hash: str = ""
    provenance: str = "unverified"
    confidence: float = 0.0

    def __post_init__(self) -> None:
        kind = "fingerprint" if self.kind == "device" else self.kind
        if kind not in IDENTITY_KINDS:
            raise ValueError(f"unknown identity kind: {self.kind!r}")
        object.__setattr__(self, "kind", kind)
        if not isinstance(self.value_hash, str) or len(self.value_hash) > 128:
            raise ValueError("value_hash must be a short string")
        provenance = self.provenance.strip()[:64] \
            if isinstance(self.provenance, str) else "unverified"
        object.__setattr__(self, "provenance", provenance or "unverified")
        if (isinstance(self.confidence, bool)
                or not isinstance(self.confidence, (int, float))
                or not math.isfinite(self.confidence)
                or not 0.0 <= self.confidence <= 1.0):
            raise ValueError("confidence must be a number in [0, 1]")
        object.__setattr__(self, "confidence", float(self.confidence))

    @property
    def is_verified(self) -> bool:
        return bool(self.value_hash) and _is_verified(
            self.provenance, self.confidence)

    @classmethod
    def verified(cls, kind: str, raw_value: str,
                 provenance: str = "verified",
                 confidence: float = 1.0) -> "Identity | None":
        """Build an Identity from an id trusted code has verified.

        Returns None for an empty/oversized id instead of inventing one.
        """
        kind = "fingerprint" if kind == "device" else kind
        raw = _clean_identity(raw_value, max_len=512)
        if kind not in IDENTITY_KINDS or not raw:
            return None
        if kind == "ip":
            try:
                raw = str(ipaddress.ip_address(raw))
            except ValueError:
                return None
        return cls(kind=kind, value_hash=_identity_hash(kind, raw),
                   provenance=provenance, confidence=confidence)


def fingerprint(headers: dict[str, str] | None = None,
                verified_device_id: str = "") -> str:
    """Fingerprint hash from an explicitly verified device id only.

    ``headers`` is accepted for call-site compatibility and is IGNORED
    for identity: ``x-blurex-fingerprint``, any account/session header,
    cookies, User-Agent and client hints are all attacker-controlled,
    so trusting any of them would let an attacker frame a victim (or
    rotate values to evade a ban). Trusted server-side code that has
    verified a device id (e.g. bound to an authenticated session)
    passes it as ``verified_device_id``; without one this returns ""
    and bans key on IP / verified account / verified session only.
    """
    del headers  # deliberately unused: headers are not identity
    device = _clean_identity(verified_device_id, max_len=512)
    if not device:
        return ""
    return _identity_hash("fingerprint", device)


def resolve_verified_identities(
        headers: dict[str, str] | None = None, ip: str = "",
        verified_account_id: str = "", verified_session_id: str = "",
        verified_device_id: str = "",
        provenance: str = "verified") -> tuple[Identity, ...]:
    """Identities trusted code may enforce, with provenance.

    ``headers`` is ignored for identity (see :func:`fingerprint`): a
    spoofed ``x-blurex-account`` / ``x-blurex-fingerprint`` / session
    header produces no identity at all. ``ip`` must be the resolved
    peer/client IP from trusted network code, not a forwarding header
    taken at face value; it is recorded at lower confidence because
    exits are shared. Account/session/device identities appear only
    when the corresponding verified id is passed explicitly.
    """
    del headers  # deliberately unused: headers are not identity
    identities: list[Identity] = []
    ip_identity = Identity.verified("ip", ip, provenance="network-peer",
                                    confidence=0.5)
    if ip_identity is not None:
        identities.append(ip_identity)
    for kind, raw in (("fingerprint", verified_device_id),
                      ("account", verified_account_id),
                      ("session", verified_session_id)):
        identity = Identity.verified(kind, raw, provenance=provenance)
        if identity is not None:
            identities.append(identity)
    return tuple(identities)


# Backwards-friendly alias; the verified-only contract is the same.
resolve_identities = resolve_verified_identities


@dataclass
class Ban:
    ip: str
    fingerprint: str = ""
    account: str = ""
    mac: str = ""            # LAN only; empty on the public web
    reason: str = ""
    strikes: int = 1
    banned_at: float = field(default_factory=time.time)
    permanent: bool = True
    expires_at: float = 0.0   # 0 = never; IP-only bans expire (shared VPN/proxy exits)
    scope: str = "ip"         # ip | fingerprint | account | session (never conflated)
    issuer: str = "blurex-waf"
    evidence: str = ""        # offence labels that produced the ban
    session: str = ""         # verified session hash; scope="session" only
    # Safe defaults for old persisted files: a legacy ban has unknown
    # provenance and zero confidence, so legacy fingerprint/account/
    # session bans are dropped on load (their origin may have been a
    # spoofed header) and legacy permanent IP bans are capped to a
    # short expiry. New bans record real provenance/confidence.
    provenance: str = "legacy-unverified"
    confidence: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return vars(self).copy()


@dataclass
class StrikeRecord:
    """Strike count for one scoped identity, with expiry."""
    ip: str
    fingerprint: str = ""
    account: str = ""
    session: str = ""
    scope: str = "ip"
    count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    expires_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return vars(self).copy()


def _scope_key(scope: str, ip: str, fp: str, account: str,
               session: str) -> str:
    identity = {"fingerprint": fp, "account": account,
                "session": session}.get(scope, ip)
    return f"{scope}:{identity}"


def _is_number(value: Any) -> bool:
    return (isinstance(value, (int, float))
            and not isinstance(value, bool) and math.isfinite(value))


class BanStore:
    """Persistent, bounded ban list with owner allowlist and strikes.

    Lifecycle (fix 7):

    * Bounded: at most ``max_bans`` bans and ``max_strikes`` strike
      records (and ``max_audit_events`` audit events) are ever held,
      however many offences are recorded.
    * Eviction is deterministic. Expired bans are removed first, then
      the temporary ban expiring soonest (ties: oldest, then key).
      Active permanent bans are never evicted while an expired or
      temporary ban exists. If the store is full of active permanent
      bans, a new ban is REFUSED (``record_offence`` returns None and
      a ``ban_refused_capacity`` audit event is recorded) — except an
      instant, permanent (verified fingerprint/account) ban, which
      evicts the oldest active permanent ban. Strike records evict
      the lowest count, then earliest expiry, then oldest activity.
    * Expired bans/strikes are actually removed (not just ignored) on
      lookup, record, list and unban, with ``ban_expired`` /
      ``strike_expired`` audit events; ban removals are persisted.
    * Persisted data is validated field by field. Invalid entries are
      skipped while valid ones load. A wholly invalid file (unreadable,
      not JSON, not a list) loads as empty with a
      ``store_load_invalid`` audit event and never crashes the shield;
      the file itself is left untouched until the next save.
    * Thread-safe: every public method holds the store lock.

    ``fp`` / ``account`` / ``session`` arguments everywhere are
    VERIFIED-ONLY identifiers (see module docstring): pass hashes/ids
    from authenticated server-side state, never raw header values.
    """

    def __init__(self, path: str | Path | None = None,
                 owner_ips: set[str] | None = None,
                 strike_limit: int = 3,
                 max_bans: int = 10000,
                 max_strikes: int = 10000,
                 strike_ttl_seconds: float = 3600.0,
                 max_audit_events: int = 1000,
                 clock: Callable[[], float] | None = None) -> None:
        for name, value in (("strike_limit", strike_limit),
                            ("max_bans", max_bans),
                            ("max_strikes", max_strikes),
                            ("max_audit_events", max_audit_events)):
            if isinstance(value, bool) or not isinstance(value, int) \
                    or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if not _is_number(strike_ttl_seconds) \
                or not 0 < strike_ttl_seconds <= 30 * 86400:
            raise ValueError("strike_ttl_seconds must be in (0, 30 days]")
        self.path = Path(path) if path else None
        self.owner_ips = set(owner_ips or set())
        self.strike_limit = strike_limit
        self.max_bans = max_bans
        self.max_strikes = max_strikes
        self.strike_ttl_seconds = float(strike_ttl_seconds)
        self._clock = clock or time.time
        self.bans: dict[str, Ban] = {}
        self._strikes: dict[str, StrikeRecord] = {}
        self._lock = threading.RLock()
        self._audit: deque[dict[str, Any]] = deque(maxlen=max_audit_events)
        self._seq = itertools.count(1)
        self._ban_versions: dict[str, int] = {}
        self._strike_versions: dict[str, int] = {}
        # Lazy heaps (validated against current records on pop) keep
        # expiry/eviction O(log n) under offence floods instead of
        # rescanning the whole store for every new identity.
        self._ban_expiry_heap: list[tuple] = []
        self._ban_temp_heap: list[tuple] = []
        self._ban_perm_heap: list[tuple] = []
        self._strike_expiry_heap: list[tuple] = []
        self._strike_evict_heap: list[tuple] = []
        if self.path and self.path.exists():
            self._load()

    # -- audit ---------------------------------------------------------
    def _audit_event(self, event: str, *, scope: str = "", key: str = "",
                     reason: str = "", provenance: str = "",
                     confidence: float | None = None,
                     **extra: Any) -> None:
        record: dict[str, Any] = {
            "event": event,
            "type": event,
            "at": self._clock(),
            "scope": scope,
            # Hash the subject so audit records do not duplicate raw
            # account/session identifiers.
            "subject_hash": hashlib.sha256(key.encode()).hexdigest()[:16]
            if key else "",
            "reason": str(reason)[:200],
            "provenance": str(provenance)[:64],
        }
        if confidence is not None:
            record["confidence"] = confidence
        record.update(extra)
        self._audit.append(record)

    def audit_events(self) -> list[dict[str, Any]]:
        """Copy of the bounded audit deque, oldest first."""
        with self._lock:
            return [dict(event) for event in self._audit]

    # Alias for callers that expect an audit-log accessor.
    audit_log = audit_events

    # -- owner ---------------------------------------------------------
    def is_owner(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return False
        for entry in self.owner_ips:
            try:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
        return False

    # -- heap bookkeeping ----------------------------------------------
    @staticmethod
    def _never_expires(ban: Ban) -> bool:
        return bool(ban.permanent and not ban.expires_at)

    def _push_ban_heaps(self, key: str, ban: Ban, seq: int) -> None:
        if self._never_expires(ban):
            heapq.heappush(self._ban_perm_heap, (ban.banned_at, key, seq))
        else:
            heapq.heappush(self._ban_temp_heap,
                           (ban.expires_at or math.inf, ban.banned_at,
                            key, seq))
        if ban.expires_at:
            heapq.heappush(self._ban_expiry_heap,
                           (ban.expires_at, key, seq))
        if len(self._ban_temp_heap) + len(self._ban_perm_heap) \
                > max(1024, 4 * self.max_bans):
            self._rebuild_ban_heaps()

    def _rebuild_ban_heaps(self) -> None:
        self._ban_expiry_heap = []
        self._ban_temp_heap = []
        self._ban_perm_heap = []
        for key, ban in self.bans.items():
            seq = self._ban_versions.setdefault(key, next(self._seq))
            if self._never_expires(ban):
                self._ban_perm_heap.append((ban.banned_at, key, seq))
            else:
                self._ban_temp_heap.append(
                    (ban.expires_at or math.inf, ban.banned_at, key, seq))
            if ban.expires_at:
                self._ban_expiry_heap.append((ban.expires_at, key, seq))
        for heap in (self._ban_expiry_heap, self._ban_temp_heap,
                     self._ban_perm_heap):
            heapq.heapify(heap)

    def _push_strike_heaps(self, key: str, record: StrikeRecord,
                           seq: int) -> None:
        heapq.heappush(self._strike_expiry_heap,
                       (record.expires_at, key, seq))
        heapq.heappush(self._strike_evict_heap,
                       (record.count, record.expires_at, record.last_seen,
                        key, seq))
        if len(self._strike_evict_heap) > max(1024, 4 * self.max_strikes):
            self._rebuild_strike_heaps()

    def _rebuild_strike_heaps(self) -> None:
        self._strike_expiry_heap = []
        self._strike_evict_heap = []
        for key, record in self._strikes.items():
            seq = self._strike_versions.setdefault(key, next(self._seq))
            self._strike_expiry_heap.append((record.expires_at, key, seq))
            self._strike_evict_heap.append(
                (record.count, record.expires_at, record.last_seen,
                 key, seq))
        heapq.heapify(self._strike_expiry_heap)
        heapq.heapify(self._strike_evict_heap)

    def _remove_ban_locked(self, key: str, event: str, reason: str) -> Ban:
        ban = self.bans.pop(key)
        self._ban_versions.pop(key, None)
        self._audit_event(event, scope=ban.scope, key=key, reason=reason,
                          provenance=ban.provenance,
                          confidence=ban.confidence)
        return ban

    def _remove_strike_locked(self, key: str, event: str,
                              reason: str) -> StrikeRecord:
        record = self._strikes.pop(key)
        self._strike_versions.pop(key, None)
        self._audit_event(event, scope=record.scope, key=key,
                          reason=reason)
        return record

    # -- expiry cleanup --------------------------------------------------
    def _cleanup_locked(self, now: float, *, full_scan_bans: bool = False,
                        full_scan_strikes: bool = False
                        ) -> tuple[int, int]:
        """Actually remove expired bans/strikes. Caller holds the lock."""
        bans_removed = 0
        if full_scan_bans:
            # Lookup/list already scan every ban; a full scan also
            # catches expiry values mutated outside the store.
            for key, ban in list(self.bans.items()):
                if ban.expires_at and ban.expires_at <= now:
                    self._remove_ban_locked(key, "ban_expired", "expired")
                    bans_removed += 1
        else:
            while self._ban_expiry_heap \
                    and self._ban_expiry_heap[0][0] <= now:
                expires_at, key, seq = heapq.heappop(self._ban_expiry_heap)
                ban = self.bans.get(key)
                if ban is None or self._ban_versions.get(key) != seq:
                    continue  # stale heap entry
                if ban.expires_at != expires_at:
                    # Expiry changed outside the store; requeue truth.
                    if ban.expires_at:
                        heapq.heappush(self._ban_expiry_heap,
                                       (ban.expires_at, key, seq))
                    continue
                self._remove_ban_locked(key, "ban_expired", "expired")
                bans_removed += 1
        strikes_removed = 0
        if full_scan_strikes:
            for key, record in list(self._strikes.items()):
                if record.expires_at <= now:
                    self._remove_strike_locked(key, "strike_expired",
                                               "expired")
                    strikes_removed += 1
        else:
            while self._strike_expiry_heap \
                    and self._strike_expiry_heap[0][0] <= now:
                expires_at, key, seq = heapq.heappop(
                    self._strike_expiry_heap)
                record = self._strikes.get(key)
                if record is None \
                        or self._strike_versions.get(key) != seq:
                    continue
                if record.expires_at != expires_at:
                    heapq.heappush(self._strike_expiry_heap,
                                   (record.expires_at, key, seq))
                    continue
                self._remove_strike_locked(key, "strike_expired", "expired")
                strikes_removed += 1
        return bans_removed, strikes_removed

    def cleanup_expired(self) -> dict[str, int]:
        """Remove every expired ban/strike now; returns removal counts."""
        with self._lock:
            bans_removed, strikes_removed = self._cleanup_locked(
                self._clock(), full_scan_bans=True, full_scan_strikes=True)
            if bans_removed:
                self._save_locked()
            return {"bans": bans_removed, "strikes": strikes_removed}

    # -- bounded insertion / eviction ------------------------------------
    def _evict_temp_ban_locked(self) -> bool:
        for attempt in range(2):
            while self._ban_temp_heap:
                expires_at, banned_at, key, seq = heapq.heappop(
                    self._ban_temp_heap)
                ban = self.bans.get(key)
                if ban is None or self._ban_versions.get(key) != seq:
                    continue
                if self._never_expires(ban):
                    continue
                if (ban.expires_at or math.inf) != expires_at \
                        or ban.banned_at != banned_at:
                    # Mutated outside the store; requeue the truth and
                    # let the corrected entry compete fairly.
                    heapq.heappush(self._ban_temp_heap,
                                   (ban.expires_at or math.inf,
                                    ban.banned_at, key, seq))
                    continue
                self._remove_ban_locked(key, "ban_removed",
                                        "capacity_eviction")
                return True
            if attempt == 0 and self.bans:
                self._rebuild_ban_heaps()  # heap exhausted by stale entries
        return False

    def _evict_perm_ban_locked(self) -> bool:
        for attempt in range(2):
            while self._ban_perm_heap:
                banned_at, key, seq = heapq.heappop(self._ban_perm_heap)
                ban = self.bans.get(key)
                if ban is None or self._ban_versions.get(key) != seq:
                    continue
                if not self._never_expires(ban):
                    continue
                if ban.banned_at != banned_at:
                    heapq.heappush(self._ban_perm_heap,
                                   (ban.banned_at, key, seq))
                    continue
                self._remove_ban_locked(key, "ban_removed",
                                        "capacity_eviction")
                return True
            if attempt == 0 and self.bans:
                self._rebuild_ban_heaps()
        return False

    def _insert_ban_locked(self, ban: Ban, *, instant: bool) -> bool:
        """Insert respecting capacity. Caller cleaned expired bans."""
        key = _scope_key(ban.scope, ban.ip, ban.fingerprint, ban.account,
                         ban.session)
        if key not in self.bans and len(self.bans) >= self.max_bans:
            if not self._evict_temp_ban_locked():
                # Full of active permanent bans: refuse, except that an
                # instant permanent ban displaces the oldest permanent
                # one (see class docstring for the full policy).
                if not (instant and self._never_expires(ban)
                        and self._evict_perm_ban_locked()):
                    self._audit_event(
                        "ban_refused_capacity", scope=ban.scope, key=key,
                        reason="store_full_of_active_permanent_bans",
                        provenance=ban.provenance,
                        confidence=ban.confidence)
                    return False
        seq = next(self._seq)
        self.bans[key] = ban
        self._ban_versions[key] = seq
        self._push_ban_heaps(key, ban, seq)
        return True

    def _record_strike_locked(self, key: str, ip: str, fp: str,
                              account: str, session: str, scope: str,
                              now: float) -> StrikeRecord:
        record = self._strikes.get(key)
        if record is not None and record.expires_at <= now:
            self._remove_strike_locked(key, "strike_expired", "expired")
            record = None
        if record is None:
            if len(self._strikes) >= self.max_strikes:
                self._evict_strike_locked()
            record = StrikeRecord(ip=ip, fingerprint=fp, account=account,
                                  session=session, scope=scope, count=0,
                                  first_seen=now, last_seen=now,
                                  expires_at=now + self.strike_ttl_seconds)
            self._strikes[key] = record
        record.count += 1
        record.ip = ip
        record.last_seen = now
        # Sliding expiry: each new offence extends the strike window.
        record.expires_at = now + self.strike_ttl_seconds
        seq = next(self._seq)
        self._strike_versions[key] = seq
        self._push_strike_heaps(key, record, seq)
        return record

    def _evict_strike_locked(self) -> bool:
        for attempt in range(2):
            while self._strike_evict_heap:
                count, expires_at, last_seen, key, seq = heapq.heappop(
                    self._strike_evict_heap)
                record = self._strikes.get(key)
                if record is None \
                        or self._strike_versions.get(key) != seq:
                    continue
                if (record.count, record.expires_at, record.last_seen) \
                        != (count, expires_at, last_seen):
                    heapq.heappush(self._strike_evict_heap,
                                   (record.count, record.expires_at,
                                    record.last_seen, key, seq))
                    continue
                self._remove_strike_locked(key, "strike_evicted",
                                           "capacity_eviction")
                return True
            if attempt == 0 and self._strikes:
                self._rebuild_strike_heaps()
        return False

    # -- public ban API ----------------------------------------------------
    def is_banned(self, ip: str, fp: str = "", account: str = "",
                  session: str = "") -> Ban | None:
        """Active ban matching this identity, or None.

        ``fp`` / ``account`` / ``session`` are verified-only (see module
        docstring). Identity separation: a fingerprint ban matches only
        that fingerprint, an account ban only that account, a session
        ban only that session, an IP ban only that IP — an attacker
        must not deny service to unrelated users sharing an exit.
        Expired bans are removed, not merely ignored.
        """
        fp = _clean_identity(fp)
        account = _clean_identity(account)
        session = _clean_identity(session)
        with self._lock:
            removed, _ = self._cleanup_locked(self._clock(),
                                              full_scan_bans=True)
            if removed:
                self._save_locked()
            if self.is_owner(ip):
                return None
            priority = {"fingerprint": 0, "account": 1, "session": 2,
                        "ip": 3}
            matches: list[tuple[int, float, str, Ban]] = []
            for key, ban in self.bans.items():
                scope = ban.scope or "ip"
                if scope == "fingerprint":
                    matched = bool(fp) and ban.fingerprint == fp
                elif scope == "account":
                    matched = bool(account) and ban.account == account
                elif scope == "session":
                    matched = bool(session) and ban.session == session
                elif scope == "ip":
                    matched = ban.ip == ip
                else:
                    matched = False
                if not matched:
                    continue
                # Defense in depth: a strong-identity ban without
                # verified provenance/confidence is never enforced,
                # however it got into the store.
                if scope != "ip" and not _is_verified(ban.provenance,
                                                      ban.confidence):
                    continue
                matches.append((priority[scope], ban.banned_at, key, ban))
            if not matches:
                return None
            matches.sort(key=lambda item: item[:3])
            return matches[0][3]

    def record_offence(self, ip: str, fp: str = "", account: str = "",
                       reason: str = "", instant: bool = False,
                       mac: str = "", session: str = "",
                       provenance: str = "",
                       confidence: float | None = None) -> Ban | None:
        """Count a strike; ban at the limit, or immediately if instant.

        Jailbreak attempts are instant-ban. Owner IPs are never banned.
        ``fp`` / ``account`` / ``session`` are VERIFIED-ONLY identifiers
        from authenticated server-side state — never raw header values.
        If the caller declares an unverified provenance or a confidence
        below the verified threshold, the strong identity is dropped
        and only the IP is struck/banned, so a spoofed identifier can
        never ban its victim. Returns None when no ban (yet) applies,
        for the owner, for an invalid IP, or when capacity policy
        refuses a new ban (see class docstring).
        """
        try:
            ip = str(ipaddress.ip_address(ip))
        except (ValueError, TypeError):
            return None
        if self.is_owner(ip):
            return None
        fp = _clean_identity(fp)
        account = _clean_identity(account)
        session = _clean_identity(session)
        mac = mac.strip() if isinstance(mac, str) and _MAC_RE.match(
            mac.strip()) else ""
        reason = str(reason)[:200] if reason is not None else ""
        scope = ("fingerprint" if fp else "account" if account
                 else "session" if session else "ip")
        if not provenance:
            provenance = "network-peer" if scope == "ip" else "verified"
        provenance = str(provenance).strip()[:64] or "unverified"
        if confidence is None:
            confidence = 0.5 if scope == "ip" else 1.0
        elif not _is_number(confidence):
            confidence = 0.0
        confidence = min(1.0, max(0.0, float(confidence)))
        if scope != "ip" and not _is_verified(provenance, confidence):
            # Unverified strong identity: drop it entirely rather than
            # striking/banning whoever the attacker claims to be.
            fp = account = session = ""
            scope = "ip"
            provenance = "network-peer"
            confidence = 0.5
        now = self._clock()
        with self._lock:
            removed, _ = self._cleanup_locked(now)
            key = _scope_key(scope, ip, fp, account, session)
            record = self._record_strike_locked(
                key, ip, fp, account, session, scope, now)
            if instant or record.count >= self.strike_limit:
                # IP/session bans expire after 1h: a shared exit or a
                # rotated session must not punish innocents forever.
                # Verified fingerprint/account bans are permanent.
                permanent = scope in ("fingerprint", "account")
                expires_at = 0.0 if permanent else now + (
                    _SESSION_BAN_TTL if scope == "session"
                    else _IP_BAN_TTL)
                ban = Ban(ip=ip, fingerprint=fp, account=account,
                          mac=mac, reason=reason, strikes=record.count,
                          banned_at=now, permanent=permanent,
                          expires_at=expires_at, scope=scope,
                          evidence=reason, session=session,
                          provenance=provenance, confidence=confidence)
                updated = key in self.bans
                if self._insert_ban_locked(ban, instant=instant):
                    self._audit_event(
                        "ban_created", scope=scope, key=key, reason=reason,
                        provenance=provenance, confidence=confidence,
                        updated=updated, instant=bool(instant))
                    self._save_locked()
                    return ban
                if removed:
                    self._save_locked()
                return None
            if removed:
                self._save_locked()
            return None

    def strike_count(self, ip: str, fp: str = "", account: str = "",
                     session: str = "") -> int:
        """Current (unexpired) strike count for one scoped identity."""
        fp = _clean_identity(fp)
        account = _clean_identity(account)
        session = _clean_identity(session)
        scope = ("fingerprint" if fp else "account" if account
                 else "session" if session else "ip")
        key = _scope_key(scope, ip, fp, account, session)
        with self._lock:
            self._cleanup_locked(self._clock())
            record = self._strikes.get(key)
            return record.count if record else 0

    def list_bans(self) -> list[dict[str, Any]]:
        """Active bans as dicts, deterministically ordered.

        Expired bans are removed (and the removal persisted) first.
        """
        with self._lock:
            removed, _ = self._cleanup_locked(self._clock(),
                                              full_scan_bans=True)
            if removed:
                self._save_locked()
            bans = sorted(self.bans.values(),
                          key=lambda b: (b.banned_at, b.scope, b.ip,
                                         b.fingerprint, b.account,
                                         b.session))
            return [ban.to_dict() for ban in bans]

    def unban(self, ip: str = "", fp: str = "", account: str = "",
              session: str = "") -> int:
        """Admin override: remove bans/strikes matching any given id.

        Records an ``admin_override`` audit event on every call, with
        the removal counts. Returns the number of bans removed.
        """
        fp = _clean_identity(fp)
        account = _clean_identity(account)
        session = _clean_identity(session)
        try:
            ip = str(ipaddress.ip_address(ip)) if ip else ""
        except (ValueError, TypeError):
            ip = ""
        with self._lock:
            expired, _ = self._cleanup_locked(
                self._clock(), full_scan_bans=True, full_scan_strikes=True)
            removed_keys = [
                key for key, ban in self.bans.items()
                if (ip and ban.ip == ip)
                or (fp and ban.fingerprint == fp)
                or (account and ban.account == account)
                or (session and ban.session == session)]
            for key in removed_keys:
                self._remove_ban_locked(key, "ban_removed",
                                        "admin_override")
            strike_keys = [
                key for key, record in self._strikes.items()
                if (ip and record.ip == ip)
                or (fp and record.fingerprint == fp)
                or (account and record.account == account)
                or (session and record.session == session)]
            for key in strike_keys:
                self._remove_strike_locked(key, "strike_removed",
                                           "admin_override")
            self._audit_event("admin_override", reason="unban",
                              removed_bans=len(removed_keys),
                              removed_strikes=len(strike_keys))
            if removed_keys or expired:
                self._save_locked()
            return len(removed_keys)

    # -- persistence -------------------------------------------------------
    def _validate_persisted(self, item: Any, now: float) -> Ban | None:
        """One persisted entry -> Ban, or None if invalid/untrusted."""
        if not isinstance(item, dict):
            return None
        try:
            ip = str(ipaddress.ip_address(item.get("ip", "")))
        except (ValueError, TypeError):
            return None
        strings: dict[str, str] = {}
        for name, max_len in (("fingerprint", _MAX_IDENTITY_LEN),
                              ("account", _MAX_IDENTITY_LEN),
                              ("session", _MAX_IDENTITY_LEN),
                              ("mac", 64), ("reason", 1000),
                              ("evidence", 1000), ("issuer", 128),
                              ("provenance", 64)):
            value = item.get(name, "")
            if not isinstance(value, str) or len(value) > max_len:
                return None
            strings[name] = value
        for name in ("fingerprint", "account", "session"):
            if strings[name] and not _clean_identity(strings[name]):
                return None
        if strings["mac"] and not _MAC_RE.match(strings["mac"].strip()):
            return None
        strikes = item.get("strikes", 1)
        if isinstance(strikes, bool) or not isinstance(strikes, int) \
                or not 1 <= strikes <= 1_000_000:
            return None
        banned_at = item.get("banned_at")
        if not _is_number(banned_at) or not 0 < banned_at <= now + 86400:
            return None
        expires_at = item.get("expires_at", 0.0)
        if not _is_number(expires_at) or expires_at < 0 \
                or expires_at > banned_at + 10 * 365 * 86400:
            return None
        permanent = item.get("permanent", True)
        if not isinstance(permanent, bool):
            return None
        confidence = item.get("confidence", 0.0)
        if not _is_number(confidence) or not 0.0 <= confidence <= 1.0:
            return None
        scope = item.get("scope", "")
        if scope == "":
            scope = ("fingerprint" if strings["fingerprint"]
                     else "account" if strings["account"]
                     else "session" if strings["session"] else "ip")
        if scope not in IDENTITY_KINDS:
            return None
        if scope == "fingerprint" and not strings["fingerprint"]:
            return None
        if scope == "account" and not strings["account"]:
            return None
        if scope == "session" and not strings["session"]:
            return None
        provenance = strings["provenance"] or "legacy-unverified"
        if scope != "ip" and not _is_verified(provenance,
                                              float(confidence)):
            # Legacy/unverified strong-identity ban: its origin may
            # have been a spoofed header, so it is dropped rather
            # than enforced against a possibly innocent victim.
            return None
        if expires_at:
            permanent = False  # an expiry always wins over "permanent"
        if scope == "session" and permanent:
            permanent = False
            expires_at = banned_at + _SESSION_BAN_TTL
        if scope == "ip" and permanent \
                and provenance.strip().lower() in _UNVERIFIED_PROVENANCE:
            # Legacy permanent IP ban: cap it, shared exits change hands.
            permanent = False
            expires_at = banned_at + _IP_BAN_TTL
        return Ban(ip=ip, fingerprint=strings["fingerprint"],
                   account=strings["account"], mac=strings["mac"].strip(),
                   reason=strings["reason"], strikes=strikes,
                   banned_at=float(banned_at), permanent=permanent,
                   expires_at=float(expires_at), scope=scope,
                   issuer=strings["issuer"] or "blurex-waf",
                   evidence=strings["evidence"],
                   session=strings["session"], provenance=provenance,
                   confidence=float(confidence))

    def _load(self) -> None:
        assert self.path is not None
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            # Corrupt store never crashes the shield and never silently
            # clears anything: it loads empty, audits, and leaves the
            # file untouched until the next successful save.
            self._audit_event("store_load_invalid",
                              reason="unreadable_or_invalid_json")
            return
        if not isinstance(raw, list):
            self._audit_event("store_load_invalid",
                              reason="top_level_not_a_list")
            return
        now = self._clock()
        skipped = 0
        for item in raw:
            ban = self._validate_persisted(item, now)
            if ban is None or self.is_owner(ban.ip):
                skipped += 1
                continue
            if ban.expires_at and ban.expires_at <= now:
                key = _scope_key(ban.scope, ban.ip, ban.fingerprint,
                                 ban.account, ban.session)
                self._audit_event("ban_expired", scope=ban.scope, key=key,
                                  reason="expired_on_load",
                                  provenance=ban.provenance,
                                  confidence=ban.confidence)
                continue
            key = _scope_key(ban.scope, ban.ip, ban.fingerprint,
                             ban.account, ban.session)
            if key in self.bans:
                skipped += 1  # duplicate identity: first valid entry wins
                continue
            if not self._insert_ban_locked(ban, instant=False):
                skipped += 1  # over capacity: policy in class docstring
        if skipped:
            self._audit_event("store_load_invalid",
                              reason="invalid_entries_skipped",
                              skipped=skipped, loaded=len(self.bans))

    def _save_locked(self) -> bool:
        """Persist bans atomically. Caller holds the lock.

        A save failure never crashes the request path: bans stay in
        memory and a ``store_save_failed`` audit event records it.
        """
        if not self.path:
            return True
        bans = sorted(self.bans.values(),
                      key=lambda b: (b.banned_at, b.scope, b.ip,
                                     b.fingerprint, b.account, b.session))
        tmp = self.path.parent / (
            f".{self.path.name}.{os.getpid()}."
            f"{threading.get_ident()}.tmp")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as handle:
                handle.write(json.dumps([ban.to_dict() for ban in bans],
                                        ensure_ascii=False, indent=2))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)  # atomic; no half-written ban file
            return True
        except OSError:
            self._audit_event("store_save_failed", reason="os_error")
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            return False


def owner_token_ok(provided: str, env: dict[str, str] | None = None) -> bool:
    env = os.environ if env is None else env
    expected = env.get("BLUREX_OWNER_TOKEN", "")
    if not expected or not provided:
        return False
    return hmac.compare_digest(provided, expected)


def owner_ips_from_env(env: dict[str, str] | None = None) -> set[str]:
    env = os.environ if env is None else env
    return {x.strip() for x in env.get("BLUREX_OWNER_IPS", "").split(",") if x.strip()}
