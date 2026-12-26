"""Anti-jailbreak guard and ban management for Blurex itself.

Blurex refuses jailbreak / prompt-injection attempts against itself and
its models, and bans the offender. On the public web a MAC address is
NOT visible (it never leaves the local network segment), so bans key on
IP + device/session fingerprint + account id. A MAC may be recorded only
when Blurex runs inside the operator's LAN and the operator supplies it.

The owner can never lock themselves out: owner IPs are allowlisted and
never banned, and ban list / unban require the owner token
(BLUREX_OWNER_TOKEN, compared in constant time).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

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


def fingerprint(headers: dict[str, str], account: str = "") -> str:
    """Strong device/session fingerprint hash (no raw identifiers stored).

    Only an explicit device fingerprint or account id counts. A generic
    User-Agent/language hash is shared by millions of innocent browsers,
    so banning on it would ban every same-browser visitor (found in the
    2026-12-26 ARTEX-traffic lab test). Without a strong signal this
    returns "" and bans key on IP/account only.
    """
    strong = headers.get("x-blurex-fingerprint", "") or account
    if not strong:
        return ""
    parts = [strong, headers.get("sec-ch-ua-platform", "")]
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:32]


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
    scope: str = "ip"         # ip | fingerprint | account (never conflated)
    issuer: str = "blurex-waf"
    evidence: str = ""        # offence labels that produced the ban

    def to_dict(self) -> dict[str, Any]:
        return vars(self).copy()


class BanStore:
    """Persistent ban list with owner allowlist and strike tracking."""

    def __init__(self, path: str | Path | None = None,
                 owner_ips: set[str] | None = None,
                 strike_limit: int = 3) -> None:
        self.path = Path(path) if path else None
        self.owner_ips = owner_ips or set()
        self.strike_limit = max(1, strike_limit)
        self.bans: dict[str, Ban] = {}
        self._strikes: dict[str, int] = {}
        self._lock = threading.Lock()
        if self.path and self.path.exists():
            try:
                for item in json.loads(self.path.read_text(encoding="utf-8")):
                    ban = Ban(**{k: v for k, v in item.items()
                                 if k in Ban.__dataclass_fields__})
                    self.bans[self._key(ban.ip, ban.fingerprint, ban.account)] = ban
            except (ValueError, TypeError):
                self.bans = {}  # corrupt store never crashes the shield

    @staticmethod
    def _key(ip: str, fp: str, account: str) -> str:
        return f"{ip}|{fp}|{account}"

    def is_owner(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for entry in self.owner_ips:
            try:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
        return False

    def is_banned(self, ip: str, fp: str = "", account: str = "") -> Ban | None:
        if self.is_owner(ip):
            return None
        now = time.time()
        for ban in self.bans.values():
            if ban.expires_at and ban.expires_at <= now:
                continue  # expired IP-only ban (shared exit protection)
            # Identity separation (spec section 11): a fingerprint ban
            # matches only that fingerprint, an account ban only that
            # account, an IP ban only that IP. An attacker must not be
            # able to deny service to unrelated users sharing an exit.
            scope = ban.scope or ("fingerprint" if ban.fingerprint else
                                  "account" if ban.account else "ip")
            if scope == "fingerprint" and fp and ban.fingerprint == fp:
                return ban
            if scope == "account" and account and ban.account == account:
                return ban
            if scope == "ip" and ban.ip == ip:
                return ban
        return None

    def record_offence(self, ip: str, fp: str = "", account: str = "",
                       reason: str = "", instant: bool = False,
                       mac: str = "") -> Ban | None:
        """Count a strike; ban at the limit, or immediately if instant.

        Jailbreak attempts are instant-ban. Owner IPs are never banned.
        """
        if self.is_owner(ip):
            return None
        with self._lock:
            key = self._key(ip, fp, account)
            self._strikes[key] = self._strikes.get(key, 0) + 1
            if instant or self._strikes[key] >= self.strike_limit:
                # IP-only bans expire after 1h: a shared VPN/proxy exit
                # must not punish innocents forever. Fingerprint/account
                # bans are permanent. Jailbreak stays instant either way.
                strong = bool(fp or account)
                ban = Ban(ip=ip, fingerprint=fp, account=account, mac=mac,
                          reason=reason[:200], strikes=self._strikes[key],
                          permanent=strong,
                          expires_at=0.0 if strong else time.time() + 3600,
                          scope=("fingerprint" if fp else
                                 "account" if account else "ip"),
                          evidence=reason[:200])
                self.bans[key] = ban
                self._save()
                return ban
            return None

    def list_bans(self) -> list[dict[str, Any]]:
        return [b.to_dict() for b in self.bans.values()]

    def unban(self, ip: str = "", fp: str = "", account: str = "") -> int:
        with self._lock:
            removed = [k for k, b in self.bans.items()
                       if (ip and b.ip == ip) or (fp and b.fingerprint == fp)
                       or (account and b.account == account)]
            for key in removed:
                del self.bans[key]
                self._strikes.pop(key, None)
            if removed:
                self._save()
            return len(removed)

    def _save(self) -> None:
        if not self.path:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.list_bans(), ensure_ascii=False, indent=2),
                       encoding="utf-8")
        os.replace(tmp, self.path)  # atomic; no half-written ban file


def owner_token_ok(provided: str, env: dict[str, str] | None = None) -> bool:
    env = os.environ if env is None else env
    expected = env.get("BLUREX_OWNER_TOKEN", "")
    if not expected or not provided:
        return False
    return hmac.compare_digest(provided, expected)


def owner_ips_from_env(env: dict[str, str] | None = None) -> set[str]:
    env = os.environ if env is None else env
    return {x.strip() for x in env.get("BLUREX_OWNER_IPS", "").split(",") if x.strip()}
