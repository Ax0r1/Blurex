"""Agent identity and provenance: signed assertions, never self-asserted.

An agent claiming "I am agent X, tenant Y" in a header or a JSON dict is
worth nothing here. Identity is accepted only as a short-lived assertion
signed with HMAC-SHA256 by an authority holding a key from the
environment (``BLUREX_AGENT_IDENTITY_HMAC_KEY``). Verification checks the
signature in constant time, expiry, not-before, revocation (assertion,
agent, session or execution), and the expected tenant / tool / agent
binding. Child agents inherit provenance from a *verified* parent
assertion: same tenant, no later expiry, no wider scopes.

Fail-closed: with no usable key configured, issuing and verifying both
refuse. The key is never logged, returned, or embedded in a token.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Mapping

ENV_KEY = "BLUREX_AGENT_IDENTITY_HMAC_KEY"
_MIN_KEY_LEN = 32
_MAX_TTL = 24 * 3600.0
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")


class IdentityError(Exception):
    """Assertion rejected. Messages name the reason, never the key."""


class IdentityConfigurationError(IdentityError):
    """No usable signing key: identity checks fail closed."""


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", text or ""):
        raise IdentityError("malformed assertion encoding")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _check_id(name: str, value: str, required: bool = True) -> str:
    value = (value or "").strip()
    if not value:
        if required:
            raise IdentityError(f"{name} is required")
        return ""
    if not _ID_RE.match(value):
        raise IdentityError(f"{name} has an invalid format")
    return value


@dataclass(frozen=True)
class VerifiedIdentity:
    """Identity facts taken from a verified assertion, not from claims."""

    agent_id: str
    parent_agent_id: str
    session_id: str
    execution_id: str
    tool: str
    tenant: str
    scopes: tuple[str, ...]
    assertion_id: str
    issued_at: float
    expires_at: float
    key_id: str

    def to_dict(self) -> dict[str, Any]:
        return {"agent_id": self.agent_id,
                "parent_agent_id": self.parent_agent_id,
                "session_id": self.session_id,
                "execution_id": self.execution_id, "tool": self.tool,
                "tenant": self.tenant, "scopes": list(self.scopes),
                "assertion_id": self.assertion_id,
                "issued_at": self.issued_at, "expires_at": self.expires_at,
                "key_id": self.key_id, "verified": True}


class AgentIdentityAuthority:
    """Issues and verifies HMAC-signed agent identity assertions.

    ``key`` is for tests / injected secret stores; in production leave it
    ``None`` and set the environment variable. ``previous_keys`` maps an
    old ``key_id`` to its key so rotation does not break live assertions.
    """

    def __init__(self, key: str | bytes | None = None,
                 key_id: str = "v1",
                 previous_keys: Mapping[str, str | bytes] | None = None,
                 env: Mapping[str, str] | None = None,
                 clock: Callable[[], float] = time.time,
                 clock_skew_seconds: float = 30.0,
                 max_revocations: int = 10000) -> None:
        if key is None:
            source = os.environ if env is None else env
            key = source.get(ENV_KEY, "")
        self._keys: dict[str, bytes] = {}
        self._add_key(key_id, key)
        for old_id, old_key in (previous_keys or {}).items():
            self._add_key(old_id, old_key)
        self.key_id = _check_id("key_id", key_id)
        self._clock = clock
        self.clock_skew = max(0.0, min(float(clock_skew_seconds), 300.0))
        self._max_revocations = max(16, int(max_revocations))
        self._revoked: "OrderedDict[str, float]" = OrderedDict()
        self._lock = threading.Lock()

    def _add_key(self, key_id: str, key: str | bytes) -> None:
        raw = key.encode("utf-8") if isinstance(key, str) else bytes(key)
        if len(raw) < _MIN_KEY_LEN:
            raise IdentityConfigurationError(
                f"identity signing key missing or shorter than "
                f"{_MIN_KEY_LEN} bytes (set {ENV_KEY}); refusing to "
                "issue or trust agent identity")
        self._keys[_check_id("key_id", key_id)] = raw

    # -- issuing --------------------------------------------------------
    def issue(self, agent_id: str, tenant: str, session_id: str,
              execution_id: str, tool: str = "",
              parent_agent_id: str = "",
              scopes: tuple[str, ...] | list[str] = (),
              ttl_seconds: float = 900.0) -> str:
        ttl = float(ttl_seconds)
        if not (0 < ttl <= _MAX_TTL):
            raise IdentityError("ttl_seconds outside allowed bounds")
        agent_id = _check_id("agent_id", agent_id)
        parent_agent_id = _check_id("parent_agent_id", parent_agent_id,
                                    required=False)
        if parent_agent_id and parent_agent_id == agent_id:
            raise IdentityError("an agent cannot be its own parent")
        now = float(self._clock())
        payload = {
            "agent_id": agent_id,
            "parent_agent_id": parent_agent_id,
            "session_id": _check_id("session_id", session_id),
            "execution_id": _check_id("execution_id", execution_id),
            "tool": _check_id("tool", tool, required=False),
            "tenant": _check_id("tenant", tenant),
            "scopes": sorted({_check_id("scope", s) for s in scopes}),
            "jti": secrets.token_hex(16),
            "iat": now, "nbf": now, "exp": now + ttl,
            "kid": self.key_id,
        }
        return self._sign(payload)

    def issue_child(self, parent_assertion: str, agent_id: str,
                    execution_id: str, tool: str = "",
                    session_id: str = "",
                    scopes: tuple[str, ...] | list[str] | None = None,
                    ttl_seconds: float = 900.0) -> str:
        """Mint a child assertion from a verified parent (provenance).

        Tenant is inherited, expiry can only shrink, and scopes can only
        narrow. A forged or expired parent assertion mints nothing.
        """
        parent = self.verify(parent_assertion)
        child_scopes = parent.scopes if scopes is None else tuple(scopes)
        if not set(child_scopes) <= set(parent.scopes):
            raise IdentityError("child scopes exceed parent scopes")
        remaining = parent.expires_at - float(self._clock())
        if remaining <= 0:
            raise IdentityError("parent assertion has expired")
        return self.issue(
            agent_id=agent_id, tenant=parent.tenant,
            session_id=session_id or parent.session_id,
            execution_id=execution_id, tool=tool or parent.tool,
            parent_agent_id=parent.agent_id, scopes=child_scopes,
            ttl_seconds=min(float(ttl_seconds), remaining))

    def _sign(self, payload: dict[str, Any]) -> str:
        body = _b64encode(json.dumps(
            payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        signing_input = f"v1.{body}".encode("ascii")
        signature = hmac.new(self._keys[self.key_id], signing_input,
                             hashlib.sha256).digest()
        return f"v1.{body}.{_b64encode(signature)}"

    # -- verification ---------------------------------------------------
    def verify(self, assertion: Any, expected_agent: str = "",
               expected_tenant: str = "", expected_tool: str = "",
               expected_session: str = "",
               required_scope: str = "") -> VerifiedIdentity:
        """Verify a signed assertion. Plain claims are never accepted."""
        if isinstance(assertion, Mapping) or not isinstance(assertion, str):
            raise IdentityError(
                "self-asserted identity is not trusted; a signed "
                "assertion is required")
        parts = assertion.strip().split(".")
        if len(parts) != 3 or parts[0] != "v1":
            raise IdentityError("malformed assertion")
        try:
            payload = json.loads(_b64decode(parts[1]).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise IdentityError("malformed assertion payload") from exc
        if not isinstance(payload, dict):
            raise IdentityError("malformed assertion payload")
        key = self._keys.get(str(payload.get("kid", "")))
        if key is None:
            raise IdentityError("unknown signing key id")
        expected_sig = hmac.new(
            key, f"v1.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
        try:
            presented_sig = _b64decode(parts[2])
        except IdentityError:
            raise IdentityError("malformed assertion signature") from None
        if not hmac.compare_digest(expected_sig, presented_sig):
            raise IdentityError("assertion signature mismatch")

        identity = VerifiedIdentity(
            agent_id=_check_id("agent_id", str(payload.get("agent_id", ""))),
            parent_agent_id=_check_id(
                "parent_agent_id", str(payload.get("parent_agent_id", "")),
                required=False),
            session_id=_check_id("session_id",
                                 str(payload.get("session_id", ""))),
            execution_id=_check_id("execution_id",
                                   str(payload.get("execution_id", ""))),
            tool=_check_id("tool", str(payload.get("tool", "")),
                           required=False),
            tenant=_check_id("tenant", str(payload.get("tenant", ""))),
            scopes=tuple(sorted(str(s) for s in payload.get("scopes", [])
                                if isinstance(s, str))),
            assertion_id=_check_id("jti", str(payload.get("jti", ""))),
            issued_at=self._number(payload, "iat"),
            expires_at=self._number(payload, "exp"),
            key_id=str(payload.get("kid", "")),
        )
        now = float(self._clock())
        if now > identity.expires_at + self.clock_skew:
            raise IdentityError("assertion has expired")
        if now + self.clock_skew < self._number(payload, "nbf"):
            raise IdentityError("assertion is not yet valid")
        if self._is_revoked(identity):
            raise IdentityError("assertion or its agent/session/execution "
                                "has been revoked")
        for label, expected, actual in (
                ("agent", expected_agent, identity.agent_id),
                ("tenant", expected_tenant, identity.tenant),
                ("tool", expected_tool, identity.tool),
                ("session", expected_session, identity.session_id)):
            if expected and expected != actual:
                raise IdentityError(f"assertion {label} mismatch")
        if required_scope and required_scope not in identity.scopes:
            raise IdentityError("assertion lacks the required scope")
        return identity

    @staticmethod
    def _number(payload: dict[str, Any], name: str) -> float:
        value = payload.get(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise IdentityError(f"assertion {name} is missing or invalid")
        return float(value)

    # -- revocation -------------------------------------------------------
    def _revoke(self, kind: str, value: str) -> None:
        value = _check_id(kind, value)
        with self._lock:
            self._revoked[f"{kind}:{value}"] = float(self._clock())
            while len(self._revoked) > self._max_revocations:
                self._revoked.popitem(last=False)

    def revoke_assertion(self, assertion_id: str) -> None:
        self._revoke("jti", assertion_id)

    def revoke_agent(self, agent_id: str) -> None:
        self._revoke("agent", agent_id)

    def revoke_session(self, session_id: str) -> None:
        self._revoke("session", session_id)

    def revoke_execution(self, execution_id: str) -> None:
        self._revoke("execution", execution_id)

    def _is_revoked(self, identity: VerifiedIdentity) -> bool:
        keys = (f"jti:{identity.assertion_id}",
                f"agent:{identity.agent_id}",
                f"session:{identity.session_id}",
                f"execution:{identity.execution_id}")
        with self._lock:
            return any(key in self._revoked for key in keys)
