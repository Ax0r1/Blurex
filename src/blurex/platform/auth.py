"""BLOREX Event Source Authentication (Phase 2, Task 1).

Trust is earned by verification, never by fields in the message:
- Local modules (Sentinel/Core) sign events with a per-module HMAC
  key held in an owner-only file in the data directory. Core verifies
  before marking an event ``trusted_local``.
- External sources sign an envelope (event + nonce + expiry) with a
  registered per-source HMAC key. Replay (same source+nonce or same
  event id) and expired envelopes are rejected and recorded.
- AI advisory events are labelled ``ai_advisory`` with no
  authenticated actor; they can never be upgraded by their content.
- Anything else stays ``unverified`` with the claimed identity kept
  separate from the (empty) authenticated identity.

Authentication proves who sent an event, not that its content is
true. A compromised local key or a lying authenticated source can
still send false events; policy caps and evidence rules still apply.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

from .events import SecurityEvent

_MAX_CLOCK_SKEW = 300  # seconds


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def _sign(key: bytes, payload: dict[str, Any]) -> str:
    return hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()


class SourceKeys:
    """Per-source HMAC keys in one owner-only JSON file."""

    def __init__(self, data_dir: str | Path) -> None:
        self.path = Path(data_dir) / "source_keys.json"
        if self.path.is_symlink():
            raise ValueError("refusing symlinked source_keys.json")
        self._keys: dict[str, bytes] = {}
        if self.path.exists():
            if self.path.stat().st_mode & 0o077:
                raise ValueError(
                    "source_keys.json must be owner-only (0600)")
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            self._keys = {str(k): bytes.fromhex(str(v))
                          for k, v in raw.items()}

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.write(fd, json.dumps(
                {k: v.hex() for k, v in self._keys.items()}).encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)

    def ensure(self, source_id: str) -> bytes:
        if source_id not in self._keys:
            self._keys[source_id] = secrets.token_bytes(32)
            self._save()
        return self._keys[source_id]

    def register(self, source_id: str, key: bytes) -> None:
        if len(key) < 16:
            raise ValueError("source key too short")
        self._keys[source_id] = key
        self._save()

    def get(self, source_id: str) -> bytes | None:
        return self._keys.get(source_id)

    def rotate(self, source_id: str) -> bytes:
        """Replace a source key; old signatures stop verifying."""
        self._keys[source_id] = secrets.token_bytes(32)
        self._save()
        return self._keys[source_id]

    def revoke(self, source_id: str) -> bool:
        if source_id in self._keys:
            del self._keys[source_id]
            self._save()
            return True
        return False

    def list_sources(self) -> list[str]:
        return sorted(self._keys)


class Authenticator:
    def __init__(self, keys: SourceKeys, store: Any | None = None) -> None:
        self.keys = keys
        self.store = store  # for replay records (seen_messages)

    # -- local modules --------------------------------------------------
    def sign_local(self, event: SecurityEvent, module: str) -> dict:
        key = self.keys.ensure(f"local:{module}")
        payload = {"event_id": event.event_id, "module": module,
                   "timestamp": event.timestamp,
                   "digest": event.digest()}
        return {"method": "hmac_local", "module": module,
                "signature": _sign(key, payload)}

    def verify_local(self, event: SecurityEvent,
                     proof: dict | None) -> bool:
        if not proof or proof.get("method") != "hmac_local":
            return False
        module = str(proof.get("module", ""))
        if module != event.module:
            return False
        key = self.keys.get(f"local:{module}")
        if key is None:
            return False
        payload = {"event_id": event.event_id, "module": module,
                   "timestamp": event.timestamp,
                   "digest": event.digest()}
        return hmac.compare_digest(_sign(key, payload),
                                   str(proof.get("signature", "")))

    # -- external signed envelopes --------------------------------------
    def sign_external(self, event: SecurityEvent, source_id: str,
                      key: bytes, ttl_seconds: int = 300) -> dict:
        envelope = {"event": event.to_dict(), "source_id": source_id,
                    "nonce": secrets.token_hex(16),
                    "expires_at": time.time() + ttl_seconds}
        envelope["signature"] = _sign(key, envelope)
        return envelope

    def verify_external(self, envelope: dict) -> tuple[SecurityEvent | None, str]:
        """Return (event, '') or (None, failure_reason)."""
        try:
            source_id = str(envelope["source_id"])
            nonce = str(envelope["nonce"])
            expires_at = float(envelope["expires_at"])
            signature = str(envelope["signature"])
            event_data = envelope["event"]
        except (KeyError, TypeError, ValueError):
            return None, "malformed envelope"
        key = self.keys.get(source_id)
        if key is None:
            return None, f"unknown source_id {source_id!r}"
        unsigned = {"event": event_data, "source_id": source_id,
                    "nonce": nonce, "expires_at": expires_at}
        if not hmac.compare_digest(_sign(key, unsigned), signature):
            return None, "invalid signature"
        now = time.time()
        if expires_at < now:
            return None, "envelope expired"
        if expires_at > now + _MAX_CLOCK_SKEW + 3600:
            return None, "envelope expiry implausibly far in future"
        try:
            event = SecurityEvent.from_dict(event_data)
        except (ValueError, TypeError) as exc:
            return None, f"invalid event: {exc}"
        if self.store is not None and not self.store.claim_message(
                source_id, nonce, event.event_id):
            return None, "replay detected (nonce or event id reused)"
        return event, ""

    # -- trust assignment (Core calls this; sender fields ignored) -----
    def assign_trust(self, event: SecurityEvent,
                     proof: dict | None = None,
                     external_source_id: str = "") -> SecurityEvent:
        """Reset all trust fields from verification result only."""
        event.authenticated_actor = ""
        event.received_at = time.time()
        if event.source == "ai_advisory" or event.source_type == "ai":
            event.source = "ai_advisory"
            event.source_type = "ai"
            event.trust_status = "ai_advisory"
            event.authentication_method = "none (advisory only)"
            event.integrity_status = "unverified"
            return event
        if external_source_id:
            event.source = "external"
            event.source_type = "external"
            event.source_id = external_source_id
            event.trust_status = "authenticated"
            event.authentication_method = "hmac_envelope"
            event.integrity_status = "signature_valid"
            event.authenticated_actor = f"source:{external_source_id}"
            return event
        if self.verify_local(event, proof):
            event.source_type = "local_module"
            event.source_id = f"local:{event.module}"
            event.trust_status = "trusted_local"
            event.authentication_method = "hmac_local"
            event.integrity_status = "signature_valid"
            event.authenticated_actor = f"{event.module}@local"
            return event
        event.trust_status = "unverified"
        event.authentication_method = "none"
        event.integrity_status = "unchecked"
        if not event.source_id:
            event.source_id = "unknown"
        return event
