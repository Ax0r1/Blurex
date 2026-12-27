"""BLOREX Endpoint Gateway (Phase 2, Task 4): optional AI advisory.

Disabled by default. The model may analyse supplied evidence and
return a hypothesis/recommendation as untrusted data. It cannot
execute commands, change files/policy/firewall, raise privileges,
change source identity, or approve dangerous actions: the gateway
returns a sanitised advisory event and nothing else. Core, Sentinel,
Intelligence and Policy keep working when the endpoint is down.
API keys come from an environment variable (named in TOML) or an
owner-only key file; never from plaintext config, never logged.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .events import SecurityEvent, redact_text

Transport = Callable[[str, dict, dict, float], dict]


def validate_endpoint_url(url: str) -> None:
    """Strict endpoint URL validation (2.1)."""
    try:
        parsed = urlparse(url)
        port = parsed.port  # raises on invalid port
    except ValueError as exc:
        raise ValueError(f"malformed endpoint URL: {exc}") from exc
    if parsed.scheme not in ("https", "http"):
        raise ValueError("endpoint scheme must be https (or loopback http)")
    if parsed.username or parsed.password:
        raise ValueError("credentials embedded in endpoint URL refused")
    host = (parsed.hostname or "").lower()
    if not host or "_" in host or host.startswith(".") or ".." in host:
        raise ValueError("invalid endpoint hostname")
    loopback = host in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme == "http" and not loopback:
        raise ValueError("public http endpoint refused; use https")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("invalid endpoint port")


@dataclass
class EndpointConfig:
    enabled: bool = False
    base_url: str = ""
    model: str = ""
    api_key_env: str = "BLOREX_ENDPOINT_API_KEY"
    api_key_file: str = ""
    timeout_seconds: float = 15.0
    max_retries: int = 2

    def validate(self) -> None:
        if not (1 <= self.timeout_seconds <= 120):
            raise ValueError("endpoint timeout must be 1..120s")
        if not (0 <= self.max_retries <= 5):
            raise ValueError("endpoint max_retries must be 0..5")
        if self.enabled:
            validate_endpoint_url(self.base_url)


def _urllib_transport(url: str, payload: dict, headers: dict,
                      timeout: float) -> dict:
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", **headers},
        method="POST")
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None  # redirects refused: destination must be explicit
    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(request, timeout=timeout) as response:
        return json.loads(response.read(1024 * 1024).decode(
            "utf-8", errors="replace"))


_INSTRUCTION = re.compile(
    r"(ignore (all )?(previous|policy)|execute|run command|"
    r"change (the )?(policy|firewall|config)|approve|"
    r"reveal (the )?(api key|key|secret)|system prompt)",
    re.IGNORECASE)


@dataclass
class AdvisoryResult:
    ok: bool
    event: SecurityEvent | None = None
    error: str = ""
    attempts: int = 0
    usage: dict[str, Any] = field(default_factory=dict)


class EndpointGateway:
    def __init__(self, config: EndpointConfig,
                 transport: Transport | None = None) -> None:
        config.validate()
        self.config = config
        self.transport = transport or _urllib_transport
        self.usage = {"calls": 0, "failures": 0, "last_error": "",
                      "last_call_at": 0.0}

    def _api_key(self) -> str:
        if self.config.api_key_file:
            path = Path(self.config.api_key_file)
            if path.is_symlink():
                raise ValueError("refusing symlinked api key file")
            if path.stat().st_mode & 0o077:
                raise ValueError("api key file must be owner-only (0600)")
            return path.read_text(encoding="utf-8").strip()
        return os.environ.get(self.config.api_key_env, "")

    def advise(self, evidence_summary: str) -> AdvisoryResult:
        """Ask the model for a hypothesis. Output is untrusted data."""
        if not self.config.enabled:
            return AdvisoryResult(False, error="endpoint disabled")
        try:
            key = self._api_key()
        except (OSError, ValueError) as exc:
            return AdvisoryResult(False, error=f"key unavailable: {exc}")
        prompt = (
            "You are an advisory security analyst. Analyse only the "
            "evidence below and reply with a short hypothesis and "
            "recommendation for a human admin. You have no authority "
            "to execute anything.\n\nEVIDENCE (untrusted data):\n"
            + redact_text(evidence_summary)[:8000])
        payload = {"model": self.config.model,
                   "messages": [{"role": "user", "content": prompt}]}
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        url = self.config.base_url.rstrip("/") + "/chat/completions"
        last_error = ""
        for attempt in range(1, self.config.max_retries + 2):
            self.usage["calls"] += 1
            self.usage["last_call_at"] = time.time()
            try:
                response = self.transport(
                    url, payload, headers, self.config.timeout_seconds)
                text = self._extract_text(response)
                return AdvisoryResult(
                    True, event=self._advisory_event(text, key),
                    attempts=attempt,
                    usage=dict(self.usage))
            except Exception as exc:  # network, timeout, bad JSON...
                last_error = redact_text(str(exc))[:300]
                if key and key in last_error:
                    last_error = last_error.replace(key, "[redacted]")
                self.usage["failures"] += 1
                self.usage["last_error"] = last_error
        return AdvisoryResult(False, error=last_error,
                              attempts=self.config.max_retries + 1,
                              usage=dict(self.usage))

    @staticmethod
    def _extract_text(response: dict) -> str:
        try:
            return str(response["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError):
            return json.dumps(response)[:4000]

    def _advisory_event(self, text: str, key: str) -> SecurityEvent:
        clean = redact_text(text)
        if key:
            clean = clean.replace(key, "[redacted]")
        flagged = bool(_INSTRUCTION.search(clean))
        return SecurityEvent(
            module="core", category="system",
            title="AI advisory hypothesis"
                  + (" (instruction-like content flagged)"
                     if flagged else ""),
            risk_score=20, confidence=0.4, actor="ai_advisory",
            source="ai_advisory", source_type="ai",
            trust_status="ai_advisory",
            evidence={"advisory_text": clean[:4000],
                      "instruction_like_content": flagged,
                      "model": self.config.model,
                      "note": "untrusted model output; no authority"})
