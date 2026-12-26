"""BYOK model layer: bring your own key, bring your own endpoint.

Blurex can reason with the powerful models defenders actually use —
OpenAI, Anthropic Claude, Google Gemini, and any OpenAI-compatible
endpoint (Azure OpenAI, local gateways, open-weight servers, ...).
Keys come ONLY from environment variables the operator sets; a key is
never written to code, logs, reports, or error messages. Without a key
a provider reports UNCONFIGURED and produces no verdict — never a fake
one.

Model discovery: for each configured provider Blurex lists the models
the operator's endpoint actually serves (``/models``) and ranks them
for defensive reasoning itself, with a safe fallback order when
discovery is unavailable.

Only redacted, operator-supplied evidence summaries are ever sent to a
provider (see :func:`redact`); secrets detected in evidence are masked
before anything leaves the machine.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

# Transport: (method, url, headers, json_body|None, timeout) -> parsed JSON.
Transport = Callable[[str, str, dict[str, str], dict[str, Any] | None, float], dict[str, Any]]

_SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED-AWS-KEY]"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "[REDACTED-GITHUB-TOKEN]"),
    (re.compile(r"sk-[A-Za-z0-9_-]{16,}"), "[REDACTED-API-KEY]"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "[REDACTED-SLACK-TOKEN]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[REDACTED-PRIVATE-KEY]"),
    (re.compile(r"(?i)\b(password|passwd|otp|pin|cvv)\s*[:=]\s*\S+"), r"\1=[REDACTED]"),
    (re.compile(r"\b\d{13,19}\b"), "[REDACTED-NUMBER]"),
]


def redact(text: str) -> str:
    """Mask secret-shaped strings before evidence leaves the machine."""
    out = text
    for pattern, replacement in _SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def _scrub(message: str, secrets: list[str]) -> str:
    for secret in secrets:
        if secret:
            message = message.replace(secret, "[REDACTED]")
    return message


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Legacy redirect guard, kept for compatibility.

    The real transport no longer uses urllib (it re-resolved DNS at
    connect time); see urllib_transport / blurex.ssrf.pinned_fetch,
    which never follows redirects either: a redirect could bounce
    the key elsewhere.
    """
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return None


_MAX_RESPONSE = 2_000_000


def validate_endpoint_url(url: str, allow_private: bool = False) -> str:
    """SSRF guard for operator endpoints (delegates to blurex.ssrf).

    HTTPS only (plain HTTP solely for loopback), no credentials in
    URL, private/link-local/reserved/metadata destinations refused
    unless the operator explicitly opts in for a local gateway
    (BLUREX_ALLOW_PRIVATE_ENDPOINT=1). Unresolvable hostnames are
    refused here rather than failing open later.
    """
    from .ssrf import SsrfError, validate_outbound_url
    schemes, private = _endpoint_policy(url, allow_private)
    try:
        return validate_outbound_url(url, allowed_schemes=schemes,
                                     allow_private=private)
    except SsrfError as exc:
        raise ProviderError(str(exc)) from exc


def _endpoint_policy(url: str,
                     allow_private: bool) -> tuple[tuple[str, ...], bool]:
    """(allowed schemes, allow_private) for an operator endpoint."""
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    loopback = host in ("localhost",) or host.endswith(".localhost")
    try:
        loopback = loopback or ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    schemes = ("https", "http") if loopback else ("https",)
    return schemes, allow_private or loopback


def urllib_transport(method: str, url: str, headers: dict[str, str],
                     body: dict[str, Any] | None, timeout: float, *,
                     resolver: Any = None, connector: Any = None,
                     ssl_context: Any = None) -> dict[str, Any]:
    """Provider transport over a DNS-pinned connection.

    Name kept for compatibility; urllib is no longer used because it
    resolved the hostname again at connect time, reopening the
    DNS-rebinding gap between validation and connection.  The
    pinned fetch resolves once, validates every address, connects
    only to a validated IP, and keeps the original hostname for the
    Host header, TLS SNI and certificate verification.  Redirects
    are not followed (a 3xx surfaces as HTTPError, as before), the
    response is capped, and resolver/connector are injectable for
    tests.
    """
    import io

    from .ssrf import ResponseTooLargeError, SsrfError, pinned_fetch
    allow_private = os.environ.get("BLUREX_ALLOW_PRIVATE_ENDPOINT") == "1"
    schemes, private = _endpoint_policy(url, allow_private)
    data = json.dumps(body).encode("utf-8") if body is not None else None
    send_headers = dict(headers)
    if data is not None:
        send_headers["Content-Type"] = "application/json"
    try:
        response = pinned_fetch(
            url, method=method, headers=send_headers, body=data,
            timeout=timeout, max_response_bytes=_MAX_RESPONSE,
            allowed_schemes=schemes, allow_private=private,
            resolver=resolver, connector=connector,
            ssl_context=ssl_context)
    except ResponseTooLargeError:
        raise ProviderError("endpoint response too large") from None
    except SsrfError as exc:
        raise ProviderError(str(exc)) from exc
    if response.status >= 300:  # urllib raised HTTPError here too
        raise urllib.error.HTTPError(
            url, response.status,
            http.client.responses.get(response.status, "error"),
            dict(response.headers), io.BytesIO(response.body))
    return json.loads(response.body.decode("utf-8"))


@dataclass
class ProviderConfig:
    name: str                 # openai | anthropic | gemini | custom
    api_key: str = ""         # from environment only; never serialised
    base_url: str = ""
    preferred_model: str = ""  # operator override via env, optional

    @property
    def configured(self) -> bool:
        return bool(self.api_key and self.base_url)

    def public_status(self) -> dict[str, Any]:
        """Status safe to print: no key material, ever."""
        return {
            "provider": self.name,
            "status": "configured" if self.configured else "UNCONFIGURED",
            "base_url": self.base_url or None,
            "preferred_model": self.preferred_model or None,
        }


# Fallback preference when /models discovery is unavailable. These are
# starting points only; discovery from the operator's endpoint wins.
FALLBACK_MODELS: dict[str, list[str]] = {
    "openai": ["gpt-5", "o3", "gpt-4.1", "gpt-4o"],
    "anthropic": ["claude-opus-4-5", "claude-sonnet-4-5", "claude-3-7-sonnet-latest"],
    "gemini": ["gemini-2.5-pro", "gemini-2.5-flash"],
    "custom": [],
}

# Ranking heuristics for defensive reasoning: strong reasoners first,
# small/embedding/media models last or excluded.
_STRONG = ("opus", "gpt-5", "o3", "o1", "pro", "sonnet", "reason", "thinking",
           "405b", "70b", "72b", "32b", "large", "max", "ultra")
_WEAK = ("mini", "nano", "lite", "small", "flash-8b", "1b", "3b", "7b", "8b")
_EXCLUDE = ("embedding", "whisper", "tts", "audio", "image", "dall-e",
            "moderation", "rerank", "vision-only", "aqa")


def rank_models(model_ids: list[str]) -> list[str]:
    """Rank discovered models for defensive analysis, best first."""
    def score(mid: str) -> float:
        low = mid.lower()
        if any(x in low for x in _EXCLUDE):
            return -1000.0
        value = 0.0
        for token in _STRONG:
            if token in low:
                value += 10.0
        for token in _WEAK:
            if token in low:
                value -= 8.0
        # Newer generations first when names carry a version number.
        versions = re.findall(r"(\d+)\.(\d+)", low)
        if versions:
            value += float(versions[0][0]) + float(versions[0][1]) / 10.0
        return value

    ranked = sorted(model_ids, key=lambda m: (-score(m), m))
    return [m for m in ranked if score(m) > -1000.0]


@dataclass
class ModelChoice:
    provider: str
    model: str
    source: str  # discovered | preferred | fallback
    candidates: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"provider": self.provider, "model": self.model,
                "source": self.source, "candidates": self.candidates[:10]}


class ProviderError(RuntimeError):
    pass


class LLMProvider:
    """One BYOK provider adapter. All network I/O goes through transport."""

    def __init__(self, config: ProviderConfig, transport: Transport | None = None,
                 timeout: float = 60.0) -> None:
        self.config = config
        self.transport = transport or urllib_transport
        self.timeout = timeout

    # -- plumbing --------------------------------------------------------
    def _call(self, method: str, path: str, headers: dict[str, str],
              body: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self.config.configured:
            raise ProviderError(f"{self.config.name} is UNCONFIGURED (no key/endpoint)")
        url = self.config.base_url.rstrip("/") + path
        try:
            result = self.transport(method, url, headers, body, self.timeout)
            if not isinstance(result, dict):
                raise ProviderError(
                    f"{self.config.name} returned a malformed response")
            return result
        except Exception as exc:  # never leak the key via an error string
            raise ProviderError(_scrub(f"{self.config.name} request failed: {exc}",
                                       [self.config.api_key])) from None

    def _headers(self) -> dict[str, str]:
        key = self.config.api_key
        if self.config.name == "anthropic":
            return {"x-api-key": key, "anthropic-version": "2023-06-01"}
        if self.config.name == "gemini":
            return {"x-goog-api-key": key}
        return {"Authorization": f"Bearer {key}"}

    # -- discovery -------------------------------------------------------
    def discover_models(self) -> list[str]:
        """List models the operator's endpoint serves, ranked for defence."""
        if not self.config.configured:
            return []
        if self.config.name == "gemini":
            data = self._call("GET", "/v1beta/models", self._headers())
            ids = [str(m.get("name", "")).removeprefix("models/")
                   for m in data.get("models", []) if isinstance(m, dict)]
        elif self.config.name == "anthropic":
            data = self._call("GET", "/v1/models", self._headers())
            ids = [str(m.get("id", "")) for m in data.get("data", []) if isinstance(m, dict)]
        else:  # openai + any OpenAI-compatible endpoint
            data = self._call("GET", "/models", self._headers())
            ids = [str(m.get("id", "")) for m in data.get("data", []) if isinstance(m, dict)]
        return rank_models([i for i in ids if i])

    def choose_model(self) -> ModelChoice | None:
        """Pick the model Blurex will reason with. None = UNCONFIGURED."""
        if not self.config.configured:
            return None
        if self.config.preferred_model:
            return ModelChoice(self.config.name, self.config.preferred_model, "preferred")
        try:
            discovered = self.discover_models()
        except ProviderError:
            discovered = []
        if discovered:
            return ModelChoice(self.config.name, discovered[0], "discovered", discovered)
        fallback = FALLBACK_MODELS.get(self.config.name, [])
        if fallback:
            return ModelChoice(self.config.name, fallback[0], "fallback", fallback)
        return None

    # -- reasoning -------------------------------------------------------
    def chat(self, system: str, user: str, model: str | None = None) -> str:
        """One defensive-reasoning call. Evidence is redacted by callers."""
        choice = None
        if model is None:
            choice = self.choose_model()
            if choice is None:
                raise ProviderError(f"{self.config.name} is UNCONFIGURED or serves no usable model")
            model = choice.model
        name = self.config.name
        if name == "anthropic":
            data = self._call("POST", "/v1/messages", self._headers(), {
                "model": model, "max_tokens": 1500, "system": system,
                "messages": [{"role": "user", "content": user}],
            })
            return "".join(str(b.get("text", "")) for b in (data.get("content", []) if isinstance(data.get("content", []), list) else [])
                           if isinstance(b, dict))
        if name == "gemini":
            data = self._call("POST", "/v1beta/models/" + urllib.parse.quote(model, safe="") + ":generateContent",
                              self._headers(), {
                                  "systemInstruction": {"parts": [{"text": system}]},
                                  "contents": [{"role": "user",
                                                "parts": [{"text": user}]}],
                              })
            parts: list[str] = []
            for cand in data.get("candidates", []):
                if not isinstance(cand, dict):
                    continue
                content = cand.get("content", {})
                if not isinstance(content, dict):
                    continue
                for part in content.get("parts", []):
                    if isinstance(part, dict):
                        parts.append(str(part.get("text", "")))
            return "".join(parts)
        data = self._call("POST", "/chat/completions", self._headers(), {
            "model": model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        })
        choices = data.get("choices", [])
        if choices and isinstance(choices, list) and isinstance(choices[0], dict):
            message = choices[0].get("message", {})
            if isinstance(message, dict):
                return str(message.get("content", ""))
        return ""


def providers_from_env(env: dict[str, str] | None = None,
                       transport: Transport | None = None) -> list[LLMProvider]:
    """Build adapters from operator environment variables only.

    BLUREX_OPENAI_API_KEY / BLUREX_OPENAI_BASE_URL / BLUREX_OPENAI_MODEL
    BLUREX_ANTHROPIC_API_KEY / BLUREX_ANTHROPIC_BASE_URL / BLUREX_ANTHROPIC_MODEL
    BLUREX_GEMINI_API_KEY / BLUREX_GEMINI_BASE_URL / BLUREX_GEMINI_MODEL
    BLUREX_LLM_API_KEY / BLUREX_LLM_BASE_URL / BLUREX_LLM_MODEL
        (any OpenAI-compatible endpoint: Azure, gateway, local server)
    """
    env = os.environ if env is None else env
    specs = [
        ("openai", "BLUREX_OPENAI", "https://api.openai.com/v1"),
        ("anthropic", "BLUREX_ANTHROPIC", "https://api.anthropic.com"),
        ("gemini", "BLUREX_GEMINI", "https://generativelanguage.googleapis.com"),
        ("custom", "BLUREX_LLM", ""),
    ]
    providers = []
    for name, prefix, default_base in specs:
        config = ProviderConfig(
            name=name,
            api_key=env.get(f"{prefix}_API_KEY", ""),
            base_url=env.get(f"{prefix}_BASE_URL", default_base),
            preferred_model=env.get(f"{prefix}_MODEL", ""),
        )
        providers.append(LLMProvider(config, transport=transport))
    return providers


DEFENCE_SYSTEM_PROMPT = (
    "You are a defensive cybersecurity analyst inside Blurex, a "
    "defensive-only platform. You receive redacted evidence summaries "
    "from the operator's own environment. Infer the attacking agents' "
    "intent, roles, and likely next moves ONLY from that observable "
    "evidence. Recommend only defensive actions inside the operator's "
    "environment (block, quarantine, rate-limit, honeypot, revoke "
    "tokens). Never provide exploitation, intrusion, or retaliation "
    "instructions. If evidence is insufficient, say so plainly."
)


def model_status(env: dict[str, str] | None = None,
                 transport: Transport | None = None,
                 discover: bool = False) -> list[dict[str, Any]]:
    """Public status of every provider; UNCONFIGURED without a key."""
    out = []
    for provider in providers_from_env(env, transport):
        status = provider.config.public_status()
        if discover and provider.config.configured:
            choice = provider.choose_model()
            status["chosen_model"] = choice.to_dict() if choice else None
        out.append(status)
    return out


class EndpointRequired(RuntimeError):
    """Fail-closed: Blurex issues no verdict without a valid endpoint."""


def require_endpoint(env: dict[str, str] | None = None,
                     transport: Transport | None = None,
                     providers: list[LLMProvider] | None = None,
                     ) -> tuple[LLMProvider, ModelChoice]:
    """Validate a live model endpoint or refuse to run (fail-closed).

    A provider counts only when it is configured AND its endpoint answers
    model discovery (or serves the operator-preferred model). No key, no
    endpoint, or an unreachable endpoint = no analysis, no verdict.
    """
    providers = providers if providers is not None else providers_from_env(env, transport)
    configured = [p for p in providers if p.config.configured]
    if not configured:
        raise EndpointRequired(
            "Blurex is fail-closed: no model endpoint configured. Set a key "
            "and endpoint first (BLUREX_OPENAI_API_KEY / "
            "BLUREX_ANTHROPIC_API_KEY / BLUREX_GEMINI_API_KEY, or "
            "BLUREX_LLM_API_KEY + BLUREX_LLM_BASE_URL). No verdict is "
            "issued without a valid endpoint.")
    errors = []
    for provider in configured:
        try:
            if transport is None:  # real network path: full SSRF check
                validate_endpoint_url(
                    provider.config.base_url,
                    allow_private=(env or os.environ).get(
                        "BLUREX_ALLOW_PRIVATE_ENDPOINT") == "1")
            discovered = provider.discover_models()
        except Exception as exc:  # scrubbed of key material by _call
            errors.append(f"{provider.config.name}: {exc}")
            continue
        if provider.config.preferred_model:
            return provider, ModelChoice(provider.config.name,
                                         provider.config.preferred_model,
                                         "preferred", discovered)
        if discovered:
            return provider, ModelChoice(provider.config.name, discovered[0],
                                         "discovered", discovered)
        errors.append(f"{provider.config.name}: endpoint serves no usable model")
    raise EndpointRequired(
        "Blurex is fail-closed: no configured endpoint validated ("
        + "; ".join(errors) + "). No verdict is issued.")
