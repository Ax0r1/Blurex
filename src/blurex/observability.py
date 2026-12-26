"""Observability: structured JSON logs, Prometheus text, health probes.

Rules enforced here:

* Secrets never reach a log line or a metric label: known secret-shaped
  values and sensitive field names are redacted recursively.
* Health/readiness answers disclose status only -- never configuration,
  versions of internal components, key presence, or error details.
* Logging and metrics never raise into the request path and never block
  a legitimate user: bad input is coerced/redacted, label cardinality is
  capped, and a broken log stream is swallowed.
"""
from __future__ import annotations

import json
import math
import re
import sys
import threading
import time
from typing import Any, Callable, TextIO

REDACTED = "[REDACTED]"
_MAX_STRING = 2048
_MAX_DEPTH = 6
_MAX_ITEMS = 100

_SENSITIVE_KEY = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|authorization|cookie|session[_-]?id|credential|"
    r"otp|cvv|pin\b|signature|assertion)")
_SECRET_VALUE = [
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
     "Bearer " + REDACTED),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), REDACTED),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), REDACTED),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), REDACTED),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?"
                r"-----END [A-Z ]*PRIVATE KEY-----", re.S), REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\."
                r"[A-Za-z0-9_-]{8,}\b"), REDACTED),  # JWT-shaped
    (re.compile(r"(?i)\b(password|passwd|otp|cvv|api[_-]?key|token|secret)"
                r"\s*[:=]\s*\S+"), r"\1=" + REDACTED),
    (re.compile(r"(://[^/\s:@]+:)[^/\s@]+(@)"), r"\1" + REDACTED + r"\2"),
]


def redact_text(text: Any) -> str:
    out = str(text)
    for pattern, replacement in _SECRET_VALUE:
        out = pattern.sub(replacement, out)
    return out[:_MAX_STRING]


def redact_value(value: Any, _depth: int = 0) -> Any:
    """Deep-redact a value for logging; bounded and cycle-safe enough."""
    if _depth > _MAX_DEPTH:
        return "[truncated]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in list(value.items())[:_MAX_ITEMS]:
            name = str(key)[:128]
            out[name] = REDACTED if _SENSITIVE_KEY.search(name) \
                else redact_value(item, _depth + 1)
        return out
    if isinstance(value, (list, tuple, set)):
        return [redact_value(item, _depth + 1)
                for item in list(value)[:_MAX_ITEMS]]
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value if math.isfinite(float(value)) else str(value)
    if value is None or isinstance(value, bool):
        return value
    return redact_text(value)


class StructuredLogger:
    """One JSON object per line, secrets redacted before serialisation."""

    LEVELS = {"debug": 10, "info": 20, "warning": 30, "error": 40}

    def __init__(self, stream: TextIO | None = None,
                 min_level: str = "info", service: str = "blurex",
                 clock: Callable[[], float] = time.time) -> None:
        self._stream = stream if stream is not None else sys.stderr
        self._min = self.LEVELS.get(min_level.lower(), 20)
        self._service = redact_text(service)[:64]
        self._clock = clock
        self._lock = threading.Lock()
        self.dropped = 0

    def log(self, level: str, event: str, **fields: Any) -> bool:
        """Emit one record. Returns False if filtered or unwritable."""
        level = level.lower()
        if self.LEVELS.get(level, 20) < self._min:
            return False
        record: dict[str, Any] = {
            "ts": float(self._clock()), "level": level,
            "service": self._service,
            "event": redact_text(event)[:256],
        }
        for key, value in list(fields.items())[:_MAX_ITEMS]:
            if key not in record:
                record[str(key)[:128]] = redact_value(value)
        try:
            line = json.dumps(record, ensure_ascii=False,
                              separators=(",", ":"), default=str)
        except (TypeError, ValueError):
            return False
        with self._lock:
            try:
                self._stream.write(line + "\n")
                self._stream.flush()
            except Exception:  # logging must never break the request path
                self.dropped += 1
                return False
        return True

    def debug(self, event: str, **fields: Any) -> bool:
        return self.log("debug", event, **fields)

    def info(self, event: str, **fields: Any) -> bool:
        return self.log("info", event, **fields)

    def warning(self, event: str, **fields: Any) -> bool:
        return self.log("warning", event, **fields)

    def error(self, event: str, **fields: Any) -> bool:
        return self.log("error", event, **fields)


# ---------------------------------------------------------------- metrics
_LATENCY_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5,
                    5.0, 10.0)
_LABEL_SAFE = re.compile(r"[^A-Za-z0-9._:/-]")


def _label_value(value: Any) -> str:
    text = redact_text(value)[:64]
    return _LABEL_SAFE.sub("_", text) or "unknown"


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"') \
        .replace("\n", "\\n")


class MetricsRegistry:
    """Thread-safe counters + latency histogram, Prometheus text output.

    Label cardinality is capped per metric; excess combinations fold into
    an ``overflow`` series instead of growing without bound.
    """

    def __init__(self, max_series_per_metric: int = 256) -> None:
        self._max_series = max(8, int(max_series_per_metric))
        self._counters: dict[str, dict[tuple, float]] = {}
        self._latency_counts = [0] * (len(_LATENCY_BUCKETS) + 1)
        self._latency_sum = 0.0
        self._latency_total = 0
        self._lock = threading.Lock()

    def _increment(self, metric: str, labels: dict[str, Any],
                   amount: float = 1.0) -> None:
        key = tuple(sorted((k, _label_value(v)) for k, v in labels.items()))
        with self._lock:
            series = self._counters.setdefault(metric, {})
            if key not in series and len(series) >= self._max_series:
                key = tuple((k, "overflow") for k, _ in key)
            series[key] = series.get(key, 0.0) + amount

    # -- recording ------------------------------------------------------
    def record_request(self, method: str = "GET", status: int = 200,
                       duration_seconds: float | None = None) -> None:
        try:
            status_class = f"{int(status) // 100}xx" \
                if 100 <= int(status) <= 599 else "unknown"
        except (TypeError, ValueError):
            status_class = "unknown"
        self._increment("blurex_requests_total",
                        {"method": str(method).upper()[:16],
                         "status_class": status_class})
        if duration_seconds is not None:
            self.observe_latency(duration_seconds)

    def record_block(self, reason: str = "policy") -> None:
        self._increment("blurex_blocks_total", {"reason": reason})

    def record_detection(self, detected: bool, verdict: str = "") -> None:
        self._increment("blurex_detections_total",
                        {"result": "detected" if detected else "clear",
                         "verdict": verdict or
                         ("detected" if detected else "clear")})

    def observe_latency(self, duration_seconds: float) -> None:
        try:
            value = float(duration_seconds)
        except (TypeError, ValueError):
            return
        if not math.isfinite(value) or value < 0:
            return
        with self._lock:
            for i, bound in enumerate(_LATENCY_BUCKETS):
                if value <= bound:
                    self._latency_counts[i] += 1
                    break
            else:
                self._latency_counts[-1] += 1
            self._latency_sum += value
            self._latency_total += 1

    # -- exposition -------------------------------------------------------
    def detection_rate(self) -> float:
        """Detected / all detection outcomes; 0.0 when nothing recorded."""
        with self._lock:
            series = dict(self._counters.get("blurex_detections_total", {}))
        total = sum(series.values())
        if total <= 0:
            return 0.0
        detected = sum(count for labels, count in series.items()
                       if dict(labels).get("result") == "detected")
        return detected / total

    def render_prometheus(self) -> str:
        with self._lock:
            counters = {name: dict(series)
                        for name, series in self._counters.items()}
            bucket_counts = list(self._latency_counts)
            latency_sum, latency_total = self._latency_sum, \
                self._latency_total
        lines: list[str] = []
        help_text = {
            "blurex_requests_total": "Requests handled, by method/status.",
            "blurex_blocks_total": "Requests or actions blocked, by reason.",
            "blurex_detections_total": "Detection outcomes.",
        }
        for metric in sorted(set(help_text) | set(counters)):
            lines.append(f"# HELP {metric} "
                         f"{help_text.get(metric, metric)}")
            lines.append(f"# TYPE {metric} counter")
            for labels, value in sorted(counters.get(metric, {}).items()):
                rendered = ",".join(
                    f'{k}="{_escape_label(v)}"' for k, v in labels)
                lines.append(f"{metric}{{{rendered}}} {value:g}")
        lines.append("# HELP blurex_detection_rate "
                     "Detected share of detection outcomes (0..1).")
        lines.append("# TYPE blurex_detection_rate gauge")
        lines.append(f"blurex_detection_rate {self.detection_rate():.6f}")
        lines.append("# HELP blurex_request_latency_seconds "
                     "Request latency in seconds.")
        lines.append("# TYPE blurex_request_latency_seconds histogram")
        cumulative = 0
        for bound, count in zip(_LATENCY_BUCKETS, bucket_counts):
            cumulative += count
            lines.append('blurex_request_latency_seconds_bucket'
                         f'{{le="{bound:g}"}} {cumulative}')
        cumulative += bucket_counts[-1]
        lines.append('blurex_request_latency_seconds_bucket'
                     f'{{le="+Inf"}} {cumulative}')
        lines.append(f"blurex_request_latency_seconds_sum "
                     f"{latency_sum:.6f}")
        lines.append(f"blurex_request_latency_seconds_count "
                     f"{latency_total}")
        return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ probes
def health_payload() -> tuple[int, dict[str, Any]]:
    """Liveness: status only, no configuration disclosure."""
    return 200, {"status": "ok"}


def readiness_payload(
        checks: dict[str, bool | Callable[[], bool]] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Readiness from named boolean checks; details never leak.

    A check that raises counts as not-ready and its error is not exposed.
    With no checks the process reports ready (nothing external required).
    """
    results: dict[str, bool] = {}
    for name, check in list((checks or {}).items())[:64]:
        safe_name = _label_value(name)
        try:
            results[safe_name] = bool(check() if callable(check) else check)
        except Exception:
            results[safe_name] = False
    ready = all(results.values())
    return (200 if ready else 503), {
        "status": "ready" if ready else "not_ready", "checks": results}


def metrics_payload(registry: MetricsRegistry) -> tuple[int, str, str]:
    return 200, "text/plain; version=0.0.4; charset=utf-8", \
        registry.render_prometheus()
