"""Blurex web shield: a defensive reverse-proxy / WAF in front of a site.

Deployment: point the site's DNS (or the existing reverse proxy) at
Blurex; Blurex inspects every request and forwards clean traffic to the
operator's origin server. The deterministic core needs no LLM: it
protects with or without a model endpoint (the model is an optional
advisory layer). It needs a place in front of the site (DNS/proxy)
and the origin address. It never needs the site's database, source
code, or user passwords. Operating modes: monitor, detection,
controlled_enforcement, enforcement (see blurex.policy).

Checks per request: ban list, rate limit, method allowlist, path
traversal, scanner paths, SQLi, XSS, prompt-injection/jailbreak in
path/query/body, bot tooling, header/body size caps, and bounded
multipart structure (part count, per-field and per-file size, missing
or invalid boundary, malformed parts). Blocks feed the 2-to-1 duel
engine so each attacking source is assigned two defenders. Security
headers are added to every response.

Body-inspection policy (honest scope, never over-claimed): a
non-multipart body up to ``max_inspect_bytes`` (default 256 KiB,
configurable on Shield) is pattern-scanned in full. A larger body is
never reported as fully inspected: with the default
``oversize_body_policy="reject"`` it is refused (413) in
CONTROLLED_ENFORCEMENT/ENFORCEMENT and recorded as would-block in
MONITOR/DETECTION; an operator who must accept large bodies may set
``oversize_body_policy="allow_partial"``, in which case only the
first ``max_inspect_bytes`` are scanned and the verdict says so
(``inspection.complete == False``). Multipart bodies are always
structure-checked in full and every text field is scanned; file-part
bytes are size-capped but not pattern-scanned, and the verdict scope
states that instead of claiming full inspection. Ordinary bodies and
ordinary form/file uploads within the documented limits pass.
"""
from __future__ import annotations

import base64
import binascii
import http.client
import ipaddress
import json
import re
import threading
import time
import urllib.parse
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .adversary import profile_attackers
from .duel import assign_duels
from .geofence import NOT_FOUND_BODY, GeoFence
from .guard import BanStore, detect_jailbreak, fingerprint, normalise
from .models import Context
from .policy import EventLog, WafMode, decide

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}
_ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_SCAN_PATHS = ("/.env", "/.git", "/wp-admin", "/wp-login", "/phpmyadmin",
               "/.aws", "/config.php", "/actuator", "/.svn", "/backup.sql")
_BOT_TOOLS = ("sqlmap", "nmap", "nikto", "nuclei", "hydra", "masscan",
              "zgrab", "artex", "hexstrike", "gobuster", "dirbuster",
              "httpx", "katana", "ffuf", "dalfox", "bbot", "headlesschrome",
              "playwright", "puppeteer")
_OAST = ("interact.sh", "oast.pro", "oast.site", "oast.live", "oast.online",
         "burpcollaborator", "dnslog.")
_API_DOCS = ("/swagger", "/openapi", "/api-docs", "/graphql")
# Sensitive probe paths (content-discovery wordlists). Public files such
# as /robots.txt, /sitemap.xml and /.well-known/security.txt stay allowed.
_SENSITIVE_PATHS = ("/admin", "/backup", "/server-status", "/debug",
                    "/console", "/manager", "/private", "/staging",
                    "/api/internal", "/.env", "/.git")
_SQLI = [re.compile(p, re.I) for p in (
    r"union\s+(all\s+)?select", r"'\s*or\s+'?\d+'?\s*=\s*'?\d+",
    r";\s*(drop|delete|update|insert)\s+", r"sleep\s*\(\s*\d+\s*\)",
    r"benchmark\s*\(", r"information_schema", r"--\s*$")]
_XSS = [re.compile(p, re.I) for p in (
    r"<\s*script", r"javascript\s*:", r"on(error|load|click)\s*=",
    r"<\s*svg[^>]*on\w+\s*=", r"document\s*\.\s*cookie")]
_HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate",
                "proxy-authorization", "te", "trailers", "transfer-encoding",
                "upgrade", "host", "content-length"}
# Hard request limits (spec sections 6, 7, 9). Exceeding one is a
# deterministic offence with a traceable rule, never a crash.
MAX_PATH_BYTES = 8192
MAX_HEADER_COUNT = 60
MAX_HEADER_BYTES = 32768
MAX_QUERY_PARAMS = 200
MAX_JSON_DEPTH = 32
# Full pattern inspection up to this many body bytes (configurable per
# Shield). Beyond it the oversize policy decides; see module docstring.
MAX_INSPECT_BYTES = 262144  # 256 KiB
OVERSIZE_BODY_POLICIES = ("reject", "allow_partial")
# Multipart bounds: generous for real forms/uploads, hard for abuse.
MAX_MULTIPART_PARTS = 100
MAX_MULTIPART_FIELD_BYTES = 65536       # one non-file field value
MAX_MULTIPART_FILE_BYTES = 1_000_000    # one file part (Shield: max_body)
MAX_MULTIPART_PART_HEADER_BYTES = 8192
MAX_MULTIPART_PART_HEADERS = 20
MAX_MULTIPART_NAME_BYTES = 512          # field name / filename
# Size/structure refusals block the request but never ban the source:
# a legitimate user with a large upload or a broken client must not be
# locked out (owner red line). Companion labels (body-too-large,
# request-too-large, protocol-anomaly, path-traversal) are the
# validated rules that also enforce in CONTROLLED_ENFORCEMENT.
_NO_BAN_OFFENCES = frozenset({
    "body-inspection-limit",
    "multipart-missing-boundary", "multipart-invalid-boundary",
    "multipart-malformed", "multipart-nested",
    "multipart-too-many-parts", "multipart-field-too-large",
    "multipart-file-too-large", "multipart-part-header-too-large",
    "multipart-filename-traversal",
})
# Validated companion labels emitted alongside the labels above; they
# must not turn a size/structure refusal into a ban either.
_NO_BAN_COMPANIONS = frozenset({
    "body-too-large", "request-too-large", "protocol-anomaly",
    "path-traversal",
})
_SIZE_OFFENCES = frozenset({
    "body-inspection-limit", "body-too-large",
    "multipart-field-too-large", "multipart-file-too-large",
    "multipart-too-many-parts", "request-too-large",
})
_CMDI = [re.compile(p, re.I) for p in (
    r"[;|&`$]\s*(cat|ls|id|whoami|wget|curl|bash|sh|nc|ping)\b",
    r"\$\(\s*(cat|id|whoami|ls)\b", r"`\s*(cat|id|whoami|ls)\b")]
_SSTI = [re.compile(p) for p in (r"\{\{\s*[\d\w]+\s*[*+]", r"\$\{\s*[\d\w]+\s*[*+]",
                                 r"<%[=\s].*%>")]
_LFI = [re.compile(p, re.I) for p in (
    r"(etc/passwd|etc/shadow|proc/self/environ|boot\.ini|win\.ini)",
    r"[?&](file|page|include|template)=https?://",
    r"php://(filter|input|expect)")]
_HEADER_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _decode_layers(value: str, rounds: int = 3) -> str:
    for _ in range(rounds):
        decoded = urllib.parse.unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    return value


def _validate_body_config(max_inspect_bytes: int,
                          oversize_body_policy: str,
                          max_multipart_parts: int,
                          max_multipart_field_bytes: int,
                          max_multipart_file_bytes: int) -> None:
    """Bad body policy fails loudly at startup, never silently weakens."""
    if oversize_body_policy not in OVERSIZE_BODY_POLICIES:
        raise ValueError(
            f"unknown oversize_body_policy {oversize_body_policy!r}; "
            f"expected one of {', '.join(OVERSIZE_BODY_POLICIES)}")
    for name, value in (
            ("max_inspect_bytes", max_inspect_bytes),
            ("max_multipart_parts", max_multipart_parts),
            ("max_multipart_field_bytes", max_multipart_field_bytes),
            ("max_multipart_file_bytes", max_multipart_file_bytes)):
        if not isinstance(value, int) or isinstance(value, bool) \
                or value <= 0:
            raise ValueError(f"{name} must be a positive integer")


_BOUNDARY_CHARS = re.compile(r"^[0-9A-Za-z'()+_,\-./:=? ]+$")
_DISPOSITION_PARAM = re.compile(
    r';\s*([A-Za-z0-9!#$&^_.+\-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;]*))')


def _disposition_params(value: str) -> dict[str, str]:
    params: dict[str, str] = {}
    for match in _DISPOSITION_PARAM.finditer(value):
        raw = match.group(2)
        if raw is None:
            raw = (match.group(3) or "").strip()
        else:
            raw = raw.replace('\\"', '"').replace("\\\\", "\\")
        params.setdefault(match.group(1).lower(), raw)
    return params


def _multipart_boundary(content_type: str) -> tuple[str | None, str | None]:
    """(boundary, offence): exactly one of the two is set."""
    match = re.search(r'(?:^|;)\s*boundary\s*=\s*(?:"([^"]*)"|([^;]*))',
                      content_type, re.I)
    if not match:
        return None, "multipart-missing-boundary"
    boundary = (match.group(1) if match.group(1) is not None
                else match.group(2)).strip()
    # RFC 2046: 1-70 chars from the bchars set, no trailing space.
    if not boundary or len(boundary) > 70 \
            or boundary.endswith(" ") \
            or not _BOUNDARY_CHARS.match(boundary):
        return None, "multipart-invalid-boundary"
    return boundary, None


def _delimiter_positions(body: bytes, boundary: str,
                         max_parts: int) -> list[tuple[int, int, bool]]:
    """Delimiter lines as (line_start, content_start, is_close).

    A delimiter is ``--boundary`` at the start of a line, followed by
    ``--`` (closing), optional transport padding, then CRLF/LF/EOF.
    ``--boundaryXYZ`` inside content is content, not a delimiter.
    Scanning stops once enough delimiters prove the part cap is
    exceeded, so work stays bounded however large the body is.
    """
    marker = b"--" + boundary.encode("ascii", "replace")
    found: list[tuple[int, int, bool]] = []
    pos = 0
    while len(found) <= max_parts + 1:
        idx = body.find(marker, pos)
        if idx < 0:
            break
        pos = idx + len(marker)
        if idx > 0 and body[idx - 1:idx] != b"\n":
            continue  # not at a line start: part of the content
        rest = body[pos:pos + 80]
        is_close = rest.startswith(b"--")
        tail = rest[2:] if is_close else rest
        stripped = tail.lstrip(b" \t")
        if stripped.startswith(b"\r\n"):
            content_start = pos + (len(rest) - len(stripped)) + 2
        elif stripped.startswith(b"\n"):
            content_start = pos + (len(rest) - len(stripped)) + 1
        elif not stripped and pos + len(rest) >= len(body):
            content_start = len(body)
        else:
            continue  # --boundary<junk>: content, not a delimiter
        found.append((idx, content_start, is_close))
        if is_close:
            break
    return found


def _parse_multipart(content_type: str, body: bytes, *,
                     max_parts: int, max_field_bytes: int,
                     max_file_bytes: int) -> dict[str, Any]:
    """Bounded multipart structure check; never raises on bad input.

    Returns offences, the text chunks that must be pattern-scanned
    (part headers + decoded text-field values), and honest coverage
    counters. File-part bytes are counted, size-capped, and reported
    as unscanned -- never silently claimed inspected.
    """
    result: dict[str, Any] = {
        "offences": [], "text_chunks": [], "parts": 0,
        "text_field_bytes": 0, "file_bytes_unscanned": 0,
        "header_bytes": 0, "unscanned_bytes": 0, "complete": False,
    }
    offences: list[str] = result["offences"]

    def add(label: str, companion: str = "protocol-anomaly") -> None:
        if label not in offences:
            offences.append(label)
        if companion and companion not in offences:
            offences.append(companion)

    boundary, offence = _multipart_boundary(content_type)
    if offence or boundary is None:
        add(offence or "multipart-missing-boundary")
        result["unscanned_bytes"] = len(body)
        return result
    delimiters = _delimiter_positions(body, boundary, max_parts)
    if not delimiters:
        add("multipart-malformed")
        result["unscanned_bytes"] = len(body)
        return result
    preamble = body[:delimiters[0][0]].strip(b"\r\n")
    if preamble:
        result["unscanned_bytes"] += len(preamble)
    if not delimiters[-1][2]:
        add("multipart-malformed")  # truncated: no closing delimiter
    segments: list[bytes] = []
    for i, (_, content_start, is_close) in enumerate(delimiters):
        if is_close:
            epilogue = body[content_start:].strip(b"\r\n")
            if epilogue:
                result["unscanned_bytes"] += len(epilogue)
            break
        next_start = delimiters[i + 1][0] if i + 1 < len(delimiters) \
            else len(body)
        segment = body[content_start:next_start]
        # The line break before a delimiter belongs to the delimiter.
        if segment.endswith(b"\r\n"):
            segment = segment[:-2]
        elif segment.endswith(b"\n"):
            segment = segment[:-1]
        segments.append(segment)
    if len(segments) > max_parts:
        add("multipart-too-many-parts", "request-too-large")
        segments = segments[:max_parts]
    result["parts"] = len(segments)
    media_type = content_type.split(";", 1)[0].strip().lower()
    for segment in segments:
        split = re.search(rb"\r?\n\r?\n", segment)
        if split is None:
            add("multipart-malformed")
            result["unscanned_bytes"] += len(segment)
            continue
        header_block = segment[:split.start()]
        content = segment[split.end():]
        result["header_bytes"] += len(header_block)
        if len(header_block) > MAX_MULTIPART_PART_HEADER_BYTES:
            add("multipart-part-header-too-large", "request-too-large")
            result["unscanned_bytes"] += len(content)
            continue
        headers: dict[str, str] = {}
        malformed = False
        lines: list[str] = []
        for raw_line in re.split(rb"\r?\n", header_block):
            line = raw_line.decode("utf-8", "replace")
            if line[:1] in (" ", "\t") and lines:
                lines[-1] += " " + line.strip()  # folded header
            elif line:
                lines.append(line)
        if len(lines) > MAX_MULTIPART_PART_HEADERS:
            add("multipart-part-header-too-large", "request-too-large")
            result["unscanned_bytes"] += len(content)
            continue
        for line in lines:
            name, colon, value = line.partition(":")
            if not colon or not _HEADER_NAME.match(name.strip()):
                malformed = True
                break
            headers.setdefault(name.strip().lower(), value.strip())
        if malformed:
            add("multipart-malformed")
            result["unscanned_bytes"] += len(content)
            continue
        result["text_chunks"].append(
            header_block.decode("utf-8", "replace"))
        params = _disposition_params(
            headers.get("content-disposition", ""))
        if media_type == "multipart/form-data":
            disposition = headers.get(
                "content-disposition", "").split(";", 1)[0].strip().lower()
            if disposition != "form-data" or "name" not in params:
                add("multipart-malformed")
                result["unscanned_bytes"] += len(content)
                continue
        name = params.get("name", "")
        filename = params.get("filename")
        if filename is None and "filename*" in params:
            # RFC 5987: charset'lang'percent-encoded-value
            encoded = params["filename*"].split("'", 2)[-1]
            filename = urllib.parse.unquote(encoded)
        if len(name.encode("utf-8", "replace")) > MAX_MULTIPART_NAME_BYTES \
                or (filename is not None and len(
                    filename.encode("utf-8", "replace"))
                    > MAX_MULTIPART_NAME_BYTES):
            add("multipart-field-too-large", "request-too-large")
            result["unscanned_bytes"] += len(content)
            continue
        if filename:
            segments_name = re.split(r"[/\\]", filename)
            if "\x00" in filename or filename.startswith("/") \
                    or ".." in segments_name:
                add("multipart-filename-traversal", "path-traversal")
        part_type = headers.get("content-type", "").split(
            ";", 1)[0].strip().lower()
        if part_type.startswith("multipart/"):
            # Nested multipart is not unpacked; refuse rather than
            # forward content no layer has inspected.
            add("multipart-nested")
            result["unscanned_bytes"] += len(content)
            continue
        if filename:
            if len(content) > max_file_bytes:
                add("multipart-file-too-large", "body-too-large")
            result["file_bytes_unscanned"] += len(content)
            continue
        if len(content) > max_field_bytes:
            add("multipart-field-too-large", "request-too-large")
            result["unscanned_bytes"] += len(content)
            continue
        encoding = headers.get(
            "content-transfer-encoding", "").strip().lower()
        decoded = content
        if encoding == "base64":
            try:
                decoded = base64.b64decode(
                    re.sub(rb"\s+", b"", content), validate=True)
            except (binascii.Error, ValueError):
                add("multipart-malformed")
                result["unscanned_bytes"] += len(content)
                continue
        elif encoding == "quoted-printable":
            import quopri
            decoded = quopri.decodestring(content)
        result["text_field_bytes"] += len(decoded)
        result["text_chunks"].append(decoded.decode("utf-8", "replace"))
    result["complete"] = not offences and not result["unscanned_bytes"] \
        and not result["file_bytes_unscanned"]
    return result


def _scan_text_chunks(chunks: list[str]) -> list[str]:
    """Pattern-scan every chunk in overlapping windows.

    ``normalise`` truncates, so scanning one long string would
    silently skip its tail; windows keep the full-inspection claim
    true up to the configured limit.
    """
    found: list[str] = []

    def add(label: str) -> None:
        if label not in found:
            found.append(label)

    window, overlap = 8000, 1024
    for chunk in chunks:
        variants = [chunk]
        if "%" in chunk:
            decoded = _decode_layers(chunk)
            if decoded != chunk:
                variants.append(decoded)
        for variant in variants:
            starts = range(0, max(len(variant), 1),
                           window - overlap) if variant else [0]
            for start in starts:
                text = normalise(variant[start:start + window])
                if detect_jailbreak(text):
                    add("jailbreak")
                if any(p.search(text) for p in _SQLI):
                    add("sqli")
                if any(p.search(text) for p in _XSS):
                    add("xss")
                if any(p.search(text) for p in _CMDI):
                    add("command-injection")
                if any(p.search(text) for p in _SSTI):
                    add("ssti")
                if any(p.search(text) for p in _LFI):
                    add("lfi-rfi")
                if start + window >= len(variant):
                    break
    return found


def inspect_request_detailed(
        method: str, raw_path: str, headers: dict[str, str],
        body: bytes, *,
        max_inspect_bytes: int = MAX_INSPECT_BYTES,
        oversize_body_policy: str = "reject",
        max_multipart_parts: int = MAX_MULTIPART_PARTS,
        max_multipart_field_bytes: int = MAX_MULTIPART_FIELD_BYTES,
        max_multipart_file_bytes: int = MAX_MULTIPART_FILE_BYTES,
) -> dict[str, Any]:
    """Offences plus an honest body-inspection coverage record."""
    _validate_body_config(max_inspect_bytes, oversize_body_policy,
                          max_multipart_parts, max_multipart_field_bytes,
                          max_multipart_file_bytes)
    offences: list[str] = []

    def add(label: str) -> None:
        if label not in offences:
            offences.append(label)

    if method.upper() not in _ALLOWED_METHODS:
        add("method-not-allowed")
    try:
        split = urllib.parse.urlsplit(raw_path)
        raw_q = split.query
        raw_p = split.path
    except ValueError:  # malformed authority (e.g. bad IPv6 literal)
        add("protocol-anomaly")
        raw_p, raw_q = raw_path.split("?", 1)[0], ""
    path = _decode_layers(raw_p)
    query = _decode_layers(raw_q)
    if ".." in path.replace("\\", "/").split("/") or "\x00" in path:
        add("path-traversal")
    low_path = path.lower()
    if any(low_path.startswith(p) or p in low_path for p in _SCAN_PATHS):
        add("scanner-path")
    if any(low_path == p or low_path.startswith(p + "/") or
           low_path.startswith(p + ".") for p in _SENSITIVE_PATHS):
        add("sensitive-path-probe")
    ua = headers.get("user-agent", "").lower()
    if any(tool in ua for tool in _BOT_TOOLS):
        add("attack-tooling")
    # Boundary values are case-sensitive: keep the raw header for the
    # multipart parser, lowercase only for media-type comparisons.
    raw_ctype = headers.get("content-type", "")
    ctype = raw_ctype.lower()
    is_multipart = ctype.split(";", 1)[0].strip().startswith("multipart/")
    inspection: dict[str, Any] = {
        "body_bytes": len(body), "inspected_bytes": 0,
        "limit_bytes": max_inspect_bytes, "complete": True,
        "scope": "full", "oversize_policy": oversize_body_policy,
        "multipart_parts": None, "text_field_bytes": 0,
        "file_bytes_unscanned": 0,
    }
    body_chunks: list[str] = []
    if is_multipart and body:
        parsed = _parse_multipart(
            raw_ctype, body, max_parts=max_multipart_parts,
            max_field_bytes=max_multipart_field_bytes,
            max_file_bytes=max_multipart_file_bytes)
        for label in parsed["offences"]:
            add(label)
        body_chunks = parsed["text_chunks"]
        inspected = parsed["header_bytes"] + parsed["text_field_bytes"]
        inspection.update({
            "multipart_parts": parsed["parts"],
            "text_field_bytes": parsed["text_field_bytes"],
            "file_bytes_unscanned": parsed["file_bytes_unscanned"],
            "inspected_bytes": min(inspected, len(body)),
            "complete": bool(parsed["complete"]),
            "scope": ("full" if parsed["complete"] else
                      "multipart-structure-and-text-fields"),
        })
        if inspected > max_inspect_bytes:
            # Text surface alone exceeds the full-inspection budget.
            inspection["complete"] = False
            inspection["inspected_bytes"] = max_inspect_bytes
            budget, truncated = max_inspect_bytes, []
            for chunk in body_chunks:
                if budget <= 0:
                    break
                truncated.append(chunk[:budget])
                budget -= len(truncated[-1])
            body_chunks = truncated
            if oversize_body_policy == "reject":
                add("body-inspection-limit")
                add("body-too-large")
                inspection["scope"] = "partial-rejected"
            else:
                inspection["scope"] = "partial-allowed"
    else:
        window = body[:max_inspect_bytes]
        body_chunks = [window.decode("utf-8", "replace")]
        inspection["inspected_bytes"] = len(window)
        if len(body) > max_inspect_bytes:
            inspection["complete"] = False
            if oversize_body_policy == "reject":
                add("body-inspection-limit")
                add("body-too-large")
                inspection["scope"] = "partial-rejected"
            else:
                inspection["scope"] = "partial-allowed"
    header_blob = " ".join(headers.values())
    blob = (raw_path + " " + header_blob + " "
            + " ".join(body_chunks)).lower()
    if any(d in blob for d in _OAST):
        add("oast-callback")
    if any(low_path.startswith(p) for p in _API_DOCS) and \
            ("introspection" in blob or "__schema" in blob
             or "swagger" in low_path or "openapi" in low_path
             or "api-docs" in low_path):
        add("api-recon")
    if not ua:
        add("missing-user-agent")
    for label in _scan_text_chunks([path + " " + query] + body_chunks):
        add(label)
    if len(raw_path.encode("utf-8", "replace")) > MAX_PATH_BYTES:
        add("request-too-large")
    if query and query.count("&") + 1 > MAX_QUERY_PARAMS:
        add("too-many-parameters")
    body_text = body[:max_inspect_bytes].decode("utf-8", "replace")
    if "xml" in ctype and re.search(r"<!\s*(DOCTYPE|ENTITY)",
                                    body_text, re.I):
        add("xxe")
    # JSON is parsed only when the whole body was inspected; a
    # truncated parse must not masquerade as malformed JSON, and an
    # oversize body is already handled by the oversize policy.
    if "json" in ctype and body.strip() \
            and len(body) <= max_inspect_bytes:
        try:
            parsed_json = json.loads(body)
            stack, depth = [(parsed_json, 0)], 0
            while stack:
                node, d = stack.pop()
                depth = max(depth, d)
                if d > MAX_JSON_DEPTH:
                    break
                if isinstance(node, dict):
                    stack += [(v, d + 1) for v in node.values()]
                elif isinstance(node, list):
                    stack += [(v, d + 1) for v in node]
            if depth > MAX_JSON_DEPTH:
                add("malformed-json")
        except (ValueError, RecursionError):
            add("malformed-json")
    header_bytes = sum(len(k) + len(v) for k, v in headers.items())
    if (len(headers) > MAX_HEADER_COUNT or header_bytes > MAX_HEADER_BYTES
            or any(len(v) > 8192 for v in headers.values())
            or any(not _HEADER_NAME.match(k) for k in headers)):
        add("header-abuse")
    return {"offences": offences, "inspection": inspection}


def inspect_request(method: str, raw_path: str, headers: dict[str, str],
                    body: bytes, **body_policy: Any) -> list[str]:
    """Return offence labels for one request; empty = clean.

    Keyword arguments mirror ``inspect_request_detailed`` (inspection
    limit, oversize policy, multipart caps).
    """
    return inspect_request_detailed(
        method, raw_path, headers, body, **body_policy)["offences"]


class RateLimiter:
    """Sliding-window limiter with bounded memory (spec section 9).

    Key count is capped: attacker-controlled key proliferation cannot
    grow memory without bound. Expired keys are pruned first, then the
    oldest keys are evicted.
    """

    def __init__(self, limit: int = 120, window: float = 60.0,
                 max_keys: int = 10000) -> None:
        self.limit, self.window = limit, window
        self.max_keys = max(1, max_keys)
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        with self._lock:
            if key not in self._hits:
                if len(self._hits) >= self.max_keys:
                    self._prune(now)
                while len(self._hits) >= self.max_keys:
                    self._hits.pop(next(iter(self._hits)))
                self._hits[key] = deque()
            hits = self._hits[key]
            while hits and hits[0] <= now - self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True

    def _prune(self, now: float) -> None:
        expired = [k for k, v in self._hits.items()
                   if not v or v[-1] <= now - self.window]
        for k in expired:
            del self._hits[k]

    def key_count(self) -> int:
        with self._lock:
            return len(self._hits)


def _parse_networks(entries: Any) -> list[Any]:
    """Parse configured networks strictly: bad config fails loudly at
    startup instead of silently weakening proxy/owner trust."""
    nets = []
    for entry in entries or []:
        nets.append(ipaddress.ip_network(str(entry).strip(), strict=False))
    return nets


def resolve_client_ip(peer_ip: str, headers: dict[str, str],
                      trusted_networks: list[Any]) -> tuple[str, bool]:
    """Real client IP behind proxies, spoof-proof.

    X-Forwarded-For / Forwarded are honoured ONLY when the direct peer
    is a configured trusted proxy; from anyone else they are ignored, so
    an attacker cannot frame an innocent IP or hide behind a fake one.
    With a trusted peer, walk the chain right-to-left skipping trusted
    hops; the first untrusted address is the client. Malformed or
    over-long chains fall back to the peer IP.
    """
    try:
        peer = ipaddress.ip_address(peer_ip)
    except ValueError:
        return peer_ip, False
    if not any(peer in net for net in trusted_networks):
        return peer_ip, False
    chain: list[str] = []
    xff = headers.get("x-forwarded-for", "")
    if xff:
        chain = [p.strip() for p in xff.split(",") if p.strip()]
    else:
        fwd = headers.get("forwarded", "")
        for part in fwd.split(","):
            m = re.search(r"for=\"?\[?([0-9a-fA-F:.]+)\]?\"?", part)
            if m:
                chain.append(m.group(1))
    if not chain or len(chain) > 10:
        return peer_ip, True
    for candidate in reversed(chain):
        try:
            addr = ipaddress.ip_address(candidate)
        except ValueError:
            return peer_ip, True  # malformed chain: trust nothing in it
        if not any(addr in net for net in trusted_networks):
            return candidate, True
    return chain[0], True


class Shield:
    """Inspection core, testable without sockets."""

    def __init__(self, ban_store: BanStore | None = None,
                 rate_limit: int = 120, max_body: int = 1_000_000,
                 trusted_proxies: Any = None,
                 geofence: GeoFence | None = None,
                 virtual_patches: Any = None,
                 owner_ips: Any = None,
                 mode: Any = None,
                 global_rate_limit: int = 10000,
                 max_inspect_bytes: int = MAX_INSPECT_BYTES,
                 oversize_body_policy: str = "reject",
                 max_multipart_parts: int = MAX_MULTIPART_PARTS,
                 max_multipart_field_bytes: int =
                 MAX_MULTIPART_FIELD_BYTES,
                 max_multipart_file_bytes: int | None = None) -> None:
        # Deterministic core: no LLM is consulted on this path, in any
        # mode. Default preserves previous enforcing behaviour.
        self.mode = WafMode.parse(mode)
        self.events = EventLog()
        self.global_limiter = RateLimiter(global_rate_limit)
        # Temporary edge shield for weaknesses the audit found on the
        # owner's own site, until the owner fixes them at the origin.
        self.virtual_patches = virtual_patches
        self.owner_networks = _parse_networks(owner_ips)
        self.bans = ban_store or BanStore()
        self.limiter = RateLimiter(rate_limit)
        self.max_body = max_body
        # Body-inspection policy (see module docstring). File parts
        # default to the overall body cap so ordinary uploads within
        # max_body are never refused for size alone.
        self.max_inspect_bytes = max_inspect_bytes
        self.oversize_body_policy = oversize_body_policy
        self.max_multipart_parts = max_multipart_parts
        self.max_multipart_field_bytes = max_multipart_field_bytes
        self.max_multipart_file_bytes = (
            max_body if max_multipart_file_bytes is None
            else max_multipart_file_bytes)
        _validate_body_config(
            self.max_inspect_bytes, self.oversize_body_policy,
            self.max_multipart_parts, self.max_multipart_field_bytes,
            self.max_multipart_file_bytes)
        # Off unless the owner enables it with an allowed-country list.
        self.geofence = geofence or GeoFence()
        # CIDRs of the operator's own reverse proxies. Empty (default):
        # forwarding headers are never trusted.
        self.trusted_networks = _parse_networks(trusted_proxies)
        self.duel_log: deque[dict[str, Any]] = deque(maxlen=1000)
        self._lock = threading.Lock()
        # Campaign correlation: same client profile enumerating numeric
        # IDs or probing many paths across rotating IPs (ARTEX low-and-slow).
        self._campaign: dict[str, dict[str, Any]] = {}
        # Global template campaign: sequential ID enumeration across many
        # IPs even when UA/language rotate per proxy (residential-style).
        self._global_campaign: dict[str, dict[str, Any]] = {}
        # Session binding: session cookie hash -> (ip, user-agent).
        self._sessions: dict[str, tuple[str, str]] = {}

    def _behaviour_offences(self, ip: str, path: str,
                            headers: dict[str, str]) -> list[str]:
        offences: list[str] = []
        try:
            clean = urllib.parse.urlsplit(path).path.lower()
        except ValueError:
            clean = path.lower()
        ua = headers.get("user-agent", "")
        profile = f"{ua}|{headers.get('accept-language','')}"
        now = time.time()
        with self._lock:
            # Bounded state: attacker-controlled keys cannot grow
            # memory without limit (spec section 9).
            for store, cap in ((self._sessions, 10000),
                               (self._campaign, 5000),
                               (self._global_campaign, 5000)):
                while len(store) >= cap:
                    store.pop(next(iter(store)))
            # Session replay: same session cookie from a different IP
            # AND a different user-agent than first seen.
            cookie = headers.get("cookie", "")
            m = re.search(r"session=([^;\s]+)", cookie)
            if m:
                import hashlib
                key = hashlib.sha256(m.group(1).encode()).hexdigest()[:32]
                first = self._sessions.setdefault(key, (ip, ua))
                if first[0] != ip and first[1] != ua:
                    offences.append("session-replay")
            camp = self._campaign.setdefault(
                profile, {"ids": {}, "ips": set(), "paths": set(),
                          "first": now})
            if now - camp["first"] > 3600:
                camp.update(ids={}, ips=set(), paths=set(), first=now)
            camp["ips"].add(ip)
            camp["paths"].add(clean)
            m = re.search(r"/(\d{2,})(?:/|$)", clean)
            if m:
                template = re.sub(r"/\d{2,}", "/{id}", clean)
                ids = camp["ids"].setdefault(template, set())
                ids.add(int(m.group(1)))
                # Sequential density is required: many legit users behind
                # a proxy hitting random IDs must never trip this.
                if len(ids) >= 8 and max(ids) - min(ids) < len(ids) * 2:
                    offences.append("distributed-enumeration")
            probe_paths = _SENSITIVE_PATHS + ("/old", "/test", "/dev",
                                              "/uploads", "/tmp", "/bak")
            probes = [p for p in camp["paths"]
                      if any(p.startswith(s) for s in probe_paths)]
            # Only flag when THIS request is itself a probe, so innocent
            # same-browser visitors are never caught by a campaign flag.
            if (len(probes) >= 5 and len(camp["ips"]) >= 3 and
                    any(clean.startswith(s) for s in probe_paths)):
                offences.append("distributed-probing")
            # Global sequential enumeration: rotating residential proxies
            # with varied UA/language defeat per-profile correlation, but
            # sequential IDs on one template from many IPs still show.
            # Random legit IDs are sparse (density check), so they pass.
            if m:
                template = re.sub(r"/\d{2,}", "/{id}", clean)
                g = self._global_campaign.setdefault(
                    template, {"ids": set(), "ips": set(), "first": now})
                if now - g["first"] > 3600:
                    g.update(ids=set(), ips=set(), first=now)
                g["ids"].add(int(m.group(1)))
                g["ips"].add(ip)
                if (len(g["ids"]) >= 12 and len(g["ips"]) >= 8 and
                        max(g["ids"]) - min(g["ids"]) < len(g["ids"]) * 3):
                    offences.append("distributed-enumeration")
        return offences

    def _verdict(self, offences: list[str], status: int,
                 base: dict[str, Any], *, ban_reason: str = "",
                 instant: bool = False, ip: str = "", fp: str = "",
                 account: str = "", path: str = "") -> dict[str, Any]:
        """Apply the operating mode to a detection result.

        MONITOR/DETECTION never block or ban. CONTROLLED_ENFORCEMENT
        blocks only validated rules. ENFORCEMENT blocks as configured.
        Every verdict carries a traceable decision record.
        """
        decision = decide(self.mode, offences)
        verdict = dict(base)
        verdict.update({
            "action": decision.action,
            "status": status if decision.action == "block" else 200,
            "offences": offences,
            "mode": self.mode.value,
            "would_block": decision.would_block,
            "decision": decision.trace(),
        })
        if decision.action == "block":
            verdict.setdefault("reason", ",".join(
                decision.enforced_offences or offences))
            if ban_reason:
                ban = self.bans.record_offence(
                    ip, fp, account, ban_reason, instant=instant)
                verdict["banned"] = bool(ban)
            if path:
                verdict["duel"] = self._duel(
                    ip, decision.enforced_offences or offences, path)
        self.events.record({**decision.trace(),
                            "client_ip": base.get("client_ip", ip),
                            "status": verdict["status"]})
        return verdict

    def check(self, ip: str, method: str, path: str,
              headers: dict[str, str], body: bytes) -> dict[str, Any]:
        """Verdict for one request: allow, or block (+ban) with evidence.

        `ip` is the direct peer. Behind the operator's trusted proxies
        the real client is resolved from the forwarding chain; spoofed
        forwarding headers from untrusted peers are ignored entirely.
        Deterministic: no LLM is consulted, whatever its availability.
        """
        lower = {k.lower(): v for k, v in headers.items()}
        peer_ip = ip
        ip, via_proxy = resolve_client_ip(peer_ip, lower,
                                          self.trusted_networks)
        fp = fingerprint(lower)
        account = lower.get("x-blurex-account", "")[:128]
        base = {"client_ip": ip, "peer_ip": peer_ip,
                "via_trusted_proxy": via_proxy,
                # Replaced by the real coverage record once the body
                # is inspected; early refusals never claim inspection.
                "inspection": {"body_bytes": len(body),
                               "inspected_bytes": 0,
                               "limit_bytes": self.max_inspect_bytes,
                               "complete": False,
                               "scope": "not-inspected",
                               "oversize_policy":
                               self.oversize_body_policy,
                               "multipart_parts": None,
                               "text_field_bytes": 0,
                               "file_bytes_unscanned": 0}}
        if self.bans.is_banned(ip, fp, account):
            return self._verdict(["banned"], 403,
                                 {**base, "reason": "banned"}, ip=ip)
        if self.geofence.enabled:
            spoofed = (not via_proxy and peer_ip == ip and
                       bool(lower.get("x-forwarded-for") or
                            lower.get("forwarded")))
            geo = self.geofence.check(ip, lower, fp, spoofed)
            if geo.action == "notfound":
                # Plain realistic 404; never reveals the fence. No ban:
                # a foreign visitor is not an attacker.
                return self._verdict(
                    ["geo-fence"], 404,
                    {**base, "reason": "not-found",
                     "geo_reason": geo.reason, "country": geo.country,
                     "vpn_confidence": geo.confidence,
                     "geo_signals": geo.signals}, ip=ip)
        if self.virtual_patches is not None and \
                self.virtual_patches.blocks(path):
            try:
                addr = ipaddress.ip_address(ip)
                is_owner = any(addr in net for net in self.owner_networks)
            except ValueError:
                is_owner = False
            if not is_owner:
                return self._verdict(["virtual-patch"], 404,
                                     {**base, "reason": "not-found"}, ip=ip)
        if len(body) > self.max_body:
            return self._verdict(["body-too-large"], 413,
                                 {**base, "reason": "body-too-large"}, ip=ip)
        if not self.global_limiter.allow("__global__"):
            return self._verdict(["rate-limit"], 429,
                                 {**base, "reason": "rate-limit"}, ip=ip)
        if not self.limiter.allow(ip):
            return self._verdict(["rate-limit"], 429,
                                 {**base, "reason": "rate-limit"},
                                 ban_reason="rate-limit", ip=ip, fp=fp,
                                 account=account)
        detailed = inspect_request_detailed(
            method, path, lower, body,
            max_inspect_bytes=self.max_inspect_bytes,
            oversize_body_policy=self.oversize_body_policy,
            max_multipart_parts=self.max_multipart_parts,
            max_multipart_field_bytes=self.max_multipart_field_bytes,
            max_multipart_file_bytes=self.max_multipart_file_bytes)
        offences = detailed["offences"]
        base["inspection"] = detailed["inspection"]
        offences += self._behaviour_offences(ip, path, lower)
        hard = [o for o in offences if o != "missing-user-agent"]
        if not hard:
            return self._verdict(offences, 200, base, ip=ip)
        instant = "jailbreak" in hard  # jailbreak = instant ban, no strikes
        # Pure size/structure refusals never ban (see _NO_BAN_OFFENCES):
        # only genuine attack-pattern offences earn strikes.
        no_ban = set(_NO_BAN_OFFENCES)
        if no_ban.intersection(hard):
            no_ban |= _NO_BAN_COMPANIONS
            # A genuinely over-long target or URL traversal stays
            # bannable even if a multipart refusal rides along.
            if len(path.encode("utf-8", "replace")) > MAX_PATH_BYTES:
                no_ban.discard("request-too-large")
            try:
                url_path = _decode_layers(urllib.parse.urlsplit(path).path)
            except ValueError:
                url_path = _decode_layers(path)
            if ".." in url_path.replace("\\", "/").split("/"):
                no_ban.discard("path-traversal")
        ban_offences = [o for o in hard if o not in no_ban]
        # 413 when size is the whole story, 403 for attack patterns.
        status = 413 if set(hard) <= _SIZE_OFFENCES else 403
        return self._verdict(
            offences, status, base,
            ban_reason=",".join(ban_offences), instant=instant,
            ip=ip, fp=fp, account=account, path=path)

    def _duel(self, ip: str, offences: list[str], path: str) -> dict[str, Any]:
        """Assign two defenders to this attacking source (2-to-1)."""
        ctx = Context(
            log_lines=[f"{ip} {' '.join(offences)} {path[:200]}"],
            events=[{"type": "waf_block", "source": ip,
                     "offences": offences}])
        attackers = profile_attackers(ctx)
        if not attackers:
            return {}
        report = assign_duels(attackers)
        entry = {"source": ip, "offences": offences,
                 "assignments": [a.to_dict() for a in report.assignments]}
        self.duel_log.append(entry)
        return entry


def make_handler(shield: Shield, upstream_host: str, upstream_port: int,
                 upstream_tls: bool = False):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 10  # slow-connection bound (spec sections 6, 9)
        server_version = ""
        sys_version = ""

        def version_string(self) -> str:  # disclose nothing about Blurex
            return "Server"

        def log_message(self, *args):  # keep keys/paths out of stderr logs
            pass

        def _protocol_offence(self) -> str | None:
            """Ambiguous framing is rejected, never forwarded (spec 6).

            Duplicate/conflicting Content-Length, Content-Length with
            Transfer-Encoding, non-chunked transfer encodings, invalid
            header names and over-long request targets are refused so
            front proxy and origin cannot disagree on message bounds.
            Note: BaseHTTPRequestHandler is not a production HTTP
            parser; see docs/SECURITY_GAP_ANALYSIS.md for the honest
            limitation and the mature-proxy reference architecture.
            """
            items = self.headers.items()
            names = [k.lower() for k, _ in items]
            if len(self.path.encode("utf-8", "replace")) > MAX_PATH_BYTES:
                return "request-too-large"
            if len(items) > MAX_HEADER_COUNT:
                return "header-abuse"
            if any(not _HEADER_NAME.match(k) for k, _ in items):
                return "protocol-anomaly"
            if names.count("host") > 1:
                return "protocol-anomaly"
            lengths = [v.strip() for k, v in items
                       if k.lower() == "content-length"]
            if len(set(lengths)) > 1:
                return "protocol-anomaly"
            if lengths and "transfer-encoding" in names:
                return "protocol-anomaly"
            te = self.headers.get("Transfer-Encoding", "")
            if te and te.strip().lower() != "chunked":
                return "protocol-anomaly"
            if lengths:
                try:
                    if int(lengths[0]) < 0:
                        return "protocol-anomaly"
                except ValueError:
                    return "protocol-anomaly"
            return None

        def _handle(self) -> None:
            ip = self.client_address[0]
            try:
                offence = self._protocol_offence()
                if offence:
                    verdict = shield._verdict(
                        [offence], 400,
                        {"client_ip": ip, "peer_ip": ip,
                         "reason": offence}, ip=ip)
                    if verdict["action"] == "block":
                        return self._reply(400, {"error": "bad request"})
                if self.headers.get("Transfer-Encoding"):
                    # Chunked request bodies are not forwarded: refuse
                    # rather than risk desynchronisation with origin.
                    return self._reply(411, {"error": "length required"})
                length = int(self.headers.get("Content-Length") or 0)
                if length < 0 or length > shield.max_body:
                    return self._reply(413, {"error": "body too large"})
                body = self.rfile.read(length) if length else b""
                if len(body) != length:
                    return self._reply(400, {"error": "incomplete body"})
                verdict = shield.check(ip, self.command, self.path,
                                       dict(self.headers.items()), body)
            except (ValueError, OSError):
                # Safe failure: generic error, no internals leaked.
                try:
                    return self._reply(400, {"error": "bad request"})
                except OSError:
                    return
            if verdict["action"] == "block":
                if verdict["status"] == 404:
                    return self._reply_not_found()
                return self._reply(verdict["status"],
                                   {"error": "blocked by Blurex",
                                    "reason": verdict["reason"]})
            self._proxy(body)

        def _reply_not_found(self) -> None:
            self.send_response(404)
            for key, value in SECURITY_HEADERS.items():
                self.send_header(key, value)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(NOT_FOUND_BODY)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(NOT_FOUND_BODY)

        def _reply(self, status: int, payload: dict[str, Any]) -> None:
            data = json.dumps(payload).encode()
            self.send_response(status)
            for key, value in SECURITY_HEADERS.items():
                self.send_header(key, value)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _proxy(self, body: bytes) -> None:
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() not in _HOP_HEADERS}
            headers["X-Forwarded-For"] = self.client_address[0]
            headers["X-Blurex-Shield"] = "1"
            conn_cls = (http.client.HTTPSConnection if upstream_tls
                        else http.client.HTTPConnection)
            conn = conn_cls(upstream_host, upstream_port, timeout=10)
            try:
                conn.request(self.command, self.path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read(10_000_000 + 1)
                if len(data) > 10_000_000:
                    return self._reply(502, {"error": "upstream response too large"})
                vp = shield.virtual_patches
                if vp is not None and vp.generic_errors and resp.status >= 500:
                    return self._reply(502, {"error": "service unavailable"})
                self.send_response(resp.status)
                upstream_headers = resp.getheaders()
                if vp is not None:
                    upstream_headers = vp.rewrite_headers(
                        upstream_headers, resp.status)
                for key, value in upstream_headers:
                    if key.lower() not in _HOP_HEADERS and \
                            key not in SECURITY_HEADERS:
                        self.send_header(key, value)
                for key, value in SECURITY_HEADERS.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
            except OSError:
                self._reply(502, {"error": "upstream unavailable"})
            finally:
                conn.close()

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = \
            do_OPTIONS = _handle

    return Handler


class _BoundedServer(ThreadingHTTPServer):
    """Threading server with a hard concurrent-connection cap."""
    daemon_threads = True
    request_queue_size = 128
    max_connections = 128

    def __init__(self, *args, **kwargs):
        self._slots = threading.BoundedSemaphore(self.max_connections)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\n"
                                b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def serve(listen_host: str, listen_port: int, upstream_host: str,
          upstream_port: int, shield: Shield | None = None,
          upstream_tls: bool = False) -> ThreadingHTTPServer:
    return _BoundedServer(
        (listen_host, listen_port),
        make_handler(shield or Shield(), upstream_host, upstream_port,
                     upstream_tls))
