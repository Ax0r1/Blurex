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
structure-checked in full and every text field is scanned. File
parts go through the isolated bounded scanner in ``file_scan``
(zip/tar/gzip archives are opened in memory only, never extracted to
disk, under size/expansion/entry/depth/time limits); each file is
reported fully, partially or uninspected, and the verdict never
claims full inspection it did not do. With the default
``require_full_inspection=False`` ordinary uploads -- including
binary files no scanner can fully inspect -- pass; an operator who
must refuse anything not fully inspected sets it True, and partial
or uninspected content is then rejected (never banned). Ordinary
bodies and ordinary form/file uploads within the documented limits
pass.

Identity (never client-asserted): account, session and verified
device reach ``Shield.check`` only as trusted-code keyword arguments
(``authenticated_account``, ``session_id``, ``verified_device_id``)
supplied by the operator's own authenticated application code.
``x-blurex-*`` headers and forwarding headers from the client are
stripped before inspection and before forwarding to the origin, so a
spoofed header can neither frame a victim for a ban nor match an
account/fingerprint ban. The origin receives exactly one internal
header, ``X-Blurex-Shield``, set by Blurex itself, and an
``X-Forwarded-For`` containing only the validated client IP.

Parser honesty: the stdlib ``BaseHTTPRequestHandler`` front end in
this module is a hardened reference/lab handler, NOT a production
HTTP parser. Production topology is a mature proxy (Nginx, HAProxy
or Envoy, with Coraza where WAF rules at that layer are wanted) in
front, terminating and normalising HTTP, with Blurex behind it as
the inspection/enforcement layer. The handler still rejects
ambiguous framing outright (duplicate Content-Length even when
identical, Content-Length with Transfer-Encoding, non-chunked or
malformed transfer encodings, folded/invalid headers, unsupported
HTTP versions) so it never forwards a message an origin could parse
differently -- but that hardening is defence in depth, not a claim
that the stdlib parser is production-grade.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import http.client
import ipaddress
import json
import re
import select
import socket
import threading
import time
import urllib.parse
from collections import OrderedDict, deque
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .adversary import profile_attackers
from .duel import assign_duels
from .file_scan import (ARCHIVE_OFFENCES, FileScanBudget,
                        coerce_limits, detect_format, scan_file)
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
    r"union\s+(all\s+)?select", r"'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+",
    r";\s*(drop|delete|update|insert)\s+", r"sleep\s*\(\s*\d+\s*\)",
    r"benchmark\s*\(", r"information_schema", r"--\s*$")]
_XSS = [re.compile(p, re.I) for p in (
    r"<\s*script", r"javascript\s*:", r"on(error|load|click)\s*=",
    r"<\s*svg[^>]*on\w+\s*=", r"document\s*\.\s*cookie")]
_HOP_HEADERS = {"connection", "keep-alive", "proxy-authenticate",
                "proxy-authorization", "te", "trailers", "transfer-encoding",
                "upgrade", "host", "content-length"}
# Client-supplied forwarding/identity headers are never trusted and
# never forwarded: the origin gets X-Forwarded-For set by Blurex to
# the validated client IP, and nothing else from this family.
_FORWARDING_HEADERS = frozenset({
    "x-forwarded-for", "forwarded", "x-real-ip", "x-forwarded-host",
    "x-forwarded-proto", "x-forwarded-port", "x-forwarded-server",
    "x-forwarded", "forwarded-for", "x-original-forwarded-for",
    "true-client-ip", "cf-connecting-ip", "fastly-client-ip",
    "x-cluster-client-ip", "x-client-ip", "client-ip",
})
_INTERNAL_PREFIX = "x-blurex-"


def _is_internal_header(name: str) -> bool:
    return name.lower().startswith(_INTERNAL_PREFIX)


def _strip_untrusted_headers(headers: dict[str, str]) -> dict[str, str]:
    """Copy without internal or forwarding headers (any case)."""
    return {k: v for k, v in headers.items()
            if not _is_internal_header(k)
            and k.lower() not in _FORWARDING_HEADERS}
# Hard request limits (spec sections 6, 7, 9). Exceeding one is a
# deterministic offence with a traceable rule, never a crash.
MAX_PATH_BYTES = 8192
MAX_HEADER_COUNT = 60
MAX_HEADER_BYTES = 32768
MAX_HEADER_LINE_BYTES = 8192
MAX_REQUEST_LINE_BYTES = 16384
MAX_METHOD_BYTES = 32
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
    "body-inspection-limit", "inspection-incomplete",
    *ARCHIVE_OFFENCES,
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
    "archive-expansion-abuse",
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


def _decode_transfer(content: bytes, encoding: str) -> bytes | None:
    """Decode a part body; None when the encoding is malformed."""
    if encoding == "base64":
        try:
            return base64.b64decode(
                re.sub(rb"\s+", b"", content), validate=True)
        except (binascii.Error, ValueError):
            return None
    if encoding == "quoted-printable":
        import quopri
        return quopri.decodestring(content)
    if encoding in ("", "7bit", "8bit", "binary"):
        return content
    return None


def _parse_multipart(content_type: str, body: bytes, *,
                     max_parts: int, max_field_bytes: int,
                     max_file_bytes: int,
                     file_scan_limits: Any = None) -> dict[str, Any]:
    """Bounded multipart structure check; never raises on bad input.

    Returns offences, the text chunks that must be pattern-scanned
    (part headers, decoded text-field values, and text recovered from
    scanned files/archives), honest coverage counters, and one record
    per file part stating whether it was fully, partially or not
    inspected. File parts are scanned by the isolated bounded
    scanner in file_scan under one aggregate per-request budget;
    binary/unsupported content is reported uninspected, never
    silently claimed inspected, and is not by itself an offence.
    """
    limits = coerce_limits(file_scan_limits)
    budget = FileScanBudget(limits)
    result: dict[str, Any] = {
        "offences": [], "text_chunks": [], "parts": 0,
        "text_field_bytes": 0, "file_bytes_unscanned": 0,
        "file_bytes_scanned": 0, "file_text_bytes": 0, "files": [],
        "header_bytes": 0, "unscanned_bytes": 0, "complete": False,
        "field_chunks": [], "file_chunks": [],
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
        result["unscanned_bytes"] += sum(
            len(seg) for seg in segments[max_parts:])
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
            # Obs-fold continuation and control bytes are ambiguous
            # framing: refuse the part rather than guess how the
            # origin would fold it.
            if raw_line[:1] in (b" ", b"\t"):
                malformed = True
            if any(b < 0x20 and b != 0x09 or b == 0x7F
                   for b in raw_line):
                malformed = True
            line = raw_line.decode("utf-8", "replace")
            if line:
                lines.append(line)
        if len(lines) > MAX_MULTIPART_PART_HEADERS:
            add("multipart-part-header-too-large", "request-too-large")
            result["unscanned_bytes"] += len(content)
            continue
        for line in lines:
            name, colon, value = line.partition(":")
            key = name.strip().lower()
            if not colon or name != name.strip() \
                    or not _HEADER_NAME.match(name):
                malformed = True
                break
            if key in headers and key in (
                    "content-disposition", "content-type",
                    "content-transfer-encoding"):
                malformed = True  # duplicate framing header
                break
            headers.setdefault(key, value.strip())
        if malformed:
            add("multipart-malformed")
            result["unscanned_bytes"] += len(content)
            continue
        result["field_chunks"].append(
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
        encoding = headers.get(
            "content-transfer-encoding", "").strip().lower()
        if filename:
            record: dict[str, Any] = {
                "field": name[:128], "filename": filename[:128],
                "content_type": part_type, "size": len(content),
                "status": "uninspected", "format": "file",
                "offences": [], "entries": 0, "expanded_bytes": 0,
                "text_bytes": 0, "details": [],
            }
            if len(content) > max_file_bytes:
                add("multipart-file-too-large", "body-too-large")
                record["details"].append("file-size-limit")
                result["files"].append(record)
                result["file_bytes_unscanned"] += len(content)
                continue
            decoded_file = _decode_transfer(content, encoding)
            if decoded_file is None:
                add("multipart-malformed")
                record["details"].append("malformed-transfer-encoding")
                result["files"].append(record)
                result["file_bytes_unscanned"] += len(content)
                continue
            scanned = scan_file(filename, part_type, decoded_file,
                                limits, budget)
            record.update({k: scanned[k] for k in (
                "status", "format", "offences", "entries",
                "expanded_bytes", "text_bytes", "details")})
            record["size"] = len(decoded_file)
            result["files"].append(record)
            for label in scanned["offences"]:
                add(label, "body-too-large"
                    if label == "archive-expansion-abuse"
                    else "protocol-anomaly")
            result["file_chunks"].extend(scanned["text_chunks"])
            result["file_text_bytes"] += scanned["text_bytes"]
            if scanned["status"] == "fully":
                result["file_bytes_scanned"] += len(content)
            else:
                # Conservative: a partially scanned file's bytes are
                # not claimed as inspected coverage.
                result["file_bytes_unscanned"] += len(content)
            continue
        if len(content) > max_field_bytes:
            add("multipart-field-too-large", "request-too-large")
            result["unscanned_bytes"] += len(content)
            continue
        decoded = _decode_transfer(content, encoding)
        if decoded is None:
            add("multipart-malformed")
            result["unscanned_bytes"] += len(content)
            continue
        result["text_field_bytes"] += len(decoded)
        result["field_chunks"].append(decoded.decode("utf-8", "replace"))
    result["complete"] = not offences and not result["unscanned_bytes"] \
        and not result["file_bytes_unscanned"] \
        and all(f["status"] == "fully" for f in result["files"])
    result["text_chunks"] = result["field_chunks"] + result["file_chunks"]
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


_FILE_BODY_TYPES = frozenset({
    "application/octet-stream", "application/pdf", "application/zip",
    "application/x-zip-compressed", "application/x-tar",
    "application/tar", "application/gzip", "application/x-gzip",
    "application/x-7z-compressed", "application/x-rar-compressed",
    "application/x-bzip2", "application/x-xz",
})


def _is_file_body(ctype: str, body: bytes) -> bool:
    media = ctype.split(";", 1)[0].strip().lower()
    if media in _FILE_BODY_TYPES or media.startswith(
            ("image/", "audio/", "video/", "font/")):
        return True
    return detect_format("", media, body) in (
        "zip", "tar", "gzip", "unsupported-archive")


def inspect_request_detailed(
        method: str, raw_path: str, headers: dict[str, str],
        body: bytes, *,
        max_inspect_bytes: int = MAX_INSPECT_BYTES,
        oversize_body_policy: str = "reject",
        max_multipart_parts: int = MAX_MULTIPART_PARTS,
        max_multipart_field_bytes: int = MAX_MULTIPART_FIELD_BYTES,
        max_multipart_file_bytes: int = MAX_MULTIPART_FILE_BYTES,
        require_full_inspection: bool = False,
        file_scan_limits: Any = None,
) -> dict[str, Any]:
    """Offences plus an honest body-inspection coverage record.

    Internal (``x-blurex-*``) and forwarding headers are stripped
    before inspection: their values are client-asserted, are never
    identity, and must not influence verdicts. With
    ``require_full_inspection`` any content that was only partially
    inspected or not inspected at all (binary/unsupported files,
    archive limits, oversize partial allowance) is rejected with
    ``inspection-incomplete``; by default such ordinary uploads pass
    and are merely reported honestly.
    """
    _validate_body_config(max_inspect_bytes, oversize_body_policy,
                          max_multipart_parts, max_multipart_field_bytes,
                          max_multipart_file_bytes)
    if not isinstance(require_full_inspection, bool):
        raise ValueError("require_full_inspection must be a bool")
    limits = coerce_limits(file_scan_limits)
    original_headers = headers
    headers = _strip_untrusted_headers(
        {k.lower(): v for k, v in headers.items()})
    offences: list[str] = []

    def add(label: str) -> None:
        if label not in offences:
            offences.append(label)

    if method.upper() not in _ALLOWED_METHODS \
            or len(method) > MAX_METHOD_BYTES \
            or not _HEADER_NAME.match(method or ""):
        add("method-not-allowed")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_path) \
            or "#" in raw_path:
        add("protocol-anomaly")  # controls/fragment never in a target
    try:
        split = urllib.parse.urlsplit(raw_path)
        raw_q = split.query
        raw_p = split.path
        if split.scheme or split.netloc:
            # Absolute-form: only http/https, no userinfo, and the
            # authority must match Host -- otherwise front and origin
            # could route the same message to different sites.
            host = headers.get("host", "")
            if split.scheme.lower() not in ("http", "https") \
                    or split.username or split.password \
                    or not host \
                    or split.netloc.lower() != host.lower():
                add("protocol-anomaly")
            raw_p = split.path or "/"
        elif raw_path and not raw_path.startswith(("/", "*")):
            add("protocol-anomaly")  # authority-form etc.: not proxied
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
        "require_full_inspection": require_full_inspection,
        "multipart_parts": None, "text_field_bytes": 0,
        "file_bytes_unscanned": 0, "file_bytes_scanned": 0,
        "file_text_bytes": 0, "files": [],
    }
    body_chunks: list[str] = []
    if is_multipart and body:
        parsed = _parse_multipart(
            raw_ctype, body, max_parts=max_multipart_parts,
            max_field_bytes=max_multipart_field_bytes,
            max_file_bytes=max_multipart_file_bytes,
            file_scan_limits=limits)
        for label in parsed["offences"]:
            add(label)
        # File/archive text is scanned under file_scan's own bounded
        # limits; only the field/header text surface counts against
        # max_inspect_bytes, so a legit archive is not refused merely
        # for expanding past the plain-body inspection window.
        body_chunks = parsed["field_chunks"] + parsed["file_chunks"]
        inspected = parsed["header_bytes"] + parsed["text_field_bytes"]
        inspection.update({
            "multipart_parts": parsed["parts"],
            "text_field_bytes": parsed["text_field_bytes"],
            "file_bytes_unscanned": parsed["file_bytes_unscanned"],
            "file_bytes_scanned": parsed["file_bytes_scanned"],
            "file_text_bytes": parsed["file_text_bytes"],
            "files": parsed["files"],
            "inspected_bytes": min(
                inspected + parsed["file_bytes_scanned"], len(body)),
            "complete": bool(parsed["complete"]),
            "scope": ("full" if parsed["complete"] else
                      "multipart-structure-and-text-fields"),
        })
        if inspected > max_inspect_bytes:
            # Field text surface alone exceeds the inspection budget.
            inspection["complete"] = False
            inspection["inspected_bytes"] = max_inspect_bytes
            budget, truncated = max_inspect_bytes, []
            for chunk in parsed["field_chunks"]:
                if budget <= 0:
                    break
                truncated.append(chunk[:budget])
                budget -= len(truncated[-1])
            body_chunks = truncated + parsed["file_chunks"]
            if oversize_body_policy == "reject":
                add("body-inspection-limit")
                add("body-too-large")
                inspection["scope"] = "partial-rejected"
            else:
                inspection["scope"] = "partial-allowed"
    elif body and _is_file_body(ctype, body):
        # Direct file/archive upload (not multipart): same isolated
        # bounded scanner, same honest per-file record.
        disposition = _disposition_params(
            headers.get("content-disposition", ""))
        scanned = scan_file(disposition.get("filename", ""), ctype,
                            body, limits)
        for label in scanned["offences"]:
            add(label)
            add("body-too-large"
                if label == "archive-expansion-abuse"
                else "protocol-anomaly")
        body_chunks = scanned["text_chunks"]
        fully = scanned["status"] == "fully"
        inspection.update({
            "files": [{k: scanned[k] for k in (
                "filename", "content_type", "size", "status", "format",
                "offences", "entries", "expanded_bytes", "text_bytes",
                "details")}],
            "file_bytes_scanned": len(body) if fully else 0,
            "file_bytes_unscanned": 0 if fully else len(body),
            "file_text_bytes": scanned["text_bytes"],
            "inspected_bytes": len(body) if fully else 0,
            "complete": fully,
            "scope": "full" if fully else f"file-{scanned['status']}",
        })
        if not fully and len(body) > max_inspect_bytes:
            # Preserve the oversize-body policy for large content the
            # file scanner could not fully inspect.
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
    header_bytes = sum(len(k) + len(v)
                       for k, v in original_headers.items())
    if (len(original_headers) > MAX_HEADER_COUNT
            or header_bytes > MAX_HEADER_BYTES
            or any(len(v) > MAX_HEADER_LINE_BYTES
                   for v in original_headers.values())
            or any(not _HEADER_NAME.match(k)
                   for k in original_headers)):
        add("header-abuse")
    if any(any(ord(c) < 0x20 and c != "\t" or ord(c) == 0x7F
               for c in v) for v in original_headers.values()):
        add("header-abuse")
        add("protocol-anomaly")  # control bytes: framing ambiguity
    if require_full_inspection and not inspection["complete"]:
        # Operator opted in: partial/uninspected content is refused.
        # No-ban label (see _NO_BAN_OFFENCES): an ordinary binary
        # upload must never lock its uploader out. The validated
        # companion makes the refusal enforce in controlled mode.
        add("inspection-incomplete")
        add("protocol-anomaly")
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
    X-Real-IP and friends are never trusted for identity. With a
    trusted peer, walk the chain right-to-left skipping trusted hops;
    the first untrusted address is the client (a spoofed prefix an
    attacker prepended before the trusted proxy appended the real
    address is therefore never selected). Malformed, empty-entry or
    over-long chains fall back to the peer IP. Returned addresses are
    canonicalised (IPv6 compressed) so ban/rate keys are stable.
    """
    try:
        peer = ipaddress.ip_address(peer_ip)
    except ValueError:
        return peer_ip, False
    if not any(peer in net for net in trusted_networks):
        return str(peer), False
    chain: list[str] = []
    xff = headers.get("x-forwarded-for", "")
    if xff.strip():
        chain = [part.strip() for part in xff.split(",")]
        if any(not part for part in chain):
            return str(peer), True  # empty entry: malformed chain
    else:
        for part in headers.get("forwarded", "").split(","):
            match = re.search(
                r'(?:^|;)\s*for=("[^"]*"|[^;,\s]+)', part, re.I)
            if match:
                chain.append(match.group(1).strip('"'))
    if not chain or len(chain) > 10:
        return str(peer), True
    parsed: list[Any] = []
    for candidate in chain:
        value = candidate[1:-1] if candidate.startswith("[") \
            and candidate.endswith("]") else candidate
        try:
            parsed.append(ipaddress.ip_address(value))
        except ValueError:
            return str(peer), True  # malformed: trust nothing in it
    for addr in reversed(parsed):
        if not any(addr in net for net in trusted_networks):
            return str(addr), True
    return str(parsed[0]), True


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
                 max_multipart_file_bytes: int | None = None,
                 require_full_inspection: bool = False,
                 file_scan_limits: Any = None,
                 campaign_ttl_seconds: float = 3600.0,
                 campaign_max_profiles: int = 2000,
                 campaign_max_templates_per_profile: int = 64,
                 campaign_max_ids_per_template: int = 256,
                 campaign_max_ids_per_profile: int = 1024,
                 campaign_max_ips_per_profile: int = 256,
                 campaign_max_paths_per_profile: int = 256,
                 global_campaign_max_templates: int = 2000,
                 global_campaign_max_ids_per_template: int = 1024,
                 global_campaign_max_ips_per_template: int = 1024,
                 global_campaign_max_ids_total: int = 8192,
                 global_campaign_max_ips_total: int = 8192,
                 session_max_entries: int = 10000,
                 session_ttl_seconds: float = 3600.0) -> None:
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
        if not isinstance(require_full_inspection, bool):
            raise ValueError("require_full_inspection must be a bool")
        self.require_full_inspection = require_full_inspection
        self.file_scan_limits = coerce_limits(file_scan_limits)
        # Campaign memory bounds: every attacker-controlled collection
        # has an independent cap (see campaign_stats). Bad bounds fail
        # loudly at startup rather than silently unbounding memory.
        self._campaign_caps = {
            "profiles": campaign_max_profiles,
            "templates_per_profile": campaign_max_templates_per_profile,
            "ids_per_template": campaign_max_ids_per_template,
            "ids_per_profile": campaign_max_ids_per_profile,
            "ips_per_profile": campaign_max_ips_per_profile,
            "paths_per_profile": campaign_max_paths_per_profile,
            "global_templates": global_campaign_max_templates,
            "global_ids_per_template":
                global_campaign_max_ids_per_template,
            "global_ips_per_template":
                global_campaign_max_ips_per_template,
            "global_ids_total": global_campaign_max_ids_total,
            "global_ips_total": global_campaign_max_ips_total,
            "sessions": session_max_entries,
        }
        for cap_name, cap_value in self._campaign_caps.items():
            if not isinstance(cap_value, int) \
                    or isinstance(cap_value, bool) or cap_value <= 0:
                raise ValueError(
                    f"campaign cap {cap_name} must be a positive integer")
        for ttl_name, ttl_value in (
                ("campaign_ttl_seconds", campaign_ttl_seconds),
                ("session_ttl_seconds", session_ttl_seconds)):
            if isinstance(ttl_value, bool) or not isinstance(
                    ttl_value, (int, float)) or ttl_value <= 0:
                raise ValueError(f"{ttl_name} must be positive")
        self.campaign_ttl_seconds = float(campaign_ttl_seconds)
        self.session_ttl_seconds = float(session_ttl_seconds)
        # Off unless the owner enables it with an allowed-country list.
        self.geofence = geofence or GeoFence()
        # CIDRs of the operator's own reverse proxies. Empty (default):
        # forwarding headers are never trusted.
        self.trusted_networks = _parse_networks(trusted_proxies)
        self.duel_log: deque[dict[str, Any]] = deque(maxlen=1000)
        self._lock = threading.Lock()
        # Campaign correlation: same client profile enumerating numeric
        # IDs or probing many paths across rotating IPs (ARTEX
        # low-and-slow). Every entry is timestamped and every
        # collection independently capped; expired entries are
        # actually removed (touched collections on each request, a
        # full sweep periodically and in campaign_stats), and at
        # capacity the oldest entries are evicted. Structures never
        # grow past their caps, however many unique profiles, IDs,
        # IPs or paths an attacker invents.
        # profile -> {"ids": {template: {id: ts}}, "ips": {ip: ts},
        #             "paths": {path: ts}, "updated": ts}
        self._campaign: OrderedDict[str, dict[str, Any]] = OrderedDict()
        # Global template campaign: sequential ID enumeration across
        # many IPs even when UA/language rotate per proxy
        # (residential-style). template -> {"ids": {id: ts},
        # "ips": {ip: ts}, "updated": ts}
        self._global_campaign: OrderedDict[str, dict[str, Any]] = \
            OrderedDict()
        # Session binding: session hash -> (ip, user-agent, ts).
        self._sessions: OrderedDict[str, tuple[str, str, float]] = \
            OrderedDict()
        self._behaviour_calls = 0

    # -- campaign memory: bounded, timestamped, expiring ----------
    # All helpers below assume self._lock is held.

    @staticmethod
    def _prune_timed(entries: OrderedDict, now: float,
                     ttl: float) -> None:
        """Remove entries older than ttl (actual expiration cleanup)."""
        expired = [key for key, ts in entries.items()
                   if ts <= now - ttl]
        for key in expired:
            del entries[key]

    @staticmethod
    def _touch_timed(entries: OrderedDict, key: Any, now: float,
                     cap: int) -> None:
        """Insert/refresh one timestamped entry, evicting oldest."""
        entries[key] = now
        entries.move_to_end(key)
        while len(entries) > cap:
            entries.popitem(last=False)

    def _prune_profile(self, camp: dict[str, Any], now: float) -> None:
        ttl = self.campaign_ttl_seconds
        self._prune_timed(camp["ips"], now, ttl)
        self._prune_timed(camp["paths"], now, ttl)
        for template in list(camp["ids"]):
            self._prune_timed(camp["ids"][template], now, ttl)
            if not camp["ids"][template]:
                del camp["ids"][template]

    def _prune_global(self, entry: dict[str, Any], now: float) -> None:
        ttl = self.campaign_ttl_seconds
        self._prune_timed(entry["ids"], now, ttl)
        self._prune_timed(entry["ips"], now, ttl)

    def _sweep_campaign(self, now: float) -> None:
        """Full expiration sweep over every campaign collection."""
        for profile in list(self._campaign):
            camp = self._campaign[profile]
            self._prune_profile(camp, now)
            if not camp["ips"] and not camp["paths"] and not camp["ids"]:
                del self._campaign[profile]
        for template in list(self._global_campaign):
            entry = self._global_campaign[template]
            self._prune_global(entry, now)
            if not entry["ids"] and not entry["ips"]:
                del self._global_campaign[template]
        expired = [key for key, (_, _, ts) in self._sessions.items()
                   if ts <= now - self.session_ttl_seconds]
        for key in expired:
            del self._sessions[key]

    @staticmethod
    def _evict_oldest_across(collections: Any, total_cap: int) -> None:
        """Evict globally-oldest entries until the total cap holds."""
        while sum(len(c) for c in collections) > total_cap:
            oldest = None
            for coll in collections:
                if coll:
                    key, ts = next(iter(coll.items()))
                    if oldest is None or ts < oldest[2]:
                        oldest = (coll, key, ts)
            if oldest is None:
                return
            del oldest[0][oldest[1]]

    def campaign_stats(self, now: float | None = None) -> dict[str, Any]:
        """Monitoring snapshot: live counts (after expiration cleanup)
        beside the independent cap for every campaign collection."""
        now = time.time() if now is None else now
        with self._lock:
            self._sweep_campaign(now)
            profile_ids = [ids for camp in self._campaign.values()
                           for ids in camp["ids"].values()]
            return {
                "profiles": len(self._campaign),
                "templates": sum(len(c["ids"])
                                 for c in self._campaign.values()),
                "ids": sum(len(ids) for ids in profile_ids),
                "ids_max_per_template": max(
                    (len(ids) for ids in profile_ids), default=0),
                "ips": sum(len(c["ips"])
                           for c in self._campaign.values()),
                "paths": sum(len(c["paths"])
                             for c in self._campaign.values()),
                "global_templates": len(self._global_campaign),
                "global_ids": sum(len(e["ids"]) for e in
                                  self._global_campaign.values()),
                "global_ids_max_per_template": max(
                    (len(e["ids"]) for e in
                     self._global_campaign.values()), default=0),
                "global_ips": sum(len(e["ips"]) for e in
                                  self._global_campaign.values()),
                "sessions": len(self._sessions),
                "ttl_seconds": self.campaign_ttl_seconds,
                "session_ttl_seconds": self.session_ttl_seconds,
                "caps": dict(self._campaign_caps),
            }

    def _behaviour_offences(self, ip: str, path: str,
                            headers: dict[str, str], *,
                            session_id: str = "",
                            now: float | None = None) -> list[str]:
        """Campaign/session correlation with bounded expiring state.

        Detection is unchanged (sequential-density enumeration and
        distributed probing; sparse random IDs from legitimate users
        pass), but no collection can grow without bound: profiles,
        templates, IDs per template and per profile, IPs, paths,
        global templates/IDs/IPs (per template and total) and
        sessions each have an independent cap, entries expire after
        the TTL, and capacity evicts the oldest entries first.
        """
        offences: list[str] = []
        try:
            clean = urllib.parse.urlsplit(path).path.lower()
        except ValueError:
            clean = path.lower()
        clean = clean[:512]
        ip = ip[:64]
        ua = headers.get("user-agent", "")
        profile = hashlib.sha256(
            f"{ua}|{headers.get('accept-language', '')}".encode(
                "utf-8", "replace")).hexdigest()[:32]
        now = time.time() if now is None else now
        caps = self._campaign_caps
        with self._lock:
            self._behaviour_calls += 1
            if self._behaviour_calls % 256 == 0:
                self._sweep_campaign(now)
            # Session replay: same session from a different IP AND a
            # different user-agent than first seen. A trusted
            # session_id (operator code) is authoritative; a session
            # cookie is only a behavioural signal, kept in a separate
            # namespace, and never a ban key (see check()).
            session_value = session_id
            namespace = "trusted"
            if not session_value:
                match = re.search(r"session=([^;\s]+)",
                                  headers.get("cookie", ""))
                session_value = match.group(1) if match else ""
                namespace = "cookie"
            if session_value:
                key = hashlib.sha256(
                    f"{namespace}:{session_value}".encode(
                        "utf-8", "replace")).hexdigest()[:32]
                first = self._sessions.get(key)
                if first is not None and first[2] <= \
                        now - self.session_ttl_seconds:
                    del self._sessions[key]
                    first = None
                if first is None:
                    if len(self._sessions) >= caps["sessions"]:
                        self._sweep_campaign(now)
                    while len(self._sessions) >= caps["sessions"]:
                        self._sessions.popitem(last=False)
                    self._sessions[key] = (ip, ua[:256], now)
                else:
                    if first[0] != ip and first[1] != ua[:256]:
                        offences.append("session-replay")
                    self._sessions.move_to_end(key)
            camp = self._campaign.get(profile)
            if camp is None:
                if len(self._campaign) >= caps["profiles"]:
                    self._sweep_campaign(now)
                while len(self._campaign) >= caps["profiles"]:
                    self._campaign.popitem(last=False)
                camp = {"ids": OrderedDict(), "ips": OrderedDict(),
                        "paths": OrderedDict(), "updated": now}
                self._campaign[profile] = camp
            else:
                self._prune_profile(camp, now)
                self._campaign.move_to_end(profile)
            camp["updated"] = now
            self._touch_timed(camp["ips"], ip, now,
                              caps["ips_per_profile"])
            self._touch_timed(camp["paths"], clean, now,
                              caps["paths_per_profile"])
            match = re.search(r"/(\d{2,})(?:/|$)", clean)
            numeric_id = None
            template = ""
            if match and len(match.group(1)) <= 18:
                numeric_id = int(match.group(1))
                template = re.sub(r"/\d{2,}", "/{id}", clean)[:512]
                ids = camp["ids"].get(template)
                if ids is None:
                    while len(camp["ids"]) >= \
                            caps["templates_per_profile"]:
                        camp["ids"].popitem(last=False)
                    ids = OrderedDict()
                    camp["ids"][template] = ids
                else:
                    camp["ids"].move_to_end(template)
                self._touch_timed(ids, numeric_id, now,
                                  caps["ids_per_template"])
                self._evict_oldest_across(
                    list(camp["ids"].values()), caps["ids_per_profile"])
                for tmpl in list(camp["ids"]):
                    if not camp["ids"][tmpl]:
                        del camp["ids"][tmpl]
                ids = camp["ids"].get(template, OrderedDict())
                # Sequential density is required: many legit users
                # behind a proxy hitting random IDs must never trip.
                if len(ids) >= 8 and max(ids) - min(ids) < len(ids) * 2:
                    offences.append("distributed-enumeration")
            probe_paths = _SENSITIVE_PATHS + ("/old", "/test", "/dev",
                                              "/uploads", "/tmp", "/bak")
            probes = [p for p in camp["paths"]
                      if any(p.startswith(s) for s in probe_paths)]
            # Only flag when THIS request is itself a probe, so
            # innocent same-browser visitors are never caught by a
            # campaign flag.
            if (len(probes) >= 5 and len(camp["ips"]) >= 3 and
                    any(clean.startswith(s) for s in probe_paths)):
                offences.append("distributed-probing")
            # Global sequential enumeration: rotating proxies with
            # varied UA/language defeat per-profile correlation, but
            # sequential IDs on one template from many IPs still
            # show. Random legit IDs are sparse (density check).
            if numeric_id is not None:
                entry = self._global_campaign.get(template)
                if entry is None:
                    if len(self._global_campaign) >= \
                            caps["global_templates"]:
                        self._sweep_campaign(now)
                    while len(self._global_campaign) >= \
                            caps["global_templates"]:
                        self._global_campaign.popitem(last=False)
                    entry = {"ids": OrderedDict(), "ips": OrderedDict(),
                             "updated": now}
                    self._global_campaign[template] = entry
                else:
                    self._prune_global(entry, now)
                    self._global_campaign.move_to_end(template)
                entry["updated"] = now
                self._touch_timed(
                    entry["ids"], numeric_id, now,
                    caps["global_ids_per_template"])
                self._touch_timed(
                    entry["ips"], ip, now,
                    caps["global_ips_per_template"])
                self._evict_oldest_across(
                    [e["ids"] for e in self._global_campaign.values()],
                    caps["global_ids_total"])
                self._evict_oldest_across(
                    [e["ips"] for e in self._global_campaign.values()],
                    caps["global_ips_total"])
                for tmpl in list(self._global_campaign):
                    other = self._global_campaign[tmpl]
                    if not other["ids"] and not other["ips"]:
                        del self._global_campaign[tmpl]
                entry = self._global_campaign.get(template)
                if entry is not None:
                    ids = entry["ids"]
                    if (len(ids) >= 12 and len(entry["ips"]) >= 8
                            and max(ids) - min(ids) < len(ids) * 3):
                        if "distributed-enumeration" not in offences:
                            offences.append("distributed-enumeration")
        return offences

    def _verdict(self, offences: list[str], status: int,
                 base: dict[str, Any], *, ban_reason: str = "",
                 instant: bool = False, ip: str = "", fp: str = "",
                 account: str = "", session: str = "",
                 path: str = "") -> dict[str, Any]:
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
                strong = bool(fp or account or session)
                ban = self.bans.record_offence(
                    ip, fp, account, ban_reason, instant=instant,
                    session=session,
                    provenance="verified" if strong else "network-peer",
                    confidence=1.0 if strong else 0.5)
                verdict["banned"] = bool(ban)
            if path:
                verdict["duel"] = self._duel(
                    ip, decision.enforced_offences or offences, path)
        self.events.record({**decision.trace(),
                            "client_ip": base.get("client_ip", ip),
                            "status": verdict["status"]})
        return verdict

    def check(self, ip: str, method: str, path: str,
              headers: dict[str, str], body: bytes, *,
              authenticated_account: str = "",
              session_id: str = "",
              verified_device_id: str = "") -> dict[str, Any]:
        """Verdict for one request: allow, or block (+ban) with evidence.

        `ip` is the direct peer. Behind the operator's trusted proxies
        the real client is resolved from the forwarding chain; spoofed
        forwarding headers from untrusted peers are ignored entirely.
        Deterministic: no LLM is consulted, whatever its availability.

        Identity contract: ``authenticated_account``, ``session_id``
        and ``verified_device_id`` may be supplied ONLY by the
        operator's own trusted application code after it has
        authenticated the user/session/device. They are never read
        from client headers: ``x-blurex-account``,
        ``x-blurex-fingerprint`` and every other ``x-blurex-*`` or
        forwarding header are stripped before inspection, so spoofed
        headers can neither frame a victim for a ban nor match an
        account/fingerprint ban. The verdict records provenance and
        confidence separately for ip/account/session/fingerprint.
        """
        for label, value in (("authenticated_account",
                              authenticated_account),
                             ("session_id", session_id),
                             ("verified_device_id", verified_device_id)):
            if not isinstance(value, str):
                raise TypeError(f"{label} must be a string")
        account = authenticated_account.strip()[:128]
        session_id = session_id.strip()[:256]
        verified_device_id = verified_device_id.strip()[:256]
        lower = {k.lower(): v for k, v in headers.items()}
        try:
            peer_ip = str(ipaddress.ip_address(ip))
        except ValueError:
            peer_ip = ip
        ip, via_proxy = resolve_client_ip(peer_ip, lower,
                                          self.trusted_networks)
        stripped = _strip_untrusted_headers(lower)
        stripped_names = sorted(
            k for k in lower if k not in stripped)
        # Fingerprint keys only on the verified device id from
        # trusted code (guard contract); stripped headers carry no
        # client-asserted fingerprint into it.
        fp = fingerprint(stripped, verified_device_id)

        def _id_hash(value: str) -> str | None:
            return hashlib.sha256(value.encode()).hexdigest()[:16] \
                if value else None

        if via_proxy and ip != peer_ip:
            ip_identity = {"source": "trusted-proxy-chain",
                           "confidence": 0.9}
        elif via_proxy:
            ip_identity = {"source": "trusted-proxy-peer",
                           "confidence": 0.5}
        else:
            ip_identity = {"source": "direct-peer", "confidence": 1.0}
        identity = {
            "ip": {**ip_identity, "present": True, "value": ip},
            "account": {
                "source": "trusted-code-kwarg" if account else "absent",
                "confidence": 1.0 if account else 0.0,
                "present": bool(account), "id_hash": _id_hash(account)},
            "session": {
                "source": "trusted-code-kwarg" if session_id
                else "absent",
                "confidence": 1.0 if session_id else 0.0,
                "present": bool(session_id),
                "id_hash": _id_hash(session_id)},
            "fingerprint": {
                "source": "verified-device-kwarg"
                if verified_device_id else "absent",
                "confidence": 1.0 if verified_device_id else 0.0,
                "present": bool(fp), "id_hash": fp or None},
            "stripped_headers": stripped_names,
        }
        base = {"client_ip": ip, "peer_ip": peer_ip,
                "via_trusted_proxy": via_proxy,
                "identity": identity,
                # Replaced by the real coverage record once the body
                # is inspected; early refusals never claim inspection.
                "inspection": {"body_bytes": len(body),
                               "inspected_bytes": 0,
                               "limit_bytes": self.max_inspect_bytes,
                               "complete": False,
                               "scope": "not-inspected",
                               "oversize_policy":
                               self.oversize_body_policy,
                               "require_full_inspection":
                               self.require_full_inspection,
                               "multipart_parts": None,
                               "text_field_bytes": 0,
                               "file_bytes_unscanned": 0,
                               "file_bytes_scanned": 0,
                               "file_text_bytes": 0, "files": []}}
        if self.bans.is_banned(ip, fp, account, session=session_id):
            return self._verdict(["banned"], 403,
                                 {**base, "reason": "banned"}, ip=ip)
        if self.geofence.enabled:
            spoofed = (not via_proxy and peer_ip == ip and
                       bool(lower.get("x-forwarded-for") or
                            lower.get("forwarded")))
            # Geofence sees stripped headers. The browser timezone
            # beacon is passed only as an untrusted corroborating
            # signal under a non-internal name: it is never identity,
            # never inspected as content, and never forwarded.
            geo_headers = dict(stripped)
            timezone = lower.get("x-blurex-timezone") or \
                lower.get("x-timezone")
            if timezone:
                geo_headers["x-timezone"] = timezone[:64]
            geo = self.geofence.check(ip, geo_headers, fp, spoofed)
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
                                 account=account, session=session_id)
        # inspect_request_detailed strips internal/forwarding
        # headers before inspection (counting them only for header
        # abuse/framing), so client-asserted identity values cannot
        # influence the verdict.
        detailed = inspect_request_detailed(
            method, path, lower, body,
            max_inspect_bytes=self.max_inspect_bytes,
            oversize_body_policy=self.oversize_body_policy,
            max_multipart_parts=self.max_multipart_parts,
            max_multipart_field_bytes=self.max_multipart_field_bytes,
            max_multipart_file_bytes=self.max_multipart_file_bytes,
            require_full_inspection=self.require_full_inspection,
            file_scan_limits=self.file_scan_limits)
        offences = detailed["offences"]
        base["inspection"] = detailed["inspection"]
        offences += self._behaviour_offences(
            ip, path, stripped, session_id=session_id)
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
        if not session_id:
            # A cookie-only session signal is client-asserted: it may
            # block a replay-shaped request, but must never earn a
            # ban strike that could be turned against a victim whose
            # session value was spoofed.
            ban_offences = [o for o in ban_offences
                            if o != "session-replay"]
        # 413 when size is the whole story, 403 for attack patterns.
        status = 413 if set(hard) <= _SIZE_OFFENCES else 403
        return self._verdict(
            offences, status, base,
            ban_reason=",".join(ban_offences), instant=instant,
            ip=ip, fp=fp, account=account, session=session_id,
            path=path)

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


def _valid_host(value: str) -> bool:
    """Host header: reg-name / IPv4 / bracketed IPv6, optional port."""
    if not value or len(value) > 255 or any(
            c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F
            for c in value) or "@" in value or "/" in value:
        return False
    host, port = value, None
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return False
        host, rest = value[1:end], value[end + 1:]
        if rest:
            if not rest.startswith(":"):
                return False
            port = rest[1:]
        try:
            return ipaddress.ip_address(host).version == 6 \
                and _valid_port(port)
        except ValueError:
            return False
    if value.count(":") > 1:
        return False
    if ":" in value:
        host, port = value.rsplit(":", 1)
    if not host or not re.fullmatch(r"[A-Za-z0-9._%-]+", host):
        return False
    labels = host.rstrip(".").split(".")
    return all(labels) and _valid_port(port)


def _valid_port(port: str | None) -> bool:
    return port is None or (port.isdigit() and len(port) <= 5
                            and int(port) <= 65535)


def _normalise_authority(authority: str, scheme: str) -> str:
    value = authority.strip().lower()
    default = ":80" if scheme == "http" else ":443"
    if value.endswith(default):
        value = value[:-len(default)]
    return value


def _origin_header_items(items: Any, client_ip: str,
                         host: str, body_length: int,
                         method: str) -> list[tuple[str, str]]:
    """Headers the origin receives: validated, stripped, re-asserted.

    Internal (x-blurex-*) and every client forwarding header are
    removed; hop-by-hop headers are removed; duplicate end-to-end
    headers are preserved in order. Blurex then sets exactly one
    X-Forwarded-For (the validated client IP, IPv4 or IPv6, never
    the peer when a trusted proxy resolved a different client) and
    the only internal header, X-Blurex-Shield, itself.
    """
    try:
        validated = str(ipaddress.ip_address(client_ip))
    except ValueError:
        validated = client_ip
    out: list[tuple[str, str]] = []
    if host:
        out.append(("Host", host))
    for name, value in items:
        low = name.lower()
        if low in _HOP_HEADERS or low in _FORWARDING_HEADERS \
                or _is_internal_header(low) or low == "expect":
            continue
        out.append((name, value))
    out.append(("X-Forwarded-For", validated))
    out.append(("X-Blurex-Shield", "1"))
    out.append(("Content-Length", str(body_length)))
    return out


class _SocketBuffer:
    """Deadline-bounded buffered socket reader.

    A total per-request deadline (not merely a per-recv timeout) is
    what stops slow-drip connections: every fill waits only until
    the deadline, however regularly the peer dribbles bytes.
    Leftover bytes stay buffered for the body / next pipelined
    request, so framing boundaries are exactly the ones parsed here.
    """

    def __init__(self, connection: socket.socket) -> None:
        self._conn = connection
        self._buf = bytearray()
        self._eof = False

    def _fill(self, deadline: float) -> bool:
        if self._eof:
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("request deadline exceeded")
        ready, _, _ = select.select([self._conn], [], [], remaining)
        if not ready:
            raise TimeoutError("request deadline exceeded")
        chunk = self._conn.recv(65536)
        if not chunk:
            self._eof = True
            return False
        self._buf.extend(chunk)
        return True

    def readline(self, limit: int, deadline: float) -> bytes:
        """One line including its ending; b"" only on clean EOF."""
        while True:
            idx = self._buf.find(b"\n")
            if idx >= 0:
                line = bytes(self._buf[:idx + 1])
                del self._buf[:idx + 1]
                return line
            if len(self._buf) > limit:
                line = bytes(self._buf)
                self._buf.clear()
                return line
            if not self._fill(deadline):
                line = bytes(self._buf)
                self._buf.clear()
                return line

    def read_exact(self, count: int, deadline: float) -> bytes:
        while len(self._buf) < count:
            if not self._fill(deadline):
                break
        data = bytes(self._buf[:count])
        del self._buf[:count]
        return data


def make_handler(shield: Shield, upstream_host: str, upstream_port: int,
                 upstream_tls: bool = False,
                 request_timeout: float = 10.0):
    """Strict reference handler (NOT a production HTTP parser).

    Production topology is a mature proxy (Nginx/HAProxy/Envoy, with
    Coraza where wanted) in front terminating/normalising HTTP, with
    Blurex behind it. This handler nevertheless parses framing
    strictly itself -- duplicate Content-Length (even identical),
    Content-Length+Transfer-Encoding, malformed/non-chunked transfer
    encodings, obs-fold, invalid header names/values, unsupported
    HTTP versions and absolute-form/Host mismatch are all rejected
    and never forwarded -- so the lab/reference path cannot be used
    to desynchronise Blurex from an origin. Chunked request bodies
    are refused 411 rather than re-framed.
    """
    if isinstance(request_timeout, bool) or not isinstance(
            request_timeout, (int, float)) or request_timeout <= 0:
        raise ValueError("request_timeout must be positive")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = float(request_timeout)
        server_version = ""
        sys_version = ""
        _buffer: _SocketBuffer | None = None
        _deadline = 0.0
        _expect_continue = False

        def version_string(self) -> str:  # disclose nothing about Blurex
            return "Server"

        def log_message(self, *args):  # keep keys/paths out of stderr
            pass

        # -- connection loop with a total per-request deadline -----
        def handle(self) -> None:
            self._buffer = _SocketBuffer(self.connection)
            self.close_connection = False
            while not self.close_connection:
                self._deadline = time.monotonic() + float(request_timeout)
                try:
                    self.raw_requestline = self._buffer.readline(
                        MAX_REQUEST_LINE_BYTES + 2, self._deadline)
                except (TimeoutError, OSError):
                    return
                if not self.raw_requestline:
                    return  # clean EOF between requests
                try:
                    if not self.parse_request():
                        return
                    method = getattr(self, "do_" + self.command, None)
                    if method is None:
                        self._reply(501, {"error": "not implemented"},
                                    close=True)
                        return
                    method()
                    self.wfile.flush()
                except (TimeoutError, ConnectionError, OSError):
                    return

        def _reject(self, status: int, offence: str) -> bool:
            """Record and refuse ambiguous framing; never forward it,
            in any operating mode (monitor mode observes attacks, it
            does not relay desynchronisation attempts to the origin).
            """
            peer = self.client_address[0]
            try:
                shield._verdict([offence], status,
                                {"client_ip": peer, "peer_ip": peer,
                                 "reason": offence}, ip=peer)
            except Exception:
                pass
            self._reply(status, {"error": "bad request"}, close=True)
            return False

        def parse_request(self) -> bool:
            raw = self.raw_requestline
            self.command = ""
            self.path = ""
            self.request_version = "HTTP/1.1"
            self.close_connection = True
            self._expect_continue = False
            if len(raw) > MAX_REQUEST_LINE_BYTES + 2:
                return self._reject(414, "request-too-large")
            if not raw.endswith(b"\r\n"):
                return self._reject(400, "protocol-anomaly")
            line = raw[:-2]
            if any(b < 0x20 or b == 0x7F for b in line):
                return self._reject(400, "protocol-anomaly")
            parts = line.split(b" ")
            if len(parts) != 3 or not all(parts):
                return self._reject(400, "protocol-anomaly")
            method_b, target_b, version_b = parts
            try:
                method = method_b.decode("ascii")
                target = target_b.decode("ascii")
                version = version_b.decode("ascii")
            except UnicodeDecodeError:
                return self._reject(400, "protocol-anomaly")
            if len(method) > MAX_METHOD_BYTES \
                    or not _HEADER_NAME.match(method):
                return self._reject(400, "protocol-anomaly")
            if version not in ("HTTP/1.0", "HTTP/1.1"):
                return self._reject(505, "protocol-anomaly")
            if len(target_b) > MAX_PATH_BYTES:
                return self._reject(414, "request-too-large")
            if "#" in target:
                return self._reject(400, "protocol-anomaly")
            self.command, self.request_version = method, version
            # Header block: strict lines, bounded count/bytes.
            assert self._buffer is not None
            items: list[tuple[str, str]] = []
            total = 0
            while True:
                header_line = self._buffer.readline(
                    MAX_HEADER_LINE_BYTES + 2, self._deadline)
                if not header_line:
                    return self._reject(400, "protocol-anomaly")
                if header_line == b"\r\n":
                    break
                if not header_line.endswith(b"\r\n"):
                    return self._reject(400, "protocol-anomaly")
                total += len(header_line)
                if len(header_line) > MAX_HEADER_LINE_BYTES + 2 \
                        or total > MAX_HEADER_BYTES:
                    return self._reject(431, "header-abuse")
                content = header_line[:-2]
                if content[:1] in (b" ", b"\t"):
                    # Obs-fold continuation: rejected, never unfolded
                    # differently from the origin.
                    return self._reject(400, "protocol-anomaly")
                if any(b < 0x20 and b != 0x09 or b == 0x7F
                       for b in content):
                    return self._reject(400, "protocol-anomaly")
                name_b, colon, value_b = content.partition(b":")
                if not colon:
                    return self._reject(400, "protocol-anomaly")
                try:
                    name = name_b.decode("ascii")
                except UnicodeDecodeError:
                    return self._reject(400, "protocol-anomaly")
                if not _HEADER_NAME.match(name):
                    return self._reject(400, "protocol-anomaly")
                value = value_b.decode("iso-8859-1").strip(" \t")
                items.append((name, value))
                if len(items) > MAX_HEADER_COUNT:
                    return self._reject(431, "header-abuse")
            names = [name.lower() for name, _ in items]
            for singleton in ("host", "content-length",
                              "transfer-encoding", "content-type",
                              "expect"):
                if names.count(singleton) > 1:
                    # Duplicate framing headers are rejected even
                    # when identical: origins disagree on which wins.
                    return self._reject(400, "protocol-anomaly")
            headers = Message()
            for name, value in items:
                headers[name] = value
            self.headers = headers  # type: ignore[assignment]
            host = headers.get("Host", "")
            if version == "HTTP/1.1" and not host:
                return self._reject(400, "protocol-anomaly")
            if host and not _valid_host(host):
                return self._reject(400, "protocol-anomaly")
            lengths = [v for k, v in items
                       if k.lower() == "content-length"]
            encodings = [v for k, v in items
                         if k.lower() == "transfer-encoding"]
            if lengths and encodings:
                return self._reject(400, "protocol-anomaly")
            if lengths and not (lengths[0].isdigit()
                                and len(lengths[0]) <= 18):
                return self._reject(400, "protocol-anomaly")
            if encodings and encodings[0].strip().lower() != "chunked":
                # Malformed or non-chunked transfer coding (gzip,
                # "chunked, identity", parameters, ...): rejected.
                return self._reject(400, "protocol-anomaly")
            expect = headers.get("Expect", "")
            if expect:
                if expect.strip().lower() == "100-continue":
                    self._expect_continue = True
                else:
                    return self._reject(417, "protocol-anomaly")
            # Request-target forms.
            if target == "*":
                self.path = "*"
            elif target.startswith("/") and not target.startswith("//"):
                self.path = target
            elif "://" in target:
                try:
                    split = urllib.parse.urlsplit(target)
                except ValueError:
                    return self._reject(400, "protocol-anomaly")
                scheme = split.scheme.lower()
                if scheme not in ("http", "https") \
                        or split.username or split.password \
                        or not split.netloc or not host \
                        or _normalise_authority(split.netloc, scheme) \
                        != _normalise_authority(host, scheme):
                    return self._reject(400, "protocol-anomaly")
                # Normalise to origin-form: the origin never receives
                # an absolute URI naming some other authority.
                self.path = split.path or "/"
                if split.query:
                    self.path += "?" + split.query
            else:
                # Authority-form (CONNECT-style) and anything else is
                # not proxied by this handler.
                return self._reject(400, "protocol-anomaly")
            connection_tokens = {
                token.strip().lower()
                for name, value in items
                if name.lower() in ("connection", "proxy-connection")
                for token in value.split(",")}
            if version == "HTTP/1.1":
                self.close_connection = "close" in connection_tokens
            else:
                self.close_connection = \
                    "keep-alive" not in connection_tokens
            return True

        def _protocol_offence(self) -> str | None:
            """Second-layer framing check (parse_request is primary)."""
            items = self.headers.items()
            names = [k.lower() for k, _ in items]
            if len(self.path.encode("utf-8", "replace")) > MAX_PATH_BYTES:
                return "request-too-large"
            if len(items) > MAX_HEADER_COUNT:
                return "header-abuse"
            if any(not _HEADER_NAME.match(k) for k, _ in items):
                return "protocol-anomaly"
            if names.count("host") > 1 or names.count("content-length") > 1:
                return "protocol-anomaly"
            lengths = [v.strip() for k, v in items
                       if k.lower() == "content-length"]
            if lengths and "transfer-encoding" in names:
                return "protocol-anomaly"
            te = self.headers.get("Transfer-Encoding", "")
            if te and te.strip().lower() != "chunked":
                return "protocol-anomaly"
            if lengths and not lengths[0].isdigit():
                return "protocol-anomaly"
            return None

        def _check_headers(self) -> dict[str, str]:
            """Header dict for Shield.check: duplicates combined with
            list semantics so inspection sees every value sent."""
            combined: dict[str, str] = {}
            for name, value in self.headers.items():
                if name in combined:
                    sep = "; " if name.lower() == "cookie" else ", "
                    combined[name] = combined[name] + sep + value
                else:
                    combined[name] = value
            return combined

        def _handle(self) -> None:
            ip = self.client_address[0]
            try:
                offence = self._protocol_offence()
                if offence:
                    shield._verdict([offence], 400,
                                    {"client_ip": ip, "peer_ip": ip,
                                     "reason": offence}, ip=ip)
                    return self._reply(400, {"error": "bad request"},
                                       close=True)
                if self.headers.get("Transfer-Encoding"):
                    # Chunked bodies are not re-framed/forwarded:
                    # refuse 411 and close, so chunk bytes can never
                    # be parsed as a following request by anyone.
                    return self._reply(411,
                                       {"error": "length required"},
                                       close=True)
                length = int(self.headers.get("Content-Length") or 0)
                if length < 0 or length > shield.max_body:
                    return self._reply(413, {"error": "body too large"},
                                       close=True)
                if self._expect_continue:
                    self.send_response_only(100)
                    self.end_headers()
                    self.wfile.flush()
                assert self._buffer is not None
                body = self._buffer.read_exact(length, self._deadline) \
                    if length else b""
                if len(body) != length:
                    return self._reply(400, {"error": "incomplete body"},
                                       close=True)
                verdict = shield.check(ip, self.command, self.path,
                                       self._check_headers(), body)
            except (ValueError, OSError):
                try:
                    return self._reply(400, {"error": "bad request"},
                                       close=True)
                except OSError:
                    return
            if verdict["action"] == "block":
                if verdict["status"] == 404:
                    return self._reply_not_found()
                return self._reply(verdict["status"],
                                   {"error": "blocked by Blurex",
                                    "reason": verdict.get("reason", "")})
            # Forward with the verdict's validated client IP, never
            # blindly the peer (trusted-proxy case) and never any
            # client-asserted forwarding value (spoofed case).
            self._proxy(body, verdict["client_ip"])

        def _reply_not_found(self) -> None:
            self.send_response_only(404)
            for key, value in SECURITY_HEADERS.items():
                self.send_header(key, value)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(NOT_FOUND_BODY)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(NOT_FOUND_BODY)
            self.wfile.flush()

        def _reply(self, status: int, payload: dict[str, Any],
                   close: bool = False) -> None:
            if close:
                self.close_connection = True
            data = json.dumps(payload).encode()
            self.send_response_only(status)
            for key, value in SECURITY_HEADERS.items():
                self.send_header(key, value)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
            self.wfile.flush()

        def _proxy(self, body: bytes, client_ip: str) -> None:
            items = _origin_header_items(
                self.headers.items(), client_ip,
                self.headers.get("Host", ""), len(body), self.command)
            conn_cls = (http.client.HTTPSConnection if upstream_tls
                        else http.client.HTTPConnection)
            conn = conn_cls(upstream_host, upstream_port, timeout=10)
            try:
                conn.putrequest(self.command, self.path,
                                skip_host=True, skip_accept_encoding=True)
                for name, value in items:
                    conn.putheader(name, value)
                conn.endheaders(body if body else None)
                resp = conn.getresponse()
                data = resp.read(10_000_000 + 1)
                if len(data) > 10_000_000:
                    return self._reply(
                        502, {"error": "upstream response too large"})
                vp = shield.virtual_patches
                if vp is not None and vp.generic_errors \
                        and resp.status >= 500:
                    return self._reply(502,
                                       {"error": "service unavailable"})
                self.send_response_only(resp.status)
                upstream_headers = resp.getheaders()
                if vp is not None:
                    upstream_headers = vp.rewrite_headers(
                        upstream_headers, resp.status)
                for key, value in upstream_headers:
                    low = key.lower()
                    if low not in _HOP_HEADERS \
                            and not _is_internal_header(low) \
                            and key not in SECURITY_HEADERS:
                        self.send_header(key, value)
                for key, value in SECURITY_HEADERS.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(data)))
                if self.close_connection:
                    self.send_header("Connection", "close")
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
    """Threading server with a hard concurrent-connection cap.

    Excess connections get an immediate 503 and are closed; slots are
    always released, including on handler errors, so the cap cannot
    leak and legitimate visitors recover as soon as load drops.
    IPv4 and IPv6 listen addresses are both supported.
    """
    daemon_threads = True
    request_queue_size = 128
    max_connections = 128

    def __init__(self, server_address, handler_class,
                 max_connections: int = 128):
        if not isinstance(max_connections, int) \
                or isinstance(max_connections, bool) \
                or max_connections <= 0:
            raise ValueError("max_connections must be a positive integer")
        self.max_connections = max_connections
        self._slots = threading.BoundedSemaphore(max_connections)
        try:
            if ipaddress.ip_address(server_address[0]).version == 6:
                self.address_family = socket.AF_INET6
        except ValueError:
            pass
        super().__init__(server_address, handler_class)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\n"
                                b"Content-Length: 0\r\n"
                                b"Connection: close\r\n\r\n")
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
          upstream_tls: bool = False, request_timeout: float = 10.0,
          max_connections: int = 128) -> ThreadingHTTPServer:
    """Reference/lab server; see make_handler for production topology
    (mature proxy in front, Blurex behind it)."""
    return _BoundedServer(
        (listen_host, listen_port),
        make_handler(shield or Shield(), upstream_host, upstream_port,
                     upstream_tls, request_timeout=request_timeout),
        max_connections=max_connections)
