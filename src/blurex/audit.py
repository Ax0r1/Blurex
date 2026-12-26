"""Owner-site security audit: find the protected site's own weaknesses
before an attacker does, report them to the system administrator, and
virtually patch them at the Blurex edge until the owner fixes them.

Scope and safety: this audits ONLY the operator's own origin (the same
upstream the shield already fronts), with the operator's authorization,
using safe read-only requests (GET/HEAD/OPTIONS). No exploitation, no
credential guessing, no scanning of third parties. Login rate-limiting
cannot be verified read-only, so it is reported as a manual check, not
as a confirmed weakness.

Findings are evidence-based: a sensitive path counts as exposed only
when it returns 200 with content that differs from the site's own
not-found baseline (soft-404 guard), so catch-all sites do not produce
false alarms.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import smtplib
import socket
import ssl
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any, Callable

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# path -> (severity, content markers that confirm real exposure)
_SENSITIVE = {
    "/.env": ("critical", ("=", "KEY", "SECRET", "PASSWORD", "DB_")),
    "/.git/config": ("critical", ("[core]", "repositoryformatversion")),
    "/.aws/credentials": ("critical", ("aws_access_key_id",)),
    "/backup.sql": ("critical", ("CREATE TABLE", "INSERT INTO", "-- MySQL")),
    "/config.php": ("high", ("<?php", "define(")),
    "/phpmyadmin/": ("high", ("phpMyAdmin", "pma_")),
    "/server-status": ("high", ("Apache Server Status", "Server uptime")),
    "/actuator/env": ("high", ("propertySources", "systemProperties")),
    "/admin": ("medium", ("admin", "dashboard", "login")),
    "/backup/": ("high", ("Index of", ".sql", ".zip", ".tar")),
}
_LISTING_PATHS = ("/images/", "/uploads/", "/static/", "/files/", "/backup/")
_ID_PATHS = ("/api/users/{id}", "/api/user/{id}", "/users/{id}",
             "/api/orders/{id}", "/api/invoices/{id}")
_SECURITY_HEADERS = {
    "content-security-policy": ("medium", "Content-Security-Policy"),
    "x-content-type-options": ("low", "X-Content-Type-Options: nosniff"),
    "referrer-policy": ("low", "Referrer-Policy"),
    "permissions-policy": ("low", "Permissions-Policy"),
}
_ERROR_MARKERS = ("Traceback (most recent call last)", "stack trace",
                  "SQL syntax", "mysql_fetch", "ORA-0", "at java.",
                  "Fatal error:", "Warning: include", "/var/www/",
                  "C:\\inetpub", "django.core", "NullReferenceException")


@dataclass
class Finding:
    finding_id: str
    severity: str
    title_en: str
    title_ar: str
    evidence: str
    impact_en: str
    impact_ar: str
    remediation_en: str
    remediation_ar: str
    confidence: str = "confirmed"  # confirmed | likely | manual-check
    virtual_patch: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in (
            "finding_id", "severity", "title_en", "title_ar", "evidence",
            "impact_en", "impact_ar", "remediation_en", "remediation_ar",
            "confidence", "virtual_patch")}


@dataclass
class AuditResponse:
    status: int
    headers: dict[str, str]  # lower-case keys; set-cookie joined by \n
    body: bytes


Fetcher = Callable[[str, str, dict[str, str]], AuditResponse]


def http_fetcher(host: str, port: int, use_tls: bool = False,
                 timeout: float = 10.0) -> Fetcher:
    """Read-only fetcher pinned to the operator's own origin.

    Only GET/HEAD/OPTIONS, no redirects followed, response capped.
    The audit can never be aimed at a third party through this fetcher:
    host/port are fixed at construction.
    """
    def fetch(method: str, path: str,
              headers: dict[str, str] | None = None) -> AuditResponse:
        if method.upper() not in ("GET", "HEAD", "OPTIONS"):
            raise ValueError("audit is read-only: GET/HEAD/OPTIONS only")
        cls = (http.client.HTTPSConnection if use_tls
               else http.client.HTTPConnection)
        conn = cls(host, port, timeout=timeout)
        try:
            hdrs = {"User-Agent": "Blurex-Audit (owner-authorized)",
                    "Accept": "*/*"}
            hdrs.update(headers or {})
            conn.request(method.upper(), path, headers=hdrs)
            resp = conn.getresponse()
            body = resp.read(512_000)
            merged: dict[str, str] = {}
            for key, value in resp.getheaders():
                k = key.lower()
                merged[k] = (merged[k] + "\n" + value) if k in merged else value
            return AuditResponse(resp.status, merged, body)
        finally:
            conn.close()
    return fetch


def _text(resp: AuditResponse) -> str:
    return resp.body.decode("utf-8", "replace")


def _finding(fid, sev, ten, tar, evidence, ien, iar, ren, rar,
             confidence="confirmed", patch=None) -> Finding:
    return Finding(fid, sev, ten, tar, evidence, ien, iar, ren, rar,
                   confidence, patch or {})


def audit_site(fetch: Fetcher, use_tls: bool = False,
               tls_info: dict[str, Any] | None = None,
               id_paths: tuple[str, ...] = _ID_PATHS) -> list[Finding]:
    """Audit the owner's origin through a read-only fetcher."""
    findings: list[Finding] = []
    home = fetch("GET", "/")
    home_text = _text(home)
    # Soft-404 baseline: what this site returns for a random missing path.
    probe = "/" + secrets.token_hex(12)
    baseline = fetch("GET", probe)
    baseline_body = baseline.body[:2000]

    def is_real(resp: AuditResponse) -> bool:
        return resp.status == 200 and resp.body[:2000] != baseline_body

    # --- transport -------------------------------------------------
    if not use_tls:
        findings.append(_finding(
            "plain-http", "high",
            "Site served over plain HTTP (no TLS)",
            "الموقع يعمل عبر HTTP دون تشفير TLS",
            "Origin answered on plain HTTP",
            "Traffic, cookies and credentials can be read or altered in transit.",
            "يمكن قراءة حركة المرور وملفات تعريف الارتباط وبيانات الدخول أو تعديلها أثناء النقل.",
            "Serve the site over HTTPS with a valid certificate and redirect HTTP to HTTPS.",
            "قدّم الموقع عبر HTTPS بشهادة صالحة وحوّل HTTP إلى HTTPS."))
    elif tls_info:
        days = tls_info.get("days_to_expiry")
        if days is not None and days < 30:
            findings.append(_finding(
                "tls-expiring", "high" if days < 7 else "medium",
                f"TLS certificate expires in {days} days",
                f"شهادة TLS تنتهي خلال {days} يوماً",
                f"notAfter={tls_info.get('not_after')}",
                "An expired certificate takes the site offline for visitors.",
                "الشهادة المنتهية تُوقف الموقع عن الزوار.",
                "Renew the certificate and enable automatic renewal.",
                "جدّد الشهادة وفعّل التجديد التلقائي."))
        proto = str(tls_info.get("protocol", ""))
        if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append(_finding(
                "tls-weak-protocol", "medium",
                f"Weak TLS protocol negotiated: {proto}",
                f"بروتوكول TLS ضعيف: {proto}",
                f"protocol={proto}",
                "Old TLS versions have known weaknesses and fail compliance checks.",
                "إصدارات TLS القديمة بها ثغرات معروفة وتفشل في فحوص الامتثال.",
                "Disable TLS below 1.2 on the origin.",
                "عطّل إصدارات TLS الأقدم من 1.2 على الخادم الأصلي."))
        if use_tls and "strict-transport-security" not in home.headers:
            findings.append(_finding(
                "missing-hsts", "medium",
                "Missing Strict-Transport-Security (HSTS) header",
                "غياب ترويسة Strict-Transport-Security (HSTS)",
                "HTTPS response without HSTS",
                "First-visit downgrade attacks can force plain HTTP.",
                "هجمات خفض الاتصال في الزيارة الأولى قد تفرض HTTP غير المشفر.",
                "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                "أضف Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                patch={"add_headers": {
                    "Strict-Transport-Security":
                    "max-age=31536000; includeSubDomains"}}))

    # --- security headers ------------------------------------------
    for header, (sev, label) in _SECURITY_HEADERS.items():
        if header not in home.headers:
            findings.append(_finding(
                f"missing-{header}", sev,
                f"Missing security header: {label}",
                f"غياب ترويسة أمان: {label}",
                f"GET / response has no {header}",
                "Browser-side protections are weaker than they should be.",
                "حمايات المتصفح أضعف مما ينبغي.",
                f"Add the {label} header on the origin.",
                f"أضف ترويسة {label} على الخادم الأصلي.",
                patch={"add_headers": {label.split(":")[0]:
                       label.split(": ", 1)[1] if ": " in label else "1"}}))
    csp = home.headers.get("content-security-policy", "")
    if "x-frame-options" not in home.headers and "frame-ancestors" not in csp:
        findings.append(_finding(
            "missing-frame-protection", "medium",
            "No clickjacking protection (X-Frame-Options / frame-ancestors)",
            "لا حماية من النقر الخادع (X-Frame-Options / frame-ancestors)",
            "GET / can be framed by any site",
            "Attackers can embed the site in a fake page and trick clicks.",
            "يمكن للمهاجمين تضمين الموقع في صفحة مزيفة وخداع النقرات.",
            "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
            "أضف X-Frame-Options: DENY أو frame-ancestors 'none' في CSP.",
            patch={"add_headers": {"X-Frame-Options": "DENY"}}))

    # --- cookies ----------------------------------------------------
    for cookie in home.headers.get("set-cookie", "").split("\n"):
        if not cookie.strip():
            continue
        name = cookie.split("=", 1)[0].strip()
        low = cookie.lower()
        missing = [flag for flag, token in
                   (("Secure", "secure"), ("HttpOnly", "httponly"),
                    ("SameSite", "samesite")) if token not in low]
        if missing:
            sev = "high" if ("session" in name.lower()
                             or "auth" in name.lower()) else "medium"
            findings.append(_finding(
                f"cookie-flags-{name.lower()}", sev,
                f"Cookie '{name}' missing flags: {', '.join(missing)}",
                f"ملف تعريف الارتباط '{name}' تنقصه خصائص: {', '.join(missing)}",
                f"Set-Cookie: {name}=... ({', '.join(missing)} absent)",
                "The cookie can leak over HTTP, be read by scripts, or ride cross-site requests.",
                "قد يتسرب ملف تعريف الارتباط عبر HTTP أو تقرأه النصوص البرمجية أو يُستخدم عبر المواقع.",
                f"Set {name} with Secure; HttpOnly; SameSite=Lax (or Strict).",
                f"اضبط {name} مع Secure وHttpOnly وSameSite=Lax (أو Strict).",
                patch={"cookie_flags": {name: missing}}))

    # --- version / information disclosure ---------------------------
    disclosed = []
    for header in ("server", "x-powered-by", "x-aspnet-version",
                   "x-generator"):
        value = home.headers.get(header, "")
        if value and re.search(r"\d+\.\d+", value):
            disclosed.append(f"{header}: {value}")
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']'
                    r'([^"\']*\d+\.\d+[^"\']*)', home_text, re.I)
    if gen:
        disclosed.append(f"generator meta: {gen.group(1)}")
    if disclosed:
        findings.append(_finding(
            "version-disclosure", "low",
            "Software version disclosed to visitors",
            "إفصاح عن إصدار البرمجيات للزوار",
            "; ".join(disclosed),
            "Attackers can match the exact version to known vulnerabilities.",
            "يمكن للمهاجمين مطابقة الإصدار الدقيق مع ثغرات معروفة.",
            "Remove version numbers from Server/X-Powered-By headers and generator meta.",
            "احذف أرقام الإصدار من ترويسات Server وX-Powered-By ووسم generator.",
            patch={"strip_headers": ["server", "x-powered-by",
                                     "x-aspnet-version", "x-generator"]}))

    # --- sensitive paths --------------------------------------------
    for path, (sev, markers) in _SENSITIVE.items():
        resp = fetch("GET", path)
        if is_real(resp):
            body = _text(resp)
            hit = [m for m in markers if m.lower() in body.lower()]
            # /admin returning a login page is normal for many sites;
            # only flag when it is not merely a login form.
            if path == "/admin" and "password" in body.lower() \
                    and "dashboard" not in body.lower():
                continue
            findings.append(_finding(
                f"exposed-{path.strip('/').replace('/', '-')}", sev,
                f"Sensitive path publicly accessible: {path}",
                f"مسار حساس متاح للعموم: {path}",
                f"GET {path} -> 200"
                + (f", markers: {', '.join(hit[:3])}" if hit else ""),
                "Attackers (human or AI-agent teams) read this first; it can hand them secrets or a way in.",
                "المهاجمون (بشراً أو فرق وكلاء ذكاء اصطناعي) يقرأون هذا أولاً؛ قد يمنحهم أسراراً أو منفذ دخول.",
                f"Remove or authenticate {path} on the origin; rotate any secret it exposed.",
                f"احذف {path} أو احمِه بالمصادقة على الخادم الأصلي؛ وبدّل أي سرّ كشفه.",
                confidence="confirmed" if hit else "likely",
                patch={"block_paths": [path]}))

    # --- directory listing ------------------------------------------
    for path in _LISTING_PATHS:
        resp = fetch("GET", path)
        if is_real(resp) and re.search(r"Index of\s*/|Directory listing",
                                       _text(resp), re.I):
            findings.append(_finding(
                f"listing-{path.strip('/')}", "medium",
                f"Directory listing enabled: {path}",
                f"عرض محتويات الدليل مفعّل: {path}",
                f"GET {path} lists files",
                "Visitors can enumerate uploaded/backup files by name.",
                "يمكن للزوار تعداد ملفات الرفع والنسخ الاحتياطي بالاسم.",
                "Disable autoindex/directory listing on the origin.",
                "عطّل عرض محتويات الأدلة على الخادم الأصلي.",
                patch={"block_paths": [path]}))

    # --- CORS ---------------------------------------------------------
    cors = fetch("GET", "/", {"Origin": "https://blurex-audit.example"})
    acao = cors.headers.get("access-control-allow-origin", "")
    acac = cors.headers.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append(_finding(
            "cors-wildcard-credentials", "high",
            "CORS allows any origin with credentials",
            "CORS يسمح لأي مصدر مع بيانات الاعتماد",
            "Access-Control-Allow-Origin: * + Allow-Credentials: true",
            "Any website can read authenticated responses from this site.",
            "يمكن لأي موقع قراءة الردود المُصادق عليها من هذا الموقع.",
            "Allow only your own origins; never combine * with credentials.",
            "اسمح لمصادرك فقط؛ لا تجمع أبداً بين * وبيانات الاعتماد.",
            patch={"strip_headers": ["access-control-allow-origin",
                                     "access-control-allow-credentials"]}))
    elif acao == "https://blurex-audit.example":
        findings.append(_finding(
            "cors-reflects-origin", "high" if acac == "true" else "medium",
            "CORS reflects arbitrary origins",
            "CORS يعكس أي مصدر وارد",
            f"Origin https://blurex-audit.example reflected"
            + (" with credentials" if acac == "true" else ""),
            "Any website can read responses"
            + (" with the visitor's credentials." if acac == "true" else "."),
            "يمكن لأي موقع قراءة الردود"
            + (" ببيانات اعتماد الزائر." if acac == "true" else "."),
            "Use an explicit allowlist of your own origins.",
            "استخدم قائمة سماح صريحة لمصادرك فقط.",
            patch={"strip_headers": ["access-control-allow-origin",
                                     "access-control-allow-credentials"]}))

    # --- forms: CSRF + login ------------------------------------------
    forms = re.findall(r"<form\b[^>]*>.*?</form>", home_text, re.I | re.S)
    login_resp = fetch("GET", "/login")
    login_text = _text(login_resp) if is_real(login_resp) else ""
    forms += re.findall(r"<form\b[^>]*>.*?</form>", login_text, re.I | re.S)
    csrf_missing = 0
    has_login = False
    for form in forms:
        action = re.search(r'action=["\']([^"\']*)', form, re.I)
        method = re.search(r'method=["\'](\w+)', form, re.I)
        if re.search(r'type=["\']password', form, re.I):
            has_login = True
        if method and method.group(1).lower() == "post" and not re.search(
                r'(csrf|_token|authenticity_token|__requestverificationtoken)',
                form, re.I):
            csrf_missing += 1
    if csrf_missing:
        findings.append(_finding(
            "form-no-csrf", "medium",
            f"{csrf_missing} POST form(s) without a CSRF token",
            f"{csrf_missing} نموذج POST دون رمز CSRF",
            "POST form(s) on / or /login lack a csrf/token field",
            "Other sites may submit these forms in a logged-in visitor's name.",
            "قد ترسل مواقع أخرى هذه النماذج باسم زائر مسجّل الدخول.",
            "Add per-session CSRF tokens to every state-changing form and verify them server-side.",
            "أضف رموز CSRF لكل جلسة في كل نموذج يغيّر الحالة وتحقق منها في الخادم.",
            confidence="likely"))
    if has_login:
        findings.append(_finding(
            "login-rate-limit-manual", "info",
            "Verify login rate-limiting / lockout manually",
            "تحقق يدوياً من تحديد معدل تسجيل الدخول / القفل",
            "Login form present; Blurex audit is read-only and does not "
            "guess credentials, so lockout cannot be confirmed here",
            "Without lockout, credential-stuffing teams guess passwords at scale.",
            "دون قفل، تخمّن فرق حشو بيانات الاعتماد كلمات المرور على نطاق واسع.",
            "Confirm the origin throttles/locks repeated failed logins and offers MFA.",
            "تأكد أن الخادم يبطئ/يقفل محاولات الدخول الفاشلة المتكررة ويتيح التحقق متعدد العوامل.",
            confidence="manual-check"))

    # --- ID enumeration / access control ------------------------------
    for template in id_paths:
        r1 = fetch("GET", template.format(id=1))
        if not is_real(r1) or len(r1.body) < 20:
            continue
        r2 = fetch("GET", template.format(id=2))
        if is_real(r2) and r1.body != r2.body:
            findings.append(_finding(
                "id-enumeration-" + template.strip("/").replace("/", "-")
                .replace("{id}", "id"), "high",
                f"Records enumerable without login: {template}",
                f"سجلات قابلة للتعداد دون تسجيل دخول: {template}",
                f"GET {template.format(id=1)} and {template.format(id=2)} "
                "both returned different records unauthenticated",
                "Anyone can walk sequential IDs and harvest every record.",
                "يمكن لأي شخص تتبع المعرفات المتسلسلة وحصد كل السجلات.",
                "Require authentication and per-record authorization; use unguessable IDs.",
                "اشترط المصادقة والتفويض لكل سجل؛ واستخدم معرفات لا تُخمّن.",
                confidence="likely",
                patch={"block_path_templates": [template]}))
            break  # one proven template is enough evidence

    # --- error leakage --------------------------------------------------
    if baseline.status >= 400:
        leaked = [m for m in _ERROR_MARKERS if m in _text(baseline)]
        if leaked:
            findings.append(_finding(
                "error-leakage", "medium",
                "Error pages leak internals",
                "صفحات الخطأ تسرّب تفاصيل داخلية",
                f"GET {probe} -> {baseline.status} containing: "
                + ", ".join(leaked[:3]),
                "Stack traces and paths teach attackers your stack and file layout.",
                "تتبعات الأخطاء والمسارات تعلّم المهاجمين تقنياتك وبنية ملفاتك.",
                "Return generic error pages; log details server-side only.",
                "اعرض صفحات خطأ عامة؛ وسجّل التفاصيل في الخادم فقط.",
                patch={"generic_errors": True}))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.finding_id))
    return findings


def tls_probe(host: str, port: int, timeout: float = 10.0) -> dict[str, Any]:
    """Certificate facts for the owner's TLS origin (read-only handshake)."""
    ctx = ssl.create_default_context()
    with ctx.wrap_socket(socket.create_connection(
            (host, port), timeout=timeout), server_hostname=host) as sock:
        cert = sock.getpeercert()
        protocol = sock.version()
    not_after = cert.get("notAfter", "")
    days = None
    if not_after:
        expiry = ssl.cert_time_to_seconds(not_after)
        days = int((expiry - time.time()) // 86400)
    return {"protocol": protocol, "not_after": not_after,
            "days_to_expiry": days}


def self_audit(env: dict[str, str] | None = None) -> list[Finding]:
    """Weaknesses in Blurex's own deployment configuration."""
    env = os.environ if env is None else env
    findings = []
    if not env.get("BLUREX_OWNER_TOKEN"):
        findings.append(_finding(
            "blurex-no-owner-token", "medium",
            "Blurex owner token not set (ban management locked)",
            "رمز مالك Blurex غير مضبوط (إدارة الحظر مقفلة)",
            "BLUREX_OWNER_TOKEN is unset",
            "The owner cannot list/unban; an attacker cannot either, but recovery is manual.",
            "لا يستطيع المالك عرض الحظر أو رفعه؛ ولا المهاجم، لكن الاسترداد يدوي.",
            "Set BLUREX_OWNER_TOKEN to a long random value in the environment.",
            "اضبط BLUREX_OWNER_TOKEN على قيمة عشوائية طويلة في البيئة."))
    if not env.get("BLUREX_OWNER_IPS"):
        findings.append(_finding(
            "blurex-no-owner-ips", "low",
            "Blurex owner IP allowlist not set",
            "قائمة IP المالك في Blurex غير مضبوطة",
            "BLUREX_OWNER_IPS is unset",
            "The owner could be banned by their own shield after repeated offences from their IP.",
            "قد يُحظر المالك بدرعه بعد مخالفات متكررة من عنوانه.",
            "Set BLUREX_OWNER_IPS to the owner's office/home IPs.",
            "اضبط BLUREX_OWNER_IPS على عناوين مكتب/منزل المالك."))
    return findings


# ----------------------------------------------------------------------
# Virtual patching at the edge
# ----------------------------------------------------------------------

@dataclass
class VirtualPatches:
    block_paths: set[str] = field(default_factory=set)
    block_templates: list[re.Pattern] = field(default_factory=list)
    add_headers: dict[str, str] = field(default_factory=dict)
    strip_headers: set[str] = field(default_factory=set)
    cookie_flags: dict[str, list[str]] = field(default_factory=dict)
    generic_errors: bool = False

    @classmethod
    def from_findings(cls, findings: list[Finding]) -> "VirtualPatches":
        vp = cls()
        for f in findings:
            patch = f.virtual_patch or {}
            vp.block_paths.update(p.lower() for p in patch.get("block_paths", []))
            for template in patch.get("block_path_templates", []):
                pattern = "^" + re.escape(template).replace(
                    r"\{id\}", r"\d+") + "$"
                vp.block_templates.append(re.compile(pattern, re.I))
            vp.add_headers.update(patch.get("add_headers", {}))
            vp.strip_headers.update(h.lower()
                                    for h in patch.get("strip_headers", []))
            for name, flags in patch.get("cookie_flags", {}).items():
                vp.cookie_flags[name] = flags
            vp.generic_errors = vp.generic_errors or bool(
                patch.get("generic_errors"))
        return vp

    def blocks(self, path: str) -> bool:
        clean = urllib.parse.urlsplit(path).path.lower()
        if any(clean == p or clean.startswith(p.rstrip("/") + "/")
               for p in self.block_paths):
            return True
        return any(p.match(clean) for p in self.block_templates)

    def rewrite_headers(self, headers: list[tuple[str, str]],
                        status: int) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for key, value in headers:
            low = key.lower()
            if low in self.strip_headers:
                continue
            if low == "set-cookie":
                name = value.split("=", 1)[0].strip()
                for flag in self.cookie_flags.get(name, []):
                    if flag.lower() not in value.lower():
                        value += "; " + (flag if flag != "SameSite"
                                         else "SameSite=Lax")
            out.append((key, value))
        present = {k.lower() for k, _ in out}
        for key, value in self.add_headers.items():
            if key.lower() not in present:
                out.append((key, value))
        return out


# ----------------------------------------------------------------------
# Admin report + notification + periodic audit
# ----------------------------------------------------------------------

def render_report(findings: list[Finding], site: str,
                  lang: str = "en") -> str:
    ar = lang == "ar"
    lines = [f"# {'تقرير تدقيق أمان الموقع' if ar else 'Site security audit'}"
             f" — {site}", ""]
    real = [f for f in findings if f.confidence != "manual-check"]
    if not real:
        lines.append("لا نقاط ضعف مؤكدة." if ar
                     else "No confirmed weaknesses found.")
    for f in findings:
        lines += [
            f"## [{f.severity.upper()}] "
            f"{f.title_ar if ar else f.title_en}",
            f"- {'الدليل' if ar else 'Evidence'}: {f.evidence}",
            f"- {'الأثر' if ar else 'Impact'}: "
            f"{f.impact_ar if ar else f.impact_en}",
            f"- {'الإصلاح' if ar else 'Fix'}: "
            f"{f.remediation_ar if ar else f.remediation_en}",
        ]
        if f.virtual_patch:
            lines.append("- " + ("درع مؤقت: Blurex يحمي هذه النقطة عند الحافة حتى الإصلاح."
                                 if ar else
                                 "Temporary shield: Blurex guards this point at the edge until fixed."))
        lines.append("")
    return "\n".join(lines)


def notify(findings: list[Finding], site: str,
           report_file: str = "", webhook_url: str = "",
           email_to: str = "", smtp_host: str = "",
           sender: Callable[..., Any] | None = None,
           webhook_resolver: Any = None,
           webhook_connector: Any = None) -> dict[str, Any]:
    """Deliver the admin report via the owner's configured channels.

    The webhook POST goes over a DNS-pinned connection
    (blurex.ssrf.pinned_fetch): DNS is resolved and validated once
    and the socket connects only to a validated IP, so a rebinding
    answer cannot redirect the report to an internal address.
    Redirects are not followed.  ``webhook_resolver`` /
    ``webhook_connector`` are injectable for tests; a caller-supplied
    ``sender`` remains the caller's own transport, as before.
    """
    result: dict[str, Any] = {"file": None, "webhook": None, "email": None}
    report_en = render_report(findings, site, "en")
    report_ar = render_report(findings, site, "ar")
    if report_file:
        with open(report_file, "w", encoding="utf-8") as fh:
            fh.write(report_en + "\n\n" + report_ar)
        result["file"] = report_file
    payload = {"site": site, "findings": [f.to_dict() for f in findings],
               "report_en": report_en, "report_ar": report_ar}
    if webhook_url:
        parsed = urllib.parse.urlsplit(webhook_url)
        if parsed.scheme != "https" and parsed.hostname not in (
                "127.0.0.1", "localhost"):
            raise ValueError("webhook must be https (or localhost for tests)")
        if sender is not None:
            sender(webhook_url, payload)
        else:
            # SSRF policy + DNS pinning on the real outbound
            # connection (spec 21): resolve/validate once, connect
            # only to a validated IP, never re-resolve, never follow
            # redirects.  Plain HTTP stays limited to loopback.
            from .ssrf import ResponseTooLargeError, pinned_fetch
            loopback = parsed.hostname in ("127.0.0.1", "localhost")
            try:
                resp = pinned_fetch(
                    webhook_url, method="POST",
                    headers={"Content-Type": "application/json"},
                    body=json.dumps(payload).encode(),
                    timeout=15, max_response_bytes=65536,
                    allowed_schemes=("https", "http") if loopback
                    else ("https",),
                    allow_private=loopback,
                    resolver=webhook_resolver,
                    connector=webhook_connector)
                result["webhook"] = resp.status
            except ResponseTooLargeError as exc:
                # Body is discarded either way; keep reporting the
                # status as the pre-pinning code did after a capped
                # read.
                result["webhook"] = exc.status
        if result["webhook"] is None:
            result["webhook"] = "sent"
    if email_to and smtp_host:
        msg = EmailMessage()
        msg["Subject"] = f"Blurex site audit: {site} " \
                         f"({len(findings)} findings)"
        msg["To"] = email_to
        msg["From"] = os.environ.get("BLUREX_AUDIT_FROM",
                                     "blurex@localhost")
        msg.set_content(report_en + "\n\n" + report_ar)
        if sender is not None:
            sender("smtp://" + smtp_host, msg)
        else:
            with smtplib.SMTP(smtp_host, timeout=15) as smtp:
                smtp.send_message(msg)
        result["email"] = "sent"
    return result


class PeriodicAudit:
    """Re-audit on an interval; notify only about NEW findings."""

    def __init__(self, run_audit: Callable[[], list[Finding]],
                 on_new: Callable[[list[Finding]], None],
                 interval_seconds: float = 86400.0) -> None:
        self.run_audit = run_audit
        self.on_new = on_new
        self.interval = interval_seconds
        self._seen: set[str] = set()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def run_once(self) -> list[Finding]:
        findings = self.run_audit()
        new = [f for f in findings if f.finding_id not in self._seen]
        self._seen = {f.finding_id for f in findings}
        if new:
            self.on_new(new)
        return findings

    def start(self) -> None:
        def loop() -> None:
            while not self._stop.is_set():
                try:
                    self.run_once()
                except Exception:
                    pass  # next cycle retries; shield stays up
                self._stop.wait(self.interval)
        self._thread = threading.Thread(target=loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
