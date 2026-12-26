"""Agents 10-18: identity, messaging and endpoint defence."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from ..models import Context, Evidence
from .base import Agent, find_all, regularity, shannon_entropy


class CredentialStuffingAgent(Agent):
    agent_id, name_en, name_ar = "10-credential-stuffing", "Credential Stuffing Detector", "كاشف حشو بيانات الدخول"
    category = "identity"

    def analyze(self, ctx: Context):
        events = [e for e in ctx.events if e.get("type") == "login"]
        if not events:
            return self.no_input("login events")
        ev = []
        users = {str(e.get("user", "")) for e in events}
        failures = [e for e in events if not e.get("success")]
        if len(users) >= 20 and len(failures) >= 20:
            ev.append(Evidence("many_users", f"{len(failures)} failed logins across {len(users)} accounts.", 60))
        if events and len(failures) / len(events) > 0.8 and len(events) >= 10:
            ev.append(Evidence("failure_ratio", f"Login failure ratio {len(failures)/len(events):.0%}.", 40))
        ips = {str(e.get("ip", "")) for e in events if e.get("ip")}
        if len(ips) >= 10 and len(users) >= 10:
            ev.append(Evidence("ip_rotation", f"Attempts spread over {len(ips)} IPs.", 35))
        return self.result(ev, ["Enforce MFA, breached-password screening and progressive delays."] if ev else [])


class BotBehaviorAgent(Agent):
    agent_id, name_en, name_ar = "11-bot-behavior", "Bot Behaviour Analyst", "محلّل سلوك الروبوتات"
    category = "identity"

    def analyze(self, ctx: Context):
        b = ctx.metadata.get("behavior")
        if not isinstance(b, dict):
            return self.no_input("behaviour telemetry")
        ev = []
        intervals = b.get("action_intervals_ms") or []
        if len(intervals) >= 5 and regularity([float(x) for x in intervals]) > 0.92:
            ev.append(Evidence("metronome_actions", "Actions at machine-regular intervals.", 50))
        if b.get("mouse_movements", 1) == 0 and b.get("actions", 0) >= 5:
            ev.append(Evidence("no_mouse", "Many actions with zero mouse movement.", 40))
        if b.get("form_fill_ms", 99999) < 800:
            ev.append(Evidence("instant_form", f"Form completed in {b['form_fill_ms']} ms.", 45))
        if b.get("webdriver") or b.get("headless"):
            ev.append(Evidence("automation_flags", "Headless/WebDriver automation flags present.", 55))
        return self.result(ev, ["Challenge with a proof-of-human check before sensitive actions."] if ev else [])


class DomainReputationAgent(Agent):
    agent_id, name_en, name_ar = "12-domain-reputation", "Domain Reputation Guard", "حارس سمعة النطاقات"
    category = "content"
    RISKY_TLD = {"zip", "mov", "xyz", "top", "click", "loan", "work", "buzz"}

    def analyze(self, ctx: Context):
        if not ctx.url:
            return self.no_input("URL")
        host = (urlparse(ctx.url).hostname or "").lower()
        ev = []
        if host.startswith("xn--") or ".xn--" in host:
            ev.append(Evidence("punycode", "Punycode host can hide a look-alike name.", 45))
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
            ev.append(Evidence("ip_host", "URL uses a raw IP address instead of a domain.", 50))
        label = host.split(".")[0] if host else ""
        if len(label) >= 12 and shannon_entropy(label) > 3.6:
            ev.append(Evidence("random_label", f"Domain label '{label}' looks randomly generated.", 35))
        if host.rsplit(".", 1)[-1] in self.RISKY_TLD:
            ev.append(Evidence("risky_tld", f"High-abuse TLD .{host.rsplit('.',1)[-1]}.", 25))
        age = ctx.metadata.get("domain_age_days")
        if isinstance(age, (int, float)) and age < 30:
            ev.append(Evidence("new_domain", f"Domain registered {int(age)} days ago.", 40))
        if re.search(r"(secure|verify|login|update|account).*(secure|verify|login|update)", host):
            ev.append(Evidence("keyword_stuffing", "Host stuffs trust keywords.", 30))
        return self.result(ev, ["Verify the domain against the organisation's official site."] if ev else [])


class UrlAnalysisAgent(Agent):
    agent_id, name_en, name_ar = "13-url-analysis", "URL Analysis Agent", "وكيل تحليل الروابط"
    category = "content"
    SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly"}

    def analyze(self, ctx: Context):
        if not ctx.url:
            return self.no_input("URL")
        parsed = urlparse(ctx.url)
        host = (parsed.hostname or "").lower()
        ev = []
        if "@" in ctx.url.split("://", 1)[-1].split("/", 1)[0]:
            ev.append(Evidence("at_trick", "URL contains '@' hiding the real host.", 55))
        if host in self.SHORTENERS:
            ev.append(Evidence("shortener", "Shortened URL hides the destination.", 30))
        if parsed.scheme == "http":
            ev.append(Evidence("plain_http", "Link uses unencrypted HTTP.", 20))
        if host.count("-") >= 3:
            ev.append(Evidence("hyphen_chain", "Host chains many hyphens, typical of impersonation.", 25))
        if len(ctx.url) > 120:
            ev.append(Evidence("long_url", f"Unusually long URL ({len(ctx.url)} chars).", 15))
        if re.search(r"(login|verify|secure|wallet|otp)", parsed.path, re.I) and host not in ctx.metadata.get("trusted_hosts", []):
            ev.append(Evidence("credential_path", "Path imitates a login/verification page on an untrusted host.", 40))
        return self.result(ev, ["Open the service from its official app/site, not this link."] if ev else [])


class EmailAuthAgent(Agent):
    agent_id, name_en, name_ar = "14-email-auth", "Email Authentication Guard", "حارس مصادقة البريد"
    category = "content"

    def analyze(self, ctx: Context):
        headers = {k.lower(): v for k, v in ctx.email_headers.items()}
        if not headers:
            return self.no_input("email headers")
        ev = []
        auth = headers.get("authentication-results", "").lower()
        for mech in ("spf", "dkim", "dmarc"):
            if f"{mech}=fail" in auth:
                ev.append(Evidence(f"{mech}_fail", f"{mech.upper()} authentication failed.", 50))
            elif f"{mech}=pass" not in auth:
                ev.append(Evidence(f"{mech}_missing", f"No {mech.upper()} pass recorded.", 20))
        from_domain = (headers.get("from", "").rsplit("@", 1)[-1]).strip(" >").lower()
        reply_domain = (headers.get("reply-to", "").rsplit("@", 1)[-1]).strip(" >").lower()
        if reply_domain and from_domain and reply_domain != from_domain:
            ev.append(Evidence("reply_to_mismatch", f"Replies go to {reply_domain}, not {from_domain}.", 45))
        return self.result(ev, ["Quarantine mail that fails DMARC; verify sender out of band."] if ev else [])


class AttachmentAgent(Agent):
    agent_id, name_en, name_ar = "15-attachment", "Attachment Guard", "حارس المرفقات"
    category = "endpoint"
    DANGEROUS = {".exe", ".scr", ".bat", ".ps1", ".vbs", ".js", ".jar", ".hta", ".lnk", ".iso", ".img"}
    MACRO = {".docm", ".xlsm", ".pptm", ".xlam"}

    def analyze(self, ctx: Context):
        files = ctx.metadata.get("attachments")
        if not files:
            return self.no_input("attachment metadata")
        ev = []
        for f in files:
            name = str(f.get("name", "")).lower()
            ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
            if ext in self.DANGEROUS:
                ev.append(Evidence("dangerous_type", f"Executable attachment type: {name}.", 70))
            if ext in self.MACRO or f.get("has_macros"):
                ev.append(Evidence("macros", f"Macro-bearing document: {name}.", 55))
            if re.search(r"\.(pdf|docx?|xlsx?|jpg)\.(exe|scr|js|lnk)$", name):
                ev.append(Evidence("double_extension", f"Double extension disguise: {name}.", 65))
            if f.get("password_protected_archive"):
                ev.append(Evidence("encrypted_archive", "Password-protected archive evades scanning.", 40))
        return self.result(ev, ["Detonate in a sandbox; never enable macros from email."] if ev else [])


class QrQuishingAgent(Agent):
    agent_id, name_en, name_ar = "16-qr-quishing", "QR Quishing Guard", "حارس رموز QR"
    category = "content"

    def analyze(self, ctx: Context):
        payload = str(ctx.metadata.get("qr_payload", ""))
        if not payload:
            return self.no_input("QR payload")
        ev = []
        if payload.lower().startswith(("http://", "https://")):
            sub = Context(url=payload, metadata=ctx.metadata)
            url_result = UrlAnalysisAgent().analyze(sub)
            dom_result = DomainReputationAgent().analyze(sub)
            for r in (url_result, dom_result):
                ev.extend(r.evidence)
            if re.search(r"(pay|payment|fine|fee|دفع|غرامة)", ctx.text, re.I):
                ev.append(Evidence("payment_pressure", "QR code is paired with a payment demand.", 40))
        elif payload.lower().startswith(("wifi:", "smsto:", "tel:")):
            ev.append(Evidence("action_payload", "QR triggers an action (join Wi-Fi / send SMS / call).", 35))
        return self.result(ev, ["Preview the destination before opening any QR link."] if ev else [])


class CallerIdSpoofAgent(Agent):
    agent_id, name_en, name_ar = "17-caller-id", "Caller-ID Spoof Guard", "حارس انتحال رقم المتصل"
    category = "voice"

    def analyze(self, ctx: Context):
        call = ctx.metadata.get("call")
        if not isinstance(call, dict):
            return self.no_input("call metadata")
        ev = []
        claimed = str(call.get("claimed_org", ""))
        official = [str(n) for n in call.get("official_numbers", [])]
        number = str(call.get("number", ""))
        if claimed and official and number not in official:
            ev.append(Evidence("number_mismatch", f"Claims {claimed} but number is not an official one.", 70))
        if call.get("saved_contact"):
            return self.result([Evidence("saved_contact", "Number is a saved contact; no warning.", 0)], score_override=0)
        for key, label, weight in [
            ("asks_otp", "Caller asks for an OTP/PIN.", 65),
            ("asks_transfer", "Caller asks to move money to a 'safe account'.", 70),
            ("threatens", "Caller uses threats or arrest pressure.", 55),
            ("demands_secrecy", "Caller demands secrecy / staying on the line.", 50),
            ("asks_install_app", "Caller asks to install an app or share the screen.", 65),
        ]:
            if call.get(key):
                ev.append(Evidence(key, label, weight))
        if claimed and official and number in official:
            ev.append(Evidence("spoofable_match", "Number matches an official one, but caller ID can be spoofed.", 15))
        return self.result(ev, ["Hang up and call the official number yourself."] if ev else [])


class VishingTranscriptAgent(Agent):
    agent_id, name_en, name_ar = "18-vishing", "Vishing Transcript Analyst", "محلّل مكالمات الاحتيال"
    category = "voice"
    PATTERNS = [
        (r"(share|tell me|give me).{0,20}(otp|code|pin|password)", 65),
        (r"(safe account|transfer|wire).{0,30}(now|immediately)", 60),
        (r"(police|court|arrest|legal action).{0,40}(pay|transfer|fine)", 55),
        (r"(install|download).{0,20}(anydesk|teamviewer|remote|app)", 60),
        (r"(do not hang up|stay on the line|don'?t tell)", 50),
        (r"(bank|security department).{0,30}(suspicious|fraud|blocked)", 35),
    ]

    def analyze(self, ctx: Context):
        if not ctx.text:
            return self.no_input("call transcript")
        ev = []
        for pattern, weight in self.PATTERNS:
            if re.search(pattern, ctx.text, re.I):
                ev.append(Evidence("vishing_pattern", f"Vishing script pattern: /{pattern[:36]}…/", weight))
        return self.result(ev, ["End the call; banks and police never ask for OTPs."] if ev else [])
