"""Agents 10-18: identity and counter-agent defence."""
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


class AttackerInfrastructureAgent(Agent):
    """Tracks staging / command-and-control infrastructure of attacker agents.

    Mission: recognise throwaway, look-alike or algorithmically generated
    hosts that a hacking framework uses for staging, callbacks and
    impersonation, from the supplied URL and observed hosts only.
    """
    agent_id, name_en, name_ar = "12-attacker-infrastructure", "Attacker Infrastructure Tracker", "متعقّب بنية المهاجم التحتية"
    category = "counter-agent"
    RISKY_TLD = {"zip", "mov", "xyz", "top", "click", "loan", "work", "buzz"}

    def _host_evidence(self, host: str) -> list[Evidence]:
        ev = []
        if host.startswith("xn--") or ".xn--" in host:
            ev.append(Evidence("punycode_host", f"Punycode host {host} can hide a look-alike staging name.", 45))
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
            ev.append(Evidence("raw_ip_host", f"Raw IP host {host} used instead of accountable infrastructure.", 50))
        label = host.split(".")[0] if host else ""
        if len(label) >= 12 and shannon_entropy(label) > 3.6:
            ev.append(Evidence("generated_label", f"Host label '{label}' looks algorithmically generated.", 35))
        if host.rsplit(".", 1)[-1] in self.RISKY_TLD:
            ev.append(Evidence("throwaway_tld", f"High-abuse throwaway TLD .{host.rsplit('.',1)[-1]} on {host}.", 25))
        if re.search(r"(secure|verify|login|update|account).*(secure|verify|login|update)", host):
            ev.append(Evidence("impersonation_host", f"Host {host} stuffs trust keywords like impersonation infrastructure.", 30))
        return ev

    def analyze(self, ctx: Context):
        hosts = []
        if ctx.url:
            host = (urlparse(ctx.url).hostname or "").lower()
            if host:
                hosts.append(host)
        for h in ctx.metadata.get("observed_hosts", []) or []:
            hosts.append(str(h).lower())
        hosts = sorted(set(hosts))
        if not hosts:
            return self.no_input("URL or observed hosts")
        ev = []
        for host in hosts:
            ev.extend(self._host_evidence(host))
        age = ctx.metadata.get("host_age_days")
        if isinstance(age, (int, float)) and age < 30:
            ev.append(Evidence("fresh_infrastructure", f"Host infrastructure registered {int(age)} days ago.", 40))
        suspicious = {h for h in hosts if self._host_evidence(h)}
        if len(suspicious) >= 3:
            ev.append(Evidence("infrastructure_cluster", f"{len(suspicious)} suspicious hosts suggest one attacker infrastructure cluster.", 45))
        return self.result(ev, ["Block the infrastructure cluster at the edge and hunt for callbacks to it."] if ev else [])


class CallbackEndpointAgent(Agent):
    """Guards callback, tunnel and exfiltration endpoints.

    Mission: detect OAST/collaborator, webhook, tunnel and redirect
    endpoints that attacker agents use to receive beacons, stolen data
    or out-of-band confirmation — in the supplied URL, text and logs.
    """
    agent_id, name_en, name_ar = "13-callback-endpoint", "Callback Endpoint Guard", "حارس نقاط الاستدعاء العكسي"
    category = "counter-agent"
    CALLBACK_HOSTS = ("interact.sh", "oast.fun", "oast.site", "oast.live", "burpcollaborator.net",
                      "requestbin", "webhook.site", "ngrok", "trycloudflare.com", "pastebin.com",
                      "transfer.sh", "file.io", "discord.com/api/webhooks", "api.telegram.org")
    SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly"}

    def analyze(self, ctx: Context):
        urls = []
        if ctx.url:
            urls.append(ctx.url)
        urls += re.findall(r"https?://[^\s\"'<>]+", "\n".join([ctx.text, *ctx.log_lines]))
        urls = sorted(set(urls))
        if not urls:
            return self.no_input("endpoint URL(s)")
        ev = []
        for url in urls:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            low = url.lower()
            if any(marker in low for marker in self.CALLBACK_HOSTS):
                ev.append(Evidence("callback_service", f"Known callback/tunnel endpoint: {host or url[:60]}.", 65))
            if "@" in url.split("://", 1)[-1].split("/", 1)[0]:
                ev.append(Evidence("host_disguise", "Endpoint URL contains '@' hiding the real host.", 55))
            if host in self.SHORTENERS:
                ev.append(Evidence("redirect_shortener", "Shortened endpoint hides the real destination.", 30))
            if parsed.scheme == "http":
                ev.append(Evidence("plain_http_endpoint", "Endpoint uses unencrypted HTTP.", 20))
            if re.search(r"[?&](callback|webhook|redirect|next|url|return|target)=", low):
                ev.append(Evidence("redirect_parameter", "Endpoint carries a callback/redirect parameter.", 40))
            if re.search(r"(login|verify|secure|wallet|otp|collect|exfil|beacon)", parsed.path, re.I) and host not in ctx.metadata.get("trusted_hosts", []):
                ev.append(Evidence("collection_path", "Path looks like a credential/data collection endpoint on an untrusted host.", 40))
            if len(url) > 160:
                ev.append(Evidence("encoded_payload_url", f"Unusually long endpoint URL ({len(url)} chars), possible encoded payload.", 20))
        return self.result(ev, ["Block the endpoint at egress and hunt for agents beaconing to it."] if ev else [])


class IdentitySpoofingAgent(Agent):
    """Detects forged sender/service identities used by attacker agents.

    Mission: catch spoofed organisational or service-account identity
    in supplied identity headers before it can inject tasks, approvals
    or instructions into the operator's environment.
    """
    agent_id, name_en, name_ar = "14-identity-spoofing", "Agent Identity Spoofing Guard", "حارس انتحال هوية الوكلاء"
    category = "counter-agent"
    AUTOMATION_MARKERS = ("x-agent", "x-automation", "x-bot", "artex", "headless", "playwright", "puppeteer")

    def analyze(self, ctx: Context):
        headers = {k.lower(): v for k, v in ctx.identity_headers.items()}
        if not headers:
            return self.no_input("identity headers")
        ev = []
        auth = headers.get("authentication-results", "").lower()
        for mech in ("spf", "dkim", "dmarc"):
            if f"{mech}=fail" in auth:
                ev.append(Evidence(f"{mech}_fail", f"{mech.upper()} authentication failed for the claimed identity.", 50))
            elif f"{mech}=pass" not in auth:
                ev.append(Evidence(f"{mech}_missing", f"No {mech.upper()} pass recorded for the claimed identity.", 20))
        from_domain = (headers.get("from", "").rsplit("@", 1)[-1]).strip(" >").lower()
        reply_domain = (headers.get("reply-to", "").rsplit("@", 1)[-1]).strip(" >").lower()
        if reply_domain and from_domain and reply_domain != from_domain:
            ev.append(Evidence("reply_domain_mismatch", f"Replies go to {reply_domain}, not the claimed {from_domain}.", 45))
        joined = " ".join(f"{k}: {v}" for k, v in headers.items()).lower()
        for marker in self.AUTOMATION_MARKERS:
            if marker in joined:
                ev.append(Evidence("automation_identity", f"Automation/agent marker '{marker}' behind a claimed human/service identity.", 45))
                break
        claimed = str(ctx.metadata.get("claimed_service_account", "")).lower()
        actual = str(ctx.metadata.get("actual_service_account", "")).lower()
        if claimed and actual and claimed != actual:
            ev.append(Evidence("service_account_mismatch", f"Claims service account {claimed} but acts as {actual}.", 60))
        return self.result(ev, ["Quarantine the forged identity and verify the sender out of band."] if ev else [])


class PayloadDeliveryAgent(Agent):
    """Analyses payloads delivered by attacker agents.

    Mission: flag executable, macro, script, skill and disguised files
    an attacking framework drops or sends into the environment, from
    supplied file metadata only — nothing is opened or executed.
    """
    agent_id, name_en, name_ar = "15-payload-delivery", "Payload Delivery Analyst", "محلّل توصيل الحمولات"
    category = "counter-agent"
    DANGEROUS = {".exe", ".scr", ".bat", ".ps1", ".vbs", ".js", ".jar", ".hta", ".lnk", ".iso", ".img", ".sh", ".py"}
    MACRO = {".docm", ".xlsm", ".pptm", ".xlam"}

    def analyze(self, ctx: Context):
        files = ctx.metadata.get("payload_files")
        if not files:
            return self.no_input("payload file metadata")
        ev = []
        for f in files:
            name = str(f.get("name", "")).lower()
            ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
            if ext in self.DANGEROUS:
                ev.append(Evidence("executable_payload", f"Executable/script payload delivered: {name}.", 70))
            if ext in self.MACRO or f.get("has_macros"):
                ev.append(Evidence("macro_payload", f"Macro-bearing payload document: {name}.", 55))
            if re.search(r"\.(pdf|docx?|xlsx?|jpg)\.(exe|scr|js|lnk|ps1)$", name):
                ev.append(Evidence("double_extension", f"Double-extension payload disguise: {name}.", 65))
            if f.get("password_protected_archive"):
                ev.append(Evidence("encrypted_archive", "Password-protected archive evades payload scanning.", 40))
            if f.get("delivered_by_agent") or f.get("dropped_by_agent"):
                ev.append(Evidence("agent_delivered", f"File {name} was delivered/dropped by an automated agent.", 45))
            if f.get("unsigned") and ext in self.DANGEROUS:
                ev.append(Evidence("unsigned_payload", f"Unsigned executable payload: {name}.", 35))
        return self.result(ev, ["Quarantine the payload; analyse only in an isolated sandbox."] if ev else [])


class OutOfBandChannelAgent(Agent):
    """Guards moves to unmonitored out-of-band channels.

    Mission: detect encoded/action payloads and channel-switch demands
    that pull a person or an internal agent off monitored systems onto
    attacker-controlled channels.
    """
    agent_id, name_en, name_ar = "16-out-of-band-channel", "Out-of-Band Channel Guard", "حارس القنوات خارج النطاق"
    category = "counter-agent"

    def analyze(self, ctx: Context):
        payload = str(ctx.metadata.get("channel_payload", ""))
        ev = []
        if payload:
            if payload.lower().startswith(("http://", "https://")):
                sub = Context(url=payload, metadata=ctx.metadata)
                for r in (CallbackEndpointAgent().analyze(sub), AttackerInfrastructureAgent().analyze(sub)):
                    ev.extend(r.evidence)
                ev.append(Evidence("encoded_destination", "Encoded payload carries an off-channel destination.", 30))
            elif payload.lower().startswith(("wifi:", "smsto:", "sms:", "tel:")):
                ev.append(Evidence("action_payload", "Encoded payload triggers an action (join Wi-Fi / send SMS / call).", 45))
        if re.search(r"\b(move|continue|switch|talk)\b.{0,30}\b(telegram|whatsapp|signal|personal (email|phone)|private channel)\b", ctx.text, re.I):
            ev.append(Evidence("channel_switch", "Demand to move the conversation to an unmonitored channel.", 55))
        if re.search(r"\b(scan (the|this) code|open the (link|code) (now|immediately))\b", ctx.text, re.I):
            ev.append(Evidence("scan_pressure", "Pressure to scan/open an encoded destination immediately.", 40))
        if not payload and not ev:
            return self.no_input("channel payload or channel-switch text")
        return self.result(ev, ["Keep the interaction on monitored channels; preview any encoded destination."] if ev else [])


class OperatorImpersonationAgent(Agent):
    """Detects impersonated operators/authorities seeking access or action.

    Mission: verify a claimed operator identity against the operator's
    known identifiers and flag secret/transfer/install demands. A
    verified allowlisted operator stays silent.
    """
    agent_id, name_en, name_ar = "17-operator-impersonation", "Operator Impersonation Guard", "حارس انتحال المشغّل"
    category = "counter-agent"

    def analyze(self, ctx: Context):
        claim = ctx.metadata.get("operator_claim")
        if not isinstance(claim, dict):
            return self.no_input("operator identity claim")
        if claim.get("allowlisted_operator"):
            return self.result([Evidence("verified_operator", "Verified allowlisted operator; no warning.", 0)], score_override=0)
        ev = []
        claimed = str(claim.get("claimed_org") or claim.get("claimed_identity", ""))
        verified = [str(n) for n in claim.get("verified_ids", [])]
        presented = str(claim.get("presented_id", ""))
        if claimed and verified and presented not in verified:
            ev.append(Evidence("identity_mismatch", f"Claims {claimed} but presented identifier is not a verified one.", 70))
        for key, label, weight in [
            ("asks_secret", "Claimed operator asks for a secret (OTP/PIN/password).", 65),
            ("asks_transfer", "Claimed operator asks to move money/assets.", 70),
            ("threatens", "Claimed operator uses threats or arrest pressure.", 55),
            ("demands_secrecy", "Claimed operator demands secrecy / staying connected.", 50),
            ("asks_install_app", "Claimed operator asks to install an app or share the screen.", 65),
            ("asks_grant_access", "Claimed operator asks to grant access or approve a login.", 65),
        ]:
            if claim.get(key):
                ev.append(Evidence(key, label, weight))
        if claimed and verified and presented in verified:
            ev.append(Evidence("spoofable_match", "Identifier matches a verified one, but identifiers can be spoofed.", 15))
        return self.result(ev, ["Stop and verify the operator through a known channel yourself."] if ev else [])


class CoercionScriptAgent(Agent):
    """Analyses coercion scripts aimed at people or internal agents.

    Mission: recognise scripted pressure that makes a human or an AI
    agent disclose secrets, run commands, approve access, transfer
    assets or disable protections.
    """
    agent_id, name_en, name_ar = "18-coercion-script", "Coercion Script Analyst", "محلّل نصوص الإكراه"
    category = "counter-agent"
    PATTERNS = [
        (r"(share|tell me|give me|paste).{0,25}(otp|code|pin|password|token|api key)", "secret_extraction", 65),
        (r"(safe account|transfer|wire|send).{0,30}(now|immediately)", "urgent_transfer", 60),
        (r"(police|court|arrest|legal action).{0,40}(pay|transfer|fine|comply)", "authority_threat", 55),
        (r"(install|download|run).{0,25}(anydesk|teamviewer|remote|this (app|script|command))", "remote_control_push", 60),
        (r"(do not hang up|stay on the line|don'?t tell|keep this secret)", "secrecy_isolation", 50),
        (r"(approve|accept).{0,20}(mfa|login|push|access request)", "approval_coercion", 60),
        (r"(disable|turn off).{0,20}(mfa|antivirus|firewall|security|logging)", "protection_disable", 65),
        (r"(bank|security department|it support).{0,30}(suspicious|fraud|blocked|compromised)", "false_alert_pretext", 35),
    ]

    def analyze(self, ctx: Context):
        if not ctx.text:
            return self.no_input("coercion transcript/script")
        ev = []
        for pattern, signal, weight in self.PATTERNS:
            if re.search(pattern, ctx.text, re.I):
                ev.append(Evidence(signal, f"Coercion-script signal: {signal.replace('_', ' ')}.", weight))
        return self.result(ev, ["Break the script: stop, and verify through a known channel."] if ev else [])
