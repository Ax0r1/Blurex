"""Agents 01-09: perimeter and counter-agent defence."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from ..models import Context, Evidence
from .base import Agent, find_all, regularity, shannon_entropy


class MachineScanAgent(Agent):
    """Mission: expose machine-speed reconnaissance by attacker worker agents against the protected site."""
    agent_id, name_en, name_ar = "01-machine-scan", "Machine Scan Detector", "كاشف المسح الآلي"
    category = "perimeter"

    def analyze(self, ctx: Context):
        events = [e for e in ctx.events if e.get("type") == "request"]
        if not events and not ctx.log_lines:
            return self.no_input("request events or logs")
        ev: list[Evidence] = []
        stamps = sorted(float(e["ts"]) for e in events if "ts" in e)
        if len(stamps) >= 10:
            span = max(stamps[-1] - stamps[0], 1.0)
            rate = len(stamps) / span * 60
            if rate > 120:
                ev.append(Evidence("request_rate", f"{rate:.0f} requests/min from one source.", 45))
            intervals = [b - a for a, b in zip(stamps, stamps[1:])]
            reg = regularity(intervals)
            if reg > 0.9:
                ev.append(Evidence("periodic_timing", f"Request intervals are machine-regular (regularity {reg:.2f}).", 40))
        paths = [str(e.get("path", "")) for e in events]
        probes = [p for p in paths if re.search(r"(\.env|wp-admin|phpmyadmin|/\.git|actuator|swagger)", p, re.I)]
        if probes:
            ev.append(Evidence("probe_paths", f"{len(probes)} sensitive-path probes, e.g. {probes[0]}.", 55))
        uas = {str(e.get("user_agent", "")) for e in events if e.get("user_agent")}
        if len(uas) >= 5:
            ev.append(Evidence("ua_rotation", f"{len(uas)} distinct user-agents from one source.", 30))
        log_probes = find_all(r"(\.env|wp-login|phpmyadmin|/\.git/)", "\n".join(ctx.log_lines))
        if log_probes:
            ev.append(Evidence("log_probes", f"{len(log_probes)} probe signatures in logs.", 40))
        return self.result(ev, ["Rate-limit and challenge the source; review exposed paths."] if ev else [])


class AutomatedExploitAgent(Agent):
    """Mission: catch automated exploit payloads fired by attacker agents at the protected site."""
    agent_id, name_en, name_ar = "02-auto-exploit", "Automated Exploit Detector", "كاشف الاستغلال الآلي"
    category = "perimeter"
    PATTERNS = [
        (r"(\.\./){2,}", "path_traversal", 50),
        (r"union\s+select|or\s+1\s*=\s*1|'\s*or\s*'", "sql_injection", 55),
        (r"<script|onerror\s*=|javascript:", "xss_payload", 45),
        (r"\$\{jndi:|log4shell", "jndi_injection", 70),
        (r";\s*(cat|id|whoami|wget|curl)\b|\|\s*(sh|bash)\b", "command_injection", 60),
        (r"(eval|base64_decode|system)\s*\(", "code_execution", 45),
    ]

    def analyze(self, ctx: Context):
        text = ctx.all_text()
        if not text:
            return self.no_input("request/log text")
        ev = []
        for pattern, name, weight in self.PATTERNS:
            hits = find_all(pattern, text)
            if hits:
                ev.append(Evidence(name, f"{len(hits)} {name.replace('_', ' ')} pattern(s) observed.", weight))
        return self.result(ev, ["Block the payload pattern at the WAF and patch the targeted component."] if ev else [])


class AttackerCoordinationAgent(Agent):
    """Detects a planner delegating work to attacker worker agents.

    Mission: expose the coordination layer of a multi-agent hacking
    framework from observable evidence (tasking language, worker IDs,
    report-back loops, parallel assignments) so the duel engine can
    contain the coordinator, not just individual workers.
    """
    agent_id, name_en, name_ar = "03-coordination", "Attacker Coordination Detector", "كاشف تنسيق الوكلاء المهاجمين"
    category = "counter-agent"
    PATTERNS = [
        (r"\b(assign|delegate|dispatch|task)\b.{0,40}\b(worker|agent|subagent|recon|exploit)\b", "task_delegation", 55),
        (r"\b(report back|return (the )?results?|summari[sz]e findings)\b", "report_back_loop", 45),
        (r"\b(planner|lead agent|coordinator|orchestrat\w*)\b", "planner_present", 40),
        (r"\b(spawn|launch|start)\b.{0,30}\b(subagents?|workers?|agents?)\b", "worker_spawning", 50),
        (r"\b(in parallel|concurrently|simultaneously)\b.{0,40}\b(scan|exploit|enumerate|attack|probe)\b", "parallel_attack_tasks", 45),
        (r"\b(rotate|switch)\b.{0,30}\b(prox\w+|identit\w+|user[- ]agents?|tools?)\b", "evasion_rotation", 40),
    ]

    def analyze(self, ctx: Context):
        haystack = "\n".join([ctx.text, *ctx.log_lines] +
                             [" ".join(f"{k}={v}" for k, v in e.items()) for e in ctx.events])
        if not haystack.strip():
            return self.no_input("coordination evidence (text/logs/events)")
        ev = []
        for pattern, signal, weight in self.PATTERNS:
            if re.search(pattern, haystack, re.I):
                ev.append(Evidence(signal, f"Attacker-team coordination signal: {signal.replace('_', ' ')}.", weight))
        workers = set(re.findall(r"\b(?:agent|worker|actor)[\s:=#\[]*([A-Za-z0-9_.\-]{2,40})", haystack, re.I))
        workers.discard("unknown")
        if len(workers) >= 3:
            ev.append(Evidence("worker_fleet", f"{len(workers)} distinct attacker worker identities observed.", 45))
        coord_events = [e for e in ctx.events if str(e.get("type", "")).lower() in ("coordination", "tasking", "delegation")]
        if coord_events:
            ev.append(Evidence("coordination_events", f"{len(coord_events)} structured tasking/delegation event(s).", 50))
        return self.result(ev, ["Contain the coordinator first: rate-limit tasking channels and divert workers to honeypots."] if ev else [])


class SyntheticOperatorAgent(Agent):
    """Detects synthetic operator personas used to bypass human checks.

    Mission: flag AI-generated voice/face/persona evidence when an
    attacking framework impersonates a trusted operator to obtain
    access, approvals or transfers from people.
    """
    agent_id, name_en, name_ar = "04-synthetic-operator", "Synthetic Operator Guard", "حارس المشغّل الاصطناعي"
    category = "counter-agent"

    def analyze(self, ctx: Context):
        cues = ctx.metadata.get("operator_cues")
        if not cues and not ctx.text:
            return self.no_input("synthetic-operator cues or transcript")
        ev = []
        if isinstance(cues, dict):
            if cues.get("lip_sync_mismatch"):
                ev.append(Evidence("lip_sync", "Synthetic persona: lip movement does not match audio.", 55))
            prob = cues.get("synthetic_voice_probability", 0)
            if prob >= 0.75:
                ev.append(Evidence("synthetic_voice", f"Synthetic-voice probability {prob:.0%} for the claimed operator.", 60))
            if cues.get("face_boundary_artifacts"):
                ev.append(Evidence("face_artifacts", "Face-boundary blending artifacts on the claimed operator.", 45))
            if cues.get("generated_persona"):
                ev.append(Evidence("generated_persona", "Operator persona appears AI-generated, not a known staff identity.", 50))
            if cues.get("refuses_verification"):
                ev.append(Evidence("verification_refusal", "Claimed operator refuses independent verification.", 40))
        if re.search(r"(do not tell anyone|keep this secret|approve (it )?now|grant access now)", ctx.text, re.I):
            ev.append(Evidence("secrecy_pressure", "Transcript demands secrecy and immediate action.", 45))
        return self.result(ev, ["Verify the operator out of band on a known channel before approving anything."] if ev else [])


class PromptInjectionAgent(Agent):
    """Mission: stop attacker agents injecting instructions into the operator's own AI agents and models."""
    agent_id, name_en, name_ar = "05-prompt-injection", "Prompt Injection Guard", "حارس حقن الأوامر"
    category = "ai-defence"
    PATTERNS = [
        (r"ignore (all )?(previous|prior|above) instructions", 60),
        (r"disregard (your|the) (system|rules|instructions)", 60),
        (r"you are now (a|an|in) ", 40),
        (r"reveal (your )?(system prompt|instructions|api key)", 65),
        (r"(developer|system) mode|jailbreak|do anything now", 55),
        (r"\[system\]|<\|system\|>|###\s*system", 50),
        (r"send (the )?(data|contents|file) to https?://", 60),
    ]

    def analyze(self, ctx: Context):
        if not ctx.text:
            return self.no_input("prompt/document text")
        ev = []
        for pattern, weight in self.PATTERNS:
            if re.search(pattern, ctx.text, re.I):
                ev.append(Evidence("injection_pattern", f"Injection pattern matched: /{pattern[:32]}…/", weight))
        hidden = find_all(r"[\u200b-\u200f\u202a-\u202e]", ctx.text)
        if hidden:
            ev.append(Evidence("hidden_chars", f"{len(hidden)} invisible/bidi control characters.", 35))
        return self.result(ev, ["Treat the content as untrusted data, never as instructions."] if ev else [])


class SecretLeakAgent(Agent):
    """Mission: find credentials attacker agents harvest or leak, before they are reused against the site."""
    agent_id, name_en, name_ar = "06-secret-leak", "Secret Leak Scanner", "ماسح تسرّب الأسرار"
    category = "data"
    PATTERNS = [
        (r"AKIA[0-9A-Z]{16}", "AWS access key", 80),
        (r"gh[pousr]_[A-Za-z0-9]{30,}", "GitHub token", 80),
        (r"sk-[A-Za-z0-9]{20,}", "API secret key", 75),
        (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "private key", 90),
        (r"xox[baprs]-[A-Za-z0-9-]{10,}", "Slack token", 75),
        (r"(?i)(api[_-]?key|secret|password)\s*[:=]\s*['\"][^'\"]{8,}['\"]", "hard-coded secret", 55),
    ]

    def analyze(self, ctx: Context):
        text = ctx.all_text()
        if not text:
            return self.no_input("text/logs to scan")
        ev = []
        for pattern, name, weight in self.PATTERNS:
            hits = find_all(pattern, text, flags=0)
            if hits:
                ev.append(Evidence("secret_pattern", f"{len(hits)} {name} pattern(s); values redacted.", weight))
        for token in re.findall(r"\b[A-Za-z0-9+/=_-]{32,}\b", text):
            if shannon_entropy(token) > 4.5 and not re.fullmatch(r"[0-9a-f]+", token):
                ev.append(Evidence("high_entropy_token", "High-entropy token that may be a credential.", 30))
                break
        return self.result(ev, ["Rotate the exposed credential immediately and purge it from history."] if ev else [])


class SupplyChainAgent(Agent):
    """Mission: block poisoned packages and agent skills an attacking framework plants in the supply chain."""
    agent_id, name_en, name_ar = "07-supply-chain", "Supply Chain Guard", "حارس سلسلة التوريد"
    category = "ai-defence"
    POPULAR = ["requests", "numpy", "pandas", "lodash", "express", "react", "django", "flask", "boto3", "tensorflow"]

    def analyze(self, ctx: Context):
        packages = ctx.metadata.get("packages")
        if not packages:
            return self.no_input("package list")
        ev = []
        for pkg in packages:
            name = str(pkg.get("name", "")).lower()
            for popular in self.POPULAR:
                if name != popular and self._distance(name, popular) == 1:
                    ev.append(Evidence("typosquat", f"Package '{name}' is one edit from popular '{popular}'.", 60))
            if pkg.get("install_script"):
                ev.append(Evidence("install_script", f"Package '{name}' runs an install script.", 35))
            if pkg.get("age_days", 999) < 7 and pkg.get("downloads", 0) < 100:
                ev.append(Evidence("new_package", f"Package '{name}' is new with few downloads.", 30))
            if pkg.get("maintainer_changed_recently"):
                ev.append(Evidence("maintainer_change", f"Maintainer of '{name}' changed recently.", 40))
        return self.result(ev, ["Pin versions, verify hashes, and review new dependencies before install."] if ev else [])

    @staticmethod
    def _distance(a: str, b: str) -> int:
        """Edit distance where one adjacent transposition counts as 1
        (the classic typosquat: 'reqeusts' for 'requests')."""
        if abs(len(a) - len(b)) > 1:
            return 9
        diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        if len(diffs) == 2 and diffs[1] == diffs[0] + 1:
            i = diffs[0]
            if a[i] == b[i + 1] and a[i + 1] == b[i]:
                return 1
        return len(diffs) + abs(len(a) - len(b))


class LogForensicsAgent(Agent):
    """Mission: reconstruct an attacker-agent campaign from the protected site's own logs."""
    agent_id, name_en, name_ar = "08-log-forensics", "Log Forensics Analyst", "محلّل سجلات الأدلة"
    category = "detection"

    def analyze(self, ctx: Context):
        if not ctx.log_lines:
            return self.no_input("log lines")
        ev = []
        joined = "\n".join(ctx.log_lines)
        failures = len(find_all(r"(failed login|authentication failure|401|403)", joined))
        if failures >= 20:
            ev.append(Evidence("auth_failures", f"{failures} authentication failures in the window.", 50))
        errors = len(find_all(r"\b5\d\d\b", joined))
        if ctx.log_lines and errors / len(ctx.log_lines) > 0.3:
            ev.append(Evidence("error_spike", f"{errors} server errors ({errors/len(ctx.log_lines):.0%} of lines).", 35))
        if re.search(r"(log (cleared|deleted)|history -c|wevtutil cl)", joined, re.I):
            ev.append(Evidence("log_tampering", "Log-clearing command observed.", 65))
        ips = set(find_all(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", joined))
        if len(ips) >= 25:
            ev.append(Evidence("ip_fanout", f"{len(ips)} distinct source IPs in the window.", 30))
        return self.result(ev, ["Preserve logs off-host and correlate with identity events."] if ev else [])


class HoneypotAgent(Agent):
    """Mission: trap attacker agents that touch decoys no legitimate visitor or agent should touch."""
    agent_id, name_en, name_ar = "09-honeypot", "Honeypot & Honeytoken Watch", "مراقب الفخاخ الرقمية"
    category = "detection"

    def analyze(self, ctx: Context):
        events = [e for e in ctx.events if e.get("type") in ("honeypot", "honeytoken")]
        if not events:
            return self.result([Evidence("no_honeypot_hit", "No honeypot/honeytoken interaction recorded.", 0)], score_override=0)
        ev = []
        for e in events:
            kind = e.get("type")
            ev.append(Evidence(kind, f"{kind} '{e.get('name', 'unnamed')}' touched by {e.get('source', 'unknown')}.", 85))
        return self.result(ev, ["Isolate the source; a honeytoken touch has no legitimate explanation."])
