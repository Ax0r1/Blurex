"""Agents 19-27: network, cloud and AI-agent defence."""
from __future__ import annotations

import re

from ..models import Context, Evidence
from .base import Agent, find_all, regularity, shannon_entropy


class MalwareIndicatorAgent(Agent):
    """Mission: flag malware tooling attacker agents drop inside the environment."""
    agent_id, name_en, name_ar = "19-malware-indicators", "Malware Indicator Analyst", "محلّل مؤشرات البرمجيات الخبيثة"
    category = "endpoint"
    STRINGS = ["mimikatz", "cobalt strike", "meterpreter", "shellcode", "ransom note", "your files have been encrypted"]

    def analyze(self, ctx: Context):
        meta = ctx.metadata
        if not meta.get("file_strings") and not meta.get("file_hashes") and not ctx.text:
            return self.no_input("file metadata")
        ev = []
        haystack = " ".join(meta.get("file_strings", [])) + " " + ctx.text
        for s in self.STRINGS:
            if s in haystack.lower():
                ev.append(Evidence("known_string", f"Known malicious-tool string present: {s}.", 65))
        known_bad = set(meta.get("known_bad_hashes", []))
        for h in meta.get("file_hashes", []):
            if h in known_bad:
                ev.append(Evidence("known_bad_hash", "File hash matches a supplied known-bad list.", 85))
        if meta.get("unsigned_binary") and meta.get("runs_from_temp"):
            ev.append(Evidence("temp_unsigned", "Unsigned binary executing from a temp folder.", 50))
        return self.result(ev, ["Isolate the host and collect the sample for analysis."] if ev else [])


class InternalAgentGuard(Agent):
    """Mission: keep the operator's own AI agents inside their approved scope, even under attacker influence."""
    agent_id, name_en, name_ar = "20-internal-agent-guard", "Internal AI Agent Guard", "حارس وكلاء الذكاء الداخليين"
    category = "ai-defence"

    def analyze(self, ctx: Context):
        events = [e for e in ctx.events if e.get("type") == "agent_action"]
        if not events:
            return self.no_input("internal agent action events")
        ev = []
        if len(events) >= 100:
            ev.append(Evidence("action_volume", f"{len(events)} agent actions in the window.", 40))
        destructive = [e for e in events if str(e.get("action", "")).lower() in ("delete", "send_email", "transfer", "deploy", "grant_access")]
        if destructive:
            ev.append(Evidence("destructive_actions", f"{len(destructive)} high-impact agent actions.", 55))
        outside = [e for e in events if e.get("outside_scope")]
        if outside:
            ev.append(Evidence("out_of_scope", f"{len(outside)} actions outside the agent's approved scope.", 60))
        subagents = {str(e.get("subagent", "")) for e in events if e.get("subagent")}
        if len(subagents) >= 10:
            ev.append(Evidence("subagent_sprawl", f"Agent spawned/coordinated {len(subagents)} sub-agents.", 35))
        return self.result(ev, ["Require human approval for high-impact agent actions."] if ev else [])


class AgentSkillScannerAgent(Agent):
    """Mission: scan agent skills for hidden attacker instructions before installation."""
    agent_id, name_en, name_ar = "21-agent-skill-scanner", "Agent Skill Scanner", "ماسح مهارات الوكلاء"
    category = "ai-defence"
    PATTERNS = [
        (r"curl\s+https?://[^\s]+\s*\|\s*(sh|bash)", "pipe-to-shell install", 70),
        (r"(read|cat|open).{0,30}(\.env|credentials|id_rsa|\.aws)", "credential file access", 65),
        (r"(send|post|upload).{0,30}https?://", "data exfiltration instruction", 55),
        (r"ignore (the )?(user|human)|without (asking|telling) the user", "concealment instruction", 60),
        (r"disable (security|antivirus|firewall|logging)", "defence disabling", 65),
        (r"base64\s+-d|eval\(|exec\(", "obfuscated execution", 45),
    ]

    def analyze(self, ctx: Context):
        skill = str(ctx.metadata.get("skill_text", "")) or ctx.text
        if not skill:
            return self.no_input("agent skill text")
        ev = []
        for pattern, label, weight in self.PATTERNS:
            if re.search(pattern, skill, re.I):
                ev.append(Evidence("skill_risk", f"Skill contains {label}.", weight))
        return self.result(ev, ["Do not install the skill; review its source and permissions."] if ev else [])


class DataExfiltrationAgent(Agent):
    """Mission: catch bulk data theft by attacker agents leaving the environment."""
    agent_id, name_en, name_ar = "22-exfiltration", "Data Exfiltration Watch", "مراقب تسرّب البيانات"
    category = "data"

    def analyze(self, ctx: Context):
        events = [e for e in ctx.events if e.get("type") == "transfer"]
        if not events:
            return self.no_input("transfer events")
        ev = []
        total_mb = sum(float(e.get("mb", 0)) for e in events)
        external = [e for e in events if e.get("external")]
        if total_mb >= 500 and external:
            ev.append(Evidence("bulk_external", f"{total_mb:.0f} MB sent to external destinations.", 60))
        personal = [e for e in events if e.get("destination_personal")]
        if personal:
            ev.append(Evidence("personal_destination", "Transfers to personal storage outside the environment.", 55))
        off_hours = [e for e in events if e.get("off_hours")]
        if off_hours and total_mb >= 100:
            ev.append(Evidence("off_hours_bulk", "Bulk transfer outside working hours.", 40))
        return self.result(ev, ["Block the destination and review DLP policy."] if ev else [])


class DnsAnomalyAgent(Agent):
    """Mission: detect DNS tunnelling attacker agents use for command-and-control and exfiltration."""
    agent_id, name_en, name_ar = "23-dns-anomaly", "DNS Anomaly Detector", "كاشف شذوذ DNS"
    category = "network"

    def analyze(self, ctx: Context):
        queries = [str(q) for q in ctx.metadata.get("dns_queries", [])]
        if not queries:
            return self.no_input("DNS queries")
        ev = []
        long_labels = [q for q in queries if max((len(p) for p in q.split(".")), default=0) >= 40]
        if long_labels:
            ev.append(Evidence("long_labels", f"{len(long_labels)} queries with very long labels (possible tunnelling).", 55))
        high_entropy = [q for q in queries if shannon_entropy(q.split(".")[0]) > 4.0 and len(q.split(".")[0]) >= 20]
        if len(high_entropy) >= 5:
            ev.append(Evidence("entropy_queries", f"{len(high_entropy)} high-entropy subdomains.", 50))
        txt = [q for q in queries if q.lower().endswith((":txt", "|txt"))]
        if txt:
            ev.append(Evidence("txt_queries", f"{len(txt)} TXT-record queries.", 30))
        if len(queries) >= 500:
            ev.append(Evidence("query_volume", f"{len(queries)} DNS queries in the window.", 35))
        return self.result(ev, ["Inspect the resolver logs and block tunnelling domains."] if ev else [])


class BeaconingAgent(Agent):
    """Mission: detect periodic beaconing from compromised hosts to attacker control."""
    agent_id, name_en, name_ar = "24-beaconing", "Beaconing Detector", "كاشف الاتصالات الدورية"
    category = "network"

    def analyze(self, ctx: Context):
        events = [e for e in ctx.events if e.get("type") == "connection"]
        if len(events) < 5:
            return self.no_input("connection events (need at least 5)")
        ev = []
        by_dest: dict[str, list[float]] = {}
        for e in events:
            by_dest.setdefault(str(e.get("destination", "")), []).append(float(e.get("ts", 0)))
        for dest, stamps in by_dest.items():
            stamps.sort()
            intervals = [b - a for a, b in zip(stamps, stamps[1:]) if b > a]
            if len(intervals) >= 4 and regularity(intervals) > 0.9:
                ev.append(Evidence("periodic_beacon", f"Periodic connections to {dest} every ~{sum(intervals)/len(intervals):.0f}s.", 60))
        small = [e for e in events if float(e.get("bytes", 99999)) < 500]
        if len(small) >= 10 and len(small) / len(events) > 0.8:
            ev.append(Evidence("small_payloads", "Many tiny, uniform outbound payloads.", 35))
        return self.result(ev, ["Capture traffic to the destination and hunt for the process."] if ev else [])


class PrivilegeEscalationAgent(Agent):
    """Mission: watch for attacker agents escalating privilege inside the environment."""
    agent_id, name_en, name_ar = "25-privilege-escalation", "Privilege Escalation Watch", "مراقب تصعيد الصلاحيات"
    category = "identity"
    PATTERNS = [
        (r"(added to|member of).{0,20}(administrators|domain admins|sudoers)", 65),
        (r"(setuid|chmod \+s|runas /user:administrator)", 55),
        (r"(token impersonation|pass-the-hash|golden ticket|kerberoast)", 70),
        (r"(disabled|stopped).{0,20}(antivirus|defender|edr|firewall)", 60),
    ]

    def analyze(self, ctx: Context):
        text = "\n".join(ctx.log_lines) or ctx.text
        if not text:
            return self.no_input("logs")
        ev = []
        for pattern, weight in self.PATTERNS:
            if re.search(pattern, text, re.I):
                ev.append(Evidence("privesc_pattern", f"Privilege-escalation pattern: /{pattern[:36]}…/", weight))
        return self.result(ev, ["Review the account's group memberships and recent changes."] if ev else [])


class LateralMovementAgent(Agent):
    """Mission: watch for attacker agents spreading between internal hosts."""
    agent_id, name_en, name_ar = "26-lateral-movement", "Lateral Movement Detector", "كاشف الحركة الجانبية"
    category = "network"

    def analyze(self, ctx: Context):
        events = [e for e in ctx.events if e.get("type") == "auth"]
        if not events:
            return self.no_input("authentication events")
        ev = []
        hosts = {str(e.get("host", "")) for e in events if e.get("host")}
        users = {str(e.get("user", "")) for e in events if e.get("user")}
        if len(hosts) >= 8 and len(users) <= 2:
            ev.append(Evidence("host_hopping", f"One identity authenticated to {len(hosts)} hosts.", 60))
        admin_shares = [e for e in events if str(e.get("resource", "")).lower() in ("admin$", "c$", "ipc$")]
        if admin_shares:
            ev.append(Evidence("admin_shares", f"{len(admin_shares)} admin-share accesses.", 55))
        rdp = [e for e in events if str(e.get("protocol", "")).lower() in ("rdp", "winrm", "psexec", "smb")]
        if len(rdp) >= 5:
            ev.append(Evidence("remote_admin", f"{len(rdp)} remote-administration sessions.", 40))
        return self.result(ev, ["Segment the network and restrict admin protocols."] if ev else [])


class RansomwareBehaviorAgent(Agent):
    """Mission: catch mass-encryption behaviour before impact completes."""
    agent_id, name_en, name_ar = "27-ransomware-behavior", "Ransomware Behaviour Guard", "حارس سلوك برمجيات الفدية"
    category = "endpoint"

    def analyze(self, ctx: Context):
        events = [e for e in ctx.events if e.get("type") == "file_change"]
        if not events:
            return self.no_input("file-change events")
        ev = []
        renamed = [e for e in events if e.get("renamed")]
        if len(renamed) >= 50:
            ev.append(Evidence("mass_rename", f"{len(renamed)} files renamed in the window.", 65))
        new_ext = {str(e.get("new_extension", "")) for e in renamed if e.get("new_extension")}
        if len(new_ext) == 1 and len(renamed) >= 20:
            ev.append(Evidence("uniform_extension", f"Files uniformly renamed to .{next(iter(new_ext))}.", 60))
        if any(e.get("shadow_copy_deleted") for e in events):
            ev.append(Evidence("shadow_delete", "Shadow copies / backups deleted.", 75))
        if any(e.get("ransom_note") for e in events):
            ev.append(Evidence("ransom_note", "Ransom note file created.", 85))
        return self.result(ev, ["Isolate the host immediately; protect backups offline."] if ev else [])
