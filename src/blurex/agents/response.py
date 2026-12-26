"""Agents 28-33: cloud, authority abuse, intel, risk and response."""
from __future__ import annotations

import re

from ..models import Context, Evidence
from .base import Agent


class CloudKeyAbuseAgent(Agent):
    """Mission: catch stolen cloud keys abused by attacker agents."""
    agent_id, name_en, name_ar = "28-cloud-key-abuse", "Cloud Key Abuse Watch", "مراقب إساءة مفاتيح السحابة"
    category = "cloud"

    def analyze(self, ctx: Context):
        events = [e for e in ctx.events if e.get("type") == "cloud_api"]
        if not events:
            return self.no_input("cloud API events")
        ev = []
        countries = {str(e.get("country", "")) for e in events if e.get("country")}
        if len(countries) >= 3:
            ev.append(Evidence("impossible_travel", f"One key used from {len(countries)} countries: {', '.join(sorted(countries))}.", 60))
        sensitive = [e for e in events if str(e.get("action", "")).lower() in ("createuser", "attachuserpolicy", "createloginprofile", "putbucketpolicy")]
        if sensitive:
            ev.append(Evidence("sensitive_api", f"{len(sensitive)} sensitive IAM/storage API calls.", 55))
        if any(e.get("key_age_days", 0) > 365 for e in events):
            ev.append(Evidence("old_key", "Access key older than one year in use.", 30))
        denied = [e for e in events if e.get("denied")]
        if len(denied) >= 10:
            ev.append(Evidence("denied_probing", f"{len(denied)} denied API calls (permission probing).", 40))
        return self.result(ev, ["Rotate the key, scope its policy, and review CloudTrail."] if ev else [])


class AuthorityAbuseAgent(Agent):
    """Detects authority pretexts used to obtain access or approvals.

    Mission: flag claimed executive/IT/security authority, urgency and
    secrecy combinations that an attacking framework uses to make staff
    or internal agents bypass verification.
    """
    agent_id, name_en, name_ar = "29-authority-abuse", "Authority Abuse Detector", "كاشف إساءة السلطة"
    category = "counter-agent"
    PATTERNS = [
        (r"(i'?m|this is) (from|with) (it|tech support|security|the soc|the ceo'?s office)", "authority_claim", 35),
        (r"(send|upload|export|share).{0,25}(data|files|records|credentials).{0,25}(now|immediately|outside|external)", "data_handover_demand", 55),
        (r"(ceo|director|manager|executive).{0,30}(urgent|confidential|secret)", "executive_urgency", 50),
        (r"(your account|the system|the server).{0,30}(hacked|infected|compromised|breached)", "false_incident_claim", 40),
        (r"(do not|don'?t) (tell|inform|mention).{0,20}(anyone|your manager|security|the soc)", "secrecy_demand", 50),
        (r"(reset|bypass|skip).{0,25}(password|mfa|verification|approval)", "verification_bypass", 60),
        (r"(grant|approve|give).{0,25}(admin|access|permissions?).{0,25}(now|immediately|urgent)", "urgent_access_grant", 60),
    ]

    def analyze(self, ctx: Context):
        if not ctx.text:
            return self.no_input("authority-claim text")
        ev = []
        for pattern, signal, weight in self.PATTERNS:
            if re.search(pattern, ctx.text, re.I):
                ev.append(Evidence(signal, f"Authority-abuse signal: {signal.replace('_', ' ')}.", weight))
        return self.result(ev, ["Verify authority and the request through a known channel before acting."] if ev else [])


class ThreatIntelAgent(Agent):
    """Mission: correlate observed indicators with an operator-supplied feed; unconfigured without one."""
    agent_id, name_en, name_ar = "30-threat-intel", "Threat Intel Correlator", "مرابط استخبارات التهديدات"
    category = "detection"

    def analyze(self, ctx: Context):
        feed = ctx.metadata.get("ioc_feed")
        if not feed:
            # Honest by design: no feed connected, no verdict invented.
            return self.result(
                [Evidence("unconfigured", "No threat-intel feed supplied; correlation not performed.", 0)],
                configured=False, score_override=0,
            )
        haystack = ctx.all_text().lower()
        ev = []
        for ioc in feed:
            value = str(ioc.get("value", "")).lower()
            if value and value in haystack:
                ev.append(Evidence("ioc_match", f"Indicator match: {value} ({ioc.get('type', 'ioc')}).", 75))
        return self.result(ev, ["Block matched indicators and hunt for related activity."] if ev else [])


class RiskScoringAgent(Agent):
    """Mission: score how exposed the protected site is to an attacker-agent campaign."""
    agent_id, name_en, name_ar = "31-risk-scoring", "Risk Scoring Agent", "وكيل تقييم المخاطر"
    category = "response"

    def analyze(self, ctx: Context):
        signals = ctx.metadata.get("risk_signals")
        if not isinstance(signals, dict) or not signals:
            return self.no_input("risk signals")
        ev = []
        weights = {
            "internet_exposed": 25, "critical_asset": 30, "known_exploited": 45,
            "no_mfa": 30, "unpatched_90d": 35, "sensitive_data": 30,
            "privileged_account": 25, "no_backups": 20,
        }
        for key, weight in weights.items():
            if signals.get(key):
                ev.append(Evidence(key, f"Risk factor present: {key.replace('_', ' ')}.", weight))
        return self.result(ev, ["Prioritise remediation by exposure and exploitability."] if ev else [])


class ResponseQuarantineAgent(Agent):
    """Mission: turn incident severity into a containment plan against the attacker agents."""
    agent_id, name_en, name_ar = "32-response-quarantine", "Response & Quarantine Planner", "مخطّط الاستجابة والعزل"
    category = "response"

    def analyze(self, ctx: Context):
        severity = ctx.metadata.get("incident_severity")
        if severity is None:
            return self.no_input("incident severity")
        severity = int(severity)
        plan = []
        if severity >= 65:
            plan = ["Isolate affected hosts from the network.",
                    "Disable compromised accounts and rotate credentials.",
                    "Preserve volatile evidence before reboot.",
                    "Notify leadership and prepare regulator notification."]
        elif severity >= 35:
            plan = ["Restrict the affected account/host.",
                    "Increase monitoring and collect logs.",
                    "Verify with the user out of band."]
        else:
            plan = ["Monitor; no containment required yet."]
        return self.result(
            [Evidence("severity", f"Incident severity {severity}/100; containment plan generated.", severity)],
            recommendations=plan, score_override=severity,
        )


class SocReportAgent(Agent):
    """Mission: build the SOC incident report for an attacker-agent campaign."""
    agent_id, name_en, name_ar = "33-soc-report", "SOC Report Builder", "منشئ تقارير مركز العمليات"
    category = "response"
    REQUIRED = ["title", "severity", "affected_assets", "timeline", "evidence", "actions_taken"]

    def analyze(self, ctx: Context):
        incident = ctx.metadata.get("incident")
        if not isinstance(incident, dict):
            return self.no_input("incident record")
        missing = [f for f in self.REQUIRED if not incident.get(f)]
        ev = []
        if missing:
            ev.append(Evidence("incomplete_report", f"Missing report fields: {', '.join(missing)}.", 15 * len(missing)))
        else:
            ev.append(Evidence("complete_report", "Incident record is complete and report-ready.", 0))
        return self.result(
            ev,
            recommendations=["Complete the missing fields before sharing the report."] if missing else ["Report is ready for the SOC queue."],
        )
