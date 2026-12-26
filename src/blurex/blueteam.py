"""Senior Blue Team: hardening assessment, NOT penetration testing.

A Blue Team manager coordinates eleven senior specialists, each carrying
a standards discipline (NIST CSF 2.0, OWASP, CIS Controls v8.1, MITRE
ATT&CK defensive mapping). They review the owner-site audit findings
(read-only, owner-authorized; see audit.py), add their own safe
hardening checks, and the manager deduplicates, prioritizes and emits
a phased hardening plan for the system administrator.

Defensive only: no exploitation, no credential guessing, no scanning
of third parties. Anything that cannot be proven read-only is reported
as a manual check, never as a confirmed weakness. The 33-agent fleet
stays as it is; the Blue Team sits above the audit and consumes its
findings plus deployment context (geo-fence, owner settings).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable

from .audit import (SEVERITY_ORDER, AuditResponse, Fetcher, Finding,
                    _finding, audit_site, self_audit)

# ----------------------------------------------------------------------
# Standards knowledge each specialist carries
# ----------------------------------------------------------------------

STANDARDS = {
    "nist_csf": "NIST CSF 2.0",
    "owasp": "OWASP (Top 10 / ASVS / API Security / Secure Headers)",
    "cis": "CIS Controls v8.1",
    "mitre": "MITRE ATT&CK (defensive mapping)",
}

# finding-id prefix -> standard references (control-level, defensive)
_CONTROL_MAP: list[tuple[str, dict[str, str]]] = [
    ("plain-http", {"nist_csf": "PR.DS-02", "cis": "3.10", "owasp": "A02 Cryptographic Failures"}),
    ("tls-", {"nist_csf": "PR.DS-02", "cis": "3.10", "owasp": "A02 Cryptographic Failures"}),
    ("missing-hsts", {"nist_csf": "PR.DS-02", "owasp": "Secure Headers: HSTS"}),
    ("missing-", {"nist_csf": "PR.PS-01", "owasp": "Secure Headers", "cis": "3.3"}),
    ("cookie-flags-", {"nist_csf": "PR.AA-01", "owasp": "ASVS 3 Session Management", "cis": "3.3"}),
    ("version-disclosure", {"nist_csf": "ID.RA-01", "cis": "7.1", "owasp": "A05 Security Misconfiguration"}),
    ("exposed-", {"nist_csf": "PR.AC-01/PR.DS-01", "cis": "3.3/5.4", "owasp": "A01 Broken Access Control",
                  "mitre": "T1083 File and Directory Discovery"}),
    ("listing-", {"nist_csf": "PR.AC-01", "cis": "3.3", "owasp": "A05 Security Misconfiguration",
                  "mitre": "T1083 File and Directory Discovery"}),
    ("cors-", {"nist_csf": "PR.AC-01", "owasp": "A01 Broken Access Control / API8 Misconfiguration"}),
    ("form-no-csrf", {"nist_csf": "PR.AC-01", "owasp": "A01 Broken Access Control (CSRF)"}),
    ("login-rate-limit", {"nist_csf": "PR.AA-01", "cis": "5.4/6.2", "owasp": "A07 Identification and Authentication Failures",
                          "mitre": "T1110 Brute Force"}),
    ("id-enumeration-", {"nist_csf": "PR.AC-01", "cis": "3.3/6.1", "owasp": "API1 Broken Object Level Authorization",
                         "mitre": "T1087 Account Discovery"}),
    ("error-leakage", {"nist_csf": "PR.PS-01", "owasp": "A05 Security Misconfiguration", "cis": "3.3"}),
    ("blurex-", {"nist_csf": "GV.SC/PR.AC-01", "cis": "5.4/6.2"}),
    ("no-security-txt", {"nist_csf": "GV.OC/ID.IM-01", "cis": "17.1"}),
    ("robots-sensitive", {"nist_csf": "ID.RA-01", "owasp": "A05 Security Misconfiguration"}),
    ("cache-login", {"nist_csf": "PR.DS-01", "owasp": "ASVS 8 Data Protection"}),
]


def control_refs(finding_id: str) -> dict[str, str]:
    refs: dict[str, str] = {}
    for prefix, mapping in _CONTROL_MAP:
        if finding_id.startswith(prefix):
            for key, value in mapping.items():
                refs.setdefault(key, value)
    return refs


@dataclass
class BlueFinding:
    finding: Finding
    agents: list[str] = field(default_factory=list)
    standards: dict[str, str] = field(default_factory=dict)
    priority: int = 0  # 0..100, manager-assigned

    def to_dict(self) -> dict[str, Any]:
        data = self.finding.to_dict()
        data.update({"blue_agents": self.agents,
                     "standards": self.standards,
                     "priority": self.priority})
        return data


@dataclass
class Specialist:
    agent_id: str
    name_en: str
    name_ar: str
    discipline_en: str
    standards: tuple[str, ...]
    # finding-id prefixes this specialist owns
    owns: tuple[str, ...]
    check: Callable[["BlueContext"], list[Finding]] | None = None


@dataclass
class BlueContext:
    fetch: Fetcher | None
    findings: list[Finding]
    deployment: dict[str, Any] = field(default_factory=dict)

    def by_prefix(self, *prefixes: str) -> list[Finding]:
        return [f for f in self.findings
                if any(f.finding_id.startswith(p) for p in prefixes)]


def _manual(fid: str, ten: str, tar: str, evidence: str,
            ren: str, rar: str) -> Finding:
    return _finding(fid, "info", ten, tar, evidence,
                    "Cannot be proven by a read-only hardening check; "
                    "the administrator must confirm it.",
                    "لا يمكن إثباته بفحص تقوية للقراءة فقط؛ يجب أن يؤكده المسؤول.",
                    ren, rar, confidence="manual-check")


# --- specialists' own safe hardening checks (read-only, owner site) ---

def _check_security_txt(ctx: BlueContext) -> list[Finding]:
    if ctx.fetch is None:
        return []
    resp = ctx.fetch("GET", "/.well-known/security.txt")
    if resp.status == 200 and b"Contact:" in resp.body:
        return []
    return [_finding(
        "no-security-txt", "info",
        "No security.txt disclosure contact published",
        "لا يوجد ملف security.txt لجهة اتصال الإفصاح الأمني",
        "GET /.well-known/security.txt did not return a Contact",
        "Researchers who find a weakness have no official channel to report it.",
        "لا يملك الباحثون الذين يجدون نقطة ضعف قناة رسمية للإبلاغ.",
        "Publish /.well-known/security.txt with a monitored Contact address.",
        "انشر /.well-known/security.txt مع عنوان اتصال مراقب.",
        confidence="likely")]


def _check_robots(ctx: BlueContext) -> list[Finding]:
    if ctx.fetch is None:
        return []
    resp = ctx.fetch("GET", "/robots.txt")
    if resp.status != 200:
        return []
    body = resp.body.decode("utf-8", "replace")
    leaked = [p for p in ("/admin", "/backup", "/.env", "/private",
                          "/internal", "/config")
              if re.search(rf"Disallow:\s*{re.escape(p)}", body, re.I)]
    if not leaked:
        return []
    return [_finding(
        "robots-sensitive-paths", "low",
        "robots.txt advertises sensitive paths",
        "ملف robots.txt يعلن عن مسارات حساسة",
        "Disallow entries name: " + ", ".join(sorted(set(leaked))),
        "robots.txt is public; listing sensitive paths hands attackers a map.",
        "ملف robots.txt عام؛ وذكر المسارات الحساسة يمنح المهاجمين خريطة.",
        "Remove sensitive paths from robots.txt; protect them with authentication instead.",
        "احذف المسارات الحساسة من robots.txt واحمها بالمصادقة بدلاً من ذلك.",
        confidence="likely")]


def _check_login_cache(ctx: BlueContext) -> list[Finding]:
    if ctx.fetch is None:
        return []
    resp = ctx.fetch("GET", "/login")
    if resp.status != 200:
        return []
    cache = resp.headers.get("cache-control", "").lower()
    if "no-store" in cache:
        return []
    return [_finding(
        "cache-login-page", "low",
        "Login page is cacheable (no Cache-Control: no-store)",
        "صفحة تسجيل الدخول قابلة للتخزين المؤقت (لا يوجد no-store)",
        f"GET /login Cache-Control: {cache or '(absent)'}",
        "Shared caches/browsers may retain authenticated page content.",
        "قد تحتفظ ذاكرات التخزين المشتركة والمتصفحات بمحتوى الصفحات المصادق عليها.",
        "Send Cache-Control: no-store on login and authenticated pages.",
        "أرسل Cache-Control: no-store على صفحات الدخول والصفحات المصادق عليها.",
        confidence="likely")]


def _check_soc(ctx: BlueContext) -> list[Finding]:
    return [_manual(
        "soc-logging-manual", "Confirm centralized logging and alerting",
        "تأكد من التسجيل المركزي والتنبيه",
        "Read-only check cannot see the owner's log pipeline",
        "Ship origin + Blurex logs to a SIEM, alert on bans, jailbreak "
        "attempts and audit findings (CIS 8, NIST DE.CM).",
        "أرسل سجلات الخادم وBlurex إلى SIEM ونبّه عند الحظر ومحاولات "
        "كسر الحماية ونتائج التدقيق (CIS 8 وNIST DE.CM).")]


def _check_ir(ctx: BlueContext) -> list[Finding]:
    out = [_manual(
        "ir-plan-manual", "Confirm incident-response plan and tested backups",
        "تأكد من خطة الاستجابة للحوادث والنسخ الاحتياطي المختبر",
        "Read-only check cannot see IR readiness",
        "Keep a written IR plan, tested offline backups and a restore "
        "drill (NIST RS/RC, CIS 10/11/17).",
        "احتفظ بخطة استجابة مكتوبة ونسخ احتياطي غير متصل مختبر وتدريب "
        "استعادة (NIST RS/RC وCIS 10/11/17).")]
    if ctx.by_prefix("exposed-backup"):
        out.append(_finding(
            "backup-exposed-ir", "critical",
            "Backup file exposed: treat as a live incident",
            "ملف نسخ احتياطي مكشوف: تعامل معه كحادث حي",
            "Audit confirmed a publicly reachable backup",
            "Anyone may already hold a copy of the database.",
            "قد يملك أي شخص نسخة من قاعدة البيانات بالفعل.",
            "Remove it now, rotate every secret inside it, and review "
            "access logs for downloads (NIST RS.MA).",
            "احذفه الآن وبدّل كل سرّ فيه وراجع سجلات الوصول بحثاً عن "
            "تنزيلات (NIST RS.MA)."))
    return out


def _check_geofence(ctx: BlueContext) -> list[Finding]:
    dep = ctx.deployment
    if dep.get("geofence_enabled"):
        if not dep.get("geo_db_fresh", True):
            return [_manual(
                "geo-db-stale-manual", "Geo-fence IP database may be stale",
                "قد تكون قاعدة بيانات IP للحصار الجغرافي قديمة",
                "Deployment context flags the geo feed as not fresh",
                "Refresh the IP/ASN feed on a schedule; stale data lets "
                "VPN exits through and can fence out real visitors.",
                "حدّث موجز IP/ASN دورياً؛ البيانات القديمة تمرّر مخارج "
                "VPN وقد تحجب زواراً حقيقيين.")]
        return []
    return [_manual(
        "geofence-off-manual", "Geo-fence is off (owner decision)",
        "الحصار الجغرافي متوقف (قرار المالك)",
        "Deployment context: geofence_enabled=false",
        "If the audience is one country, enable the geo-fence with a "
        "fresh IP feed; foreign and high-confidence VPN exits then get "
        "a plain 404. Leave off for a global audience.",
        "إذا كان الجمهور في بلد واحد فعّل الحصار الجغرافي بموجز IP "
        "حديث؛ عندها يحصل الأجانب ومخارج VPN عالية الثقة على 404 "
        "عادية. اتركه متوقفاً لجمهور عالمي.")]


def _check_privacy(ctx: BlueContext) -> list[Finding]:
    out = []
    if ctx.by_prefix("id-enumeration-"):
        out.append(_finding(
            "privacy-record-exposure", "high",
            "Personal records exposed by enumerable IDs (privacy impact)",
            "سجلات شخصية مكشوفة بمعرفات قابلة للتعداد (أثر على الخصوصية)",
            "Audit proved unauthenticated record enumeration",
            "Names/emails of every record can be harvested; this is a "
            "personal-data breach pattern, not only a technical bug.",
            "يمكن حصد أسماء وبريد كل سجل؛ هذا نمط اختراق بيانات شخصية "
            "وليس مجرد خلل تقني.",
            "Close enumeration, assess what was accessed, and follow "
            "your data-protection notification duties (NIST PR.DS).",
            "أغلق التعداد وقيّم ما تم الوصول إليه واتبع واجبات الإخطار "
            "لحماية البيانات (NIST PR.DS).", confidence="likely"))
    return out


SPECIALISTS: list[Specialist] = [
    Specialist("BT-01", "Hardening Architect", "مهندس التقوية",
               "Architecture & attack-surface reduction",
               ("nist_csf", "cis"),
               ("plain-http", "version-disclosure", "listing-", "exposed-"),
               _check_robots),
    Specialist("BT-02", "Headers & TLS Specialist", "أخصائي الترويسات وTLS",
               "Transport and browser hardening",
               ("owasp", "nist_csf"),
               ("missing-", "tls-", "plain-http")),
    Specialist("BT-03", "Authentication & Session Specialist",
               "أخصائي المصادقة والجلسات", "Identity, session, CSRF",
               ("owasp", "nist_csf", "cis"),
               ("cookie-flags-", "form-no-csrf", "login-rate-limit"),
               _check_login_cache),
    Specialist("BT-04", "Access Control Specialist", "أخصائي التحكم بالوصول",
               "Authorization and exposed surfaces",
               ("owasp", "cis"),
               ("id-enumeration-", "exposed-", "listing-")),
    Specialist("BT-05", "API Security Specialist", "أخصائي أمن API",
               "API authorization, CORS, error handling",
               ("owasp",),
               ("id-enumeration-", "cors-", "error-leakage", "exposed-actuator")),
    Specialist("BT-06", "Logging & SOC Specialist", "أخصائي السجلات وSOC",
               "Detection engineering and monitoring",
               ("nist_csf", "cis", "mitre"),
               ("error-leakage",), _check_soc),
    Specialist("BT-07", "Incident Response Specialist",
               "أخصائي الاستجابة للحوادث", "Response, recovery, backups",
               ("nist_csf", "cis"),
               ("exposed-backup",), _check_ir),
    Specialist("BT-08", "Geo-fence & Anti-VPN Specialist",
               "أخصائي الحصار الجغرافي ومكافحة VPN",
               "Country fencing and VPN/proxy unmasking",
               ("nist_csf",), (), _check_geofence),
    Specialist("BT-09", "Counter-Agent Specialist",
               "أخصائي مكافحة وكلاء الهجوم",
               "Defense against human and AI-agent attack teams",
               ("mitre", "nist_csf"),
               ("exposed-", "version-disclosure", "listing-",
                "id-enumeration-")),
    Specialist("BT-10", "Privacy & Data Specialist",
               "أخصائي الخصوصية والبيانات", "Personal-data protection",
               ("nist_csf", "owasp"),
               ("cookie-flags-", "cors-", "id-enumeration-"),
               _check_privacy),
    Specialist("BT-11", "Standards Compliance Auditor",
               "مدقق الامتثال للمعايير",
               "NIST CSF 2.0 / CIS / OWASP control mapping",
               ("nist_csf", "cis", "owasp"), ("blurex-",),
               _check_security_txt),
]

MANAGER = Specialist(
    "BT-00", "Blue Team Manager", "مدير الفريق الأزرق",
    "Coordination, prioritization, final report to the administrator",
    ("nist_csf", "cis", "owasp", "mitre"), ())


@dataclass
class HardeningPlan:
    site: str
    findings: list[BlueFinding]
    phases: dict[str, list[str]]  # phase -> finding ids
    posture_score: int            # 0..100, higher = harder
    coverage: dict[str, int]      # standard -> findings mapped
    team: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {"site": self.site,
                "posture_score": self.posture_score,
                "coverage": self.coverage,
                "phases": self.phases,
                "team": self.team,
                "findings": [f.to_dict() for f in self.findings]}


_SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 7,
                    "low": 3, "info": 0}
_CONFIDENCE_FACTOR = {"confirmed": 1.0, "likely": 0.7,
                      "manual-check": 0.0}


def run_blue_team(fetch: Fetcher | None = None, use_tls: bool = False,
                  tls_info: dict[str, Any] | None = None,
                  deployment: dict[str, Any] | None = None,
                  site: str = "owner-site",
                  audit_findings: list[Finding] | None = None,
                  env: dict[str, str] | None = None) -> HardeningPlan:
    """Manager-led hardening assessment of the owner's own site.

    Reuses the read-only audit (or supplied findings), lets each senior
    specialist claim and extend findings in their discipline, then the
    manager deduplicates, scores, phases and reports.
    """
    if audit_findings is None:
        if fetch is None:
            raise ValueError("blue team needs a fetcher or audit findings")
        audit_findings = audit_site(fetch, use_tls, tls_info) \
            + self_audit(env)
    ctx = BlueContext(fetch=fetch, findings=list(audit_findings),
                      deployment=deployment or {})

    merged: dict[str, BlueFinding] = {}

    def add(finding: Finding, agent_id: str) -> None:
        entry = merged.get(finding.finding_id)
        if entry is None:
            entry = BlueFinding(finding=finding,
                                standards=control_refs(finding.finding_id))
            merged[finding.finding_id] = entry
        if agent_id not in entry.agents:
            entry.agents.append(agent_id)
        # keep the strongest severity/confidence seen for a duplicate
        if SEVERITY_ORDER[finding.severity] < \
                SEVERITY_ORDER[entry.finding.severity]:
            entry.finding = finding

    for specialist in SPECIALISTS:
        for finding in ctx.by_prefix(*specialist.owns) \
                if specialist.owns else []:
            add(finding, specialist.agent_id)
        if specialist.check is not None:
            for finding in specialist.check(ctx):
                add(finding, specialist.agent_id)
    # Nothing from the audit is dropped: unclaimed findings go to the
    # architect, so the manager's report is complete.
    for finding in audit_findings:
        if finding.finding_id not in merged:
            add(finding, "BT-01")

    findings = list(merged.values())
    for entry in findings:
        f = entry.finding
        entry.priority = min(100, round(
            _SEVERITY_WEIGHT[f.severity] * 4
            * _CONFIDENCE_FACTOR[f.confidence]
            + (10 if f.virtual_patch else 0)))
    findings.sort(key=lambda e: (-e.priority,
                                 SEVERITY_ORDER[e.finding.severity],
                                 e.finding.finding_id))

    phases: dict[str, list[str]] = {"phase_0_immediate": [],
                                    "phase_1_this_week": [],
                                    "phase_2_this_month": [],
                                    "manual_checks": []}
    for entry in findings:
        f = entry.finding
        if f.confidence == "manual-check":
            phases["manual_checks"].append(f.finding_id)
        elif f.severity in ("critical", "high"):
            phases["phase_0_immediate"].append(f.finding_id)
        elif f.severity == "medium":
            phases["phase_1_this_week"].append(f.finding_id)
        else:
            phases["phase_2_this_month"].append(f.finding_id)

    penalty = sum(_SEVERITY_WEIGHT[e.finding.severity]
                  * _CONFIDENCE_FACTOR[e.finding.confidence]
                  for e in findings)
    posture = max(0, min(100, round(100 - penalty)))

    coverage: dict[str, int] = {}
    for entry in findings:
        for key in entry.standards:
            coverage[key] = coverage.get(key, 0) + 1

    team = [{"agent_id": MANAGER.agent_id, "name_en": MANAGER.name_en,
             "name_ar": MANAGER.name_ar, "role": "manager",
             "discipline": MANAGER.discipline_en,
             "standards": [STANDARDS[s] for s in MANAGER.standards]}]
    team += [{"agent_id": s.agent_id, "name_en": s.name_en,
              "name_ar": s.name_ar, "role": "senior-specialist",
              "discipline": s.discipline_en,
              "standards": [STANDARDS[x] for x in s.standards],
              "findings_claimed": sum(1 for e in findings
                                      if s.agent_id in e.agents)}
             for s in SPECIALISTS]

    return HardeningPlan(site=site, findings=findings, phases=phases,
                         posture_score=posture, coverage=coverage,
                         team=team)


def render_blue_report(plan: HardeningPlan, lang: str = "en") -> str:
    ar = lang == "ar"
    lines = [f"# {'خطة تقوية الفريق الأزرق' if ar else 'Blue Team hardening plan'}"
             f" — {plan.site}", "",
             (f"درجة الصلابة: {plan.posture_score}/100" if ar else
              f"Hardening posture: {plan.posture_score}/100"),
             (f"الفريق: مدير + {len(plan.team) - 1} أخصائياً أول "
              "(تقوية دفاعية، ليست اختبار اختراق)" if ar else
              f"Team: manager + {len(plan.team) - 1} senior specialists "
              "(defensive hardening, not penetration testing)"), ""]
    phase_titles = {
        "phase_0_immediate": ("المرحلة ٠ — فوري" if ar else "Phase 0 — immediate"),
        "phase_1_this_week": ("المرحلة ١ — هذا الأسبوع" if ar else "Phase 1 — this week"),
        "phase_2_this_month": ("المرحلة ٢ — هذا الشهر" if ar else "Phase 2 — this month"),
        "manual_checks": ("فحوص يدوية للمسؤول" if ar else "Manual checks for the administrator"),
    }
    by_id = {e.finding.finding_id: e for e in plan.findings}
    for phase, ids in plan.phases.items():
        if not ids:
            continue
        lines += [f"## {phase_titles[phase]}", ""]
        for fid in ids:
            entry = by_id[fid]
            f = entry.finding
            refs = ", ".join(f"{STANDARDS[k]} {v}"
                             for k, v in entry.standards.items())
            lines += [
                f"### [{f.severity.upper()}] "
                f"{f.title_ar if ar else f.title_en}",
                f"- {'الأخصائيون' if ar else 'Specialists'}: "
                + ", ".join(entry.agents),
                f"- {'الدليل' if ar else 'Evidence'}: {f.evidence}",
                f"- {'الأثر' if ar else 'Impact'}: "
                f"{f.impact_ar if ar else f.impact_en}",
                f"- {'الإصلاح' if ar else 'Fix'}: "
                f"{f.remediation_ar if ar else f.remediation_en}",
            ]
            if refs:
                lines.append(f"- {'المعايير' if ar else 'Standards'}: {refs}")
            if f.virtual_patch:
                lines.append("- " + ("درع مؤقت عند الحافة حتى الإصلاح."
                                     if ar else
                                     "Temporary edge shield until fixed."))
            lines.append("")
    return "\n".join(lines)
