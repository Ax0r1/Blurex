# Incident Response

Runbook for the operator running Blurex in front of a site. Blurex is
a defensive tool, not an incident-response service: it produces
evidence and enforcement, the operator owns decisions, communication
and any legal notification duties. Nothing here is a certification or
a guarantee of outcome.

## Principles

1. **Protect legitimate visitors first.** If enforcement is hurting
   real users, step the mode down (enforcement →
   controlled_enforcement → detection → monitor) before debugging.
   A false-positive outage is an incident too.
2. **Evidence before verdicts.** Every block carries a decision trace
   (rule ids, mode, offences). Work from traces, not impressions.
3. **Intel is advisory.** A threat-intel match alone never blocks and
   never proves compromise; corroborate with deterministic evidence.
4. **AI rules stay inert until a human approves them** and they pass
   the regression gate (`blurex.rule_lifecycle`). Do not shortcut
   this during an incident; use shadow mode to observe a candidate
   rule against live traffic instead.

## Severity guide

| Severity | Signal | First move |
|---|---|---|
| Critical | Confirmed compromise indicators at the origin; mass blocking of legitimate users | Step mode down if users are harmed; isolate origin per your own IR plan; preserve events |
| High | Sustained attack campaign (many sources, distributed enumeration/probing offences); jailbreak attempts against the model layer | Confirm mode is enforcing; review duel assignments and ban list; check origin logs for anything that got through before enforcement |
| Medium | Scanner/recon bursts, sensitive-path probes, API-recon | Usually absorbed; review weekly for pattern change |
| Low | Isolated missing-user-agent or rate-limit events | No action; watch trend |

## Playbooks

### 1. Legitimate users are being blocked

1. Step the WAF mode down one level immediately; note the time.
2. Pull recent events and group by enforced rule id. Identify the
   rule and the exact offence label.
3. Check whether a recently activated lifecycle rule is responsible;
   if so, deprecate it (or roll back to the previous version, which
   re-enters approval + regression before it can enforce again).
4. Unban affected sources with the owner token; verify the owner
   allowlist still contains your own addresses so you cannot lock
   yourself out.
5. Add the legitimate request shape to the regression benign set
   before re-activating anything, and to the lab evaluation set if it
   is a general pattern.
6. Step the mode back up only after shadow/detection shows the
   false positives are gone.

### 2. Active attack campaign

1. Confirm enforcement mode and that bans are being recorded.
2. Review the 2-to-1 duel assignments to see which attacker roles
   are profiled; treat the profile as a hypothesis, not proof.
3. Check the origin for successful requests from attacking sources
   *before* the first block — Blurex cannot retroactively undo a
   request that reached the origin.
4. If the campaign rotates IPs, look for distributed-enumeration /
   distributed-probing offences rather than single-IP volume.
5. Import any fresh indicators your intel provider issued as an
   offline STIX bundle; remember matches are advisory and need
   corroboration.
6. Do not retaliate, scan back, or contact attacking infrastructure.
   Blurex is defensive only; keep it that way.

### 3. Suspected origin compromise

Blurex is not a host forensic tool. Preserve Blurex events (export
with a named purpose; see `docs/PRIVACY.md`), then follow your own
host/IR process: isolate, snapshot, rotate credentials and keys —
including any model-provider key Blurex used — and rebuild from
known-good media. Virtual patches can shield a known exposed point
at the edge while you fix the origin, but they are a temporary
measure, not a fix.

### 4. Model endpoint problems

The deterministic core protects without a model. If the configured
endpoint is down, misbehaving, or returning malformed responses,
model-backed analysis reports unconfigured/fails closed rather than
inventing a verdict; WAF enforcement is unaffected. Rotate the key
if exposure is suspected; keys live only in environment variables,
never in code, logs or reports.

### 5. Poisoned or stale threat intel

1. Identify the source from indicator provenance.
2. Purge that source's indicators (expiry also removes them
   automatically; revoked/expired records are rejected at import).
3. Because intel never blocks alone, impact should be limited to
   advisory weight — verify no rule was created solely from the bad
   feed; if one was, deprecate it and re-run its regression gate
   with benign cases from the affected population.

## Evidence handling

- Export events with `privacy.export_events` and a named purpose;
  keep the manifest with the export.
- Record mode changes, rule activations/rollbacks and unbans with
  actor and time — the lifecycle history does this for rules; do the
  same in your incident log for mode and ban actions.
- Hash exported evidence files (SHA-256) at collection time if they
  may be needed later.

## After the incident

1. Add missed attack shapes to the lab evaluation set
   (`eval/accuracy.py`) and benign shapes that were blocked to its
   benign set; re-run and record the numbers honestly.
2. Any new detection rule goes through the full lifecycle:
   discovery → review → shadow → human approval → regression gate →
   active. Incident pressure is not a reason to skip the gate.
3. Review retention: incident evidence you must keep longer should
   be exported deliberately, not kept by disabling expiry.
4. Write down what Blurex did not see. The gap list is the most
   valuable output of an incident.
