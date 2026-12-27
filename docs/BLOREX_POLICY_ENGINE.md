# BLOREX Policy Engine v2

Final decision authority; executes nothing in Phase 2.
L0 observe, L1 alert, L2 temporary-restrict proposal, L3 quarantine
proposal (serious + confirmed + trusted source only). Unverified
sources cap at alert; AI advisory caps at alert; dangerous actions
and admin/recovery targets require human approval. Every decision
records decision/policy id, policy version 2, event refs, evidence
digest, source trust, risk, confidence, reason, expiry, approval
requirement and status (proposed/expired). Expired decisions are
invalid. The engine never runs OS commands.
