# BLOREX Event Authentication

Schema v2 separates claimed_actor from authenticated_actor and adds
source_id, source_type, trust_status, authentication_method,
integrity_status, received_at. Core resets sender-supplied trust
fields and assigns trust only after verification:
- local modules: per-module HMAC key (owner-only source_keys.json)
- external: HMAC envelope with nonce + expiry; replay and expired
  or bad-signature envelopes rejected and recorded as evidence
- IPC: Unix socket, kernel SO_PEERCRED pid/uid, uid allowlist
- AI: always ai_advisory, no authenticated actor, cannot upgrade
- otherwise: unverified
Authentication proves sender, not truth of content. A compromised
key or lying authenticated source can still send false events.
