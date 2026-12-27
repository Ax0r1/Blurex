# BLOREX Master Architecture
Sentinel(observe-only) -> signed events -> Core(trust assignment)
-> Storage(SQLite+JSONL hash chain+HMAC checkpoint)
-> Intelligence(local, trust-isolated) -> Policy v2(final authority)
-> Response(simulation+approval only in Alpha)
AgentGuard/Identity/WebGuard/FirewallObserver(read-only) feed events.
Endpoint Gateway optional advisory. Dashboard/CLI local, real data.
Standalone, offline-first, no central server, firewall never modified.
