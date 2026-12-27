# BLOREX Endpoint Security

Optional and off by default; TOML [endpoint] config; plaintext
api_key in config refused (env var or owner-only key file only);
https required except loopback; timeout + bounded retries; usage
and failures recorded; key redacted from output/errors. Model output
is untrusted data: instruction-like content is flagged, the result
becomes an ai_advisory event with no authority. Endpoint failure
records an event and local Core/Sentinel/Intelligence/Policy keep
running offline. No live provider was called in Phase 2 tests
(fake transports only): live-provider behaviour NOT TESTED.
