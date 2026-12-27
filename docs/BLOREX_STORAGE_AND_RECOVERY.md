# Storage and Recovery
SQLite WAL + JSONL hash chain + HMAC checkpoint; flock writers;
retention prunes SQLite only, evidence never silently truncated;
backup_to copies db/jsonl/checkpoint with SHA-256 manifest, keys
excluded for separation (back up keys separately, owner-only);
verify_backup detects tampering; restore is verify-then-manual-copy
into a stopped daemon data dir (no silent overwrite).
