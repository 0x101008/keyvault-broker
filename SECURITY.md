# Security

The vault payload is encrypted with AES-256-GCM. A random 128-bit salt and scrypt (N=32768, r=8, p=1) derive the 256-bit key from the master password. The vault and JSONL audit file are written with owner-only permissions where the platform supports them.

Only metadata leaves the `list_secrets` path. `run` and `http` redact exact values and URL/base64 forms before returning text. Commands are never echoed by the broker. Audit JSONL records operation, secret names, target, result, timestamp, `prev_hash`, and `hash`, never values.

Use long random values, separate secrets per harness, and allowlist commands/domains. Treat a child process as trusted to use the injected value. Rotate credentials after suspected compromise.
