# Security

The vault payload is encrypted with AES-256-GCM. A random 128-bit salt and scrypt (N=32768, r=8, p=1) derive the 256-bit key from the master password. The vault and JSONL audit file are written with owner-only permissions where the platform supports them.

Only metadata leaves the `list_secrets` path. `run` and `http` redact exact values and URL/base64/hex forms before returning text. Commands are never echoed by the broker. Audit JSONL records operation, secret names, target, result, timestamp, `prev_hash`, and `hash`, never values. `kv audit verify` recomputes every link and digest.

`kv doctor` checks decryption, owner-only permissions where supported, audit
integrity, and MCP importability. On Windows, `kv unlock --dpapi` can protect
the master password with current-user DPAPI. The DPAPI blob is optional and is
not portable to another user or machine.

Use long random values, separate secrets per harness, and allowlist commands/domains. Treat a child process as trusted to use the injected value. Rotate credentials after suspected compromise.
