# Threat model

## Mitigated

* Plaintext values in the encrypted vault file, source tree, CLI output, MCP responses, audit records, and ordinary error messages.
* Accidental `printenv`, `echo`, HTTP echo, URL encoding, or base64 output from a child process, including captured stderr.
* Unauthorized command/domain use when a secret has allowlists or confirmation enabled.
* Undetected audit tampering within the append-only JSONL sequence through the previous-hash chain.
* Accidental inheritance of unrelated environment variables when `exec` uses its explicit env allowlist.

## Not mitigated

* A fully compromised host, administrator, debugger, or malicious process running as the same user can inspect process environment or memory.
* The child command can intentionally exfiltrate a secret to a permitted network target or encode it in timing, size, or other side channels.
* A model can request a legitimate operation that returns business data. Domain allowlists reduce, but do not eliminate, this risk.
* Clipboard, terminal scrollback, shell tracing, crash dumps, and third-party tools outside the broker's capture path.
* DPAPI protects the stored unlock blob for the current Windows user. It does not protect a logged-in account from a same-user process or make the blob portable.

The broker never claims that environment injection makes a hostile child safe. Use short-lived credentials, narrow scopes, and OS isolation for hostile workloads.
