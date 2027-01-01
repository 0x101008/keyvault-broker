# v0.2 delivery evidence

Date: 2027-01-01

## Automated checks

`python -m unittest discover -v` completed with **28 passed** and no failures.
Coverage includes encrypted round trips, wrong passwords, policy rejection,
TTL expiry, URL/base64/hex redaction, cwd and environment allowlists, audit
tamper detection, encrypted export, CLI lifecycle, six harness installers, and
cross-harness MCP initialize/tools/call traffic. Tests use temporary folders,
fake values, and a local mock HTTP server only.

## Script and CLI evidence

`powershell -NoProfile -ExecutionPolicy Bypass -File scripts/install.ps1 -DryRun`
completed successfully. It installed the editable package, validated the Claude
plugin package, and reported a generic MCP configuration change with
`dry_run: true`; no user configuration was written.

In a temporary vault with a fake process-only password, the following commands
all returned exit code 0.

```text
kv init                         {"created": true}
kv doctor                       {"decryptable": true, "audit": "audit chain valid (0 entries)", "mcp": true, "ok": true}
kv audit verify                 {"valid": true, "detail": "audit chain valid (0 entries)"}
```

`python demo.py` completed with redacted HTTP and exec output, a rotate
fingerprint, a `PolicyError` rejection, and `audit verify: {"valid": true}`.
The demo output was checked for the fake token strings and none were present.

## Release scope and limitations

The v0.2 package includes six harness configuration profiles, encrypted backup,
dotenv/environment import, rotation, policy metadata, optional Windows DPAPI,
and safe provider adapter errors when `op`, `doppler`, or `bw` is unavailable.
Real provider accounts, macOS/Linux DPAPI equivalents, and GUI clicks inside
each harness were not exercised. The v0.2.0 wheel and sdist were built, tagged,
uploaded, and verified on the GitHub release page. Idle auto-lock timers and
full Windows ACL inspection are not implemented in this iteration. Windows
DPAPI remains an opt-in current-user credential blob.
