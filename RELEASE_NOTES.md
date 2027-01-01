# KeyVault Broker v0.2.0

This release turns the MVP into a daily-use local broker for six MCP harness
profiles. It adds safe idempotent installation with backups and dry-run,
`kv init`/`doctor`/`mcp`, dotenv/environment import, encrypted backup export,
rotation fingerprints, per-secret policy controls, optional Windows DPAPI
unlock, stronger redaction, audit verification, and MCP execution controls.

The offline suite contains 26 tests and a cross-harness MCP integration test.
Wheel and sdist assets are attached to the
[v0.2.0 GitHub release](https://github.com/0x101008/keyvault-broker/releases/tag/v0.2.0).

Real 1Password, Doppler, Bitwarden accounts, macOS/Linux DPAPI equivalents,
and GUI clicks in each harness were not exercised. Provider adapters report a
clear missing-CLI/authentication error and dotenv import remains available as
the offline path.
