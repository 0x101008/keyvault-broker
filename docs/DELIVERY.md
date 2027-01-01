# Delivery report

Date: 2027-01-01

## Delivered

* `keyvault/core.py` provides AES-256-GCM + scrypt encrypted vault storage, private writes, command/domain policy checks, redacting `run`, templated `http`, and JSONL hash-chain audit records.
* `keyvault/cli.py` provides `kv add|set|remove|list|run|http|audit|rotate`.
* `keyvault/mcp.py` implements stdio JSON-RPC initialization, tools/list, and tools/call. The only tools are `list_secrets`, `exec`, `http`, `audit_tail`, and `help`. There is no reveal/get tool.
* Claude Code plugin metadata, Codex guidance, and generic stdio MCP integration samples are under `.claude-plugin`, `.mcp.json`, `skills/`, and `docs/`.
* Research comparison covers 1Password CLI, Doppler, Infisical, Vault, Bitwarden, AWS/GCP, OS keychains, pass, sops/age, and MCP risks in `docs/RESEARCH.md`.
* `demo.py` uses a fake token and local mock API. Its transcript is in `docs/demo.md` and contains only `[REDACTED:DEMO_TOKEN]`.
* MIT license, README, install, security/threat model, changelog, remote publication instructions, and wheel `dist/keyvault_broker-0.1.0-py3-none-any.whl` are included.

## Verification

`python -m unittest discover -s tests -v` passes 7 tests offline. The suite covers wrong passwords, encrypted-file absence of values, command policy, child stdout/stderr redaction, HTTP template/response redaction, audit hash chaining, MCP subprocess operation, and absence of reveal/get tools. `python -m compileall -q keyvault` passes.

## Harness usage

Set `KEYVAULT_PASSWORD` in the harness parent process, install the package, and run `python -m keyvault.mcp` through the harness's stdio MCP configuration. Codex uses `~/.codex/config.toml` plus an AGENTS.md rule, Claude Code uses `.mcp.json` and the plugin skill, and Cursor/OpenCode/Copilot use the generic JSON sample. AI clients should call `list_secrets`, `exec`, or `http` only.

## GitHub status

The repository has local git history and tag `v0.1.0`. GitHub CLI was unavailable or unauthenticated, so no remote upload or release is claimed. `REMOTE.md` and `RELEASE_NOTES.md` contain the exact commands to run after authentication.

## Known limitations

This MVP has no live DPAPI/Keychain backend, external store import commands, macOS hardware test, or remote GitHub push. A same-user compromised process can inspect environment/memory, and a model can still use an allowed HTTP destination as a side channel. Those limits are documented in `THREAT_MODEL.md`.
