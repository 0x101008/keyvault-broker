# Changelog

## 0.2.0 - 2027-01-01

* Added kv plugin install for Claude, Codex, Cursor, OpenCode, Copilot, and generic MCP configurations.
* Installer merges configuration idempotently, creates timestamped backups, and supports --dry-run without writing secrets.
* Added offline installer tests and harness integration documentation.
* Added `kv init`, `kv doctor`, `kv mcp`, `kv audit verify`, and PowerShell/bash setup scripts.
* Added encrypted export, dotenv/environment import, rotation fingerprints, policy controls, optional Windows DPAPI, and hardened MCP execution.

## 0.1.0 - 2027-01-01

* AES-256-GCM and scrypt encrypted vault
* Redacted `run` and templated HTTP proxy
* Command/domain policy checks and hash-chain audit
* stdio JSON-RPC MCP server without reveal/get tools
* Cross-harness integration samples and offline unittest suite
