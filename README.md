# KeyVault Broker

> Published: https://github.com/0x101008/keyvault-broker · Release v0.2.0: https://github.com/0x101008/keyvault-broker/releases/tag/v0.2.0

KeyVault is a small Python 3.12 secret broker for AI coding harnesses. It lets a command or HTTP request use credentials while MCP/CLI responses are redacted and no `get`/`reveal` tool exists.

## Quick start

```powershell
python -m pip install -e .
$env:KEYVAULT_PASSWORD = "choose-a-local-password"
kv add API_TOKEN --description "mock API token"
kv run --secret API_TOKEN -- python -c "import os; print(os.environ['API_TOKEN'])"
```

The last command prints `[REDACTED:API_TOKEN]`. Values are encrypted in `~/.keyvault/vault.json` and audit records contain names, targets, results, and a hash chain only.

```bash
KEYVAULT_PASSWORD='local-password' python -m keyvault.mcp
```

Configure the MCP server with the examples in `integrations/`.

## Commands and tools

CLI commands include `init`, `doctor`, `plugin install`, `add`, `set`, `remove`, `list`, `run`, `http`, `audit verify`, `import-env`, `export --encrypted`, `policy`, and `rotate`. The MCP server exposes only `list_secrets`, `exec`, `http`, `audit_tail`, and `help`.

`run` injects selected secrets into a child environment and captures stdout/stderr with exact, URL-encoded, and base64 redaction. `http` accepts `{{secret:NAME}}` in URL, headers, and JSON/text bodies, calls the endpoint inside the broker, and redacts the response.

## Security model

AES-256-GCM authenticates the encrypted payload. A scrypt-derived key uses a random salt. Writes use a private temporary file and replace operation. See `SECURITY.md` and `THREAT_MODEL.md`.

This is a local MVP. A compromised same-user process can inspect another process environment or memory. A model can still ask the broker to send permitted data to an allowed endpoint. Use least-privilege secrets and domain/command allowlists.

## Development

```bash
python -m unittest discover -s tests -v
python demo.py
```

Pytest is optional. The tests use only the Python standard library and a local mock HTTP server.


Use `kv plugin install --harness claude|codex|cursor|opencode|copilot|generic`
to merge MCP configuration with a backup and `--dry-run` preview. See
`docs/INTEGRATION-HARNESSES.md` and `docs/USAGE-v0.2.md` for setup, policy,
encrypted backup, and provider adapter guidance.
