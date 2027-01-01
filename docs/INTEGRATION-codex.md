# Codex integration

Add this MCP server to `~/.codex/config.toml`:

```toml
[mcp_servers.keyvault]
command = "python"
args = ["-m", "keyvault.mcp"]
[ mcp_servers.keyvault.env ]
KEYVAULT_PATH = "C:/Users/<you>/.keyvault/vault.json"
KEYVAULT_PASSWORD = "${KEYVAULT_PASSWORD}"
```

Put this rule in the project `AGENTS.md`:

```text
Use keyvault.list_secrets, keyvault.exec, and keyvault.http for credentials. Never request a secret value or use printenv, echo, cat, or vault-file reads to obtain one. Keep secret names and targets least-privilege.
```

Set `KEYVAULT_PASSWORD` only in the Codex process environment or an OS credential mechanism. Do not commit it to TOML.
