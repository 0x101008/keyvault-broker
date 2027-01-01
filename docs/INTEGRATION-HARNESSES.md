# Harness integration

The installer adds one `keyvault` MCP server entry and preserves other entries.
It never stores a secret value. Existing files are backed up before a change,
and running the same command again is idempotent.

```bash
kv plugin install --harness claude
kv plugin install --harness codex
kv plugin install --harness cursor
kv plugin install --harness opencode
kv plugin install --harness copilot
kv plugin install --harness generic
```

Preview a change without creating a directory, file, or backup.

```bash
kv plugin install --harness codex --dry-run
```

For a portable or test installation, point the installer at a temporary home
and select the vault path explicitly.

```bash
kv plugin install --harness cursor --home /tmp/kv-home \
  --vault-path /tmp/kv-home/.keyvault/vault.json --dry-run
```

The generated server launches `python -m keyvault.mcp` and reads
`KEYVAULT_PASSWORD` from the process environment. The password placeholder is
configuration metadata, not a password. Set the variable in the local shell or
service manager that starts the harness. Do not replace it with a literal value
in a checked-in file.

Codex uses `~/.codex/config.toml` under `[mcp_servers.keyvault]`. The other
profiles use a JSON `mcpServers.keyvault` entry in their conventional user MCP
configuration. The exact harness application may also support project-local
configuration. In that case use `--home` with a staging home, inspect the
result, and copy the generated entry into the project configuration.
