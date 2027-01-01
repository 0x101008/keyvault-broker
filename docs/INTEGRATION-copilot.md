# Copilot integration

Run `kv plugin install --harness copilot --dry-run` to review the change, then
run it without `--dry-run`. The installer merges `keyvault` into
`~/.config/github-copilot/mcp.json` and preserves other MCP entries. Verify the
host reports only metadata and redacted operation output.
