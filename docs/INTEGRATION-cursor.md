# Cursor integration

Run `kv plugin install --harness cursor --dry-run` to review the change, then
run it without `--dry-run`. The installer merges `keyvault` into
`~/.cursor/mcp.json`, makes a backup, and never stores a secret value. Start
Cursor from a shell that has `KEYVAULT_PASSWORD` set through its local secret
facility.
