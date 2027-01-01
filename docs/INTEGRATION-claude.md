# Claude Code integration

The repository includes `.claude-plugin/plugin.json`, `.mcp.json`, and `skills/kv/SKILL.md`. Install the package in the same Python environment used by Claude Code, then set `KEYVAULT_PATH` and `KEYVAULT_PASSWORD` in the parent shell before starting Claude Code.

The `.mcp.json` entry starts `python -m keyvault.mcp`. The server has no `get` or `reveal` tool. Ask Claude to use `list_secrets`, `exec`, or `http` only.
