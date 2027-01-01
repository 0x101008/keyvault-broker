# OpenCode integration

Run `kv plugin install --harness opencode --dry-run` to review the change, then
run it without `--dry-run`. The installer merges `keyvault` into
`~/.config/opencode/opencode.json` and backs up an existing file. Keep the
master password in the shell or service environment, never in JSON.
