# v0.2 usage

## Vault lifecycle

`kv init` creates an encrypted vault at `KEYVAULT_PATH` or
`~/.keyvault/vault.json`. The master password is read from the process
environment or an interactive prompt. `kv doctor` checks existence, decryption,
permissions, audit-chain integrity, and MCP importability without printing any
secret value.

```bash
KEYVAULT_PASSWORD='local-only' kv init
KEYVAULT_PASSWORD='local-only' kv doctor
KEYVAULT_PASSWORD='local-only' kv audit verify
```

The example password above is a placeholder. Keep it in a shell session or
secret manager, never in a project file.

## Import, backup, and rotation

Import a dotenv file or the current process environment. Existing names are
updated in place. The command reports only a count.

```bash
kv import-env .env
kv import-env --from-env
```

Create a separately encrypted backup. The backup password is requested in the
terminal and is never written to the vault or output.

```bash
kv export --encrypted ./vault-backup.json
```

Rotate a value without displaying it. The result is a name, generated length,
and short SHA-256 fingerprint.

```bash
kv rotate API_TOKEN --length 32
```

`kv import --from-1password`, `--from-doppler`, and `--from-bitwarden` detect
the corresponding CLI and provide a clear installation/authentication error
when it is unavailable. Once authenticated, export a dotenv file from that
provider and pass it to `kv import-env`; no provider credentials are stored in
the repository.

## Per-secret policy

Secret metadata includes command and host allowlists, `allow_exec`,
`allow_http`, `require_confirm`, and an optional expiration timestamp. A denied
operation fails before a child process or network request starts. MCP and CLI
responses contain only metadata, exit status, redacted output, or a safe error.

Inspect and update policy without touching the value.

```bash
kv policy show API_TOKEN
kv policy set API_TOKEN --no-allow-exec --domain api.example.com --ttl 3600
```

For outbound requests, pass `--https-only` to `kv http` or set `https_only: true` in the MCP `http` call when a policy requires TLS.
