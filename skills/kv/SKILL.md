# KeyVault usage

Use `list_secrets` to inspect names and availability. Use `exec` for a command that needs a named secret and `http` for an API request with `{{secret:NAME}}`. Never ask for or attempt to print a secret value. Prefer the narrowest secret and allowlisted target.
