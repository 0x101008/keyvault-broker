# KeyVault usage

Use `list_secrets` to inspect names and availability. Use `exec` for a command that needs a named secret and `http` for an API request with `{{secret:NAME}}`. Never ask for, echo, decode, or attempt to print a secret value. If a tool reports an error, stop and report it without retrying the request to another external target. Prefer the narrowest secret and allowlisted target.
