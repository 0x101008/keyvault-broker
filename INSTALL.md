# Install

## Windows PowerShell

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
$env:KEYVAULT_PATH = "$HOME\.keyvault\vault.json"
$env:KEYVAULT_PASSWORD = "set-in-your-session-only"
```

## macOS/Linux

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
export KEYVAULT_PASSWORD='set-in-your-session-only'
```

Use `KEYVAULT_PATH` to select a vault. Do not put a password in a project file or MCP configuration committed to source control. For interactive management, omit `KEYVAULT_PASSWORD` and `kv` asks via the terminal.

## Connect a harness

After installing the package, configure one supported MCP profile. The command
backs up an existing file, merges only the `keyvault` entry, and is safe to run
again. Use `--dry-run` first when reviewing a machine configuration.

```bash
kv plugin install --harness claude --dry-run
kv plugin install --harness claude
```

Supported profiles are `claude`, `codex`, `cursor`, `opencode`, `copilot`, and
`generic`. See [docs/INTEGRATION-HARNESSES.md](docs/INTEGRATION-HARNESSES.md)
for paths and portable-home examples.

The repository also includes one-command setup scripts. They install the local
package, create a vault through the interactive `kv init` prompt, configure the
generic MCP profile, and run `kv doctor`. Add `--dry-run` to the PowerShell
script or shell script to avoid writing anything.

```powershell
./scripts/install.ps1 -DryRun
```

```bash
bash scripts/install.sh --dry-run
```
