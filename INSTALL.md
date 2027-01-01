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
