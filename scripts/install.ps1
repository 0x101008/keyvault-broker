param(
    [switch]$DryRun,
    [string]$Python = "python"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    & $Python -m pip install -e .
    if ($DryRun) {
        & $Python -m keyvault.cli plugin validate
        & $Python -m keyvault.cli plugin install --harness generic --dry-run
        exit $LASTEXITCODE
    }
    # kv init prompts in the terminal when KEYVAULT_PASSWORD is not already set.
    & $Python -m keyvault.cli init
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $Python -m keyvault.cli plugin install --harness generic
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $Python -m keyvault.cli doctor
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
