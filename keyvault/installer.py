"""Safe, idempotent MCP configuration for supported AI harnesses.

The installer only writes MCP launch metadata. It never writes a secret value
or a master password. Existing files are copied to a timestamped backup before
they are changed, and ``dry_run`` returns the exact resulting text without any
filesystem writes.
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import time
from pathlib import Path
from typing import Any


SUPPORTED_HARNESSES = ("claude", "codex", "cursor", "opencode", "copilot", "generic")


def _default_home() -> Path:
    return Path(os.environ.get("HOME") or os.environ.get("USERPROFILE") or Path.home())


def validate_plugin(root: Path | None = None) -> dict[str, Any]:
    """Validate the repository's Claude plugin metadata without loading secrets."""
    base = root or Path(__file__).resolve().parent.parent
    errors: list[str] = []
    metadata_path = base / ".claude-plugin" / "plugin.json"
    mcp_path = base / ".mcp.json"
    if not metadata_path.is_file():
        errors.append("missing .claude-plugin/plugin.json")
    else:
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8-sig"))
            if not isinstance(metadata, dict) or not metadata.get("name") or not metadata.get("version"):
                errors.append("plugin.json must contain name and version")
        except (OSError, json.JSONDecodeError):
            errors.append("invalid .claude-plugin/plugin.json")
    if not mcp_path.is_file():
        errors.append("missing .mcp.json")
    else:
        try:
            document = json.loads(mcp_path.read_text(encoding="utf-8-sig"))
            if not isinstance(document.get("mcpServers"), dict) or "keyvault" not in document["mcpServers"]:
                errors.append(".mcp.json must define mcpServers.keyvault")
        except (OSError, AttributeError, json.JSONDecodeError):
            errors.append("invalid .mcp.json")
    skills = base / "skills"
    if not skills.is_dir() or not any(skills.rglob("SKILL.md")):
        errors.append("missing skills/*/SKILL.md")
    return {"valid": not errors, "root": str(base), "errors": errors}


def _server(command: str, vault_path: str | None, home: Path | None = None) -> dict[str, Any]:
    path = vault_path or str((home or _default_home()) / ".keyvault" / "vault.json")
    return {
        "command": command,
        "args": ["-m", "keyvault.mcp"],
        "env": {"KEYVAULT_PATH": path, "KEYVAULT_PASSWORD": "${KEYVAULT_PASSWORD}"},
    }


def config_path(harness: str, home: Path | None = None) -> Path:
    """Return the conventional user MCP config path for *harness*."""
    root = home or _default_home()
    if harness == "codex":
        return root / ".codex" / "config.toml"
    if harness == "claude":
        # Claude Code discovers project MCP configuration from .mcp.json.
        # `--home` makes this location deterministic for portable installs.
        return root / ".mcp.json"
    if harness == "cursor":
        return root / ".cursor" / "mcp.json"
    if harness == "opencode":
        return root / ".config" / "opencode" / "opencode.json"
    if harness == "copilot":
        return root / ".config" / "github-copilot" / "mcp.json"
    if harness == "generic":
        return root / ".config" / "keyvault" / "mcp.json"
    raise ValueError(f"unsupported harness: {harness}")


def _json_merge(text: str, server: dict[str, Any]) -> str:
    try:
        document = json.loads(text) if text.strip() else {}
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON MCP config: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError("MCP config root must be a JSON object")
    servers = document.get("mcpServers")
    if servers is None:
        servers = document["mcpServers"] = {}
    if not isinstance(servers, dict):
        raise ValueError("mcpServers must be a JSON object")
    servers["keyvault"] = server
    return json.dumps(document, ensure_ascii=False, indent=2) + "\n"


def _toml_merge(text: str, server: dict[str, Any]) -> str:
    """Replace or append the small Codex TOML table without a TOML dependency."""
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if line.strip().lower() == "[mcp_servers.keyvault]":
            start = index
            break
    block = ["[mcp_servers.keyvault]", f'command = {json.dumps(server["command"])}',
             'args = ["-m", "keyvault.mcp"]',
             'env = { KEYVAULT_PATH = ' + json.dumps(server["env"]["KEYVAULT_PATH"])
             + ', KEYVAULT_PASSWORD = "${KEYVAULT_PASSWORD}" }']
    if start is None:
        base = [line.rstrip() for line in lines]
        while base and not base[-1]:
            base.pop()
        return ("\n".join(base + ([""] if base else []) + block) + "\n")
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if lines[index].lstrip().startswith("["):
            end = index
            break
    replaced = lines[:start] + block + lines[end:]
    return "\n".join(replaced).rstrip() + "\n"


def render_config(harness: str, existing: str, command: str = "python", vault_path: str | None = None,
                  home: Path | None = None) -> str:
    if harness not in SUPPORTED_HARNESSES:
        raise ValueError(f"unsupported harness: {harness}")
    server = _server(command, vault_path, home)
    return _toml_merge(existing, server) if harness == "codex" else _json_merge(existing, server)


def install(harness: str, *, home: Path | None = None, command: str = "python",
            vault_path: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """Install the KeyVault MCP entry and return a redacted operation summary."""
    path = config_path(harness, home)
    old = path.read_text(encoding="utf-8") if path.exists() else ""
    rendered = render_config(harness, old, command, vault_path, home)
    changed = rendered != old
    backup = None
    if changed and not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            stamp = time.strftime('%Y%m%d%H%M%S')
            backup_path = path.with_name(path.name + f".bak.{stamp}")
            counter = 1
            while backup_path.exists():
                backup_path = path.with_name(path.name + f".bak.{stamp}.{counter}")
                counter += 1
            shutil.copy2(path, backup_path)
            backup = str(backup_path)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(rendered, encoding="utf-8")
        os.replace(temporary, path)
    return {"harness": harness, "path": str(path), "changed": changed,
            "backup": backup, "dry_run": dry_run, "platform": platform.system()}

