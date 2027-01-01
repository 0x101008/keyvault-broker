from __future__ import annotations
import argparse, getpass, json, os, sys, stat, importlib.util, shutil, subprocess, re, time
from pathlib import Path
from .core import DEFAULT_PATH, Vault, VaultError
from .installer import SUPPORTED_HARNESSES, install as install_harness, validate_plugin

def _vault(args, create=False):
    path = Path(args.vault or DEFAULT_PATH)
    password = os.environ.get("KEYVAULT_PASSWORD")
    if password is None:
        from . import dpapi
        password = dpapi.load(path.with_suffix(path.suffix + ".dpapi"))
    if password is None:
        password = getpass.getpass("Master password: ")
    if create and not path.exists(): return Vault.create(path, password)
    return Vault(path, password)


def _read_dotenv(path: Path) -> dict[str, str]:
    if not path.exists():
        raise VaultError(f"dotenv file not found: {path}")
    values: dict[str, str] = {}
    for number, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            raise VaultError(f"invalid dotenv line {number}")
        name, value = line.split("=", 1)
        name, value = name.strip(), value.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}", name):
            raise VaultError(f"invalid dotenv name on line {number}")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[name] = value
    return values


def _parse_dotenv_text(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"): continue
        if line.startswith("export "): line = line[7:].lstrip()
        if "=" not in line: raise VaultError(f"invalid dotenv line {number}")
        name, value = (part.strip() for part in line.split("=", 1))
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}", name): raise VaultError(f"invalid dotenv name on line {number}")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'": value = value[1:-1]
        values[name] = value
    return values


def _external_import(provider: str, item: str | None = None, project: str | None = None) -> dict[str, str]:
    binary = {"1password": "op", "doppler": "doppler", "bitwarden": "bw"}[provider]
    if shutil.which(binary) is None:
        raise VaultError(f"{provider} CLI not found ({binary}); install it and authenticate, then retry")
    try:
        if provider == "1password":
            if not item: raise VaultError("1Password import requires --item")
            completed = subprocess.run([binary, "item", "get", item, "--format", "json"], capture_output=True, text=True, timeout=30, check=True)
            document = json.loads(completed.stdout)
            values = {}
            for field in document.get("fields", []):
                label = field.get("label") or field.get("id")
                value = field.get("value")
                if label and isinstance(value, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}", label): values[label] = value
            return values
        if provider == "doppler":
            command = [binary, "secrets", "download", "--no-file", "--format", "env"]
            if project: command.extend(["--project", project])
            completed = subprocess.run(command, capture_output=True, text=True, timeout=30, check=True)
            return _parse_dotenv_text(completed.stdout)
        completed = subprocess.run([binary, "list", "items", "--format", "json"], capture_output=True, text=True, timeout=30, check=True)
        values = {}
        for entry in json.loads(completed.stdout):
            name = entry.get("name")
            password = (entry.get("login") or {}).get("password")
            if name and isinstance(password, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}", name): values[name] = password
        return values
    except VaultError:
        raise
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError) as exc:
        raise VaultError(f"{provider} import failed; check CLI authentication and selection") from exc

def build_parser():
    p = argparse.ArgumentParser(prog="kv", description="KeyVault zero-plaintext secret broker")
    p.add_argument("--vault", help="vault path (default ~/.keyvault/vault.json)")
    sub = p.add_subparsers(dest="action", required=True)
    add = sub.add_parser("add"); add.add_argument("name"); add.add_argument("--description", default=""); add.add_argument("--purpose", default=""); add.add_argument("--command", "--allowed-command", action="append", dest="commands"); add.add_argument("--domain", "--allowed-host", "--allowed-hosts", action="append", dest="domains"); add.add_argument("--confirm", action="store_true"); add.add_argument("--allow-http", action=argparse.BooleanOptionalAction, default=True); add.add_argument("--allow-exec", action=argparse.BooleanOptionalAction, default=True); add.add_argument("--ttl", type=float)
    setp = sub.add_parser("set"); setp.add_argument("name")
    rem = sub.add_parser("remove"); rem.add_argument("name")
    sub.add_parser("list")
    sub.add_parser("init", help="create an encrypted vault if it does not exist")
    sub.add_parser("doctor", help="check vault, permissions, audit chain, and MCP availability")
    run = sub.add_parser("run"); run.add_argument("--secret", action="append", dest="secrets"); run.add_argument("--confirm", action="store_true"); run.add_argument("--timeout", type=float, default=120); run.add_argument("--cwd"); run.add_argument("--env", action="append", dest="env_allowlist"); run.add_argument("command", nargs=argparse.REMAINDER)
    http = sub.add_parser("http"); http.add_argument("method"); http.add_argument("url"); http.add_argument("--header", action="append", default=[]); http.add_argument("--body"); http.add_argument("--secret", action="append", dest="secrets"); http.add_argument("--timeout", type=float, default=30); http.add_argument("--https-only", action="store_true")
    audit = sub.add_parser("audit"); audit.add_argument("subaction", nargs="?", choices=["verify"]); audit.add_argument("--tail", type=int, default=20)
    sub.add_parser("mcp", help="run the stdio MCP server")
    unlock = sub.add_parser("unlock", help="store the current-user DPAPI auto-unlock token")
    unlock.add_argument("--dpapi", action="store_true", required=True)
    rotate = sub.add_parser("rotate"); rotate.add_argument("name"); rotate.add_argument("--length", type=int, default=32)
    impenv = sub.add_parser("import-env", help="import a dotenv file or current environment")
    impenv.add_argument("source", nargs="?", type=Path); impenv.add_argument("--from-env", action="store_true")
    imp = sub.add_parser("import", help="import from an external secret-manager CLI")
    imp.add_argument("--from-1password", action="store_true"); imp.add_argument("--from-doppler", action="store_true"); imp.add_argument("--from-bitwarden", action="store_true"); imp.add_argument("--item"); imp.add_argument("--project")
    export = sub.add_parser("export", help="write an encrypted vault backup")
    export.add_argument("--encrypted", action="store_true", required=True); export.add_argument("output", type=Path)
    policy = sub.add_parser("policy", help="show or update secret policy")
    policy_sub = policy.add_subparsers(dest="policy_action", required=True)
    pshow = policy_sub.add_parser("show"); pshow.add_argument("name", nargs="?")
    pset = policy_sub.add_parser("set"); pset.add_argument("name"); pset.add_argument("--allow-http", action=argparse.BooleanOptionalAction); pset.add_argument("--allow-exec", action=argparse.BooleanOptionalAction); pset.add_argument("--confirm", action=argparse.BooleanOptionalAction); pset.add_argument("--ttl", type=float); pset.add_argument("--command", "--allowed-command", action="append", dest="commands"); pset.add_argument("--domain", "--allowed-host", "--allowed-hosts", action="append", dest="domains")
    plugin = sub.add_parser("plugin", help="install KeyVault MCP integration")
    plugin_sub = plugin.add_subparsers(dest="plugin_action", required=True)
    pin = plugin_sub.add_parser("install", help="configure a supported AI harness")
    pin.add_argument("--harness", required=True, choices=SUPPORTED_HARNESSES)
    pin.add_argument("--home", type=Path, help="home directory used for config (testing or portable installs)")
    pin.add_argument("--command", default="python", help="Python executable used to launch keyvault.mcp")
    pin.add_argument("--vault-path", help="vault path passed to the MCP server")
    pin.add_argument("--dry-run", action="store_true", help="show the planned change without writing")
    plugin_sub.add_parser("validate", help="validate the Claude plugin package")
    return p

def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.action == "add":
            vault = _vault(args, create=True); value = getpass.getpass("Secret value: "); expires_at = time.time() + args.ttl if args.ttl is not None else None; vault.add(args.name, value, description=args.description, purpose=args.purpose, commands=args.commands, domains=args.domains, require_confirm=args.confirm, allow_http=args.allow_http, allow_exec=args.allow_exec, expires_at=expires_at); print("added")
        elif args.action == "set":
            vault = _vault(args); value = getpass.getpass("Secret value: "); vault.set(args.name, value); print("updated")
        elif args.action == "remove": vault = _vault(args); vault.remove(args.name); print("removed")
        elif args.action == "import-env":
            if args.from_env:
                reserved = {"KEYVAULT_PASSWORD", "KEYVAULT_PATH", "PYTHONPATH", "PYTHONHOME"}
                values = {k: v for k, v in os.environ.items() if k not in reserved and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,127}", k) and v}
            elif args.source:
                values = _read_dotenv(args.source)
            else:
                raise VaultError("provide a .env path or --from-env")
            count = _vault(args, create=True).import_mapping(values, "import-env")
            print(json.dumps({"imported": count}, ensure_ascii=False))
        elif args.action == "import":
            providers = [("1password", "op", args.from_1password), ("doppler", "doppler", args.from_doppler), ("bitwarden", "bw", args.from_bitwarden)]
            selected = [(name, binary) for name, binary, enabled in providers if enabled]
            if len(selected) != 1: raise VaultError("select exactly one adapter: --from-1password, --from-doppler, or --from-bitwarden")
            name, _ = selected[0]
            values = _external_import(name, args.item, args.project)
            count = _vault(args, create=True).import_mapping(values, f"import:{name}")
            print(json.dumps({"imported": count, "provider": name}, ensure_ascii=False))
        elif args.action == "export":
            password = getpass.getpass("Backup password: ")
            _vault(args).export_encrypted(args.output, password)
            print(json.dumps({"output": str(args.output), "encrypted": True}, ensure_ascii=False))
        elif args.action == "policy":
            vault = _vault(args)
            if args.policy_action == "show":
                rows = vault.list_public()
                if args.name: rows = [row for row in rows if row["name"] == args.name]
                print(json.dumps(rows, ensure_ascii=False, indent=2))
            else:
                updates = {key: value for key, value in {"allow_http": args.allow_http, "allow_exec": args.allow_exec, "require_confirm": args.confirm, "ttl": args.ttl, "commands": args.commands, "domains": args.domains}.items() if value is not None}
                print(json.dumps(vault.update_policy(args.name, **updates), ensure_ascii=False))
        elif args.action == "init":
            path = Path(args.vault or DEFAULT_PATH)
            if path.exists():
                print(json.dumps({"path": str(path), "created": False}, ensure_ascii=False)); return 0
            password = os.environ.get("KEYVAULT_PASSWORD") or getpass.getpass("Master password: ")
            if not password: raise VaultError("master password cannot be empty")
            Vault.create(path, password)
            print(json.dumps({"path": str(path), "created": True}, ensure_ascii=False))
        elif args.action == "unlock":
            from . import dpapi
            path = Path(args.vault or DEFAULT_PATH)
            password = os.environ.get("KEYVAULT_PASSWORD") or getpass.getpass("Master password: ")
            dpapi.save(path.with_suffix(path.suffix + ".dpapi"), password)
            print(json.dumps({"path": str(path.with_suffix(path.suffix + ".dpapi")), "dpapi": True}, ensure_ascii=False))
        elif args.action == "doctor":
            path = Path(args.vault or DEFAULT_PATH)
            report = {"path": str(path), "exists": path.exists(), "readable": False,
                      "decryptable": False, "audit": "not checked", "mcp": False, "issues": []}
            if not path.exists():
                report["issues"].append("vault is missing; run kv init")
            else:
                try:
                    report["readable"] = os.access(path, os.R_OK)
                    vault = _vault(args)
                    vault.list_public(); report["decryptable"] = True
                    valid, detail = vault.audit_verify(); report["audit"] = detail
                    if not valid: report["issues"].append(detail)
                except VaultError as exc:
                    report["issues"].append(str(exc))
                if os.name != "nt":
                    mode = stat.S_IMODE(path.stat().st_mode)
                    report["mode"] = oct(mode)
                    if mode & 0o077: report["issues"].append("vault permissions should be 0600")
            report["mcp"] = importlib.util.find_spec("keyvault.mcp") is not None
            if not report["mcp"]: report["issues"].append("keyvault.mcp cannot be imported")
            report["ok"] = not report["issues"]
            print(json.dumps(report, ensure_ascii=False, indent=2)); return 0 if report["ok"] else 2
        elif args.action == "list": print(json.dumps(_vault(args).list_public(), ensure_ascii=False, indent=2))
        elif args.action == "audit":
            vault = _vault(args)
            if args.subaction == "verify":
                valid, detail = vault.audit_verify(); print(json.dumps({"valid": valid, "detail": detail}, ensure_ascii=False)); return 0 if valid else 2
            print(json.dumps(vault.audit_tail(args.tail), ensure_ascii=False, indent=2))
        elif args.action == "mcp":
            if args.vault:
                os.environ["KEYVAULT_PATH"] = str(args.vault)
            from . import mcp
            mcp.main(); return 0
        elif args.action == "rotate": print(json.dumps(_vault(args).rotate(args.name, args.length), ensure_ascii=False))
        elif args.action == "plugin":
            if args.plugin_action == "install":
                result = install_harness(args.harness, home=args.home, command=args.command,
                                         vault_path=args.vault_path, dry_run=args.dry_run)
                print(json.dumps(result, ensure_ascii=False, indent=2))
            elif args.plugin_action == "validate":
                result = validate_plugin()
                print(json.dumps(result, ensure_ascii=False, indent=2))
                return 0 if result["valid"] else 2
        elif args.action == "run":
            command = args.command
            if command and command[0] == "--": command = command[1:]
            code, out, err = _vault(args).run(command, args.secrets, args.confirm, args.timeout, args.cwd, args.env_allowlist)
            sys.stdout.write(out); sys.stderr.write(err); return code
        elif args.action == "http":
            headers = dict(x.split("=", 1) for x in args.header if "=" in x)
            status, out_headers, body = _vault(args).http(args.method, args.url, headers, args.body, args.secrets, args.timeout, args.https_only)
            print(json.dumps({"status": status, "headers": out_headers, "body": body}, ensure_ascii=False)); return 0 if status < 400 else 1
    except (VaultError, ValueError) as exc:
        print(f"kv: {exc}", file=sys.stderr); return 2
    return 0

if __name__ == "__main__": raise SystemExit(main())
