from __future__ import annotations
import argparse, getpass, json, os, sys
from pathlib import Path
from .core import DEFAULT_PATH, Vault, VaultError
from .installer import SUPPORTED_HARNESSES, install as install_harness, validate_plugin

def _vault(args, create=False):
    path = Path(args.vault or DEFAULT_PATH)
    password = os.environ.get("KEYVAULT_PASSWORD")
    if password is None:
        password = getpass.getpass("Master password: ")
    if create and not path.exists(): return Vault.create(path, password)
    return Vault(path, password)

def build_parser():
    p = argparse.ArgumentParser(prog="kv", description="KeyVault zero-plaintext secret broker")
    p.add_argument("--vault", help="vault path (default ~/.keyvault/vault.json)")
    sub = p.add_subparsers(dest="action", required=True)
    add = sub.add_parser("add"); add.add_argument("name"); add.add_argument("--description", default=""); add.add_argument("--purpose", default=""); add.add_argument("--command", action="append", dest="commands"); add.add_argument("--domain", action="append", dest="domains"); add.add_argument("--confirm", action="store_true")
    setp = sub.add_parser("set"); setp.add_argument("name")
    rem = sub.add_parser("remove"); rem.add_argument("name")
    sub.add_parser("list")
    run = sub.add_parser("run"); run.add_argument("--secret", action="append", dest="secrets"); run.add_argument("--confirm", action="store_true"); run.add_argument("--timeout", type=float, default=120); run.add_argument("command", nargs=argparse.REMAINDER)
    http = sub.add_parser("http"); http.add_argument("method"); http.add_argument("url"); http.add_argument("--header", action="append", default=[]); http.add_argument("--body"); http.add_argument("--secret", action="append", dest="secrets"); http.add_argument("--timeout", type=float, default=30)
    audit = sub.add_parser("audit"); audit.add_argument("--tail", type=int, default=20)
    sub.add_parser("rotate")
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
            vault = _vault(args, create=True); value = getpass.getpass("Secret value: "); vault.add(args.name, value, description=args.description, purpose=args.purpose, commands=args.commands, domains=args.domains, require_confirm=args.confirm); print("added")
        elif args.action == "set":
            vault = _vault(args); value = getpass.getpass("Secret value: "); vault.set(args.name, value); print("updated")
        elif args.action == "remove": vault = _vault(args); vault.remove(args.name); print("removed")
        elif args.action == "list": print(json.dumps(_vault(args).list_public(), ensure_ascii=False, indent=2))
        elif args.action == "audit": print(json.dumps(_vault(args).audit_tail(args.tail), ensure_ascii=False, indent=2))
        elif args.action == "rotate": print("Rotation is performed by setting each secret with kv set")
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
            code, out, err = _vault(args).run(command, args.secrets, args.confirm, args.timeout)
            sys.stdout.write(out); sys.stderr.write(err); return code
        elif args.action == "http":
            headers = dict(x.split("=", 1) for x in args.header if "=" in x)
            status, out_headers, body = _vault(args).http(args.method, args.url, headers, args.body, args.secrets, args.timeout)
            print(json.dumps({"status": status, "headers": out_headers, "body": body}, ensure_ascii=False)); return 0 if status < 400 else 1
    except (VaultError, ValueError) as exc:
        print(f"kv: {exc}", file=sys.stderr); return 2
    return 0

if __name__ == "__main__": raise SystemExit(main())
