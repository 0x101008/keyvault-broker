from __future__ import annotations
import json, os, sys
from pathlib import Path
from .core import DEFAULT_PATH, Vault, VaultError

TOOLS = [
 {"name":"list_secrets","description":"List secret metadata. Values are never returned.","inputSchema":{"type":"object","properties":{}}},
 {"name":"exec","description":"Run a command with selected secrets injected into its child environment. Output is redacted.","inputSchema":{"type":"object","properties":{"command":{"type":"array","items":{"type":"string"}},"secrets":{"type":"array","items":{"type":"string"}},"confirm":{"type":"boolean"},"timeout":{"type":"number"},"cwd":{"type":"string"},"env_allowlist":{"type":"array","items":{"type":"string"}}},"required":["command"]}},
 {"name":"http","description":"Proxy an HTTP request with {{secret:NAME}} templates. Responses are redacted.","inputSchema":{"type":"object","properties":{"method":{"type":"string"},"url":{"type":"string"},"headers":{"type":"object"},"body":{},"secrets":{"type":"array","items":{"type":"string"}},"timeout":{"type":"number"},"https_only":{"type":"boolean"}},"required":["method","url"]}},
 {"name":"audit_tail","description":"Read redacted audit records.","inputSchema":{"type":"object","properties":{"limit":{"type":"integer"}}}},
 {"name":"help","description":"Show safe usage information.","inputSchema":{"type":"object","properties":{}}}
]

def _json_result(value): return {"content":[{"type":"text","text":json.dumps(value, ensure_ascii=False)}]}
def _server():
    path = Path(os.environ.get("KEYVAULT_PATH", DEFAULT_PATH)); password = os.environ.get("KEYVAULT_PASSWORD")
    if not password: raise VaultError("KEYVAULT_PASSWORD must be set for MCP server")
    return Vault(path, password)

def dispatch(method, params):
    if method == "initialize": return {"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"keyvault","version":"0.2.0"}}
    if method == "notifications/initialized": return None
    if method == "tools/list": return {"tools": TOOLS}
    if method != "tools/call": raise VaultError("method not available")
    name = params.get("name"); args = params.get("arguments") or {}
    vault = _server()
    if name == "list_secrets":
        vault._audit("mcp:list_secrets")
        return _json_result(vault.list_public())
    if name == "audit_tail":
        vault._audit("mcp:audit_tail")
        return _json_result(vault.audit_tail(int(args.get("limit", 20))))
    if name == "help":
        vault._audit("mcp:help")
        return _json_result({"usage":"Use list_secrets, exec, or http. There is no reveal/get tool; values are never returned."})
    if name == "exec":
        code, out, err = vault.run(args.get("command", []), args.get("secrets"), bool(args.get("confirm")),
                                   float(args.get("timeout", 120)), args.get("cwd"), args.get("env_allowlist"))
        return _json_result({"exit_code":code,"stdout":out,"stderr":err})
    if name == "http":
        status, headers, body = vault.http(args["method"], args["url"], args.get("headers"), args.get("body"), args.get("secrets"), float(args.get("timeout", 30)), bool(args.get("https_only", False)))
        return _json_result({"status":status,"headers":headers,"body":body})
    raise VaultError("unknown tool")

def main():
    for line in sys.stdin:
        req = {}
        try:
            req = json.loads(line); result = dispatch(req.get("method"), req.get("params") or {})
            if req.get("id") is not None and result is not None: print(json.dumps({"jsonrpc":"2.0","id":req["id"],"result":result}, ensure_ascii=False), flush=True)
        except Exception as exc:
            if req.get("id") is not None: print(json.dumps({"jsonrpc":"2.0","id":req["id"],"error":{"code":-32000,"message":"request failed"}}, ensure_ascii=False), flush=True)

if __name__ == "__main__": main()
