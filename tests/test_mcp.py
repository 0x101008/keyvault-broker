import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
from keyvault.mcp import TOOLS

class MCPTests(unittest.TestCase):
    def test_tools_have_no_reveal(self):
        names = {t["name"] for t in TOOLS}; self.assertNotIn("reveal", names); self.assertNotIn("get", names)

    def test_malformed_request_returns_safe_error(self):
        proc = subprocess.run([sys.executable, "-m", "keyvault.mcp"], input="{not-json}\n", text=True,
                              capture_output=True, env=os.environ.copy())
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "")
    def test_mcp_subprocess(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "v.json"
            env = os.environ.copy(); env["KEYVAULT_PATH"] = str(path); env["KEYVAULT_PASSWORD"] = "pw"
            from keyvault.core import Vault
            v = Vault.create(path, "pw"); v.add("TOKEN", "dummy-token-123456")
            payload = "\n".join(json.dumps(x) for x in [{"jsonrpc":"2.0","id":1,"method":"initialize"},{"jsonrpc":"2.0","id":2,"method":"tools/list"},{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_secrets","arguments":{}}}]) + "\n"
            proc = subprocess.run([sys.executable, "-m", "keyvault.mcp"], input=payload, text=True, capture_output=True, env=env)
            self.assertEqual(proc.returncode, 0); self.assertNotIn("dummy-token", proc.stdout); self.assertIn("TOKEN", proc.stdout)

    def test_cross_harness_call_surface_never_returns_value(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "v.json"
            env = os.environ.copy(); env["KEYVAULT_PATH"] = str(path); env["KEYVAULT_PASSWORD"] = "pw"
            from keyvault.core import Vault
            v = Vault.create(path, "pw"); v.add("TOKEN", "cross-harness-fake-123456")
            requests = [
                {"jsonrpc":"2.0","id":1,"method":"initialize"},
                {"jsonrpc":"2.0","id":2,"method":"tools/list"},
                {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"help","arguments":{}}},
                {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"exec","arguments":{"command":[sys.executable,"-c","import os; print(os.environ['TOKEN'])"],"secrets":["TOKEN"]}}},
                {"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"audit_tail","arguments":{"limit":50}}},
            ]
            payload = "\n".join(json.dumps(request) for request in requests) + "\n"
            proc = subprocess.run([sys.executable, "-m", "keyvault.mcp"], input=payload, text=True,
                                  capture_output=True, env=env)
            self.assertEqual(proc.returncode, 0)
            self.assertNotIn("cross-harness-fake", proc.stdout)
            self.assertIn("[REDACTED:TOKEN]", proc.stdout)
            self.assertNotIn('"name":"reveal"', proc.stdout)
            self.assertNotIn('"name":"get"', proc.stdout)

if __name__ == "__main__": unittest.main()
