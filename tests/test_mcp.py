import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path
from keyvault.mcp import TOOLS

class MCPTests(unittest.TestCase):
    def test_tools_have_no_reveal(self):
        names = {t["name"] for t in TOOLS}; self.assertNotIn("reveal", names); self.assertNotIn("get", names)
    def test_mcp_subprocess(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "v.json"
            env = os.environ.copy(); env["KEYVAULT_PATH"] = str(path); env["KEYVAULT_PASSWORD"] = "pw"
            from keyvault.core import Vault
            v = Vault.create(path, "pw"); v.add("TOKEN", "dummy-token-123456")
            payload = "\n".join(json.dumps(x) for x in [{"jsonrpc":"2.0","id":1,"method":"initialize"},{"jsonrpc":"2.0","id":2,"method":"tools/list"},{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_secrets","arguments":{}}}]) + "\n"
            proc = subprocess.run([sys.executable, "-m", "keyvault.mcp"], input=payload, text=True, capture_output=True, env=env)
            self.assertEqual(proc.returncode, 0); self.assertNotIn("dummy-token", proc.stdout); self.assertIn("TOKEN", proc.stdout)

if __name__ == "__main__": unittest.main()
