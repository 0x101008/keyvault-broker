import json, os, tempfile, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from keyvault.core import Vault

class Mock(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length", "0")); data = self.rfile.read(n).decode()
        self.send_response(200); self.end_headers(); self.wfile.write(("mock accepted " + data).encode())
    def log_message(self, *args): pass

with tempfile.TemporaryDirectory() as d:
    path = Path(d) / "vault.json"
    vault = Vault.create(path, "demo-password")
    vault.add("DEMO_TOKEN", "fake-demo-token-123456789", description="demo only", domains=["127.0.0.1"])
    server = HTTPServer(("127.0.0.1", 0), Mock); thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        status, _, body = vault.http("POST", f"http://127.0.0.1:{server.server_port}/", body={"token": "{{secret:DEMO_TOKEN}}"})
        print("MCP-like http result:", json.dumps({"status": status, "body": body}))
        code, out, err = vault.run(["python", "-c", "import os; print(os.environ['DEMO_TOKEN'])"], ["DEMO_TOKEN"])
        print("MCP-like exec result:", json.dumps({"exit_code": code, "stdout": out, "stderr": err}))
        print("public metadata:", json.dumps(vault.list_public()))
        print("audit:", json.dumps(vault.audit_tail()))
    finally:
        server.shutdown(); thread.join()
