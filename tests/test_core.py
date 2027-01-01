import json, sys, threading, unittest, tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from keyvault.core import Vault, VaultError, PolicyError

def make(tmp_path, password="pw"):
    path = tmp_path / "vault.json"
    v = Vault.create(path, password)
    v.add("API_TOKEN", "fake-token-123456789", description="test", domains=["127.0.0.1"])
    return path

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", "0"))).decode()
        self.send_response(200); self.end_headers(); self.wfile.write(("received " + body).encode())
    def log_message(self, *args): pass

class CoreTests(unittest.TestCase):
    def test_roundtrip_and_wrong_password(self):
        with tempfile.TemporaryDirectory() as d:
            path = make(Path(d)); self.assertEqual(Vault(path, "pw").list_public()[0]["name"], "API_TOKEN")
            with self.assertRaises(VaultError): Vault(path, "bad").list_public()
            self.assertNotIn("fake-token", path.read_text())
    def test_run_redacts_and_transparent_exit(self):
        with tempfile.TemporaryDirectory() as d:
            path = make(Path(d)); v = Vault(path, "pw")
            code, out, err = v.run([sys.executable, "-c", "import os; print(os.environ['API_TOKEN']); print('x', file=__import__('sys').stderr)"], ["API_TOKEN"])
            self.assertEqual(code, 0); self.assertNotIn("fake-token", out); self.assertIn("[REDACTED:API_TOKEN]", out); self.assertEqual(err.replace("\r\n", "\n"), "x\n")
    def test_policy_denies_command(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "v.json"; v = Vault.create(path, "pw"); v.add("A", "long-secret-123", commands=["allowed"])
            with self.assertRaises(PolicyError): v.run([sys.executable, "-c", "print(1)"], ["A"])
    def test_http_template_and_redaction(self):
        with tempfile.TemporaryDirectory() as d:
            path = make(Path(d)); server = HTTPServer(("127.0.0.1", 0), Handler); thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
            try:
                v = Vault(path, "pw"); status, _, body = v.http("POST", f"http://127.0.0.1:{server.server_port}/", body={"token":"{{secret:API_TOKEN}}"})
                self.assertEqual(status, 200); self.assertNotIn("fake-token", body); self.assertIn("[REDACTED:API_TOKEN]", body)
            finally: server.shutdown(); thread.join()
    def test_audit_hash_chain_no_values(self):
        with tempfile.TemporaryDirectory() as d:
            path = make(Path(d)); v = Vault(path, "pw"); v.list_public(); rows = v.audit_tail(20)
            self.assertTrue(rows); self.assertTrue(all("fake-token" not in json.dumps(row) for row in rows))
            for previous, current in zip(rows, rows[1:]): self.assertEqual(current["prev_hash"], previous["hash"])

if __name__ == "__main__": unittest.main()
