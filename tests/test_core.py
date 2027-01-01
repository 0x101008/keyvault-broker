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

    def test_audit_verify_detects_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            path = make(Path(d)); v = Vault(path, "pw"); v.list_public()
            audit = path.with_suffix(path.suffix + ".audit.jsonl")
            audit.write_text(audit.read_text().replace('"result":"ok"', '"result":"tampered"', 1), encoding="utf-8")
            valid, detail = v.audit_verify()
            self.assertFalse(valid); self.assertIn("hash", detail)

    def test_import_rotate_and_encrypted_export(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); path = root / "v.json"; v = Vault.create(path, "pw")
            self.assertEqual(v.import_mapping({"A": "imported-value"}), 1)
            result = v.rotate("A", 20)
            self.assertEqual(result["name"], "A"); self.assertEqual(result["length"], 27)
            backup = root / "backup.json"; v.export_encrypted(backup, "backup-pw")
            self.assertEqual(Vault(backup, "backup-pw").list_public()[0]["name"], "A")
            self.assertNotIn("imported-value", backup.read_text(encoding="utf-8"))

    def test_policy_blocks_exec_and_http(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "v.json"; v = Vault.create(path, "pw")
            v.add("A", "policy-secret-123456", allow_exec=False, allow_http=False)
            with self.assertRaises(PolicyError): v.run([sys.executable, "-c", "print(1)"], ["A"])
            with self.assertRaises(PolicyError): v.http("GET", "https://example.invalid/", names=["A"])

    def test_https_only_rejects_plain_http(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "v.json"; v = Vault.create(path, "pw")
            with self.assertRaises(PolicyError): v.http("GET", "http://127.0.0.1/", https_only=True)

    def test_policy_ttl_expires(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "v.json"; v = Vault.create(path, "pw")
            v.add("A", "ttl-secret-123456", expires_at=0)
            with self.assertRaises(PolicyError): v.run([sys.executable, "-c", "print(1)"], ["A"])

    def test_redactor_encoded_variants(self):
        from keyvault.core import Redactor
        value = "secret-value-123456"
        redacted = Redactor({"A": value}).redact(value + " " + value.encode().hex() + " " + __import__('base64').b64encode(value.encode()).decode())
        self.assertNotIn(value, redacted)
        self.assertNotIn(value.encode().hex(), redacted)

    def test_redactor_json_escape_and_case_variants(self):
        from keyvault.core import Redactor
        value = 'json-秘密-123456'
        escaped = __import__('json').dumps(value, ensure_ascii=False)[1:-1]
        redacted = Redactor({'A': value}).redact(escaped + ' ' + value.upper())
        self.assertNotIn(escaped, redacted)
        self.assertNotIn(value.upper(), redacted)

    def test_redactor_stream_boundary(self):
        from keyvault.core import Redactor
        value = "boundary-secret-123456"
        chunks = [value[:8], value[8:17], value[17:]]
        output = "".join(Redactor({"A": value}).stream(chunks))
        self.assertNotIn(value, output)
        self.assertIn("[REDACTED:A]", output)

    def test_list_public_has_policy_without_value(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "v.json"; v = Vault.create(path, "pw"); v.add("A", "metadata-secret-123456", allow_http=False)
            row = v.list_public()[0]
            self.assertFalse(row["allow_http"]); self.assertNotIn("metadata-secret", json.dumps(row))

    def test_policy_public_aliases(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "v.json"; v = Vault.create(path, "pw"); v.add("A", "alias-secret-123456", commands=["git"], domains=["example.com"])
            row = v.list_public()[0]
            self.assertEqual(row["allowed_commands"], ["git"])
            self.assertEqual(row["allowed_hosts"], ["example.com"])

    def test_exec_cwd_and_env_allowlist(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); path = root / "v.json"; v = Vault.create(path, "pw"); v.add("A", "cwd-secret-123456")
            code, out, _ = v.run([sys.executable, "-c", "import os; print(os.getcwd()); print(os.getenv('UNLIKELY_KEY'))"], ["A"], cwd=root, env_allowlist=[])
            self.assertEqual(code, 0); self.assertIn(str(root), out); self.assertIn("None", out)

if __name__ == "__main__": unittest.main()
