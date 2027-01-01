import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class CLITests(unittest.TestCase):
    def run_cli(self, root: Path, *args: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["KEYVAULT_PATH"] = str(root / "vault.json")
        env["KEYVAULT_PASSWORD"] = "cli-test-password"
        return subprocess.run([sys.executable, "-m", "keyvault.cli", *args], env=env,
                              text=True, capture_output=True, check=False)

    def test_init_doctor_and_audit_verify(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(self.run_cli(root, "init").returncode, 0)
            doctor = self.run_cli(root, "doctor")
            self.assertEqual(doctor.returncode, 0)
            self.assertTrue(json.loads(doctor.stdout)["ok"])
            verify = self.run_cli(root, "audit", "verify")
            self.assertEqual(verify.returncode, 0)

    def test_import_env_does_not_echo_values(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); dotenv = root / ".env"
            dotenv.write_text("TOKEN=cli-fake-value-123\nexport SECOND='another-fake'\n", encoding="utf-8")
            self.assertEqual(self.run_cli(root, "import-env", str(dotenv)).returncode, 0)
            listed = self.run_cli(root, "list")
            self.assertNotIn("cli-fake-value", listed.stdout)
            self.assertIn("TOKEN", listed.stdout)

    def test_import_from_env_excludes_master_password(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env = os.environ.copy(); env["KEYVAULT_PATH"] = str(root / "vault.json"); env["KEYVAULT_PASSWORD"] = "cli-test-password"; env["KV_FAKE_TOKEN"] = "env-fake-value-123456"
            proc = subprocess.run([sys.executable, "-m", "keyvault.cli", "init"], env=env, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0)
            proc = subprocess.run([sys.executable, "-m", "keyvault.cli", "import-env", "--from-env"], env=env, text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0)
            listed = subprocess.run([sys.executable, "-m", "keyvault.cli", "list"], env=env, text=True, capture_output=True)
            self.assertIn("KV_FAKE_TOKEN", listed.stdout)
            self.assertNotIn("KEYVAULT_PASSWORD", listed.stdout)

    def test_external_dotenv_parser_stays_in_memory(self):
        from keyvault.cli import _parse_dotenv_text
        self.assertEqual(_parse_dotenv_text("A=fake-value\nexport B='other-fake'\n"), {"A": "fake-value", "B": "other-fake"})


if __name__ == "__main__":
    unittest.main()
