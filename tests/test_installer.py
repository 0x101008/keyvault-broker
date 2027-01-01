import json
import tempfile
import unittest
from pathlib import Path

from keyvault.installer import install, render_config, validate_plugin


class InstallerTests(unittest.TestCase):
    def test_json_merge_preserves_other_servers(self):
        old = json.dumps({"mcpServers": {"other": {"command": "x"}}, "name": "demo"})
        result = json.loads(render_config("cursor", old, command="py", vault_path="/tmp/v.json"))
        self.assertEqual(result["name"], "demo")
        self.assertEqual(result["mcpServers"]["other"]["command"], "x")
        self.assertEqual(result["mcpServers"]["keyvault"]["args"], ["-m", "keyvault.mcp"])
        self.assertNotIn("real-secret", json.dumps(result))

    def test_codex_merge_is_idempotent(self):
        first = render_config("codex", "", vault_path="/tmp/v.json")
        second = render_config("codex", first, vault_path="/tmp/v.json")
        self.assertEqual(first, second)
        self.assertEqual(first.count("[mcp_servers.keyvault]"), 1)

    def test_dry_run_does_not_write_and_real_install_backs_up(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            target = home / ".cursor" / "mcp.json"
            target.parent.mkdir(parents=True)
            target.write_text('{"mcpServers":{"old":{"command":"x"}}}\n', encoding="utf-8")
            planned = install("cursor", home=home, dry_run=True)
            self.assertTrue(planned["changed"])
            self.assertIsNone(planned["backup"])
            self.assertIn('"old"', target.read_text(encoding="utf-8"))
            done = install("cursor", home=home)
            self.assertTrue(done["changed"])
            self.assertTrue(done["backup"])
            self.assertTrue(Path(done["backup"]).exists())
            again = install("cursor", home=home)
            self.assertFalse(again["changed"])

    def test_plugin_package_is_valid(self):
        result = validate_plugin()
        self.assertTrue(result["valid"], result["errors"])

    def test_all_supported_harnesses_render(self):
        for harness in ("claude", "codex", "cursor", "opencode", "copilot", "generic"):
            rendered = render_config(harness, "", vault_path="/tmp/fake-vault.json")
            self.assertIn("keyvault", rendered)


if __name__ == "__main__":
    unittest.main()
