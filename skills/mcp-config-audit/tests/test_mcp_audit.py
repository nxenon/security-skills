"""Run with: python3 -m unittest discover -s skills/mcp-config-audit/tests"""
import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import mcp_audit  # noqa: E402

FIXTURES = HERE / "fixtures"


def ids_for(report, name):
    server = next(s for s in report.servers if s.name == name)
    return {f.id for f in server.findings}


class ConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = mcp_audit.run([str(FIXTURES / "mcp.json")])

    def test_finds_all_servers(self):
        self.assertEqual(len(self.report.servers), 7)

    def test_unpinned_npx_and_plaintext_token(self):
        self.assertTrue({"MCP001", "MCP002", "MCP008"} <= ids_for(self.report, "github"))

    def test_pinned_with_env_reference_is_clean(self):
        self.assertEqual(ids_for(self.report, "github-pinned"), set())

    def test_home_directory_filesystem(self):
        self.assertIn("MCP004", ids_for(self.report, "filesystem"))
        self.assertNotIn("MCP001", ids_for(self.report, "filesystem"))

    def test_docker_unpinned_and_host_network(self):
        self.assertTrue({"MCP001", "MCP006"} <= ids_for(self.report, "postgres"))

    def test_shell_server_unpinned(self):
        self.assertTrue({"MCP001", "MCP005"} <= ids_for(self.report, "shell"))

    def test_plain_http_remote(self):
        self.assertIn("MCP003", ids_for(self.report, "internal-docs"))

    def test_input_reference_header_is_not_a_secret(self):
        self.assertEqual(ids_for(self.report, "vendor"), set())

    def test_secret_is_masked_in_output(self):
        out = json.dumps(mcp_audit.asdict(self.report))
        self.assertNotIn("example-not-a-real-token-1234567890", out)


class SecretPatternTests(unittest.TestCase):
    def test_known_prefix_detected_under_any_key(self):
        value = "gh" + "p_" + "A" * 36  # built at runtime so the repo holds no token-shaped literal
        self.assertTrue(mcp_audit.looks_like_secret("SOMETHING", value))

    def test_env_references_ignored(self):
        for v in ("${TOKEN}", "$TOKEN", "${env:TOKEN}", "${input:token}"):
            self.assertFalse(mcp_audit.looks_like_secret("API_TOKEN", v))


class SettingsTests(unittest.TestCase):
    def test_settings_findings(self):
        report = mcp_audit.run([str(FIXTURES / ".claude" / "settings.json")])
        ids = {f["id"] for f in report.settings_findings}
        self.assertEqual(ids, {"PERM002", "PERM003", "PERM004", "PERM007"})


class CliTests(unittest.TestCase):
    def test_exit_code_2_on_high(self):
        script = HERE.parent / "scripts" / "mcp_audit.py"
        proc = subprocess.run([sys.executable, str(script), str(FIXTURES / "mcp.json")], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("MCP002", proc.stdout)

    def test_missing_file_reported(self):
        report = mcp_audit.run([str(FIXTURES / "nope.json")])
        self.assertTrue(report.errors)


if __name__ == "__main__":
    unittest.main()
