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
        self.assertEqual(ids_for(self.report, "vendor"), {"MCP012"})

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


class MoreSecretTests(unittest.TestCase):
    def test_password_in_connection_string(self):
        self.assertTrue(mcp_audit.looks_like_secret("DATABASE_URL", "postgres://app:example-pass@db:5432/x"))
        self.assertFalse(mcp_audit.looks_like_secret("DATABASE_URL", "postgres://db:5432/x"))

    def test_stripe_style_key(self):
        value = "sk" + "_live_" + "a" * 24
        self.assertTrue(mcp_audit.looks_like_secret("ANYTHING", value))

    def test_url_password_is_masked(self):
        self.assertEqual(mcp_audit.mask_url_password("https://u:pw123@h/x"), "https://u:****@h/x")


class ExtendedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ext = FIXTURES / "extended"
        cls.report = mcp_audit.run([str(ext / "mcp.json"), str(ext / "project" / ".claude" / "settings.json"),
                                    str(ext / "project" / ".claude" / "settings.local.json"),
                                    str(ext / "codex" / "config.toml"), str(ext / "vscode" / "settings.json")])
        cls.settings = {(Path(f["file"]).name, f["id"], f["severity"]) for f in cls.report.settings_findings}

    def test_disabled_server_skipped(self):
        self.assertNotIn("off", {s.name for s in self.report.servers})

    def test_database_url_password(self):
        self.assertIn("MCP002", ids_for(self.report, "db"))
        self.assertNotIn("example-password", json.dumps(mcp_audit.asdict(self.report)))

    def test_container_options(self):
        server = next(s for s in self.report.servers if s.name == "container")
        titles = {f.title for f in server.findings}
        self.assertIn("Host root or home directory mounted", titles)
        self.assertIn("Extra Linux capability", titles)
        self.assertIn("Host pid namespace", titles)
        self.assertTrue({"MCP002", "MCP010"} <= {f.id for f in server.findings})

    def test_remote_bridge(self):
        self.assertTrue({"MCP001", "MCP003", "MCP013"} <= ids_for(self.report, "bridge"))

    def test_all_interfaces(self):
        self.assertIn("MCP014", ids_for(self.report, "listener"))

    def test_shared_token_across_services(self):
        self.assertIn("MCP011", ids_for(self.report, "tickets"))
        self.assertIn("MCP011", ids_for(self.report, "wiki"))

    def test_password_in_remote_url(self):
        self.assertIn("MCP002", ids_for(self.report, "legacy"))

    def test_auto_approved_tools(self):
        self.assertIn("MCP015", ids_for(self.report, "cline-style"))

    def test_project_hooks_are_high(self):
        self.assertIn(("settings.json", "HOOK001", "high"), self.settings)
        self.assertIn(("settings.local.json", "HOOK001", "info"), self.settings)

    def test_more_permission_rules(self):
        ids = {i for f, i, _ in self.settings if f == "settings.json"}
        self.assertTrue({"PERM001", "PERM008", "PERM009"} <= ids)

    def test_codex(self):
        self.assertIn(("config.toml", "CDX001", "high"), self.settings)
        self.assertIn(("config.toml", "CDX003", "low"), self.settings)
        self.assertIn("MCP001", ids_for(self.report, "search"))

    def test_vscode_jsonc(self):
        self.assertIn(("settings.json", "VSC001", "high"), self.settings)
        self.assertFalse(self.report.errors)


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
