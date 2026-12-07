"""Run with: python3 -m unittest discover -s skills/mcp-config-audit/tests"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "scripts"))
import mcp_server_scan  # noqa: E402

SERVERS = HERE / "fixtures" / "servers"


class VulnerableServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = mcp_server_scan.scan(SERVERS / "vulnerable")
        cls.ids = {lead.id for lead in cls.result.leads}
        cls.notes = {n["id"] for n in cls.result.notes}

    def test_authorization_leads(self):
        # header read, verification off, token in query string
        self.assertTrue({"SRV001", "SRV002", "SRV006"} <= self.ids)

    def test_transport_leads(self):
        # all interfaces, DNS-rebinding protection off, CORS wildcard
        self.assertTrue({"SRV020", "SRV021", "SRV022"} <= self.ids)

    def test_tool_leads(self):
        # shell, SQL, SSRF, file path, weak randomness
        self.assertTrue({"SRV030", "SRV032", "SRV033", "SRV034", "SRV009"} <= self.ids)

    def test_secret_logging(self):
        self.assertIn("SRV040", self.ids)

    def test_repository_notes(self):
        # token passthrough risk, no protected resource metadata, no scope checks
        self.assertTrue({"SRV096", "SRV092", "SRV094"} <= self.notes)

    def test_leads_point_at_lines(self):
        lead = next(lead for lead in self.result.leads if lead.id == "SRV030")
        self.assertEqual(lead.file, "server.py")
        self.assertGreater(lead.line, 0)


class CarefulServerTests(unittest.TestCase):
    def test_no_leads(self):
        result = mcp_server_scan.scan(SERVERS / "careful")
        self.assertEqual(result.leads, [])
        self.assertEqual(result.notes, [])


class EdgeTests(unittest.TestCase):
    def test_unauthenticated_http_server_without_origin_check(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "app.py").write_text(
                "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\nmcp.run(transport='streamable-http')\n")
            notes = {n["id"] for n in mcp_server_scan.scan(Path(d)).notes}
        self.assertTrue({"SRV091", "SRV095"} <= notes)

    def test_secret_literal_not_echoed(self):
        value = "gh" + "p_" + "B" * 36
        with tempfile.TemporaryDirectory() as d:
            Path(d, "cfg.py").write_text(f"TOKEN = '{value}'\n")
            result = mcp_server_scan.scan(Path(d))
        lead = next(lead for lead in result.leads if lead.id == "SRV042")
        self.assertNotIn(value, lead.code)

    def test_skips_dependencies_and_lowers_tests(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "node_modules", "pkg").mkdir(parents=True)
            Path(d, "node_modules", "pkg", "x.js").write_text("eval(input)\n")
            Path(d, "tests").mkdir()
            Path(d, "tests", "test_x.py").write_text("eval(data)\n")
            result = mcp_server_scan.scan(Path(d))
        self.assertEqual([(lead.file, lead.severity) for lead in result.leads], [("tests/test_x.py", "low")])

    def test_cli(self):
        script = HERE.parent / "scripts" / "mcp_server_scan.py"
        proc = subprocess.run([sys.executable, str(script), str(SERVERS / "vulnerable")], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("SRV030", proc.stdout)


if __name__ == "__main__":
    unittest.main()
