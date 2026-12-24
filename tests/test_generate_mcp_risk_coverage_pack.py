from __future__ import annotations

import re
import unittest
from pathlib import Path

from scripts.generate_mcp_risk_coverage_pack import DEFAULT_PROFILE, build_risk_coverage, load_json


REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PAGE = (
    REPO_ROOT
    / "content"
    / "security-remediation"
    / "mcp-risk-coverage"
    / "_index.md"
)
AOF_URL = (
    "https://www.cisa.gov/news-events/alerts/2026/11/30/"
    "defending-against-malicious-use-agentic-offensive-frameworks"
)
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class McpRiskCoverageAliasTests(unittest.TestCase):
    def test_mcp06_aliases_pass_through_from_profile(self) -> None:
        profile = load_json(REPO_ROOT / DEFAULT_PROFILE)
        rows = {str(row.get("id")): row for row in build_risk_coverage(profile)}
        self.assertIn("MCP06", rows)
        self.assertEqual(
            rows["MCP06"].get("aliases"),
            ["Prompt Injection via Contextual Payloads"],
        )


class McpRiskCoverageAofTelemetryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.profile = load_json(REPO_ROOT / DEFAULT_PROFILE)
        cls.page = WORKFLOW_PAGE.read_text(encoding="utf-8")
        cls.rows = {str(row.get("id")): row for row in build_risk_coverage(cls.profile)}

    def test_editorial_last_reviewed_matches_page_lastmod(self) -> None:
        last_reviewed = str(self.profile.get("last_reviewed") or "")
        self.assertRegex(last_reviewed, ISO_DATE)
        self.assertIn(f"lastmod: {last_reviewed}", self.page)

    def test_profile_records_cisa_aof_for_mcp_telemetry_and_shadow_servers(self) -> None:
        source_ids = {
            str(row.get("id"))
            for row in self.profile.get("source_references", [])
            if isinstance(row, dict)
        }
        self.assertIn("cisa-agentic-offensive-frameworks-2026", source_ids)
        aof = next(
            row
            for row in self.profile["source_references"]
            if row.get("id") == "cisa-agentic-offensive-frameworks-2026"
        )
        self.assertEqual(aof["url"], AOF_URL)
        self.assertIn("SIGMA", aof["why_it_matters"])
        self.assertIn("host-local", aof["why_it_matters"])

        mcp = next(
            row
            for row in self.profile["standards"]
            if row.get("id") == "owasp-mcp-top-10-2025"
        )
        self.assertIn("cisa-agentic-offensive-frameworks-2026", mcp["source_ids"])

        telemetry = self.rows["MCP08"]
        self.assertIn("host-local", telemetry["primary_attack_path"])
        self.assertIn("tamper-protected SIEM", telemetry["evidence_expectation"])

        shadow = self.rows["MCP09"]
        self.assertIn("AOF", shadow["primary_attack_path"])
        self.assertIn("unregistered server/discover", shadow["evidence_expectation"])

    def test_workflow_records_aof_without_claiming_human_review(self) -> None:
        self.assertIn(AOF_URL, self.page)
        self.assertIn("MCP08", self.page)
        self.assertIn("does not claim human review of the pack", self.page)


if __name__ == "__main__":
    unittest.main()

