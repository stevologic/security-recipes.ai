from __future__ import annotations

import json
import re
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
PROFILE_PATH = REPO_ROOT / "data" / "context" / "secure-context-release-profile.json"
DOCS_PAGE = REPO_ROOT / "content" / "docs" / "secure-context-release" / "_index.md"
PART4_URL = (
    "https://genai.owasp.org/resource/genai-data-security-best-practices-v2-0-part-4/"
)
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class SecureContextReleasePart4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.profile = json.loads(PROFILE_PATH.read_text(encoding="utf-8"))
        cls.page = DOCS_PAGE.read_text(encoding="utf-8")
        cls.standards = {
            str(row.get("id")): row
            for row in cls.profile.get("standards_alignment", [])
            if isinstance(row, dict)
        }
        cls.channels = {
            str(row.get("id")): row
            for row in cls.profile.get("release_channels", [])
            if isinstance(row, dict)
        }
        cls.bundles = {
            str(row.get("id")): row
            for row in cls.profile.get("release_bundles", [])
            if isinstance(row, dict)
        }

    def test_editorial_last_reviewed_matches_page_lastmod(self) -> None:
        last_reviewed = str(self.profile.get("last_reviewed") or "")
        self.assertRegex(last_reviewed, ISO_DATE)
        self.assertIn(f"lastmod: {last_reviewed}", self.page)

    def test_profile_records_owasp_part4_agentic_mcp_controls(self) -> None:
        self.assertIn("owasp-genai-data-security-v2-2026", self.standards)
        part4 = self.standards["owasp-genai-data-security-v2-part4-2026"]
        self.assertEqual(part4["url"], PART4_URL)
        self.assertEqual(part4["published"], "2026-12-11")
        coverage = str(part4["coverage"])
        self.assertIn("per-principal memory isolation", coverage)
        self.assertIn("originating-user authorization", coverage)
        self.assertIn("tool-contract", coverage)
        self.assertIn("eval replay", coverage)
        why_now = str(self.profile["positioning"]["why_now"])
        self.assertIn("Part 4", why_now)
        self.assertIn("per-principal memory isolation", why_now)

    def test_production_and_handoff_releases_require_part4_data_plane(self) -> None:
        production = self.channels["production-mcp"]["minimum_controls"]
        self.assertIn("principal_memory_scope_bound", production)
        self.assertIn("delegation_authorization_propagated", production)
        self.assertIn("mcp_tool_contract_reverified", production)

        trust_center = self.channels["trust-center"]["minimum_controls"]
        self.assertIn("principal_memory_scope_bound", trust_center)
        self.assertIn("delegation_authorization_propagated", trust_center)

        mcp_rollbacks = self.bundles["production-policy-context-release"]["rollback_triggers"]
        self.assertIn("principal_memory_scope_drift", mcp_rollbacks)
        self.assertIn("mcp_tool_contract_drift", mcp_rollbacks)
        self.assertIn("model_swap_without_eval_replay", mcp_rollbacks)

        handoff_rollbacks = self.bundles["agent-handoff-context-release"]["rollback_triggers"]
        self.assertIn("delegation_authorization_lost", handoff_rollbacks)
        self.assertIn("principal_memory_scope_drift", handoff_rollbacks)

    def test_docs_record_part4_without_claiming_human_review(self) -> None:
        last_reviewed = str(self.profile.get("last_reviewed") or "")
        self.assertRegex(last_reviewed, ISO_DATE)
        self.assertIn(f"lastmod: {last_reviewed}", self.page)
        self.assertIn(PART4_URL, self.page)
        self.assertIn("per-principal memory isolation", self.page)
        self.assertIn("tool-contract", self.page)
        self.assertIn("does not claim human review of the pack", self.page)


if __name__ == "__main__":
    unittest.main()
