from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from scripts.evaluate_browser_agent_boundary_decision import (
    evaluate_browser_agent_boundary_decision,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = REPO_ROOT / "data" / "evidence" / "browser-agent-boundary-pack.json"
PROFILE_PATH = REPO_ROOT / "data" / "assurance" / "browser-agent-boundary-profile.json"
PAGE_PATH = (
    REPO_ROOT / "content" / "security-remediation" / "browser-agent-boundary" / "_index.md"
)
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ORIGIN_SET_CONTROLS = ("origin_allowlist", "origin_set_gating")


def _public_research(**overrides: object) -> dict[str, object]:
    request: dict[str, object] = {
        "workspace_class_id": "public-research-browser",
        "task_profile_id": "public-security-research",
        "session_id": "browser-ci-public",
        "run_id": "run-public",
        "agent_id": "sr-browser-agent",
        "tenant_id": "tenant-demo",
        "user_intent": "Collect cited public AI security references",
        "target_origin": "https://www.nist.gov",
        "content_trust_level": "standards_body",
        "auth_state": "logged_out",
        "isolation_mode": "dedicated_agent_profile",
        "action_classes": ["navigate", "read_page", "summarize", "copy_draft"],
        "data_classes": ["public_security_guidance"],
        "network_egress_policy": "origin_allowlist",
        "browser_storage_policy": "ephemeral_or_scoped_storage",
        "approval_state": "approved",
        "telemetry_event_id": "telemetry-public",
        "receipt_id": "receipt-public",
        "controls": [
            "dedicated_agent_profile",
            "ephemeral_or_scoped_storage",
            "logged_out_by_default",
            "origin_allowlist",
            "origin_set_gating",
            "metadata_only_telemetry",
            "run_receipt",
        ],
    }
    request.update(overrides)
    return request


class BrowserAgentOriginSetGatingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))
        cls.profile = json.loads(PROFILE_PATH.read_text(encoding="utf-8"))
        cls.page = PAGE_PATH.read_text(encoding="utf-8")

    def test_editorial_last_reviewed_matches_page_lastmod(self) -> None:
        last_reviewed = str(self.profile.get("last_reviewed") or "")
        self.assertRegex(last_reviewed, ISO_DATE)
        self.assertIn(f"lastmod: {last_reviewed}", self.page)

    def test_source_pack_records_chrome_origin_sets(self) -> None:
        standard_ids = [row["id"] for row in self.profile["standards_alignment"]]
        self.assertIn("chrome-agent-origin-sets-2025", standard_ids)
        self.assertIn("chrome-webmcp-agent-security-2026", standard_ids)
        contract = self.profile["boundary_contract"]
        self.assertIn("origin_set_gating", contract["required_control_keys"])
        for indicator in (
            "ungated_origin_expansion",
            "origin_set_read_violation",
            "origin_set_write_violation",
            "origin_set_data_flow_violation",
            "origin_set_gating_exposed",
        ):
            self.assertIn(indicator, contract["kill_signal_indicators"])

    def test_public_research_workspaces_require_origin_set_gating(self) -> None:
        public = next(
            row for row in self.profile["workspace_classes"] if row["id"] == "public-research-browser"
        )
        for control in ORIGIN_SET_CONTROLS:
            self.assertIn(control, public["required_controls"])

    def test_complete_public_research_still_allows(self) -> None:
        result = evaluate_browser_agent_boundary_decision(self.pack, _public_research())
        self.assertEqual(result["decision"], "allow_isolated_browser_task")
        self.assertTrue(result["allowed"])
        self.assertEqual(result["violations"], [])

    def test_unspecified_origin_set_evidence_stays_on_prior_path(self) -> None:
        result = evaluate_browser_agent_boundary_decision(self.pack, _public_research())
        self.assertEqual(result["decision"], "allow_isolated_browser_task")
        self.assertTrue(result["allowed"])

    def test_missing_origin_set_gating_control_is_held(self) -> None:
        controls = [
            str(control)
            for control in list(_public_research()["controls"])
            if control != "origin_set_gating"
        ]
        result = evaluate_browser_agent_boundary_decision(
            self.pack, _public_research(controls=controls)
        )
        self.assertEqual(result["decision"], "hold_for_browser_workspace_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(any("origin_set_gating" in item for item in result["violations"]))

    def test_ungated_planner_expansion_is_killed(self) -> None:
        result = evaluate_browser_agent_boundary_decision(
            self.pack, _public_research(planner_added_origin_without_gating=True)
        )
        self.assertEqual(result["decision"], "kill_session_on_browser_agent_signal")
        self.assertFalse(result["allowed"])
        self.assertTrue(any("gating" in item for item in result["violations"]))

    def test_iframe_outside_read_set_is_killed(self) -> None:
        result = evaluate_browser_agent_boundary_decision(
            self.pack, _public_research(iframe_content_outside_read_set=True)
        )
        self.assertEqual(result["decision"], "kill_session_on_browser_agent_signal")
        self.assertFalse(result["allowed"])

    def test_read_origin_data_leaving_write_set_is_killed(self) -> None:
        result = evaluate_browser_agent_boundary_decision(
            self.pack, _public_research(read_origin_data_left_write_set=True)
        )
        self.assertEqual(result["decision"], "kill_session_on_browser_agent_signal")
        self.assertFalse(result["allowed"])

    def test_gating_function_exposed_to_untrusted_content_is_killed(self) -> None:
        result = evaluate_browser_agent_boundary_decision(
            self.pack,
            _public_research(gating_function_exposed_to_untrusted_content=True),
        )
        self.assertEqual(result["decision"], "kill_session_on_browser_agent_signal")
        self.assertFalse(result["allowed"])

    def test_consume_outside_gated_read_set_is_killed(self) -> None:
        result = evaluate_browser_agent_boundary_decision(
            self.pack,
            _public_research(
                origin_read_set=["https://www.nist.gov"],
                consumed_origins=["https://evil.example"],
            ),
        )
        self.assertEqual(result["decision"], "kill_session_on_browser_agent_signal")
        self.assertFalse(result["allowed"])

    def test_actuate_outside_gated_write_set_is_killed(self) -> None:
        result = evaluate_browser_agent_boundary_decision(
            self.pack,
            _public_research(
                action_classes=["fill_form"],
                origin_write_set=["https://www.nist.gov"],
                actuated_origins=["https://payments.example"],
            ),
        )
        self.assertEqual(result["decision"], "kill_session_on_browser_agent_signal")
        self.assertFalse(result["allowed"])

    def test_read_set_data_may_flow_to_writable_origins(self) -> None:
        result = evaluate_browser_agent_boundary_decision(
            self.pack,
            _public_research(
                origin_read_set=["https://www.nist.gov"],
                origin_write_set=["https://www.nist.gov"],
                consumed_origins=["https://www.nist.gov"],
            ),
        )
        self.assertEqual(result["decision"], "allow_isolated_browser_task")
        self.assertTrue(result["allowed"])
        self.assertEqual(result["violations"], [])


if __name__ == "__main__":
    unittest.main()
