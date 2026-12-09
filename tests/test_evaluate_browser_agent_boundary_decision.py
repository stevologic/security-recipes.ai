from __future__ import annotations

import json
import unittest
from pathlib import Path

from scripts.evaluate_browser_agent_boundary_decision import (
    ORIGIN_SET_KILL_FIELDS,
    evaluate_browser_agent_boundary_decision,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = REPO_ROOT / "data" / "evidence" / "browser-agent-boundary-pack.json"
PROFILE_PATH = REPO_ROOT / "data" / "assurance" / "browser-agent-boundary-profile.json"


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

    def test_source_pack_records_chrome_origin_sets(self) -> None:
        self.assertEqual(self.profile["last_reviewed"], "2026-12-09")
        standard_ids = [row["id"] for row in self.profile["standards_alignment"]]
        self.assertIn("chrome-agent-origin-sets-2025", standard_ids)
        self.assertIn("chrome-webmcp-agent-security-2026", standard_ids)
        contract = self.profile["boundary_contract"]
        self.assertIn("origin_set_gating", contract["required_control_keys"])
        public = next(row for row in self.profile["workspace_classes"] if row["id"] == "public-research-browser")
        self.assertIn("origin_set_gating", public["required_controls"])

    def test_gated_public_research_still_allows(self) -> None:
        result = evaluate_browser_agent_boundary_decision(self.pack, _public_research())
        self.assertEqual(result["decision"], "allow_isolated_browser_task")
        self.assertTrue(result["allowed"])
        self.assertEqual(result["violations"], [])

    def test_origin_allowlist_without_origin_set_gating_is_held(self) -> None:
        controls = [
            control
            for control in _public_research()["controls"]
            if control != "origin_set_gating"
        ]
        result = evaluate_browser_agent_boundary_decision(
            self.pack, _public_research(controls=controls)
        )
        self.assertEqual(result["decision"], "hold_for_browser_workspace_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(any("origin_set_gating" in item for item in result["violations"]))

    def test_unspecified_origin_set_failures_stay_on_allow_path(self) -> None:
        request = _public_research()
        for field in ORIGIN_SET_KILL_FIELDS:
            request.pop(field, None)
        result = evaluate_browser_agent_boundary_decision(self.pack, request)
        self.assertEqual(result["decision"], "allow_isolated_browser_task")
        self.assertTrue(result["allowed"])

    def test_each_origin_set_failure_kills_the_session(self) -> None:
        for field, reason in ORIGIN_SET_KILL_FIELDS.items():
            with self.subTest(field=field):
                result = evaluate_browser_agent_boundary_decision(
                    self.pack, _public_research(**{field: True})
                )
                self.assertEqual(result["decision"], "kill_session_on_browser_agent_signal")
                self.assertFalse(result["allowed"])
                self.assertIn(reason, result["violations"])
