from __future__ import annotations

import json
import unittest
from pathlib import Path

from scripts.evaluate_browser_agent_boundary_decision import (
    evaluate_browser_agent_boundary_decision,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = REPO_ROOT / "data" / "evidence" / "browser-agent-boundary-pack.json"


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


def _enterprise_form_fill(**overrides: object) -> dict[str, object]:
    request: dict[str, object] = {
        "workspace_class_id": "enterprise-isolated-browser-workspace",
        "task_profile_id": "internal-webapp-form-fill",
        "session_id": "browser-ci-form",
        "run_id": "run-form",
        "agent_id": "sr-browser-agent",
        "tenant_id": "tenant-demo",
        "user_intent": "Fill the approved internal support form",
        "target_origin": "https://support.example.internal",
        "content_trust_level": "internal_app",
        "auth_state": "scoped_agent_session",
        "isolation_mode": "dedicated_agent_profile",
        "action_classes": ["navigate", "read_page", "fill_form"],
        "data_classes": ["support_ticket"],
        "network_egress_policy": "origin_allowlist",
        "browser_storage_policy": "ephemeral_or_scoped_storage",
        "approval_state": "approved",
        "telemetry_event_id": "telemetry-form",
        "receipt_id": "receipt-form",
        "controls": [
            "dedicated_agent_profile",
            "ephemeral_or_scoped_storage",
            "origin_allowlist",
            "origin_set_gating",
            "human_confirmation_for_external_send",
            "metadata_only_telemetry",
            "download_quarantine",
            "run_receipt",
            "kill_switch",
        ],
    }
    request.update(overrides)
    return request


class BrowserAgentOriginSetGatingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_profile_requires_origin_set_gating_beside_origin_allowlist(self) -> None:
        contract = self.pack["boundary_contract"]
        self.assertIn("origin_set_gating", contract["required_control_keys"])
        self.assertIn("ungated_planner_origin_expansion", contract["kill_signal_indicators"])
        for workspace in self.pack["workspace_classes"]:
            controls = set(workspace["required_controls"])
            if "origin_allowlist" in controls:
                self.assertIn(
                    "origin_set_gating",
                    controls,
                    msg=f"{workspace['id']} has origin_allowlist without origin_set_gating",
                )

    def test_unspecified_origin_set_fields_stay_on_prior_allow_path(self) -> None:
        result = evaluate_browser_agent_boundary_decision(self.pack, _public_research())
        self.assertEqual(result["decision"], "allow_isolated_browser_task")
        self.assertTrue(result["allowed"])

    def test_missing_origin_set_gating_control_is_held(self) -> None:
        controls = [
            item
            for item in _public_research()["controls"]
            if item != "origin_set_gating"
        ]
        result = evaluate_browser_agent_boundary_decision(
            self.pack, _public_research(controls=controls)
        )
        self.assertEqual(result["decision"], "hold_for_browser_workspace_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(any("origin_set_gating" in item for item in result["violations"]))

    def test_ungated_planner_origin_expansion_is_killed(self) -> None:
        result = evaluate_browser_agent_boundary_decision(
            self.pack, _enterprise_form_fill(planner_origin_expansion_ungated=True)
        )
        self.assertEqual(result["decision"], "kill_session_on_browser_agent_signal")
        self.assertFalse(result["allowed"])
        self.assertTrue(any("gating-function approval" in item for item in result["violations"]))

    def test_iframe_outside_read_set_is_killed(self) -> None:
        result = evaluate_browser_agent_boundary_decision(
            self.pack,
            _enterprise_form_fill(
                origin_set={
                    "read_only_origins": ["https://support.example.internal"],
                    "read_writable_origins": ["https://support.example.internal"],
                    "gating_function_isolated": True,
                },
                iframe_origins_consumed=["https://ads.unrelated.example"],
            ),
        )
        self.assertEqual(result["decision"], "kill_session_on_browser_agent_signal")
        self.assertTrue(any("iframe origin" in item for item in result["violations"]))

    def test_actuation_outside_write_set_is_killed(self) -> None:
        result = evaluate_browser_agent_boundary_decision(
            self.pack,
            _enterprise_form_fill(
                origin_set={
                    "read_only_origins": ["https://kb.example.internal"],
                    "read_writable_origins": ["https://support.example.internal"],
                    "gating_function_isolated": True,
                },
                actuation_origin="https://kb.example.internal",
            ),
        )
        self.assertEqual(result["decision"], "kill_session_on_browser_agent_signal")
        self.assertTrue(any("actuation occurred" in item for item in result["violations"]))

    def test_read_origin_data_leaving_write_set_is_killed(self) -> None:
        result = evaluate_browser_agent_boundary_decision(
            self.pack,
            _enterprise_form_fill(
                origin_set={
                    "read_only_origins": ["https://kb.example.internal"],
                    "read_writable_origins": ["https://support.example.internal"],
                    "gating_function_isolated": True,
                },
                data_flow_destination_origin="https://exfil.unrelated.example",
            ),
        )
        self.assertEqual(result["decision"], "kill_session_on_browser_agent_signal")
        self.assertTrue(any("left the origin-set write set" in item for item in result["violations"]))

    def test_gating_function_exposed_to_untrusted_content_is_killed(self) -> None:
        result = evaluate_browser_agent_boundary_decision(
            self.pack,
            _enterprise_form_fill(gating_function_exposed_to_untrusted_content=True),
        )
        self.assertEqual(result["decision"], "kill_session_on_browser_agent_signal")
        self.assertTrue(any("exposed to untrusted" in item for item in result["violations"]))

    def test_valid_origin_set_still_allows_isolated_public_research(self) -> None:
        result = evaluate_browser_agent_boundary_decision(
            self.pack,
            _public_research(
                origin_set={
                    "read_only_origins": ["https://www.nist.gov"],
                    "read_writable_origins": [],
                    "gating_function_isolated": True,
                }
            ),
        )
        self.assertEqual(result["decision"], "allow_isolated_browser_task")
        self.assertTrue(result["allowed"])


if __name__ == "__main__":
    unittest.main()
