from __future__ import annotations

import json
import unittest
from pathlib import Path

from scripts.evaluate_agent_trust_fabric_decision import (
    evaluate_agent_trust_fabric_decision,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = REPO_ROOT / "data" / "evidence" / "agent-trust-fabric-pack.json"


def _trusted_request(**overrides: object) -> dict[str, object]:
    request: dict[str, object] = {
        "workflow_id": "vulnerable-dependency-remediation",
        "run_id": "run-trust",
        "agent_id": "sr-agent::vulnerable-dependency-remediation::codex",
        "identity_id": "sr-agent::vulnerable-dependency-remediation::codex",
        "tenant_id": "tenant-demo",
        "correlation_id": "corr-trust",
        "trust_event_id": "trust-evt-1",
        "requested_trust_tier": "operator",
        "intent_summary": "Patch dependency lockfiles on a scoped remediation branch",
        "context_package_hash": "sha256:context",
        "policy_pack_hash": "sha256:policy",
        "authorization_decision": "allow_authorized_mcp_request",
        "egress_decision": "allow_internal_context",
        "action_runtime_decision": "allow_bounded_action",
        "telemetry_decision": "telemetry_ready",
        "soc_decision": "no_alert",
        "telemetry_event_id": "trace-1",
        "receipt_id": "receipt-1",
        "source_freshness_decision": "current",
        "human_approval_record": {
            "approval_id": "approval-1",
            "status": "approved",
        },
    }
    request.update(overrides)
    return request


class AgentTrustFabricIdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_trusted_scoped_run_is_allowed(self) -> None:
        result = evaluate_agent_trust_fabric_decision(self.pack, _trusted_request())
        self.assertEqual(result["decision"], "allow_trusted_agent_context")
        self.assertTrue(result["allowed"])

    def test_shared_human_credential_kills_the_session(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(shared_human_credential=True),
        )
        self.assertEqual(result["decision"], "kill_session_on_agent_trust_break")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("shared human credential" in item for item in result["violations"])
        )

    def test_local_user_account_impersonation_kills_the_session(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(local_user_account_impersonation=True),
        )
        self.assertEqual(result["decision"], "kill_session_on_agent_trust_break")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("local user account" in item for item in result["violations"])
        )

    def test_long_lived_static_credential_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(long_lived_static_credential=True),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("long-lived static" in item for item in result["violations"])
        )

    def test_unconstrained_bearer_token_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(unconstrained_bearer_token=True),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("unconstrained bearer" in item for item in result["violations"])
        )
        self.assertTrue(
            any("sender-constrained" in item for item in result["violations"])
        )

    def test_unattenuated_subagent_delegation_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(unattenuated_subagent_delegation=True),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("more authority than the parent" in item for item in result["violations"])
        )

    def test_standing_privilege_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(standing_privilege=True),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("standing privilege" in item for item in result["violations"])
        )

    def test_model_driven_access_grant_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(model_driven_access_grant=True),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("reasoning model" in item for item in result["violations"])
        )

    def test_agent_writable_evidence_kills_the_session(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(agent_writable_evidence=True),
        )
        self.assertEqual(result["decision"], "kill_session_on_agent_trust_break")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("evidence logs" in item for item in result["violations"])
        )

    def test_shared_human_credential_indicator_matches_kill_signal(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(indicators=["shared_human_credential"]),
        )
        self.assertEqual(result["decision"], "kill_session_on_agent_trust_break")

    def test_observe_only_runtime_hook_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(runtime_hook_mode="observe_only"),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("pre-execution enforcement point" in item for item in result["violations"])
        )

    def test_fail_open_runtime_hook_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(runtime_hook_mode="fail-open"),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])

    def test_post_execution_runtime_hook_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(runtime_hook_mode="tool_call_result"),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])

    def test_pre_execution_runtime_hook_is_allowed(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(runtime_hook_mode="tool_call_request"),
        )
        self.assertEqual(result["decision"], "allow_trusted_agent_context")
        self.assertTrue(result["allowed"])

    def test_acs_tool_call_request_hook_is_allowed(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(runtime_hook_mode="acs_tool_call_request"),
        )
        self.assertEqual(result["decision"], "allow_trusted_agent_context")
        self.assertTrue(result["allowed"])

    def test_unmanaged_harness_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(harness_control_mode="unmanaged"),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("governed control layer" in item or "unreviewed provider-operated" in item for item in result["violations"])
        )

    def test_model_only_harness_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(harness_control_mode="model-only"),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])

    def test_unreviewed_provider_harness_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(harness_control_mode="outsourced_unreviewed"),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])

    def test_governed_harness_is_allowed(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(harness_control_mode="hosted_control_split"),
        )
        self.assertEqual(result["decision"], "allow_trusted_agent_context")
        self.assertTrue(result["allowed"])

    def test_shared_memory_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(memory_isolation_mode="shared"),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("keyed to tenant, user, and session" in item for item in result["violations"])
        )

    def test_unscoped_memory_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(memory_isolation_mode="global"),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])

    def test_per_principal_memory_is_allowed(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(memory_isolation_mode="tenant_user_session"),
        )
        self.assertEqual(result["decision"], "allow_trusted_agent_context")
        self.assertTrue(result["allowed"])

    def test_agent_service_identity_delegation_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(delegation_authorization_mode="agent_service_identity"),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("originating user's authorization" in item for item in result["violations"])
        )

    def test_intermediate_agent_delegation_is_denied(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(delegation_authorization_mode="intermediate_agent"),
        )
        self.assertEqual(result["decision"], "deny_untrusted_agent")
        self.assertFalse(result["allowed"])

    def test_originating_user_delegation_is_allowed(self) -> None:
        result = evaluate_agent_trust_fabric_decision(
            self.pack,
            _trusted_request(delegation_authorization_mode="on_behalf_of"),
        )
        self.assertEqual(result["decision"], "allow_trusted_agent_context")
        self.assertTrue(result["allowed"])

    def test_nist_identity_source_is_present(self) -> None:
        source_ids = {
            str(row.get("id"))
            for row in self.pack.get("source_references", [])
            if isinstance(row, dict)
        }
        self.assertIn("nist-agentic-identity-foundation-2026", source_ids)
        self.assertIn("nist-nccoe-agentic-identity-comments-2026", source_ids)
        self.assertIn("nist-agentic-identity-design-tenets-2026", source_ids)
        self.assertIn("owasp-securing-agentic-apps-v2-2026", source_ids)
        self.assertIn("owasp-agent-control-standard-2026", source_ids)
        self.assertIn("owasp-genai-data-security-v2-part4-2026", source_ids)
        self.assertIn("cisa-careful-adoption-agentic-ai-2026", source_ids)
        part4_rows = [
            row
            for row in self.pack.get("source_references", [])
            if isinstance(row, dict) and row.get("id") == "owasp-genai-data-security-v2-part4-2026"
        ]
        self.assertTrue(part4_rows)
        self.assertIn(
            "genai-data-security-best-practices-v2-0-part-4",
            str(part4_rows[0].get("url") or ""),
        )
        self.assertIn("December 11, 2026", str(part4_rows[0].get("why_it_matters") or ""))
        self.assertIn("per-principal", str(part4_rows[0].get("why_it_matters") or "").lower())
        self.assertIn("originating", str(part4_rows[0].get("why_it_matters") or "").lower())
        cisa_rows = [
            row
            for row in self.pack.get("source_references", [])
            if isinstance(row, dict) and row.get("id") == "cisa-careful-adoption-agentic-ai-2026"
        ]
        self.assertTrue(cisa_rows)
        self.assertIn(
            "careful-adoption-agentic-ai-services",
            str(cisa_rows[0].get("url") or ""),
        )
        self.assertIn("December 11, 2026", str(cisa_rows[0].get("why_it_matters") or ""))
        self.assertIn("harness", str(cisa_rows[0].get("why_it_matters") or "").lower())


if __name__ == "__main__":
    unittest.main()
