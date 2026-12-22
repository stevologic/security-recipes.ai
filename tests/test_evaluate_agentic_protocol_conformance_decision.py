from __future__ import annotations

import json
import unittest
from pathlib import Path

from scripts.evaluate_agentic_protocol_conformance_decision import (
    evaluate_agentic_protocol_conformance_decision,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_PATH = REPO_ROOT / "data" / "evidence" / "agentic-protocol-conformance-pack.json"


def _authorization_request(**overrides: object) -> dict[str, object]:
    request: dict[str, object] = {
        "protocol_id": "mcp-authorization-2025-11-25",
        "workflow_id": "vulnerable-dependency-remediation",
        "agent_id": "sec-auto-remediator",
        "run_id": "run-2026-09-27-001",
        "session_id": "sess-001",
        "correlation_id": "corr-001",
        "transport": "streamable-http",
        "resource_indicator_present": True,
        "token_audience_bound": True,
        "pkce_verified": True,
        "client_metadata_reviewed": True,
    }
    request.update(overrides)
    return request


def _tooling_request(**overrides: object) -> dict[str, object]:
    request: dict[str, object] = {
        "protocol_id": "mcp-tooling-safety",
        "workflow_id": "vulnerable-dependency-remediation",
        "agent_id": "sec-auto-remediator",
        "run_id": "run-2026-09-27-002",
        "session_id": "sess-002",
        "correlation_id": "corr-002",
        "transport": "streamable-http",
        "tool_surface_pinned": True,
        "tool_annotations_trusted": True,
    }
    request.update(overrides)
    return request


class AgenticProtocolConformanceSubscriptionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_unspecified_subscription_evidence_still_allows_authorization(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack, _authorization_request()
        )
        self.assertEqual(result["decision"], "allow_with_protocol_receipt")
        self.assertTrue(result["allowed"])

    def test_matching_listen_stream_is_allowed(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                subscription_method="subscriptions/listen",
                subscription_id="1",
                subscription_acknowledged=True,
                requested_notification_types=["toolsListChanged"],
                observed_notification_types=["toolsListChanged"],
            ),
        )
        self.assertEqual(result["decision"], "allow_with_protocol_receipt")
        self.assertTrue(result["allowed"])

    def test_legacy_resources_subscribe_is_held_for_drift_review(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _authorization_request(subscription_method="resources/subscribe"),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("legacy MCP notification subscription method" in item for item in result["violations"])
        )

    def test_legacy_http_get_notifications_are_held_for_drift_review(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _authorization_request(legacy_http_get_notifications=True),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])

    def test_missing_listen_acknowledgment_is_denied(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                subscription_method="subscriptions/listen",
                subscription_id="1",
            ),
        )
        self.assertEqual(result["decision"], "deny_untrusted_protocol_surface")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("notifications/subscriptions/acknowledged" in item for item in result["violations"])
        )

    def test_missing_subscription_id_is_denied(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                subscription_method="subscriptions/listen",
                subscription_acknowledged=True,
            ),
        )
        self.assertEqual(result["decision"], "deny_untrusted_protocol_surface")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("io.modelcontextprotocol/subscriptionId" in item for item in result["violations"])
        )

    def test_unsolicited_notification_type_is_denied(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                subscription_method="subscriptions/listen",
                subscription_id="1",
                subscription_acknowledged=True,
                requested_notification_types=["toolsListChanged"],
                observed_notification_types=["toolsListChanged", "resourcesListChanged"],
            ),
        )
        self.assertEqual(result["decision"], "deny_untrusted_protocol_surface")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("unsolicited notification type" in item for item in result["violations"])
        )

    def test_request_scoped_progress_on_listen_stream_is_denied(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                subscription_method="subscriptions/listen",
                subscription_id="1",
                subscription_acknowledged=True,
                subscription_request_scoped_on_listen_stream=True,
            ),
        )
        self.assertEqual(result["decision"], "deny_untrusted_protocol_surface")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("notifications/progress" in item for item in result["violations"])
        )

    def test_stdio_subscription_reuse_after_reconnect_is_denied(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                subscription_method="subscriptions/listen",
                subscription_id="1",
                subscription_acknowledged=True,
                stdio_subscription_state_reused_after_reconnect=True,
            ),
        )
        self.assertEqual(result["decision"], "deny_untrusted_protocol_surface")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("stdio subscription state reused" in item for item in result["violations"])
        )

    def test_subscriptions_source_is_present(self) -> None:
        source_ids = {
            str(row.get("id"))
            for row in self.pack.get("source_references", [])
            if isinstance(row, dict)
        }
        self.assertIn("mcp-subscriptions-listen-2026-07-28", source_ids)
        self.assertIn("mcp-spec-changelog-2026-07-28", source_ids)


class AgenticProtocolConformanceDiscoverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_unspecified_discover_evidence_still_allows_authorization(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack, _authorization_request()
        )
        self.assertEqual(result["decision"], "allow_with_protocol_receipt")
        self.assertTrue(result["allowed"])

    def test_matching_discover_is_allowed(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                discover_method="server/discover",
                discover_result_type="complete",
                discover_cache_scope="public",
                discover_ttl_ms="3600000",
            ),
        )
        self.assertEqual(result["decision"], "allow_with_protocol_receipt")
        self.assertTrue(result["allowed"])

    def test_legacy_initialize_is_held_for_drift_review(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _authorization_request(discover_method="initialize"),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("legacy MCP initialize without server/discover" in item for item in result["violations"])
        )

    def test_stdio_discover_probe_skipped_is_held_for_drift_review(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _authorization_request(stdio_discover_probe_skipped=True),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])

    def test_server_info_used_for_security_is_denied(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                discover_method="server/discover",
                server_info_used_for_security=True,
            ),
        )
        self.assertEqual(result["decision"], "deny_untrusted_protocol_surface")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("serverInfo used for security decisions" in item for item in result["violations"])
        )

    def test_complete_discover_omitted_cache_scope_is_held(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                discover_method="server/discover",
                discover_result_type="complete",
                discover_ttl_ms="3600000",
            ),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_evidence")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("omitted cacheScope" in item for item in result["violations"])
        )

    def test_complete_discover_omitted_ttl_is_held(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                discover_method="server/discover",
                discover_result_type="complete",
                discover_cache_scope="public",
            ),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_evidence")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("omitted ttlMs" in item for item in result["violations"])
        )

    def test_discover_sources_are_present(self) -> None:
        source_ids = {
            str(row.get("id"))
            for row in self.pack.get("source_references", [])
            if isinstance(row, dict)
        }
        self.assertIn("mcp-server-discover-2026-07-28", source_ids)
        self.assertIn("mcp-caching-2026-07-28", source_ids)
        self.assertIn("mcp-spec-changelog-2026-07-28", source_ids)
        check_ids = {
            str(check.get("id"))
            for protocol in self.pack.get("protocol_profiles", [])
            if isinstance(protocol, dict)
            for check in protocol.get("conformance_checks", [])
            if isinstance(check, dict)
        }
        self.assertIn("mcp-server-discover-conformance", check_ids)


class AgenticProtocolConformanceSamplingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_unspecified_sampling_evidence_still_allows_authorization(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack, _authorization_request()
        )
        self.assertEqual(result["decision"], "allow_with_protocol_receipt")
        self.assertTrue(result["allowed"])

    def test_create_message_is_held_for_drift_review(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(sampling_method="sampling/createMessage"),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("deprecated sampling/createMessage" in item for item in result["violations"])
        )

    def test_deprecated_include_context_is_held_for_drift_review(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _authorization_request(include_context="thisServer"),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("deprecated includeContext thisServer/allServers" in item for item in result["violations"])
        )

    def test_include_context_none_without_sampling_method_is_allowed(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _authorization_request(include_context="none"),
        )
        self.assertEqual(result["decision"], "allow_with_protocol_receipt")
        self.assertTrue(result["allowed"])

    def test_tool_enabled_sampling_without_capability_is_denied(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                sampling_method="sampling/createMessage",
                tool_enabled_sampling=True,
            ),
        )
        self.assertEqual(result["decision"], "deny_untrusted_protocol_surface")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("tool-enabled sampling without sampling.tools" in item for item in result["violations"])
        )

    def test_tool_enabled_sampling_with_capability_is_held_for_deprecation(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                sampling_method="sampling/createMessage",
                tool_enabled_sampling=True,
                sampling_tools_capability=True,
            ),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])

    def test_unpinned_sampling_tools_are_denied(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                sampling_method="sampling/createMessage",
                tool_enabled_sampling=True,
                sampling_tools_capability=True,
                sampling_tools_unpinned=True,
            ),
        )
        self.assertEqual(result["decision"], "deny_untrusted_protocol_surface")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("unpinned sampling tools" in item for item in result["violations"])
        )

    def test_sampling_sources_are_present(self) -> None:
        source_ids = {
            str(row.get("id"))
            for row in self.pack.get("source_references", [])
            if isinstance(row, dict)
        }
        self.assertIn("mcp-sampling-2026-07-28", source_ids)
        self.assertIn("mcp-deprecated-features-2026-07-28", source_ids)
        self.assertIn("mcp-spec-changelog-2026-07-28", source_ids)
        check_ids = {
            str(check.get("id"))
            for protocol in self.pack.get("protocol_profiles", [])
            if isinstance(protocol, dict)
            for check in protocol.get("conformance_checks", [])
            if isinstance(check, dict)
        }
        self.assertIn("mcp-sampling-deprecation-conformance", check_ids)


class AgenticProtocolConformanceLoggingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_unspecified_logging_evidence_still_allows_authorization(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack, _authorization_request()
        )
        self.assertEqual(result["decision"], "allow_with_protocol_receipt")
        self.assertTrue(result["allowed"])

    def test_set_level_is_held_for_drift_review(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(logging_method="logging/setLevel"),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("removed logging/setLevel" in item for item in result["violations"])
        )

    def test_message_without_log_level_is_denied(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(logging_method="notifications/message"),
        )
        self.assertEqual(result["decision"], "deny_untrusted_protocol_surface")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any(
                "notifications/message without io.modelcontextprotocol/logLevel" in item
                for item in result["violations"]
            )
        )

    def test_message_with_log_level_is_held_for_deprecation(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                logging_method="notifications/message",
                log_level_requested=True,
            ),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("deprecated Logging notifications/message" in item for item in result["violations"])
        )

    def test_message_on_listen_stream_is_denied(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                logging_method="notifications/message",
                log_level_requested=True,
                logging_on_listen_stream=True,
            ),
        )
        self.assertEqual(result["decision"], "deny_untrusted_protocol_surface")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("notifications/message on subscriptions/listen" in item for item in result["violations"])
        )

    def test_logging_sources_are_present(self) -> None:
        source_ids = {
            str(row.get("id"))
            for row in self.pack.get("source_references", [])
            if isinstance(row, dict)
        }
        self.assertIn("mcp-logging-2026-07-28", source_ids)
        self.assertIn("mcp-deprecated-features-2026-07-28", source_ids)
        self.assertIn("mcp-spec-changelog-2026-07-28", source_ids)
        check_ids = {
            str(check.get("id"))
            for protocol in self.pack.get("protocol_profiles", [])
            if isinstance(protocol, dict)
            for check in protocol.get("conformance_checks", [])
            if isinstance(check, dict)
        }
        self.assertIn("mcp-logging-deprecation-conformance", check_ids)


class AgenticProtocolConformanceRootsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_unspecified_roots_evidence_still_allows_authorization(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack, _authorization_request()
        )
        self.assertEqual(result["decision"], "allow_with_protocol_receipt")
        self.assertTrue(result["allowed"])

    def test_list_roots_is_held_for_drift_review(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(roots_method="roots/list"),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("deprecated roots/list" in item for item in result["violations"])
        )

    def test_list_changed_notification_is_held_for_drift_review(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(roots_method="notifications/roots/list_changed"),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("removed notifications/roots/list_changed" in item for item in result["violations"])
        )

    def test_roots_treated_as_access_control_are_denied(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(
                roots_method="roots/list",
                roots_treated_as_access_control=True,
            ),
        )
        self.assertEqual(result["decision"], "deny_untrusted_protocol_surface")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("roots treated as access control" in item for item in result["violations"])
        )

    def test_roots_sources_are_present(self) -> None:
        source_ids = {
            str(row.get("id"))
            for row in self.pack.get("source_references", [])
            if isinstance(row, dict)
        }
        self.assertIn("mcp-roots-2026-07-28", source_ids)
        self.assertIn("mcp-deprecated-features-2026-07-28", source_ids)
        self.assertIn("mcp-spec-changelog-2026-07-28", source_ids)
        check_ids = {
            str(check.get("id"))
            for protocol in self.pack.get("protocol_profiles", [])
            if isinstance(protocol, dict)
            for check in protocol.get("conformance_checks", [])
            if isinstance(check, dict)
        }
        self.assertIn("mcp-roots-deprecation-conformance", check_ids)


class AgenticProtocolConformanceHttpSseTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))

    def test_unspecified_transport_still_allows_authorization(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack, _authorization_request(transport="")
        )
        self.assertEqual(result["decision"], "allow_with_protocol_receipt")
        self.assertTrue(result["allowed"])

    def test_streamable_http_still_allows_authorization(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack, _authorization_request(transport="streamable-http")
        )
        self.assertEqual(result["decision"], "allow_with_protocol_receipt")
        self.assertTrue(result["allowed"])

    def test_stdio_still_allows_tooling(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack, _tooling_request(transport="stdio")
        )
        self.assertEqual(result["decision"], "allow_with_protocol_receipt")
        self.assertTrue(result["allowed"])

    def test_sse_transport_is_held_for_drift_review(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _authorization_request(transport="sse"),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("deprecated HTTP+SSE transport" in item for item in result["violations"])
        )

    def test_http_sse_alias_is_held_for_drift_review(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _tooling_request(transport="http+sse"),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("deprecated HTTP+SSE transport" in item for item in result["violations"])
        )

    def test_legacy_http_sse_flag_is_held_for_drift_review(self) -> None:
        result = evaluate_agentic_protocol_conformance_decision(
            self.pack,
            _authorization_request(
                transport="streamable-http",
                legacy_http_sse_transport=True,
            ),
        )
        self.assertEqual(result["decision"], "hold_for_protocol_drift_review")
        self.assertFalse(result["allowed"])
        self.assertTrue(
            any("deprecated HTTP+SSE transport" in item for item in result["violations"])
        )
        matched_ids = {
            str(check.get("id"))
            for check in result.get("matched_checks") or []
            if isinstance(check, dict)
        }
        self.assertIn("mcp-http-sse-transport-deprecation", matched_ids)

    def test_http_sse_sources_are_present(self) -> None:
        source_ids = {
            str(row.get("id"))
            for row in self.pack.get("source_references", [])
            if isinstance(row, dict)
        }
        self.assertIn("mcp-transports-2026-07-28", source_ids)
        self.assertIn("mcp-deprecated-features-2026-07-28", source_ids)
        self.assertIn("mcp-spec-changelog-2026-07-28", source_ids)
        check_ids = {
            str(check.get("id"))
            for protocol in self.pack.get("protocol_profiles", [])
            if isinstance(protocol, dict)
            for check in protocol.get("conformance_checks", [])
            if isinstance(check, dict)
        }
        self.assertIn("mcp-http-sse-transport-deprecation", check_ids)


if __name__ == "__main__":
    unittest.main()
