from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from scripts.evaluate_agentic_soc_detection_event import (
    evaluate_agentic_soc_detection_event,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
PROFILE_PATH = REPO_ROOT / "data" / "assurance" / "agentic-soc-detection-profile.json"
PACK_PATH = REPO_ROOT / "data" / "evidence" / "agentic-soc-detection-pack.json"
DOCS_PAGE = (
    REPO_ROOT / "content" / "security-remediation" / "agentic-soc-detection-pack" / "_index.md"
)
GENERATOR = REPO_ROOT / "scripts" / "generate_agentic_soc_detection_pack.py"
CISA_AOF_URL = (
    "https://www.cisa.gov/news-events/alerts/2026/11/30/"
    "defending-against-malicious-use-agentic-offensive-frameworks"
)
CISA_DETECTION_RULES_URL = "https://github.com/cisagov/Detection_Rules"
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
COMMON_ATTRIBUTES = {
    "service.name": "security-recipes-mcp",
    "deployment.environment": "production",
    "trace_id": "trace-ci",
    "span_id": "span-ci",
    "workflow_id": "vulnerable-dependency-remediation",
    "run_id": "run-ci",
    "agent_id": "sr-agent::vuln-deps::codex",
    "identity_id": "sr-agent::vuln-deps::codex",
    "tenant_id": "tenant-ci",
    "correlation_id": "ci-correlation",
    "receipt_id": "sr-run-receipt::vulnerable-dependency-remediation",
    "telemetry.redaction_state": "metadata_only",
}


def _event(**overrides: object) -> dict[str, object]:
    attributes = dict(COMMON_ATTRIBUTES)
    attributes.update({key: str(value) for key, value in overrides.items()})
    return {
        "event_class": "mcp.tools.call",
        "workflow_id": "vulnerable-dependency-remediation",
        "attributes": attributes,
    }


class AgenticSocAofSigmaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.profile = json.loads(PROFILE_PATH.read_text(encoding="utf-8"))
        cls.pack = json.loads(PACK_PATH.read_text(encoding="utf-8"))
        cls.page = DOCS_PAGE.read_text(encoding="utf-8")
        cls.generator = GENERATOR.read_text(encoding="utf-8")
        cls.standards = {
            str(row.get("id")): row
            for row in cls.profile.get("standards_alignment", [])
            if isinstance(row, dict)
        }
        cls.rules = {
            str(row.get("id")): row
            for row in cls.profile.get("detection_rules", [])
            if isinstance(row, dict)
        }

    def test_editorial_last_reviewed_matches_page_lastmod(self) -> None:
        last_reviewed = str(self.profile.get("last_reviewed") or "")
        self.assertRegex(last_reviewed, ISO_DATE)
        self.assertEqual(last_reviewed, "2026-12-28")
        self.assertIn(f"lastmod: {last_reviewed}", self.page)

    def test_profile_records_cisa_aof_and_sigma_companion(self) -> None:
        aof = self.standards["cisa-agentic-offensive-frameworks-2026"]
        self.assertEqual(aof["url"], CISA_AOF_URL)
        coverage = str(aof["coverage"])
        self.assertIn("December 15, 2026", coverage)
        self.assertIn("high-volume bursts", coverage)
        self.assertIn("disabled security tools", coverage)
        self.assertIn("anomalous outbound", coverage)

        sigma = self.standards["cisa-detection-rules-artex-sigma-2026"]
        self.assertEqual(sigma["url"], CISA_DETECTION_RULES_URL)
        sigma_coverage = str(sigma["coverage"])
        self.assertIn("SIGMA", sigma_coverage)
        self.assertIn("TLP:CLEAR", sigma_coverage)
        self.assertIn("does not replace", sigma_coverage)

        why_now = str(self.profile["positioning"]["why_now"])
        self.assertIn("December 15, 2026", why_now)
        self.assertIn("SIGMA", why_now)
        self.assertIn("triage-and-monitor", why_now)

    def test_aof_rule_escalates_burst_disabled_tool_and_outbound_signals(self) -> None:
        rule = self.rules["aof-speed-and-scale-operational-defense"]
        self.assertEqual(rule["severity"], "high")
        self.assertEqual(rule["decision"], "soc_high_escalate")
        self.assertGreaterEqual(len(rule["required_attributes"]), 4)
        self.assertGreaterEqual(len(str(rule["response_playbook"])), 80)
        self.assertIn("SIGMA", rule["response_playbook"])
        self.assertIn("triage-and-monitor", rule["response_playbook"])
        fields = {str(item.get("field")) for item in rule["any_match_conditions"]}
        self.assertEqual(
            fields,
            {
                "aof.high_volume_burst",
                "security_tool.disabled",
                "egress.anomalous_outbound",
                "policy.decision",
            },
        )
        self.assertGreaterEqual(
            int(self.profile["detection_contract"]["minimum_detection_rules"]), 13
        )
        self.assertIn("aof-speed-and-scale-operational-defense", self.generator)

    def test_evaluator_escalates_each_cisa_operational_defense_signal(self) -> None:
        burst = evaluate_agentic_soc_detection_event(
            self.pack, _event(**{"aof.high_volume_burst": "true"})
        )
        self.assertEqual(burst["decision"], "soc_high_escalate")
        self.assertEqual(
            burst["matched_rule"]["id"], "aof-speed-and-scale-operational-defense"
        )

        disabled = evaluate_agentic_soc_detection_event(
            self.pack, _event(**{"security_tool.disabled": "true"})
        )
        self.assertEqual(disabled["decision"], "soc_high_escalate")

        outbound = evaluate_agentic_soc_detection_event(
            self.pack, _event(**{"egress.anomalous_outbound": "true"})
        )
        self.assertEqual(outbound["decision"], "soc_high_escalate")

        quiet = evaluate_agentic_soc_detection_event(self.pack, _event())
        self.assertEqual(quiet["decision"], "soc_no_alert")

    def test_docs_record_aof_without_claiming_human_review(self) -> None:
        self.assertIn("does not claim human review", self.page)
        self.assertIn(CISA_AOF_URL, self.page)
        self.assertIn(CISA_DETECTION_RULES_URL, self.page)
        self.assertIn("Agentic offensive framework speed-and-scale signals", self.page)
        self.assertIn("aof.high_volume_burst", self.page)
        self.assertIn("soc_high_escalate", self.page)
        self.assertNotIn("human-reviewed", self.page.lower())


if __name__ == "__main__":
    unittest.main()
