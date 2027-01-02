from __future__ import annotations

import json
import re
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
SOURCES_PATH = REPO_ROOT / "data" / "intelligence" / "agentic-threat-radar-sources.json"
WORKFLOW_PAGE = (
    REPO_ROOT
    / "content"
    / "security-remediation"
    / "agentic-threat-radar"
    / "_index.md"
)
PLAYBOOKS_PATH = REPO_ROOT / "data" / "remediation_suite" / "playbooks.json"
AOF_URL = (
    "https://www.cisa.gov/news-events/alerts/2026/11/30/"
    "defending-against-malicious-use-agentic-offensive-frameworks"
)
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def assert_editorial_review_dates(test: unittest.TestCase, sources: dict, page: str) -> str:
    last_reviewed = str(sources.get("last_reviewed") or "")
    test.assertRegex(last_reviewed, ISO_DATE)
    test.assertIn(f"lastmod: {last_reviewed}", page)
    return last_reviewed


class ThreatRadarAofSpeedAndScaleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sources = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
        cls.page = WORKFLOW_PAGE.read_text(encoding="utf-8")
        cls.page_text = re.sub(r"\s+", " ", cls.page)
        cls.playbooks = json.loads(PLAYBOOKS_PATH.read_text(encoding="utf-8"))

    def test_editorial_last_reviewed_matches_page_lastmod(self) -> None:
        assert_editorial_review_dates(self, self.sources, self.page)

    def test_source_registry_records_cisa_aof_december_15_sigma_revision(self) -> None:
        source_ids = {
            str(row.get("id"))
            for row in self.sources.get("source_references", [])
            if isinstance(row, dict)
        }
        self.assertIn("cisa-careful-adoption-agentic-ai-2026", source_ids)
        self.assertIn("cisa-agentic-offensive-frameworks-2026", source_ids)
        aof = next(
            row
            for row in self.sources["source_references"]
            if row.get("id") == "cisa-agentic-offensive-frameworks-2026"
        )
        self.assertEqual(aof["url"], AOF_URL)
        self.assertEqual(aof["published"], "2026-11-30")
        self.assertIn("ARTEX", aof["why_it_matters"])
        self.assertIn("Cairn", aof["why_it_matters"])
        self.assertIn("PentAGI", aof["why_it_matters"])
        self.assertIn("HexStrike", aof["why_it_matters"])
        self.assertIn("Cyber Strike AI", aof["why_it_matters"])
        self.assertIn("public-facing appliances and service principals", aof["why_it_matters"])
        self.assertIn("tamper-protected separate SIEM", aof["why_it_matters"])
        self.assertIn("preapproved", aof["why_it_matters"])
        self.assertIn("SIGMA", aof["why_it_matters"])
        self.assertIn("December 15, 2026", aof["why_it_matters"])

    def test_critical_signal_treats_aof_speed_as_operational_defense(self) -> None:
        signal = next(
            row
            for row in self.sources["threat_signals"]
            if row.get("id") == "agentic-offensive-framework-speed-and-scale"
        )
        self.assertEqual(signal["priority"], "critical")
        self.assertEqual(signal["horizon"], "now")
        self.assertIn("cisa-agentic-offensive-frameworks-2026", signal["source_ids"])
        self.assertIn("cisa-careful-adoption-agentic-ai-2026", signal["source_ids"])
        self.assertIn("nist-caissi-si-incident-readiness-2026", signal["source_ids"])
        self.assertIn("mcp-gateway-policy", signal["mapped_capability_ids"])
        self.assertIn("agent-identity-ledger", signal["mapped_capability_ids"])
        self.assertIn("mcp-authorization-conformance", signal["mapped_capability_ids"])
        self.assertIn("context-egress-boundary", signal["mapped_capability_ids"])
        self.assertIn("without new TTPs", signal["trend"])
        self.assertIn("SIGMA", signal["trend"])
        self.assertIn("triage-and-monitor", signal["enterprise_risk"])
        objectives = " ".join(signal["control_objectives"])
        self.assertIn("public-facing appliances", objectives)
        self.assertIn("tamper-protected separate SIEM", objectives)
        self.assertIn("preapproved containment owners", objectives)

    def test_workflow_and_playbook_record_aof_without_claiming_human_review(self) -> None:
        assert_editorial_review_dates(self, self.sources, self.page)
        self.assertIn("does not claim human review of the pack", self.page_text)
        self.assertIn(AOF_URL, self.page)
        self.assertIn("agentic-offensive-framework-speed-and-scale", self.page)
        self.assertIn("SIGMA", self.page)
        playbook = next(
            row
            for row in self.playbooks["playbooks"]
            if row.get("id") == "agentic-threat-radar"
        )
        decision = next(phase for phase in playbook["phases"] if phase.get("label") == "Decision")
        self.assertIn("Agentic Offensive Frameworks", decision["detail"])
        self.assertIn("SIGMA", decision["detail"])
        self.assertIn("triage-and-monitor", decision["detail"])
        self.assertIn("public-facing appliances", decision["detail"])


CAREFUL_ADOPTION_URL = (
    "https://www.cisa.gov/resources-tools/resources/"
    "careful-adoption-agentic-ai-services"
)
STALE_CAREFUL_ADOPTION_PATH = "careful-adoption-agentic-si-services"


class ThreatRadarCisaHarnessAndMspTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sources = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
        cls.page = WORKFLOW_PAGE.read_text(encoding="utf-8")
        cls.page_text = re.sub(r"\s+", " ", cls.page)
        cls.playbooks = json.loads(PLAYBOOKS_PATH.read_text(encoding="utf-8"))

    def test_editorial_last_reviewed_matches_page_lastmod(self) -> None:
        assert_editorial_review_dates(self, self.sources, self.page)

    def test_source_registry_records_december_11_harness_and_msp_revision(self) -> None:
        source = next(
            row
            for row in self.sources["source_references"]
            if row.get("id") == "cisa-careful-adoption-agentic-ai-2026"
        )
        self.assertEqual(source["url"], CAREFUL_ADOPTION_URL)
        self.assertEqual(source["published"], "2026-05-01")
        self.assertNotIn(STALE_CAREFUL_ADOPTION_PATH, source["url"])
        why = source["why_it_matters"]
        self.assertIn("December 11, 2026", why)
        self.assertIn("harness", why)
        self.assertIn("managed service providers", why)
        self.assertIn("security-critical dependency", why)
        self.assertIn("vendor-neutral case study", why)
        self.assertIn("defense-in-depth", why)
        self.assertIn("unreviewed provider-operated surface", why)

    def test_identity_explosion_treats_unmanaged_harness_as_failure(self) -> None:
        signal = next(
            row
            for row in self.sources["threat_signals"]
            if row.get("id") == "agent-identity-explosion"
        )
        self.assertIn("cisa-careful-adoption-agentic-ai-2026", signal["source_ids"])
        self.assertIn("unmanaged harness", signal["trend"])
        self.assertIn("unreviewed provider-operated surface", signal["trend"])
        self.assertIn("unmanaged harness", signal["enterprise_risk"])
        objectives = " ".join(signal["control_objectives"])
        self.assertIn("governed control layer", objectives)
        self.assertIn("managed service provider", objectives)

    def test_capability_risk_scores_provider_operated_harness(self) -> None:
        signal = next(
            row
            for row in self.sources["threat_signals"]
            if row.get("id") == "capability-based-agentic-risk-governance"
        )
        self.assertIn("cisa-careful-adoption-agentic-ai-2026", signal["source_ids"])
        self.assertIn("managed service providers", signal["trend"])
        self.assertIn("out-of-scope infrastructure", signal["trend"])
        self.assertIn("managed service providers", signal["enterprise_risk"])
        objectives = " ".join(signal["control_objectives"])
        self.assertIn("managed service providers that operate agents", objectives)
        self.assertIn("out-of-scope infrastructure", objectives)

    def test_workflow_and_playbook_record_harness_without_claiming_human_review(
        self,
    ) -> None:
        assert_editorial_review_dates(self, self.sources, self.page)
        self.assertIn("does not claim human review of the pack", self.page_text)
        self.assertIn(CAREFUL_ADOPTION_URL, self.page)
        self.assertIn("HTTP 301", self.page)
        self.assertIn("December 11, 2026", self.page)
        self.assertIn("managed service providers", self.page_text)
        self.assertIn("unmanaged", self.page_text)
        playbook = next(
            row
            for row in self.playbooks["playbooks"]
            if row.get("id") == "agentic-threat-radar"
        )
        decision = next(phase for phase in playbook["phases"] if phase.get("label") == "Decision")
        self.assertIn("Careful Adoption of Agentic AI Services", decision["detail"])
        self.assertIn("December 11, 2026", decision["detail"])
        self.assertIn("harness", decision["detail"])
        self.assertIn("managed service providers", decision["detail"])
        self.assertIn("security-critical dependency", decision["detail"])


if __name__ == "__main__":
    unittest.main()

