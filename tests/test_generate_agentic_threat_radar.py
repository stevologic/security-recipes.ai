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


CISA_CAREFUL_ADOPTION_URL = (
    "https://www.cisa.gov/resources-tools/resources/"
    "careful-adoption-agentic-ai-services"
)


class ThreatRadarCisaHarnessMspTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sources = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
        cls.page = WORKFLOW_PAGE.read_text(encoding="utf-8")
        cls.page_text = re.sub(r"\s+", " ", cls.page)
        cls.playbooks = json.loads(PLAYBOOKS_PATH.read_text(encoding="utf-8"))

    def test_editorial_last_reviewed_matches_page_lastmod(self) -> None:
        last_reviewed = assert_editorial_review_dates(self, self.sources, self.page)
        self.assertEqual(last_reviewed, "2026-12-30")

    def test_source_registry_uses_canonical_cisa_careful_adoption_url(self) -> None:
        source = next(
            row
            for row in self.sources["source_references"]
            if row.get("id") == "cisa-careful-adoption-agentic-ai-2026"
        )
        self.assertEqual(source["url"], CISA_CAREFUL_ADOPTION_URL)
        self.assertNotIn("careful-adoption-agentic-si-services", source["url"])
        self.assertEqual(source["published"], "2026-05-01")
        self.assertIn("December 11, 2026", source["why_it_matters"])
        self.assertIn("harness", source["why_it_matters"])
        self.assertIn("managed service providers", source["why_it_matters"])
        self.assertIn("security-critical dependency", source["why_it_matters"])
        self.assertIn("vendor-neutral case study", source["why_it_matters"])

    def test_identity_signal_treats_harness_and_msp_as_control_plane(self) -> None:
        signal = next(
            row
            for row in self.sources["threat_signals"]
            if row.get("id") == "agent-identity-explosion"
        )
        self.assertEqual(signal["priority"], "critical")
        self.assertIn("cisa-careful-adoption-agentic-ai-2026", signal["source_ids"])
        self.assertIn("December 11, 2026", signal["trend"])
        self.assertIn("harness", signal["trend"])
        self.assertIn("managed service providers", signal["trend"])
        self.assertIn("unmanaged harness", signal["enterprise_risk"])
        self.assertIn("provider-operated", signal["enterprise_risk"])
        objectives = " ".join(signal["control_objectives"])
        self.assertIn("managed service provider", objectives)
        self.assertIn("harness", objectives)

    def test_capability_signal_scores_provider_operated_harnesses(self) -> None:
        signal = next(
            row
            for row in self.sources["threat_signals"]
            if row.get("id") == "capability-based-agentic-risk-governance"
        )
        self.assertIn("cisa-careful-adoption-agentic-ai-2026", signal["source_ids"])
        self.assertIn("managed service providers", signal["trend"])
        self.assertIn("provider-operated harnesses", signal["trend"])
        objectives = " ".join(signal["control_objectives"])
        self.assertIn("managed service providers", objectives)
        self.assertIn("harness", objectives)

    def test_workflow_and_playbook_record_harness_without_claiming_human_review(
        self,
    ) -> None:
        assert_editorial_review_dates(self, self.sources, self.page)
        self.assertIn("does not claim human review of the pack", self.page_text)
        self.assertIn(CISA_CAREFUL_ADOPTION_URL, self.page)
        self.assertIn("careful-adoption-agentic-si-services", self.page)
        self.assertIn("redirects to it", self.page_text)
        self.assertIn("managed service providers", self.page_text)
        self.assertIn("harness", self.page_text)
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
        self.assertIn("unmanaged harness", decision["detail"])


if __name__ == "__main__":
    unittest.main()
