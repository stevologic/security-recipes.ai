from __future__ import annotations

import copy
import gzip
import json
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from email.message import Message
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.error import HTTPError

from scripts import check_cve_catalog_update as catalog_guard
from scripts import check_production_health as production
from scripts.sync_cve_catalog import hash_bytes, json_bytes

REPO_ROOT = Path(__file__).resolve().parents[1]
REPO_CATALOG_DIR = REPO_ROOT / "static" / "api" / "cve-catalog"
REPO_MANIFEST_PATH = REPO_CATALOG_DIR / "manifest.json"
ADJACENT_DAY_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "cve-catalog-adjacent-day"
MULTI_DAY_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "cve-catalog-multi-day"
WINDOW_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "cve-catalog-window"
MAIN_BASELINE_MANIFEST = WINDOW_FIXTURE / "239ef065" / "manifest.json"
NIGHTLY_CANDIDATE_MANIFEST = WINDOW_FIXTURE / "2b8b8616" / "manifest.json"
CATALOG_FIXTURE_DIGESTS = REPO_ROOT / "tests" / "fixtures" / "catalog-fixtures.json"
DEFAULT_CLOCK = datetime(2026, 7, 17, 9, 0, tzinfo=timezone.utc)


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def _clock_on(day: date, hour: int = 0, minute: int = 0, second: int = 0) -> datetime:
    return datetime(day.year, day.month, day.day, hour, minute, second, tzinfo=timezone.utc)


def _next_leap_day(after: date) -> date:
    year = after.year
    while True:
        try:
            leap = date(year, 2, 29)
        except ValueError:
            year += 1
            continue
        if leap >= after:
            return leap
        year += 1


def catalog_shape(payload: dict[str, Any]) -> dict[str, Any]:
    """Keep the committed manifest shape without binding tests to on-disk shards."""
    shaped = copy.deepcopy(payload)
    shaped.pop("shard_manifest", None)
    shaped.pop("shard_set_sha256", None)
    shaped.pop("complete_index", None)
    if not isinstance(shaped.get("record_inventory"), (dict, list)):
        shaped["record_inventory"] = {}
    return shaped


def load_frozen_manifest(path: Path) -> dict[str, Any]:
    return catalog_shape(_load_json(path))


def load_live_repo_manifest() -> dict[str, Any]:
    """Read the mutable in-repo catalog. Clock-seam only; see C1 inventory."""
    return json.loads(REPO_MANIFEST_PATH.read_text(encoding="utf-8"))


# Clocks and pre-roll bounds are derived from committed fixtures, never wall time.
_MAIN_FIXTURE = _load_json(MAIN_BASELINE_MANIFEST)
_MAIN_AS_OF = _parse_utc(str(_MAIN_FIXTURE["catalog_updated_at"]))
_MAIN_END = date.fromisoformat(str(_MAIN_FIXTURE["scope"]["published_end"]))
_MAIN_START = date.fromisoformat(str(_MAIN_FIXTURE["scope"]["published_start"]))
MAIN_AS_OF_ISO = str(_MAIN_FIXTURE["catalog_updated_at"])
MAIN_START = _MAIN_START.isoformat()
MAIN_END = _MAIN_END.isoformat()
NEW_YEAR_CLOCK = _clock_on(_MAIN_END)
YEAR_END_CLOCK = NEW_YEAR_CLOCK - timedelta(seconds=1)
MIDYEAR_END_DATE = _MAIN_END + timedelta(days=10)
MIDYEAR_START_DATE = catalog_guard.ten_year_cutoff(MIDYEAR_END_DATE)
MIDYEAR_CLOCK = _clock_on(MIDYEAR_END_DATE)
YEAR_END_2027_CLOCK = datetime(
    _MAIN_END.year, 12, 31, 23, 59, 59, tzinfo=timezone.utc
)
NEW_YEAR_2028_CLOCK = _clock_on(date(_MAIN_END.year + 1, 1, 1))
FEB29_DATE = _next_leap_day(_MAIN_END)
FEB29_CLOCK = _clock_on(FEB29_DATE, 12)

_NIGHTLY_FIXTURE = _load_json(NIGHTLY_CANDIDATE_MANIFEST)
NIGHTLY_AS_OF = _parse_utc(str(_NIGHTLY_FIXTURE["catalog_updated_at"]))
NIGHTLY_START = str(_NIGHTLY_FIXTURE["scope"]["published_start"])
NIGHTLY_END = str(_NIGHTLY_FIXTURE["scope"]["published_end"])
NIGHTLY_AS_OF_ISO = str(_NIGHTLY_FIXTURE["catalog_updated_at"])

_PRE_ROLL_FIXTURE = _load_json(ADJACENT_DAY_FIXTURE / "0eab1fec" / "manifest.json")
PRE_ROLL_START = str(_PRE_ROLL_FIXTURE["scope"]["published_start"])
PRE_ROLL_END = str(_PRE_ROLL_FIXTURE["scope"]["published_end"])
PRE_ROLL_AS_OF = str(_PRE_ROLL_FIXTURE["catalog_updated_at"])
PRE_ROLL_2016_TOTAL = int(_PRE_ROLL_FIXTURE["by_publication_year"]["2016"]["total"])


def _ten_year_start(day: date) -> date:
    try:
        return day.replace(year=day.year - 10)
    except ValueError:
        return day.replace(year=day.year - 10, day=28)


def _iso_z(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def _scope_for_timestamp(updated_at: str) -> dict[str, str]:
    parsed = datetime.fromisoformat(updated_at.replace("Z", "+00:00")).date()
    return {
        "published_start": _ten_year_start(parsed).isoformat(),
        "published_end": parsed.isoformat(),
    }


def load_repo_manifest() -> dict[str, Any]:
    """Frozen 239ef065 catalog shape. Does not open the mutable in-repo catalog."""
    return load_frozen_manifest(MAIN_BASELINE_MANIFEST)


def assert_catalog_fixture_digests(test_case: unittest.TestCase) -> None:
    payload = _load_json(CATALOG_FIXTURE_DIGESTS)
    entries = list(payload.get("files") or []) + list(payload.get("companions") or [])
    test_case.assertGreaterEqual(len(payload.get("files") or []), 12)
    for entry in entries:
        path = REPO_ROOT / "tests" / "fixtures" / entry["path"]
        test_case.assertTrue(path.is_file(), entry["path"])
        digest = hash_bytes(path.read_bytes())
        test_case.assertEqual(digest, entry["sha256"], entry["path"])
        test_case.assertEqual(path.stat().st_size, entry["bytes"], entry["path"])


def pre_roll_baseline(payload: dict[str, Any]) -> dict[str, Any]:
    """Rebuild the 2026-12-31 trusted baseline on the live catalog shape.

    After PR #676 the in-repo catalog is already rolled (2016 expired,
    published_start 2017-01-01). Year-boundary tests still need a 2016-present
    baseline, so they overlay that window on the real manifest rather than
    inventing a new shape.
    """
    rebuilt = apply_window(
        copy.deepcopy(payload), PRE_ROLL_START, PRE_ROLL_END, PRE_ROLL_AS_OF
    )
    years = dict(rebuilt.get("by_publication_year") or {})
    sample = next(iter(years.values()), {}) if years else {}
    restored = {
        key: 0
        for key in sample
        if key != "total" and isinstance(sample.get(key), int)
    }
    restored["total"] = PRE_ROLL_2016_TOTAL
    years["2016"] = restored
    years.pop("2027", None)
    rebuilt["by_publication_year"] = years
    rebuilt["record_inventory"] = dict(payload.get("record_inventory") or {})
    return rebuilt


def manifest(
    *,
    records: int = 100_000,
    in_scope_kev: int = 1_000,
    kev_records: int = 1_600,
    updated_at: str = "2026-07-17T09:00:00Z",
) -> dict[str, Any]:
    return {
        "catalog_updated_at": updated_at,
        "scope": _scope_for_timestamp(updated_at),
        "totals": {
            "catalog_records": records,
            "in_scope_kev": in_scope_kev,
            "shards": 500,
            "markdown_drafts": 1_000,
            "markdown_pages": 1_010,
        },
        "record_inventory": {},
        "by_publication_year": {
            "2025": {"total": 40_000},
            "2026": {"total": 35_000},
        },
        "sources": {
            "cisa_kev": {
                "catalog_records": kev_records,
                "date_released": updated_at,
            },
            "nvd": {
                "feeds": [
                    {
                        "year": 2025,
                        "accepted_records": 41_000,
                        "metadata": {"lastModifiedDate": updated_at},
                    },
                    {
                        "year": 2026,
                        "accepted_records": 36_000,
                        "metadata": {"lastModifiedDate": updated_at},
                    },
                ]
            },
        },
    }


def apply_window(
    payload: dict[str, Any],
    start: str,
    end: str,
    updated_at: str | None = None,
) -> dict[str, Any]:
    scope = dict(payload.get("scope") or {})
    scope["published_start"] = start
    scope["published_end"] = end
    payload["scope"] = scope
    payload["catalog_updated_at"] = updated_at or f"{end}T00:00:00Z"
    if not isinstance(payload.get("record_inventory"), (dict, list)):
        payload["record_inventory"] = {}
    return payload


def attach_removed_record(
    baseline: dict[str, Any],
    cve_id: str,
    published: str | None,
) -> dict[str, Any]:
    inventory = dict(baseline.get("record_inventory") or {})
    inventory[cve_id] = published
    baseline["record_inventory"] = inventory
    return baseline


def _gzip_jsonl(path: Path, records: list[dict[str, Any]]) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(json.dumps(record, separators=(",", ":")) + "\n" for record in records)
    compressed = gzip.compress(payload.encode("utf-8"))
    path.write_bytes(compressed)
    return compressed


def _gzip_json(path: Path, payload: dict[str, Any]) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    compressed = gzip.compress(json.dumps(payload).encode("utf-8"))
    path.write_bytes(compressed)
    return compressed


def write_mini_catalog(
    catalog_dir: Path,
    shards: dict[str, list[dict[str, Any]]],
    partitions: dict[str, list[dict[str, Any]]],
    *,
    start: str = "2017-01-11",
    end: str = "2027-01-11",
    updated_at: str = "2027-01-11T00:00:00Z",
) -> dict[str, Any]:
    shard_manifest = []
    for rel, records in shards.items():
        payload = _gzip_jsonl(catalog_dir / rel, records)
        shard_manifest.append(
            {
                "path": rel,
                "records": len(records),
                "sha256": hash_bytes(payload),
                "bytes": len(payload),
            }
        )
    partition_entries = []
    for year, records in partitions.items():
        rel = f"indexes/{year}.json.gz"
        payload = _gzip_json(
            catalog_dir / rel,
            {"year": year, "records": records},
        )
        partition_entries.append(
            {
                "path": rel,
                "records": len(records),
                "sha256": hash_bytes(payload),
                "year": year,
            }
        )
    shard_set = hash_bytes(
        json_bytes([{"path": item["path"], "sha256": item["sha256"]} for item in shard_manifest])
    )
    manifest_payload = apply_window(manifest(), start, end, updated_at)
    manifest_payload["shard_manifest"] = shard_manifest
    manifest_payload["shard_set_sha256"] = shard_set
    manifest_payload["complete_index"] = {
        "format": "published-year-partitions",
        "partitions": partition_entries,
        "path": "index.json",
        "records": sum(len(records) for records in partitions.values()),
    }
    (catalog_dir / "manifest.json").write_text(
        json.dumps(manifest_payload) + "\n", encoding="utf-8"
    )
    return manifest_payload


def sync_report(
    *,
    api_enabled: bool = True,
    selected: int = 20,
    generated: int = 20,
    failed: int = 0,
    refresh_due: int = 0,
    refresh_forced: int = 0,
    deleted: int = 0,
    provider_error: str | None = None,
    carryover_persisted: bool = False,
    carryover_count: int = 0,
) -> dict[str, Any]:
    enrichment = {
        "api_enabled": api_enabled,
        "eligible": 500,
        "cached": 100,
        "selected": selected,
        "generated": generated,
        "failed": failed,
        "refresh_due": refresh_due,
        "refresh_forced": refresh_forced,
        "carryover_persisted": carryover_persisted,
        "carryover_count": carryover_count,
    }
    if provider_error:
        enrichment["provider_error"] = provider_error
    return {
        "ai_enrichment": enrichment,
        "generated_recipes": {"deleted": deleted},
    }


def load_nvd_fixture_path(cve_id: str) -> Path:
    candidates = (
        ADJACENT_DAY_FIXTURE / "nvd" / f"{cve_id}.json",
        MULTI_DAY_FIXTURE / "nvd" / f"{cve_id}.json",
    )
    for path in candidates:
        if path.is_file():
            return path
    raise AssertionError(f"NVD fixture {cve_id} is not recorded")


def load_nvd_fixture(cve_id: str) -> dict[str, Any]:
    payload = json.loads(load_nvd_fixture_path(cve_id).read_text(encoding="utf-8"))
    expected = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    if payload.get("_source") != expected:
        raise AssertionError(f"NVD fixture {cve_id} is missing recorded source URL")
    return payload["vulnerabilities"][0]["cve"]


def load_nvd_fixture_bytes(cve_id: str) -> bytes:
    load_nvd_fixture(cve_id)
    return load_nvd_fixture_path(cve_id).read_bytes()


def _http_error(code: int, retry_after: str | None = None) -> HTTPError:
    headers = Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return HTTPError(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        code,
        "nvd lookup failed",
        headers,
        BytesIO(b""),
    )


def _patch_nvd_lookups(test_case: unittest.TestCase) -> None:
    test_case.nvd_by_id = {}

    def fake_fetch(cve_id: str) -> dict[str, Any]:
        if cve_id in test_case.nvd_by_id:
            return test_case.nvd_by_id[cve_id]
        raise catalog_guard.NvdLookupError(f"unmocked NVD lookup for {cve_id}")

    fetch_patch = patch.object(catalog_guard, "fetch_nvd_cve", side_effect=fake_fetch)
    pause_patch = patch.object(catalog_guard, "nvd_pause", lambda: None)
    fetch_patch.start()
    pause_patch.start()
    test_case.addCleanup(fetch_patch.stop)
    test_case.addCleanup(pause_patch.stop)


class CatalogUpdateGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        patcher = patch.object(catalog_guard, "utc_now", lambda: DEFAULT_CLOCK)
        self.addCleanup(patcher.stop)
        patcher.start()
        _patch_nvd_lookups(self)

    def test_small_expected_changes_remain_mergeable(self) -> None:
        baseline = manifest()
        candidate = manifest(records=99_900, in_scope_kev=990, kev_records=1_590)

        report = catalog_guard.build_report(
            baseline, candidate, sync_report(generated=19, failed=1)
        )

        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])
        self.assertTrue(report["enrichment"]["healthy"])
        self.assertEqual(report["enrichment"]["metrics"]["failed"], 1)
        self.assertIn("1 enrichment request", report["enrichment"]["warnings"][0])

    def test_baseline_window_end_d_minus_14_is_safe_via_build_report(self) -> None:
        clock = DEFAULT_CLOCK
        baseline = apply_window(
            manifest(), "2016-07-03", "2026-07-03", "2026-07-03T09:00:00Z"
        )
        candidate = apply_window(
            manifest(), "2016-07-17", "2026-07-17", "2026-07-17T09:00:00Z"
        )
        report = catalog_guard.build_report(
            baseline, candidate, sync_report(), now=clock
        )
        anomalies = catalog_guard.catalog_anomalies(
            baseline, candidate, sync_report(), now=clock
        )
        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])
        self.assertEqual(anomalies, [])

    def test_baseline_window_end_d_minus_15_quarantines_via_build_report(self) -> None:
        clock = DEFAULT_CLOCK
        baseline = apply_window(
            manifest(), "2016-07-02", "2026-07-02", "2026-07-02T09:00:00Z"
        )
        candidate = apply_window(
            manifest(), "2016-07-17", "2026-07-17", "2026-07-17T09:00:00Z"
        )
        report = catalog_guard.build_report(
            baseline, candidate, sync_report(), now=clock
        )
        anomalies = catalog_guard.catalog_anomalies(
            baseline, candidate, sync_report(), now=clock
        )
        codes = {finding["code"] for finding in report["anomalies"]}
        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-baseline-window-stale", codes)
        self.assertEqual(
            {finding.code for finding in anomalies},
            codes,
        )

    def test_large_source_regression_is_quarantined(self) -> None:
        baseline = manifest()
        candidate = manifest(
            records=70_000,
            in_scope_kev=0,
            kev_records=0,
            updated_at="2026-07-16T09:00:00Z",
        )
        candidate["by_publication_year"].pop("2025")
        candidate["sources"]["nvd"]["feeds"] = [
            {
                "year": 2026,
                "accepted_records": 20_000,
                "metadata": {"lastModifiedDate": "2026-07-16T09:00:00Z"},
            }
        ]
        candidate["totals"]["shards"] = 300
        candidate["totals"]["markdown_drafts"] = 800

        report = catalog_guard.build_report(
            baseline, candidate, sync_report(deleted=50)
        )
        codes = {finding["code"] for finding in report["anomalies"]}

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-implausibly-small", codes)
        self.assertIn("catalog-timestamp-regressed", codes)
        self.assertIn("publication-years-missing", codes)
        self.assertIn("in-scope-kev-empty", codes)
        self.assertIn("kev-feed-empty", codes)
        self.assertIn("kev-source-timestamp-regressed", codes)
        self.assertIn("nvd-feeds-missing", codes)
        self.assertIn("nvd-source-timestamp-regressed", codes)
        self.assertIn("shards-drop", codes)
        self.assertIn("markdown-drafts-drop", codes)
        self.assertIn("generated-recipe-deletion-spike", codes)

    def test_budget_carryover_is_a_warning_not_an_alert(self) -> None:
        report = catalog_guard.build_report(
            manifest(),
            manifest(),
            sync_report(
                selected=20,
                generated=4,
                failed=0,
                carryover_persisted=True,
                carryover_count=16,
            ),
        )

        self.assertTrue(report["safe_to_merge"])
        self.assertTrue(report["enrichment"]["healthy"])
        self.assertEqual(report["enrichment"]["alerts"], [])
        self.assertTrue(
            any("carried over" in warning for warning in report["enrichment"]["warnings"])
        )

        zero = catalog_guard.enrichment_health(
            sync_report(
                selected=20,
                generated=0,
                failed=0,
                carryover_persisted=True,
                carryover_count=20,
            )
        )
        self.assertTrue(zero["healthy"])
        self.assertTrue(any("carried over" in warning for warning in zero["warnings"]))

    def test_enrichment_outage_alerts_without_blocking_source_catalog(self) -> None:
        report = catalog_guard.build_report(
            manifest(),
            manifest(),
            sync_report(selected=20, generated=0, failed=3),
        )

        self.assertTrue(report["safe_to_merge"])
        self.assertFalse(report["enrichment"]["healthy"])
        self.assertGreaterEqual(len(report["enrichment"]["alerts"]), 2)

    def test_enrichment_freshness_backlog_is_visible_without_becoming_an_outage(self) -> None:
        report = catalog_guard.build_report(
            manifest(),
            manifest(),
            sync_report(refresh_due=37, refresh_forced=2),
        )

        self.assertTrue(report["enrichment"]["healthy"])
        self.assertEqual(report["enrichment"]["metrics"]["refresh_due"], 37)
        self.assertEqual(report["enrichment"]["metrics"]["refresh_forced"], 2)
        markdown = catalog_guard.markdown_report(report)
        self.assertIn("37 refresh-due, 2 manually prioritized", markdown)

    def test_missing_openai_key_is_explicitly_unhealthy(self) -> None:
        health = catalog_guard.enrichment_health(
            sync_report(api_enabled=False, selected=0, generated=0)
        )

        self.assertFalse(health["healthy"])
        self.assertIn("XAI_API_KEY", health["alerts"][0])
        self.assertIn(catalog_guard.DEFAULT_CVE_ENRICH_MODEL, health["alerts"][0])
        self.assertIn("OPENAI_API_KEY", health["alerts"][0])

    def test_daybreak_entitlement_names_the_single_enrichment_default(self) -> None:
        health = catalog_guard.enrichment_health(
            sync_report(provider_error="daybreak_entitlement")
        )

        self.assertFalse(health["healthy"])
        self.assertIn(
            f"CVE_ENRICH_MODEL={catalog_guard.DEFAULT_CVE_ENRICH_MODEL}",
            health["alerts"][0],
        )
        self.assertIn(
            f"CVE_ENRICH_MODEL={catalog_guard.RECOMMENDED_DAYBREAK_SPEC}",
            health["alerts"][0],
        )

    def test_exhausted_quota_is_explicit_and_does_not_blame_the_time_budget(self) -> None:
        health = catalog_guard.enrichment_health(
            sync_report(
                selected=20,
                generated=0,
                failed=1,
                provider_error="insufficient_quota",
            )
        )

        self.assertFalse(health["healthy"])
        self.assertEqual(health["metrics"]["provider_error"], "insufficient_quota")
        self.assertTrue(
            any("credits are exhausted" in alert for alert in health["alerts"])
        )
        self.assertTrue(
            any("provider became unavailable" in alert for alert in health["alerts"])
        )
        self.assertFalse(
            any("time budget" in alert for alert in health["alerts"])
        )

    def test_rolling_window_shrink_does_not_quarantine_start_year(self) -> None:
        now = datetime(2026, 10, 26, tzinfo=timezone.utc)
        baseline = apply_window(manifest(), "2016-10-25", "2026-10-25")
        baseline["by_publication_year"]["2016"] = {"total": 1_120}
        baseline["published_dates"] = ["2016-10-25"] * 150 + ["2016-10-26"] * 970
        candidate = apply_window(manifest(), "2016-10-26", "2026-10-26")
        candidate["by_publication_year"]["2016"] = {"total": 970}

        report = catalog_guard.build_report(
            baseline, candidate, sync_report(), now=now
        )

        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])

    def test_real_drop_in_window_start_year_still_quarantines(self) -> None:
        now = datetime(2026, 10, 26, tzinfo=timezone.utc)
        baseline = apply_window(manifest(), "2016-10-25", "2026-10-25")
        baseline["by_publication_year"]["2016"] = {"total": 1_120}
        baseline["records"] = (
            [{"published": "2016-10-25"}] * 150
            + [{"published": "2016-10-26"}] * 970
        )
        candidate = apply_window(manifest(), "2016-10-26", "2026-10-26")
        candidate["by_publication_year"]["2016"] = {"total": 800}

        report = catalog_guard.build_report(
            baseline, candidate, sync_report(), now=now
        )
        codes = {finding["code"] for finding in report["anomalies"]}

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("publication-year-drop", codes)
        self.assertTrue(
            any(
                finding["code"] == "publication-year-drop"
                and "2016" in finding["message"]
                and "970" in finding["message"]
                and "800" in finding["message"]
                for finding in report["anomalies"]
            )
        )

    def test_real_drop_in_other_year_still_quarantines(self) -> None:
        now = datetime(2026, 10, 26, tzinfo=timezone.utc)
        baseline = apply_window(manifest(), "2016-10-25", "2026-10-25")
        baseline["by_publication_year"]["2016"] = {"total": 1_120}
        baseline["published_dates"] = ["2016-10-25"] * 150 + ["2016-10-26"] * 970
        candidate = apply_window(manifest(), "2016-10-26", "2026-10-26")
        candidate["by_publication_year"]["2016"] = {"total": 970}
        candidate["by_publication_year"]["2025"] = {"total": 35_000}

        report = catalog_guard.build_report(
            baseline, candidate, sync_report(), now=now
        )
        year_drops = [
            finding
            for finding in report["anomalies"]
            if finding["code"] == "publication-year-drop"
        ]

        self.assertFalse(report["safe_to_merge"])
        self.assertEqual(len(year_drops), 1)
        self.assertIn("2025", year_drops[0]["message"])
        self.assertNotIn("2016", year_drops[0]["message"])

    def test_unparseable_published_dates_do_not_hide_a_real_start_year_drop(self) -> None:
        """Karen attack_438: 300 bad dates must not shrink a 1,120 → 820 loss."""
        now = datetime(2026, 10, 26, tzinfo=timezone.utc)
        baseline = apply_window(manifest(), "2016-10-25", "2026-10-25")
        baseline["by_publication_year"]["2016"] = {"total": 1_120}
        baseline["published_dates"] = (
            [None, "", "not-a-date"] * 100 + ["2016-10-26"] * 820
        )
        candidate = apply_window(manifest(), "2016-10-26", "2026-10-26")
        candidate["by_publication_year"]["2016"] = {"total": 820}

        report = catalog_guard.build_report(
            baseline, candidate, sync_report(), now=now
        )
        year_drops = [
            finding
            for finding in report["anomalies"]
            if finding["code"] == "publication-year-drop"
        ]

        self.assertFalse(report["safe_to_merge"])
        self.assertEqual(len(year_drops), 1)
        self.assertIn("2016", year_drops[0]["message"])
        self.assertIn("1,120", year_drops[0]["message"])
        self.assertIn("820", year_drops[0]["message"])

    def test_new_year_rollover_does_not_quarantine_expired_publication_year(
        self,
    ) -> None:
        """A ten-year window advancing 2016-12-31 → 2017-01-01 expires 2016."""
        baseline = apply_window(manifest(), "2016-12-31", "2026-12-31")
        baseline["by_publication_year"]["2016"] = {"total": 1_120}
        candidate = apply_window(manifest(), "2017-01-01", "2027-01-01")
        candidate["by_publication_year"].pop("2016", None)

        report = catalog_guard.build_report(
            baseline, candidate, sync_report(), now=NEW_YEAR_CLOCK
        )

        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])

    def test_new_year_rollover_still_quarantines_a_real_next_year_drop(self) -> None:
        """Karen attack_438: 2016-12-31 → 2017-01-01 must not zero 2017's baseline."""
        baseline = apply_window(manifest(), "2016-12-31", "2026-12-31")
        baseline["by_publication_year"]["2016"] = {"total": 1_120}
        baseline["by_publication_year"]["2017"] = {"total": 1_000}
        baseline["published_dates"] = ["2016-12-31"] * 1_120
        candidate = apply_window(manifest(), "2017-01-01", "2027-01-01")
        candidate["by_publication_year"].pop("2016", None)
        candidate["by_publication_year"]["2017"] = {"total": 500}

        report = catalog_guard.build_report(
            baseline, candidate, sync_report(), now=NEW_YEAR_CLOCK
        )
        codes = {finding["code"] for finding in report["anomalies"]}
        year_drops = [
            finding
            for finding in report["anomalies"]
            if finding["code"] == "publication-year-drop"
        ]

        self.assertFalse(report["safe_to_merge"])
        self.assertEqual(len(year_drops), 1)
        self.assertIn("2017", year_drops[0]["message"])
        self.assertIn("1,000", year_drops[0]["message"])
        self.assertIn("500", year_drops[0]["message"])
        self.assertNotIn("publication-years-missing", codes)

    def test_new_year_rollover_still_quarantines_an_interior_year_gap(self) -> None:
        baseline = apply_window(manifest(), "2016-12-31", "2026-12-31")
        baseline["by_publication_year"]["2016"] = {"total": 1_120}
        candidate = apply_window(manifest(), "2017-01-01", "2027-01-01")
        candidate["by_publication_year"].pop("2016", None)
        candidate["by_publication_year"].pop("2025", None)

        report = catalog_guard.build_report(
            baseline, candidate, sync_report(), now=NEW_YEAR_CLOCK
        )
        missing = [
            finding
            for finding in report["anomalies"]
            if finding["code"] == "publication-years-missing"
        ]

        self.assertFalse(report["safe_to_merge"])
        self.assertEqual(len(missing), 1)
        self.assertIn("2025", missing[0]["message"])
        self.assertNotIn("2016", missing[0]["message"])

    def test_baseline_snapshot_recounts_start_year_from_year_index(self) -> None:
        now = datetime(2026, 10, 26, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            index_dir = catalog_dir / "indexes"
            index_dir.mkdir(parents=True)
            manifest_payload = apply_window(manifest(), "2016-10-25", "2026-10-25")
            manifest_payload["by_publication_year"]["2016"] = {"total": 1_120}
            (catalog_dir / "manifest.json").write_text(
                json.dumps(manifest_payload) + "\n", encoding="utf-8"
            )
            (index_dir / "2016.json.gz").write_bytes(
                gzip.compress(
                    json.dumps(
                        {
                            "year": "2016",
                            "records": (
                                [{"published": "2016-10-25"}] * 150
                                + [{"published": "2016-10-26"}] * 970
                            ),
                        }
                    ).encode("utf-8")
                )
            )
            snapshot_path = Path(tmpdir) / "baseline.json"
            catalog_guard.write_baseline_snapshot(catalog_dir, snapshot_path)
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))

            self.assertEqual(snapshot["published_dates"].count("2016-10-25"), 150)
            self.assertEqual(snapshot["published_dates"].count("2016-10-26"), 970)

            candidate = apply_window(manifest(), "2016-10-26", "2026-10-26")
            candidate["by_publication_year"]["2016"] = {"total": 970}
            report = catalog_guard.build_report(
                snapshot, candidate, sync_report(), now=now
            )
            self.assertTrue(report["safe_to_merge"])
            self.assertEqual(report["anomalies"], [])

    def test_baseline_snapshot_captures_record_ids_from_shards_and_indexes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            write_mini_catalog(
                catalog_dir,
                shards={
                    "shards/2017/0000.jsonl.gz": [
                        {"cve": "CVE-2017-11111", "published": "2017-01-10"},
                        {"cve": "CVE-2017-22222", "published": "2017-06-01"},
                    ]
                },
                partitions={
                    "2017": [
                        {"cve": "CVE-2017-11111", "published": "2017-01-10"},
                        {"cve": "CVE-2017-22222", "published": "2017-06-01"},
                    ]
                },
                start="2017-01-10",
                end="2027-01-10",
                updated_at="2027-01-10T00:00:00Z",
            )
            snapshot_path = Path(tmpdir) / "baseline.json"
            catalog_guard.write_baseline_snapshot(catalog_dir, snapshot_path)
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
            self.assertEqual(
                snapshot["record_inventory"]["CVE-2017-11111"], "2017-01-10"
            )
            self.assertEqual(
                snapshot["record_inventory"]["CVE-2017-22222"], "2017-06-01"
            )

    def test_corrupt_year_index_fallback_logs_a_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            index_dir = catalog_dir / "indexes"
            index_dir.mkdir(parents=True)
            manifest_payload = manifest()
            manifest_payload["scope"] = {
                "published_start": "2016-10-25",
                "published_end": "2026-10-25",
            }
            (catalog_dir / "manifest.json").write_text(
                json.dumps(manifest_payload) + "\n", encoding="utf-8"
            )
            (index_dir / "2016.json.gz").write_bytes(b"not-gzip-or-json")
            snapshot_path = Path(tmpdir) / "baseline.json"

            with self.assertLogs(catalog_guard.LOGGER, level="WARNING") as logs:
                catalog_guard.write_baseline_snapshot(catalog_dir, snapshot_path)

            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
            self.assertNotIn("published_dates", snapshot)
            self.assertTrue(any("corrupt" in message.lower() for message in logs.output))

    def test_cli_writes_fail_closed_github_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            baseline = root / "baseline.json"
            candidate = root / "candidate.json"
            run = root / "run.json"
            report = root / "report.json"
            markdown = root / "report.md"
            output = root / "github-output.txt"
            baseline.write_text('{"not": "a manifest"}\n', encoding="utf-8")
            candidate.write_text('{"not": "a manifest"}\n', encoding="utf-8")
            run.write_text('{"ai_enrichment": {}}\n', encoding="utf-8")

            result = catalog_guard.main(
                [
                    "--baseline",
                    str(baseline),
                    "--candidate",
                    str(candidate),
                    "--sync-report",
                    str(run),
                    "--report",
                    str(report),
                    "--markdown",
                    str(markdown),
                    "--github-output",
                    str(output),
                    "--fail-on-anomaly",
                ]
            )

            self.assertEqual(result, 1)
            self.assertIn("safe_to_merge=false", output.read_text(encoding="utf-8"))
            self.assertTrue(report.exists())


class CatalogClockSeamTests(unittest.TestCase):
    def test_clock_seam_defaults_to_real_utc_time(self) -> None:
        before = datetime.now(timezone.utc)
        observed = catalog_guard.utc_now()
        after = datetime.now(timezone.utc)

        self.assertGreaterEqual(observed, before)
        self.assertLessEqual(observed, after)
        self.assertIsNotNone(observed.tzinfo)

        calls: list[datetime] = []

        def tracking_clock() -> datetime:
            stamp = datetime.now(timezone.utc)
            calls.append(stamp)
            return stamp

        baseline = load_live_repo_manifest()
        candidate = copy.deepcopy(baseline)
        with patch.object(catalog_guard, "utc_now", tracking_clock):
            catalog_guard.build_report(
                baseline, candidate, sync_report(), candidate_dir=REPO_CATALOG_DIR
            )
            with tempfile.TemporaryDirectory() as tmpdir:
                root = Path(tmpdir)
                argv = [
                    "--baseline",
                    str(root / "baseline.json"),
                    "--candidate",
                    str(root / "candidate.json"),
                    "--candidate-dir",
                    str(REPO_CATALOG_DIR),
                    "--sync-report",
                    str(root / "sync.json"),
                    "--report",
                    str(root / "report.json"),
                ]
                (root / "baseline.json").write_text(
                    json.dumps(baseline) + "\n", encoding="utf-8"
                )
                (root / "candidate.json").write_text(
                    json.dumps(candidate) + "\n", encoding="utf-8"
                )
                (root / "sync.json").write_text(
                    json.dumps(sync_report()) + "\n", encoding="utf-8"
                )
                catalog_guard.main(argv)

        self.assertGreaterEqual(len(calls), 2)
        finished = datetime.now(timezone.utc)
        for stamp in calls:
            self.assertGreaterEqual(stamp, before)
            self.assertLessEqual(stamp, finished)


class CatalogWindowIndependenceTests(unittest.TestCase):
    """Window bounds are derived from the clock, not from candidate-supplied dates.

    Every case runs through the sync workflow CLI entry (no ``--now``, clock
    injected via the ``utc_now`` seam) and the manual check CLI (``--now``).
    Fixtures use the frozen 239ef065 catalog manifest shape, overlaid with the
    0eab1fec 2026-12-31 window so 2016 is still present (the rolled catalog
    fixture already expired 2016). Clocks come from those fixtures' as-of /
    window-end values. The mutable in-repo catalog is never opened.
    """

    @classmethod
    def setUpClass(cls) -> None:
        assert_catalog_fixture_digests(cls())
        cls.repo_manifest = pre_roll_baseline(load_repo_manifest())
        cls.nightly_candidate = load_frozen_manifest(NIGHTLY_CANDIDATE_MANIFEST)
        cls.adjacent_candidate = load_frozen_manifest(
            ADJACENT_DAY_FIXTURE / "bf6e93b5" / "manifest.json"
        )

    def setUp(self) -> None:
        _patch_nvd_lookups(self)

    def _honest_roll(
        self,
        baseline: dict[str, Any],
        *,
        start: str = MAIN_START,
        end: str = MAIN_END,
        updated_at: str = MAIN_AS_OF_ISO,
    ) -> dict[str, Any]:
        candidate = apply_window(copy.deepcopy(baseline), start, end, updated_at)
        candidate["by_publication_year"].pop("2016", None)
        return candidate

    def _run_cli(
        self,
        baseline: dict[str, Any],
        candidate: dict[str, Any],
        *,
        now: datetime,
        overlay: bool,
        sync: dict[str, Any] | None = None,
        extra_argv: list[str] | None = None,
        candidate_dir: Path | None = None,
        record_removals_path: Path | None = None,
    ) -> dict[str, Any]:
        payload = sync if sync is not None else sync_report()
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            baseline_path = root / "baseline.json"
            candidate_path = root / "candidate.json"
            sync_path = root / "sync.json"
            report_path = root / "report.json"
            baseline_path.write_text(json.dumps(baseline) + "\n", encoding="utf-8")
            candidate_path.write_text(json.dumps(candidate) + "\n", encoding="utf-8")
            sync_path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
            argv = [
                "--baseline",
                str(baseline_path),
                "--candidate",
                str(candidate_path),
                "--sync-report",
                str(sync_path),
                "--report",
                str(report_path),
                "--fail-on-anomaly",
            ]
            if candidate_dir is not None:
                argv.extend(["--candidate-dir", str(candidate_dir)])
            if record_removals_path is not None:
                argv.extend(["--record-removals", str(record_removals_path)])
            if extra_argv:
                argv.extend(extra_argv)
            if overlay:
                argv.extend(["--now", _iso_z(now)])
                catalog_guard.main(argv)
            else:
                with patch.object(catalog_guard, "utc_now", lambda: now):
                    catalog_guard.main(argv)
            return json.loads(report_path.read_text(encoding="utf-8"))

    def _evaluate(
        self,
        baseline: dict[str, Any],
        candidate: dict[str, Any],
        now: datetime,
        sync: dict[str, Any] | None = None,
        extra_argv: list[str] | None = None,
        candidate_dir: Path | None = None,
        record_removals: list[dict[str, Any]] | None = None,
        record_removals_path: Path | None = None,
        omit_sidecar: bool = False,
    ) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as sidecar_dir:
            path = record_removals_path
            if path is None and not omit_sidecar:
                path = Path(sidecar_dir) / "record-removals.json"
                path.write_text(
                    json.dumps(record_removals or []) + "\n", encoding="utf-8"
                )
            workflow = self._run_cli(
                baseline,
                candidate,
                now=now,
                overlay=False,
                sync=sync,
                extra_argv=extra_argv,
                candidate_dir=candidate_dir,
                record_removals_path=path,
            )
            manual = self._run_cli(
                baseline,
                candidate,
                now=now,
                overlay=True,
                sync=sync,
                extra_argv=extra_argv,
                candidate_dir=candidate_dir,
                record_removals_path=path,
            )
            self.assertEqual(workflow["safe_to_merge"], manual["safe_to_merge"])
            self.assertEqual(
                [item["code"] for item in workflow["anomalies"]],
                [item["code"] for item in manual["anomalies"]],
            )
            library = catalog_guard.build_report(
                baseline,
                candidate,
                sync if sync is not None else sync_report(),
                now=now,
                candidate_dir=candidate_dir,
                record_removals_path=path,
            )
            self.assertEqual(library["safe_to_merge"], workflow["safe_to_merge"])
            self.assertEqual(
                [item["code"] for item in library["anomalies"]],
                [item["code"] for item in workflow["anomalies"]],
            )
            return workflow

    def _real_candidate(self, payload: dict[str, Any]) -> dict[str, Any]:
        candidate = copy.deepcopy(payload)
        candidate.pop("published_dates", None)
        self.assertNotIn("published_dates", candidate)
        return candidate

    def _codes(self, report: dict[str, Any]) -> set[str]:
        return {item["code"] for item in report["anomalies"]}

    def test_committed_catalog_fixtures_match_recorded_digests(self) -> None:
        assert_catalog_fixture_digests(self)
        self.assertEqual(
            hash_bytes(MAIN_BASELINE_MANIFEST.read_bytes()),
            hash_bytes(
                (ADJACENT_DAY_FIXTURE / "bf6e93b5" / "manifest.json").read_bytes()
            ),
        )
        self.assertEqual(
            date.fromisoformat(NIGHTLY_END),
            _MAIN_END + timedelta(days=1),
        )
        self.assertEqual(_MAIN_AS_OF, _parse_utc(MAIN_AS_OF_ISO))

    def test_missing_2016_at_2026_year_end_quarantines(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        candidate = copy.deepcopy(baseline)
        candidate["by_publication_year"].pop("2016", None)

        report = self._evaluate(baseline, candidate, YEAR_END_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("publication-years-missing", self._codes(report))
        self.assertTrue(
            any(
                item["code"] == "publication-years-missing" and "2016" in item["message"]
                for item in report["anomalies"]
            )
        )

    def test_missing_2016_at_2027_new_year_is_exempt(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        candidate = self._honest_roll(baseline)

        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)

        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])

    def test_live_rolled_catalog_is_exempt_at_new_year(self) -> None:
        """Frozen 239ef065 rolled catalog (2016 expired) must stay a safe honest roll."""
        report = self._evaluate(
            copy.deepcopy(self.repo_manifest),
            load_repo_manifest(),
            NEW_YEAR_CLOCK,
        )

        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])

    def test_case_f_candidate_start_2018_dropping_2016_and_2017_quarantines(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        candidate = apply_window(
            copy.deepcopy(baseline),
            "2018-01-01",
            "2027-01-01",
            "2027-01-01T00:00:00Z",
        )
        candidate["by_publication_year"].pop("2016", None)
        candidate["by_publication_year"].pop("2017", None)

        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)
        codes = self._codes(report)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-window-start-later-than-derived", codes)
        self.assertNotIn("catalog-window-end-earlier-than-derived", codes)
        self.assertNotIn("catalog-window-end-in-the-future", codes)
        self.assertNotIn("catalog-window-end-unparseable", codes)
        self.assertTrue(
            any(
                item["code"] == "publication-years-missing" and "2017" in item["message"]
                for item in report["anomalies"]
            )
        )

    def test_window_end_earlier_than_derived_quarantines(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        candidate = apply_window(
            copy.deepcopy(baseline), "2016-12-30", "2026-12-30", "2026-12-30T00:00:00Z"
        )

        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-window-end-earlier-than-derived", self._codes(report))
        self.assertNotIn("catalog-window-length-mismatch", self._codes(report))
        self.assertNotIn("catalog-window-start-later-than-derived", self._codes(report))

    def test_window_length_different_from_constant_quarantines(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        candidate = self._honest_roll(
            baseline, start="2017-01-01", end="2027-06-01", updated_at="2027-01-01T00:00:00Z"
        )

        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-window-length-mismatch", self._codes(report))
        self.assertNotIn("catalog-window-end-earlier-than-derived", self._codes(report))
        self.assertNotIn("catalog-window-start-later-than-derived", self._codes(report))

    def test_forged_as_of_or_generated_date_quarantines(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        candidate = self._honest_roll(baseline)
        candidate["generated_at"] = "2028-01-01T00:00:00Z"

        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-window-as-of-forged", self._codes(report))

    def test_baseline_newer_than_clock_quarantines(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        baseline["catalog_updated_at"] = "2028-01-01T00:00:00Z"
        candidate = self._honest_roll(baseline)

        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-window-baseline-newer-than-clock", self._codes(report))

    def test_stale_baseline_derivation_disagreement_quarantines(self) -> None:
        baseline = apply_window(
            copy.deepcopy(self.repo_manifest),
            "2014-01-01",
            "2024-01-01",
            "2026-12-31T09:18:04Z",
        )
        candidate = self._honest_roll(self.repo_manifest)

        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-window-derivation-disagreement", self._codes(report))

    def test_consistent_baseline_same_year_earlier_is_safe(self) -> None:
        """inconsistent baseline start, same year earlier (2016-12-01..2026-12-01).

        The baseline is the trusted frozen main catalog, and the per-record rule
        judges each removal against ten_year_cutoff(D). An internally
        consistent baseline is safe when every removal is justified.
        """
        clock_day = date.fromisoformat(PRE_ROLL_END) - timedelta(days=21)
        clock = _clock_on(clock_day)
        shape = load_repo_manifest()
        baseline_end = clock_day - timedelta(days=9)
        baseline = apply_window(
            copy.deepcopy(shape),
            catalog_guard.ten_year_cutoff(baseline_end).isoformat(),
            baseline_end.isoformat(),
            f"{baseline_end.isoformat()}T00:00:00Z",
        )
        candidate = self._real_candidate(
            apply_window(
                copy.deepcopy(shape),
                catalog_guard.ten_year_cutoff(clock_day).isoformat(),
                clock_day.isoformat(),
                f"{clock_day.isoformat()}T00:00:00Z",
            )
        )
        report = self._evaluate(baseline, candidate, clock)
        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])

    def test_consistent_baseline_disagreement_across_years_is_safe(self) -> None:
        """disagreement across years (2016-10-01..2026-10-01).

        The baseline is the trusted frozen main catalog, and the per-record rule
        judges each removal against ten_year_cutoff(D). An internally
        consistent baseline is safe when every removal is justified.
        """
        clock_day = date.fromisoformat(PRE_ROLL_END) - timedelta(days=82)
        clock = _clock_on(clock_day)
        shape = load_repo_manifest()
        baseline_end = clock_day - timedelta(days=9)
        baseline = apply_window(
            copy.deepcopy(shape),
            catalog_guard.ten_year_cutoff(baseline_end).isoformat(),
            baseline_end.isoformat(),
            f"{baseline_end.isoformat()}T00:00:00Z",
        )
        candidate = self._real_candidate(
            apply_window(
                copy.deepcopy(shape),
                catalog_guard.ten_year_cutoff(clock_day).isoformat(),
                clock_day.isoformat(),
                f"{clock_day.isoformat()}T00:00:00Z",
            )
        )
        report = self._evaluate(baseline, candidate, clock)
        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])

    def test_baseline_window_end_d_minus_14_is_safe(self) -> None:
        shape = load_repo_manifest()
        stale_end = _MAIN_END - timedelta(days=14)
        stale_start = catalog_guard.ten_year_cutoff(stale_end)
        baseline = apply_window(
            copy.deepcopy(shape),
            stale_start.isoformat(),
            stale_end.isoformat(),
            f"{stale_end.isoformat()}T00:00:00Z",
        )
        candidate = self._real_candidate(load_repo_manifest())
        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)
        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])
        self.assertNotIn("catalog-baseline-window-stale", self._codes(report))

    def test_baseline_window_end_d_minus_15_quarantines(self) -> None:
        shape = load_repo_manifest()
        stale_end = _MAIN_END - timedelta(days=15)
        stale_start = catalog_guard.ten_year_cutoff(stale_end)
        baseline = apply_window(
            copy.deepcopy(shape),
            stale_start.isoformat(),
            stale_end.isoformat(),
            f"{stale_end.isoformat()}T00:00:00Z",
        )
        candidate = self._real_candidate(load_repo_manifest())
        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)
        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-baseline-window-stale", self._codes(report))

    def test_interior_missing_year_still_quarantines(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        candidate = self._honest_roll(baseline)
        candidate["by_publication_year"].pop("2025", None)

        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        missing = [
            item
            for item in report["anomalies"]
            if item["code"] == "publication-years-missing"
        ]
        self.assertEqual(len(missing), 1)
        self.assertIn("2025", missing[0]["message"])
        self.assertNotIn("2016", missing[0]["message"])

    def test_current_start_year_disappearing_before_expiry_quarantines(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        candidate = copy.deepcopy(baseline)
        candidate["by_publication_year"].pop("2016", None)

        report = self._evaluate(baseline, candidate, YEAR_END_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertTrue(
            any(
                item["code"] == "publication-years-missing" and "2016" in item["message"]
                for item in report["anomalies"]
            )
        )

    def test_real_drop_in_remaining_year_still_quarantines(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        candidate = self._honest_roll(baseline)
        remaining = candidate["by_publication_year"]["2018"]["total"]
        candidate["by_publication_year"]["2018"]["total"] = max(0, remaining - 5_000)

        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("publication-year-drop", self._codes(report))
        self.assertTrue(
            any(
                item["code"] == "publication-year-drop" and "2018" in item["message"]
                for item in report["anomalies"]
            )
        )

    def test_missing_published_start_quarantines(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        candidate = self._honest_roll(baseline)
        del candidate["scope"]["published_start"]

        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-window-start-unparseable", self._codes(report))

    def test_unparseable_published_start_quarantines(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        candidate = self._honest_roll(baseline)
        candidate["scope"]["published_start"] = "not-a-date"

        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-window-start-unparseable", self._codes(report))

    def test_midyear_nightly_advances_one_day_and_stays_safe(self) -> None:
        shape = load_repo_manifest()
        baseline = apply_window(
            copy.deepcopy(shape), "2017-01-10", "2027-01-10", "2027-01-10T00:00:00Z"
        )
        candidate = apply_window(
            copy.deepcopy(shape), "2017-01-11", "2027-01-11", "2027-01-11T00:00:00Z"
        )

        report = self._evaluate(baseline, candidate, MIDYEAR_CLOCK)

        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])

    def test_candidate_start_2017_01_01_on_2027_01_11_quarantines(self) -> None:
        shape = load_repo_manifest()
        baseline = apply_window(
            copy.deepcopy(shape), "2017-01-10", "2027-01-10", "2027-01-10T00:00:00Z"
        )
        candidate = apply_window(
            copy.deepcopy(shape), "2017-01-01", "2027-01-11", "2027-01-11T00:00:00Z"
        )

        report = self._evaluate(baseline, candidate, MIDYEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-window-start-mismatch", self._codes(report))

    def test_start_one_day_later_and_one_day_earlier_quarantine(self) -> None:
        shape = load_repo_manifest()
        baseline = apply_window(
            copy.deepcopy(shape), "2017-01-10", "2027-01-10", "2027-01-10T00:00:00Z"
        )
        later = apply_window(
            copy.deepcopy(shape), "2017-01-12", "2027-01-11", "2027-01-11T00:00:00Z"
        )
        earlier = apply_window(
            copy.deepcopy(shape), "2017-01-10", "2027-01-11", "2027-01-11T00:00:00Z"
        )

        later_report = self._evaluate(baseline, later, MIDYEAR_CLOCK)
        earlier_report = self._evaluate(baseline, earlier, MIDYEAR_CLOCK)

        self.assertFalse(later_report["safe_to_merge"])
        self.assertIn(
            "catalog-window-start-later-than-derived", self._codes(later_report)
        )
        self.assertFalse(earlier_report["safe_to_merge"])
        self.assertIn("catalog-window-start-mismatch", self._codes(earlier_report))

    def test_start_a_year_early_quarantines(self) -> None:
        shape = load_repo_manifest()
        baseline = apply_window(
            copy.deepcopy(shape), "2017-01-10", "2027-01-10", "2027-01-10T00:00:00Z"
        )
        candidate = apply_window(
            copy.deepcopy(shape), "2016-01-11", "2027-01-11", "2027-01-11T00:00:00Z"
        )

        report = self._evaluate(baseline, candidate, MIDYEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-window-start-mismatch", self._codes(report))

    def test_honest_roll_at_2027_year_end_and_2028_new_year_is_safe(self) -> None:
        shape = load_repo_manifest()
        baseline_nye = apply_window(
            copy.deepcopy(shape), "2017-12-30", "2027-12-30", "2027-12-30T00:00:00Z"
        )
        candidate_nye = apply_window(
            copy.deepcopy(shape), "2017-12-31", "2027-12-31", "2027-12-31T00:00:00Z"
        )
        nye = self._evaluate(baseline_nye, candidate_nye, YEAR_END_2027_CLOCK)
        self.assertTrue(nye["safe_to_merge"])
        self.assertEqual(nye["anomalies"], [])

        baseline_nyd = apply_window(
            copy.deepcopy(shape), "2017-12-31", "2027-12-31", "2027-12-31T00:00:00Z"
        )
        candidate_nyd = apply_window(
            copy.deepcopy(shape), "2018-01-01", "2028-01-01", "2028-01-01T00:00:00Z"
        )
        candidate_nyd["by_publication_year"].pop("2017", None)
        nyd = self._evaluate(baseline_nyd, candidate_nyd, NEW_YEAR_2028_CLOCK)
        self.assertTrue(nyd["safe_to_merge"])
        self.assertEqual(nyd["anomalies"], [])

    def test_feb29_cutoff_is_day_28_with_no_exception(self) -> None:
        shape = load_repo_manifest()
        baseline = apply_window(
            copy.deepcopy(shape), "2018-02-28", "2028-02-28", "2028-02-28T00:00:00Z"
        )
        safe_candidate = apply_window(
            copy.deepcopy(shape), "2018-02-28", "2028-02-29", "2028-02-29T00:00:00Z"
        )
        bad_candidate = apply_window(
            copy.deepcopy(shape), "2018-03-01", "2028-02-29", "2028-02-29T00:00:00Z"
        )
        safe = self._evaluate(baseline, safe_candidate, FEB29_CLOCK)
        bad = self._evaluate(baseline, bad_candidate, FEB29_CLOCK)

        self.assertTrue(safe["safe_to_merge"])
        self.assertEqual(safe["anomalies"], [])
        self.assertFalse(bad["safe_to_merge"])
        self.assertIn("catalog-window-start-later-than-derived", self._codes(bad))

    def test_published_end_two_days_stale_or_future_quarantines(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        stale = apply_window(
            copy.deepcopy(baseline), "2016-12-30", "2026-12-30", "2026-12-30T00:00:00Z"
        )
        future = apply_window(
            copy.deepcopy(baseline), "2017-01-03", "2027-01-03", "2027-01-03T00:00:00Z"
        )

        stale_report = self._evaluate(baseline, stale, NEW_YEAR_CLOCK)
        future_report = self._evaluate(baseline, future, NEW_YEAR_CLOCK)

        self.assertFalse(stale_report["safe_to_merge"])
        self.assertIn(
            "catalog-window-end-earlier-than-derived", self._codes(stale_report)
        )
        self.assertFalse(future_report["safe_to_merge"])
        self.assertIn("catalog-window-end-in-the-future", self._codes(future_report))

    def test_baseline_end_later_than_candidate_end_quarantines(self) -> None:
        shape = load_repo_manifest()
        baseline = apply_window(
            copy.deepcopy(shape), "2017-01-12", "2027-01-12", "2027-01-12T00:00:00Z"
        )
        candidate = apply_window(
            copy.deepcopy(shape), "2017-01-11", "2027-01-11", "2027-01-11T00:00:00Z"
        )

        report = self._evaluate(baseline, candidate, MIDYEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn(
            "catalog-window-baseline-end-later-than-candidate", self._codes(report)
        )
        self.assertIn("catalog-timestamp-regressed", self._codes(report))

    def test_later_start_reject_is_pinned(self) -> None:
        shape = load_repo_manifest()
        baseline = apply_window(
            copy.deepcopy(shape), "2017-01-10", "2027-01-10", "2027-01-10T00:00:00Z"
        )
        candidate = apply_window(
            copy.deepcopy(shape), "2017-01-12", "2027-01-11", "2027-01-11T00:00:00Z"
        )

        report = self._evaluate(baseline, candidate, MIDYEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertIn("catalog-window-start-later-than-derived", self._codes(report))

    def _real_shape_removal(
        self,
        published: str | None,
        cve_id: str = "CVE-2017-0000001",
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        shape = load_repo_manifest()
        previous_end = MIDYEAR_END_DATE - timedelta(days=1)
        previous_start = catalog_guard.ten_year_cutoff(previous_end)
        baseline = apply_window(
            copy.deepcopy(shape),
            previous_start.isoformat(),
            previous_end.isoformat(),
            f"{previous_end.isoformat()}T00:00:00Z",
        )
        attach_removed_record(baseline, cve_id, published)
        candidate = self._real_candidate(
            apply_window(
                copy.deepcopy(shape),
                MIDYEAR_START_DATE.isoformat(),
                MIDYEAR_END_DATE.isoformat(),
                f"{MIDYEAR_END_DATE.isoformat()}T00:00:00Z",
            )
        )
        return baseline, candidate

    def test_removed_record_is_exempt_only_if_strictly_before_cutoff(self) -> None:
        cutoff = catalog_guard.ten_year_cutoff(MIDYEAR_END_DATE)
        expired_baseline, expired_candidate = self._real_shape_removal(
            (cutoff - timedelta(days=1)).isoformat()
        )
        expired_report = self._evaluate(
            expired_baseline, expired_candidate, MIDYEAR_CLOCK
        )
        self.assertTrue(expired_report["safe_to_merge"])
        self.assertEqual(expired_report["anomalies"], [])

        kept_baseline, kept_candidate = self._real_shape_removal(cutoff.isoformat())
        kept_report = self._evaluate(kept_baseline, kept_candidate, MIDYEAR_CLOCK)
        self.assertFalse(kept_report["safe_to_merge"])
        self.assertIn("publication-record-not-expired", self._codes(kept_report))

        undated_baseline, undated_candidate = self._real_shape_removal(None)
        undated_report = self._evaluate(
            undated_baseline, undated_candidate, MIDYEAR_CLOCK
        )
        self.assertFalse(undated_report["safe_to_merge"])
        self.assertIn(
            "publication-record-undated-removal", self._codes(undated_report)
        )

    def test_candidate_forged_date_for_dropped_record_is_ignored(self) -> None:
        baseline, candidate = self._real_shape_removal(
            catalog_guard.ten_year_cutoff(MIDYEAR_END_DATE).isoformat()
        )
        candidate["published_dates"] = ["2016-01-01"]
        candidate["record_inventory"] = {"CVE-2017-0000001": "2016-01-01"}
        report = self._evaluate(baseline, candidate, MIDYEAR_CLOCK)
        self.assertFalse(report["safe_to_merge"])
        self.assertIn("publication-record-not-expired", self._codes(report))

    def test_per_record_rule_is_not_exempted_by_year_missing_or_drop(self) -> None:
        baseline, candidate = self._real_shape_removal(
            catalog_guard.ten_year_cutoff(MIDYEAR_END_DATE).isoformat()
        )
        candidate["by_publication_year"]["2018"]["total"] = max(
            0, int(candidate["by_publication_year"]["2018"]["total"]) - 50
        )
        report = self._evaluate(baseline, candidate, MIDYEAR_CLOCK)
        self.assertFalse(report["safe_to_merge"])
        self.assertIn("publication-record-not-expired", self._codes(report))
        self.assertNotIn("publication-years-missing", self._codes(report))
        self.assertNotIn("publication-year-drop", self._codes(report))

    def test_candidate_missing_partitions_while_record_removed_quarantines(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            keep = {"cve": "CVE-2020-11111", "published": "2020-06-01"}
            candidate = write_mini_catalog(
                catalog_dir,
                shards={"shards/2020/0000.jsonl.gz": [keep]},
                partitions={"2020": [keep]},
                start=MIDYEAR_START_DATE.isoformat(),
                end=MIDYEAR_END_DATE.isoformat(),
                updated_at=f"{MIDYEAR_END_DATE.isoformat()}T00:00:00Z",
            )
            previous_end = MIDYEAR_END_DATE - timedelta(days=1)
            previous_start = catalog_guard.ten_year_cutoff(previous_end)
            baseline = apply_window(
                copy.deepcopy(candidate),
                previous_start.isoformat(),
                previous_end.isoformat(),
                f"{previous_end.isoformat()}T00:00:00Z",
            )
            attach_removed_record(baseline, "CVE-2017-0000001", previous_end.isoformat())
            candidate.pop("complete_index", None)
            candidate = self._real_candidate(candidate)
            report = self._evaluate(
                baseline, candidate, MIDYEAR_CLOCK, candidate_dir=catalog_dir
            )
        self.assertFalse(report["safe_to_merge"])
        self.assertIn("publication-record-enumeration-failed", self._codes(report))

    def test_real_adjacent_day_nightly_is_safe(self) -> None:
        """FROZEN-677-R2-A3: full real 7-ID pair, NVD-mocked, no git show."""
        fixture = ADJACENT_DAY_FIXTURE
        baseline_manifest = json.loads(
            (fixture / "0eab1fec" / "manifest.json").read_text(encoding="utf-8")
        )
        inventory = json.loads(
            (fixture / "0eab1fec" / "record_inventory.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(len(inventory), 7)
        self.assertIn("CVE-2026-156147", inventory)
        removals = json.loads(
            (fixture / "bf6e93b5" / "record_removals.json").read_text(
                encoding="utf-8"
            )
        )
        rejected = load_nvd_fixture("CVE-2026-156147")
        self.assertEqual(rejected["vulnStatus"], "Rejected")
        self.nvd_by_id["CVE-2026-156147"] = rejected

        candidate = self._real_candidate(self.adjacent_candidate)
        self.assertNotIn("record_removals", candidate)
        baseline = copy.deepcopy(baseline_manifest)
        baseline["record_inventory"] = dict(inventory)
        adjacent_end = date.fromisoformat(str(baseline_manifest["scope"]["published_end"]))
        candidate_clock = _clock_on(
            date.fromisoformat(str(self.adjacent_candidate["scope"]["published_end"]))
        )
        self.assertEqual((candidate_clock.date() - adjacent_end).days, 1)
        report = self._evaluate(
            baseline,
            candidate,
            candidate_clock,
            record_removals_path=fixture / "bf6e93b5" / "record_removals.json",
        )
        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])

        live_0156 = {
            json.loads(line)["cve"]
            for line in gzip.decompress(
                (fixture / "bf6e93b5" / "shards" / "2026" / "0156.jsonl.gz").read_bytes()
            ).splitlines()
            if line.strip()
        }
        dropped = None
        for line in gzip.decompress(
            (fixture / "0eab1fec" / "shards" / "2026" / "0156.jsonl.gz").read_bytes()
        ).splitlines():
            rec = json.loads(line)
            ident = rec.get("cve")
            if (
                ident in live_0156
                and rec.get("published", "")
                >= catalog_guard.ten_year_cutoff(candidate_clock.date()).isoformat()
                and rec.get("status") not in {"Reject", "Rejected"}
            ):
                dropped = rec
                break
        self.assertIsNotNone(dropped)
        keep_records = [
            json.loads(line)
            for line in gzip.decompress(
                (fixture / "bf6e93b5" / "shards" / "2026" / "0156.jsonl.gz").read_bytes()
            ).splitlines()
            if line.strip() and json.loads(line).get("cve") != dropped["cve"]
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            shaped = write_mini_catalog(
                catalog_dir,
                shards={"shards/2026/0156.jsonl.gz": keep_records},
                partitions={
                    "2026": [
                        {"cve": rec["cve"], "published": rec.get("published")}
                        for rec in keep_records
                    ]
                },
                start=MAIN_START,
                end=MAIN_END,
                updated_at=MAIN_AS_OF_ISO,
            )
            quarantined = copy.deepcopy(baseline_manifest)
            quarantined["record_inventory"] = {
                **inventory,
                dropped["cve"]: dropped["published"][:10],
            }
            apply_window(
                quarantined, PRE_ROLL_START, PRE_ROLL_END, PRE_ROLL_AS_OF
            )
            real_candidate = self._real_candidate(shaped)
            self.assertNotIn("record_removals", real_candidate)
            bad = self._evaluate(
                quarantined,
                real_candidate,
                candidate_clock,
                candidate_dir=catalog_dir,
                record_removals=removals,
            )
            self.assertFalse(bad["safe_to_merge"])
            self.assertIn("publication-record-not-expired", self._codes(bad))

    def test_real_multi_day_nightly_is_safe(self) -> None:
        """Real a608e8c9 (2026-12-29) vs bf6e93b5, recorded NVD payloads."""
        fixture = MULTI_DAY_FIXTURE
        baseline_manifest = json.loads(
            (fixture / "a608e8c9" / "manifest.json").read_text(encoding="utf-8")
        )
        inventory = json.loads(
            (fixture / "a608e8c9" / "record_inventory.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(len(inventory), 60)
        self.assertIn("CVE-2026-156147", inventory)
        self.assertIn("CVE-2026-64850", inventory)
        removals = json.loads(
            (fixture / "bf6e93b5" / "record_removals.json").read_text(
                encoding="utf-8"
            )
        )
        self.nvd_by_id["CVE-2026-156147"] = load_nvd_fixture("CVE-2026-156147")
        self.nvd_by_id["CVE-2026-64850"] = load_nvd_fixture("CVE-2026-64850")
        self.assertEqual(self.nvd_by_id["CVE-2026-156147"]["vulnStatus"], "Rejected")
        self.assertEqual(self.nvd_by_id["CVE-2026-64850"]["vulnStatus"], "Rejected")
        candidate = self._real_candidate(self.adjacent_candidate)
        self.assertNotIn("record_removals", candidate)
        baseline = copy.deepcopy(baseline_manifest)
        baseline["record_inventory"] = dict(inventory)
        candidate_clock = _clock_on(
            date.fromisoformat(str(self.adjacent_candidate["scope"]["published_end"]))
        )
        elapsed = (
            candidate_clock.date()
            - date.fromisoformat(baseline["scope"]["published_end"])
        ).days
        self.assertEqual(elapsed, 3)
        self.assertEqual(catalog_guard.removal_verification_cap(
            date.fromisoformat(baseline["scope"]["published_end"]),
            candidate_clock.date(),
        ), 36)
        report = self._evaluate(
            baseline,
            candidate,
            candidate_clock,
            record_removals_path=fixture / "bf6e93b5" / "record_removals.json",
        )
        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])
        self.assertEqual(len(removals), 2)

    def test_forged_rejected_entry_unconfirmed_by_analyzed_nvd_quarantines(self) -> None:
        analyzed = load_nvd_fixture("CVE-2026-156441")
        self.assertEqual(analyzed["vulnStatus"], "Analyzed")
        self.nvd_by_id["CVE-2026-156441"] = analyzed
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            keep = {"cve": "CVE-2020-11111", "published": "2020-06-01"}
            candidate = write_mini_catalog(
                catalog_dir,
                shards={"shards/2020/0000.jsonl.gz": [keep]},
                partitions={"2020": [keep]},
                start="2017-01-11",
                end="2027-01-11",
                updated_at="2027-01-11T00:00:00Z",
            )
            baseline = copy.deepcopy(candidate)
            baseline["record_inventory"] = {
                keep["cve"]: keep["published"],
                "CVE-2026-156441": "2026-12-21",
            }
            apply_window(
                baseline, "2017-01-10", "2027-01-10", "2027-01-10T00:00:00Z"
            )
            candidate = self._real_candidate(candidate)
            self.assertNotIn("record_removals", candidate)
            report = self._evaluate(
                baseline,
                candidate,
                MIDYEAR_CLOCK,
                candidate_dir=catalog_dir,
                record_removals=[
                    {
                        "cve": "CVE-2026-156441",
                        "reason": "rejected",
                        "upstream": "Rejected",
                    }
                ],
            )
            self.assertFalse(report["safe_to_merge"])
            self.assertIn("nvd-removal-unconfirmed", self._codes(report))

    def test_removal_verification_cap_at_n_is_safe_and_n_plus_one_quarantines(
        self,
    ) -> None:
        rejected = load_nvd_fixture("CVE-2026-156147")
        cap = catalog_guard.REMOVAL_VERIFICATION_CAP
        self.assertEqual(cap, 12)
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            keep = {"cve": "CVE-2020-11111", "published": "2020-06-01"}
            candidate = write_mini_catalog(
                catalog_dir,
                shards={"shards/2020/0000.jsonl.gz": [keep]},
                partitions={"2020": [keep]},
                start="2017-01-11",
                end="2027-01-11",
                updated_at="2027-01-11T00:00:00Z",
            )

            def evaluate_count(count: int) -> dict[str, Any]:
                baseline = copy.deepcopy(candidate)
                apply_window(
                    baseline, "2017-01-10", "2027-01-10", "2027-01-10T00:00:00Z"
                )
                inventory = {keep["cve"]: keep["published"]}
                removals = []
                for index in range(count):
                    ident = f"CVE-2018-{index + 1:07d}"
                    inventory[ident] = "2018-06-01"
                    removals.append(
                        {
                            "cve": ident,
                            "reason": "rejected",
                            "upstream": "Rejected",
                        }
                    )
                    self.nvd_by_id[ident] = rejected
                baseline["record_inventory"] = inventory
                shaped = self._real_candidate(copy.deepcopy(candidate))
                self.assertNotIn("record_removals", shaped)
                return self._evaluate(
                    baseline,
                    shaped,
                    MIDYEAR_CLOCK,
                    candidate_dir=catalog_dir,
                    record_removals=removals,
                )

            exact = evaluate_count(cap)
            self.assertTrue(exact["safe_to_merge"])
            self.assertEqual(exact["anomalies"], [])
            over = evaluate_count(cap + 1)
            self.assertFalse(over["safe_to_merge"])
            self.assertIn("removal-verification-cap", self._codes(over))

    def test_removal_verification_cap_scales_with_elapsed_days(self) -> None:
        rejected = load_nvd_fixture("CVE-2026-156147")
        elapsed_days = 3
        cap = catalog_guard.REMOVAL_VERIFICATION_CAP * elapsed_days
        self.assertEqual(cap, 36)
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            keep = {"cve": "CVE-2020-11111", "published": "2020-06-01"}
            candidate = write_mini_catalog(
                catalog_dir,
                shards={"shards/2020/0000.jsonl.gz": [keep]},
                partitions={"2020": [keep]},
                start="2017-01-11",
                end="2027-01-11",
                updated_at="2027-01-11T00:00:00Z",
            )

            def evaluate_count(count: int) -> dict[str, Any]:
                baseline = copy.deepcopy(candidate)
                apply_window(
                    baseline, "2017-01-08", "2027-01-08", "2027-01-08T00:00:00Z"
                )
                inventory = {keep["cve"]: keep["published"]}
                removals = []
                for index in range(count):
                    ident = f"CVE-2018-{index + 1:07d}"
                    inventory[ident] = "2018-06-01"
                    removals.append(
                        {
                            "cve": ident,
                            "reason": "rejected",
                            "upstream": "Rejected",
                        }
                    )
                    self.nvd_by_id[ident] = rejected
                baseline["record_inventory"] = inventory
                shaped = self._real_candidate(copy.deepcopy(candidate))
                self.assertNotIn("record_removals", shaped)
                return self._evaluate(
                    baseline,
                    shaped,
                    MIDYEAR_CLOCK,
                    candidate_dir=catalog_dir,
                    record_removals=removals,
                )

            exact = evaluate_count(cap)
            self.assertTrue(exact["safe_to_merge"])
            self.assertEqual(exact["anomalies"], [])
            over = evaluate_count(cap + 1)
            self.assertFalse(over["safe_to_merge"])
            self.assertIn("removal-verification-cap", self._codes(over))

    def test_nvd_unreachable_quarantines(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            keep = {"cve": "CVE-2020-11111", "published": "2020-06-01"}
            candidate = write_mini_catalog(
                catalog_dir,
                shards={"shards/2020/0000.jsonl.gz": [keep]},
                partitions={"2020": [keep]},
                start="2017-01-11",
                end="2027-01-11",
                updated_at="2027-01-11T00:00:00Z",
            )
            baseline = copy.deepcopy(candidate)
            apply_window(
                baseline, "2017-01-10", "2027-01-10", "2027-01-10T00:00:00Z"
            )
            baseline["record_inventory"] = {
                keep["cve"]: keep["published"],
                "CVE-2018-0000001": "2018-06-01",
            }
            candidate = self._real_candidate(candidate)
            self.assertNotIn("record_removals", candidate)
            report = self._evaluate(
                baseline,
                candidate,
                MIDYEAR_CLOCK,
                candidate_dir=catalog_dir,
                record_removals=[
                    {
                        "cve": "CVE-2018-0000001",
                        "reason": "rejected",
                        "upstream": "Rejected",
                    }
                ],
            )
            self.assertFalse(report["safe_to_merge"])
            self.assertIn("nvd-lookup-failed", self._codes(report))

    def test_rescored_below_metric_policy_confirmed_by_nvd_is_safe(self) -> None:
        low = load_nvd_fixture("CVE-2002-1869")
        self.nvd_by_id["CVE-2018-0000001"] = low
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            keep = {"cve": "CVE-2020-11111", "published": "2020-06-01"}
            candidate = write_mini_catalog(
                catalog_dir,
                shards={"shards/2020/0000.jsonl.gz": [keep]},
                partitions={"2020": [keep]},
                start="2017-01-11",
                end="2027-01-11",
                updated_at="2027-01-11T00:00:00Z",
            )
            baseline = copy.deepcopy(candidate)
            apply_window(
                baseline, "2017-01-10", "2027-01-10", "2027-01-10T00:00:00Z"
            )
            baseline["record_inventory"] = {
                keep["cve"]: keep["published"],
                "CVE-2018-0000001": "2018-06-01",
            }
            candidate = self._real_candidate(candidate)
            self.assertNotIn("record_removals", candidate)
            report = self._evaluate(
                baseline,
                candidate,
                MIDYEAR_CLOCK,
                candidate_dir=catalog_dir,
                record_removals=[
                    {
                        "cve": "CVE-2018-0000001",
                        "reason": "rescored-below-metric-policy",
                        "upstream": 3.3,
                    }
                ],
            )
            self.assertTrue(report["safe_to_merge"])
            self.assertEqual(report["anomalies"], [])

    def test_rescored_below_claimed_but_not_confirmed_quarantines(self) -> None:
        high = load_nvd_fixture("CVE-2026-156441")
        self.nvd_by_id["CVE-2018-0000001"] = high
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            keep = {"cve": "CVE-2020-11111", "published": "2020-06-01"}
            candidate = write_mini_catalog(
                catalog_dir,
                shards={"shards/2020/0000.jsonl.gz": [keep]},
                partitions={"2020": [keep]},
                start="2017-01-11",
                end="2027-01-11",
                updated_at="2027-01-11T00:00:00Z",
            )
            baseline = copy.deepcopy(candidate)
            apply_window(
                baseline, "2017-01-10", "2027-01-10", "2027-01-10T00:00:00Z"
            )
            baseline["record_inventory"] = {
                keep["cve"]: keep["published"],
                "CVE-2018-0000001": "2018-06-01",
            }
            candidate = self._real_candidate(candidate)
            self.assertNotIn("record_removals", candidate)
            report = self._evaluate(
                baseline,
                candidate,
                MIDYEAR_CLOCK,
                candidate_dir=catalog_dir,
                record_removals=[
                    {
                        "cve": "CVE-2018-0000001",
                        "reason": "rescored-below-metric-policy",
                        "upstream": 3.3,
                    }
                ],
            )
            self.assertFalse(report["safe_to_merge"])
            self.assertIn("nvd-removal-unconfirmed", self._codes(report))

    def test_published_date_amended_out_of_window_confirmed_by_nvd_is_safe(
        self,
    ) -> None:
        old = load_nvd_fixture("CVE-2002-1869")
        self.nvd_by_id["CVE-2018-0000001"] = old
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            keep = {"cve": "CVE-2020-11111", "published": "2020-06-01"}
            candidate = write_mini_catalog(
                catalog_dir,
                shards={"shards/2020/0000.jsonl.gz": [keep]},
                partitions={"2020": [keep]},
                start="2017-01-11",
                end="2027-01-11",
                updated_at="2027-01-11T00:00:00Z",
            )
            baseline = copy.deepcopy(candidate)
            apply_window(
                baseline, "2017-01-10", "2027-01-10", "2027-01-10T00:00:00Z"
            )
            baseline["record_inventory"] = {
                keep["cve"]: keep["published"],
                "CVE-2018-0000001": "2018-06-01",
            }
            candidate = self._real_candidate(candidate)
            self.assertNotIn("record_removals", candidate)
            report = self._evaluate(
                baseline,
                candidate,
                MIDYEAR_CLOCK,
                candidate_dir=catalog_dir,
                record_removals=[
                    {
                        "cve": "CVE-2018-0000001",
                        "reason": "published-out-of-window",
                        "upstream": "2002-12-31",
                    }
                ],
            )
            self.assertTrue(report["safe_to_merge"])
            self.assertEqual(report["anomalies"], [])

    def test_baseline_without_record_inventory_quarantines(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        baseline.pop("record_inventory", None)
        candidate = self._honest_roll(baseline)
        report = self._evaluate(baseline, candidate, NEW_YEAR_CLOCK)
        self.assertFalse(report["safe_to_merge"])
        self.assertIn("baseline-inventory-missing", self._codes(report))

    def test_missing_sidecar_with_in_window_removal_quarantines(self) -> None:
        baseline, candidate = self._real_shape_removal(
            catalog_guard.ten_year_cutoff(MIDYEAR_END_DATE).isoformat()
        )
        self.assertNotIn("record_removals", candidate)
        report = self._evaluate(
            baseline, candidate, MIDYEAR_CLOCK, omit_sidecar=True
        )
        self.assertFalse(report["safe_to_merge"])
        self.assertIn("removal-sidecar-missing", self._codes(report))

    def test_shard_set_mismatch_quarantines_before_other_checks(self) -> None:
        clock = _clock_on(_MAIN_END, 12)
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            keep = {"cve": "CVE-2020-11111", "published": "2020-06-01"}
            baseline = write_mini_catalog(
                catalog_dir,
                shards={"shards/2020/0000.jsonl.gz": [keep]},
                partitions={"2020": [keep]},
                start=MAIN_START,
                end=MAIN_END,
                updated_at=MAIN_AS_OF_ISO,
            )
            candidate = self._real_candidate(baseline)
            candidate["shard_set_sha256"] = "0" * 64
            report = self._evaluate(
                baseline, candidate, clock, candidate_dir=catalog_dir
            )
        self.assertFalse(report["safe_to_merge"])
        self.assertEqual(self._codes(report), {"catalog-shard-set-mismatch"})

    def test_record_movement_or_duplicate_id_is_not_removal(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            catalog_dir = Path(tmpdir) / "cve-catalog"
            keep_a = {
                "cve": "CVE-2020-11111",
                "published": "2020-06-01",
            }
            keep_b = {
                "cve": "CVE-2020-22222",
                "published": "2020-06-02",
            }
            candidate = write_mini_catalog(
                catalog_dir,
                shards={
                    "shards/2020/0000.jsonl.gz": [keep_a, keep_a],
                    "shards/2020/0001.jsonl.gz": [keep_a, keep_b],
                },
                partitions={
                    "2020": [keep_a, keep_b, keep_b],
                },
            )
            baseline = copy.deepcopy(candidate)
            attach_removed_record(baseline, "CVE-2020-11111", "2020-06-01")
            attach_removed_record(baseline, "CVE-2020-22222", "2020-06-02")
            apply_window(
                baseline, "2017-01-10", "2027-01-10", "2027-01-10T00:00:00Z"
            )
            report = self._evaluate(
                baseline, candidate, MIDYEAR_CLOCK, candidate_dir=catalog_dir
            )
            self.assertTrue(report["safe_to_merge"])
            self.assertEqual(report["anomalies"], [])

    def test_explicit_nondefault_start_date_quarantines_manual_cli(self) -> None:
        baseline = copy.deepcopy(self.repo_manifest)
        candidate = self._honest_roll(baseline)
        extra = ["--start-date", "2016-01-01"]
        workflow = self._run_cli(
            baseline, candidate, now=NEW_YEAR_CLOCK, overlay=False, extra_argv=extra
        )
        manual = self._run_cli(
            baseline, candidate, now=NEW_YEAR_CLOCK, overlay=True, extra_argv=extra
        )

        self.assertEqual(workflow["safe_to_merge"], manual["safe_to_merge"])
        self.assertFalse(manual["safe_to_merge"])
        self.assertIn(
            "catalog-window-nondefault-start-date", self._codes(manual)
        )
        message = next(
            item["message"]
            for item in manual["anomalies"]
            if item["code"] == "catalog-window-nondefault-start-date"
        )
        self.assertIn("--start-date", message)
        self.assertIn("2016-01-01", message)
        self.assertIn("human review", message.lower())

    def test_live_main_baseline_accepts_2027_01_02_candidate(self) -> None:
        baseline = load_repo_manifest()
        baseline["record_inventory"] = dict(baseline.get("record_inventory") or {})
        candidate = self._real_candidate(self.nightly_candidate)
        self.assertEqual(candidate["scope"]["published_start"], NIGHTLY_START)
        self.assertEqual(candidate["scope"]["published_end"], NIGHTLY_END)
        self.assertEqual(candidate["catalog_updated_at"], NIGHTLY_AS_OF_ISO)

        report = self._evaluate(baseline, candidate, NIGHTLY_AS_OF)

        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])

    def test_baseline_year_inconsistent_with_boundaries_quarantines(self) -> None:
        shape = load_repo_manifest()
        baseline = apply_window(
            copy.deepcopy(shape), "2014-01-01", "2024-01-01", "2026-12-31T09:18:04Z"
        )
        candidate = apply_window(
            copy.deepcopy(shape), "2017-01-11", "2027-01-11", "2027-01-11T00:00:00Z"
        )

        report = self._evaluate(baseline, candidate, MIDYEAR_CLOCK)

        self.assertFalse(report["safe_to_merge"])
        self.assertTrue(
            "catalog-window-derivation-disagreement" in self._codes(report)
            or "catalog-window-baseline-rule-mismatch" in self._codes(report)
        )


class CatalogNvdCveFetchTests(unittest.TestCase):
    def setUp(self) -> None:
        backoff = patch.object(catalog_guard, "nvd_backoff", lambda _seconds: None)
        backoff.start()
        self.addCleanup(backoff.stop)

    def _fetch(self, payload: bytes | HTTPError) -> dict[str, Any]:
        side_effect = payload if isinstance(payload, HTTPError) else [payload]
        with patch.object(catalog_guard, "fetch_bytes", side_effect=side_effect):
            return catalog_guard.fetch_nvd_cve("CVE-2026-156147")

    def test_returned_id_mismatch_raises(self) -> None:
        envelope = json.loads(load_nvd_fixture_bytes("CVE-2026-156147"))
        envelope["vulnerabilities"][0]["cve"]["id"] = "CVE-1999-0001"
        with self.assertRaises(catalog_guard.NvdLookupError) as raised:
            self._fetch(json.dumps(envelope).encode("utf-8"))
        self.assertIn("returned id", str(raised.exception))

    def test_empty_vulnerabilities_raises(self) -> None:
        payload = json.dumps({"vulnerabilities": []}).encode("utf-8")
        with self.assertRaises(catalog_guard.NvdLookupError) as raised:
            self._fetch(payload)
        self.assertIn("no record", str(raised.exception))

    def test_more_than_one_result_raises(self) -> None:
        envelope = json.loads(load_nvd_fixture_bytes("CVE-2026-156147"))
        envelope["vulnerabilities"].append(copy.deepcopy(envelope["vulnerabilities"][0]))
        with self.assertRaises(catalog_guard.NvdLookupError) as raised:
            self._fetch(json.dumps(envelope).encode("utf-8"))
        self.assertIn("2 records", str(raised.exception))

    def test_body_not_json_raises(self) -> None:
        with self.assertRaises(catalog_guard.NvdLookupError) as raised:
            self._fetch(b"not-json")
        self.assertIn("invalid JSON", str(raised.exception))

    def test_status_not_200_raises(self) -> None:
        with self.assertRaises(catalog_guard.NvdLookupError) as raised:
            self._fetch(_http_error(404))
        self.assertIn("HTTP 404", str(raised.exception))


class CatalogNvdRetryTests(unittest.TestCase):
    def setUp(self) -> None:
        pause = patch.object(catalog_guard, "nvd_pause", lambda: None)
        backoff = patch.object(catalog_guard, "nvd_backoff", lambda _seconds: None)
        pause.start()
        backoff.start()
        self.addCleanup(pause.stop)
        self.addCleanup(backoff.stop)
        self._window = CatalogWindowIndependenceTests()

    def _evaluate(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return CatalogWindowIndependenceTests._evaluate(self._window, *args, **kwargs)

    def _real_candidate(self, payload: dict[str, Any]) -> dict[str, Any]:
        return CatalogWindowIndependenceTests._real_candidate(self._window, payload)

    def _codes(self, report: dict[str, Any]) -> set[str]:
        return CatalogWindowIndependenceTests._codes(self._window, report)

    def _one_rejected_removal(self) -> tuple[dict[str, Any], dict[str, Any], Path, list[dict[str, Any]]]:
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        catalog_dir = Path(tmpdir.name) / "cve-catalog"
        keep = {"cve": "CVE-2020-11111", "published": "2020-06-01"}
        candidate = write_mini_catalog(
            catalog_dir,
            shards={"shards/2020/0000.jsonl.gz": [keep]},
            partitions={"2020": [keep]},
            start="2017-01-11",
            end="2027-01-11",
            updated_at="2027-01-11T00:00:00Z",
        )
        baseline = copy.deepcopy(candidate)
        apply_window(baseline, "2017-01-10", "2027-01-10", "2027-01-10T00:00:00Z")
        baseline["record_inventory"] = {
            keep["cve"]: keep["published"],
            "CVE-2026-156147": "2026-12-20",
        }
        candidate = self._real_candidate(candidate)
        removals = [
            {
                "cve": "CVE-2026-156147",
                "reason": "rejected",
                "upstream": "Rejected",
            }
        ]
        return baseline, candidate, catalog_dir, removals

    def test_http_429_then_success_is_safe(self) -> None:
        baseline, candidate, catalog_dir, removals = self._one_rejected_removal()
        calls = {"n": 0}
        success = load_nvd_fixture_bytes("CVE-2026-156147")

        def fake_fetch(*_args: object, **_kwargs: object) -> bytes:
            calls["n"] += 1
            if calls["n"] % 2 == 1:
                raise _http_error(429, "1")
            return success

        with patch.object(catalog_guard, "fetch_bytes", side_effect=fake_fetch):
            report = self._evaluate(
                baseline,
                candidate,
                MIDYEAR_CLOCK,
                candidate_dir=catalog_dir,
                record_removals=removals,
            )
        self.assertTrue(report["safe_to_merge"])
        self.assertEqual(report["anomalies"], [])

    def test_persistent_http_429_is_nvd_lookup_failed(self) -> None:
        baseline, candidate, catalog_dir, removals = self._one_rejected_removal()
        with patch.object(
            catalog_guard,
            "fetch_bytes",
            side_effect=_http_error(429, "1"),
        ):
            report = self._evaluate(
                baseline,
                candidate,
                MIDYEAR_CLOCK,
                candidate_dir=catalog_dir,
                record_removals=removals,
            )
        self.assertFalse(report["safe_to_merge"])
        self.assertIn("nvd-lookup-failed", self._codes(report))
        self.assertNotIn("safe", [item["code"] for item in report["anomalies"]])


class FakeResponse:
    def __init__(
        self,
        url: str,
        payload: bytes,
        content_type: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status = 200
        self.url = url
        self.payload = payload
        self.headers = {"Content-Type": content_type, **(headers or {})}

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def getcode(self) -> int:
        return self.status

    def geturl(self) -> str:
        return self.url

    def read(self, _: int = -1) -> bytes:
        return self.payload


class ProductionHealthTests(unittest.TestCase):
    NOW = datetime(2026, 7, 17, 12, 0, tzinfo=timezone.utc)
    SHA = "a" * 40

    def opener(
        self,
        catalog_updated_at: str = "2026-07-17T09:00:00Z",
        revision: str | None = None,
        *,
        cve_html: bytes | None = None,
        sitemap_xml: bytes | None = None,
        robots_txt: bytes | None = None,
        search_indexable_json: bytes | None = None,
        pages_sitemap_xml: bytes | None = None,
        cve_sitemap_xml: bytes | None = None,
        cve_sitemap_year: str = "2024",
        excluded_cve_html: bytes | None = None,
        traffic_x_robots_tag: str = "noindex, nofollow, noarchive",
        www_final_url: str = "https://security-recipes.ai/",
        content_overrides: dict[str, bytes] | None = None,
        googlebot_overrides: dict[str, bytes] | None = None,
    ):
        revision_value = revision or self.SHA
        cve_id = production.DEFAULT_CVE_PROBE_ID
        cve_url = f"https://security-recipes.ai/cve/{cve_id}/"
        excluded_cve_id = production.DEFAULT_EXCLUDED_CVE_PROBE_ID
        excluded_cve_url = f"https://security-recipes.ai/cve/{excluded_cve_id}/"
        default_cve_html = f"""<!doctype html><html><head>
<title>{cve_id}: PAN-OS command injection</title>
<meta name="description" content="Fix {cve_id} with source-backed PAN-OS remediation guidance.">
<meta name="robots" content="index,follow,max-image-preview:large">
<link rel="canonical" href="{cve_url}">
<link rel="stylesheet" href="/css/cve-detail.css">
<script type="application/ld+json">{{"@context":"https://schema.org","@type":"Article","additionalType":"https://schema.org/TechArticle"}}</script>
</head><body class="sr-docs-body sr-cve-detail-page" data-cve-detail-page="true">
<nav class="sr-breadcrumbs" aria-label="Breadcrumb"><a href="/cve-database/">CVE Database</a></nav>
<h1 class="sr-page-title">{cve_id}: PAN-OS command injection</h1>
<div data-cve-id="{cve_id}"><span id="remediation-authority-heading"></span><span id="use-ai-heading"></span></div></body></html>""".encode()
        default_excluded_cve_html = f"""<!doctype html><html><head>
<title>{excluded_cve_id}: Windows shortcut vulnerability</title>
<meta content="noindex,follow" name="robots">
<link rel="canonical" href="{excluded_cve_url}">
</head><body><div data-cve-id="{excluded_cve_id}"></div></body></html>""".encode()
        default_sitemap = f"""<?xml version="1.0" encoding="utf-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://security-recipes.ai/sitemaps/pages.xml</loc></sitemap>
  <sitemap><loc>https://security-recipes.ai/sitemaps/cves-{cve_sitemap_year}.xml</loc></sitemap>
</sitemapindex>""".encode()
        default_pages_sitemap = b"""<?xml version="1.0" encoding="utf-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://security-recipes.ai/</loc></url>
  <url><loc>https://security-recipes.ai/recipes/cve/cve-2017-18342-pyyaml/</loc></url>
</urlset>"""
        default_cve_sitemap = f"""<?xml version="1.0" encoding="utf-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>{cve_url}</loc></url>
</urlset>""".encode()
        default_allowlist = json.dumps(
            {
                "records": [
                    {
                        "cve": "CVE-2017-18342",
                        "published": "2018-06-27",
                        "qualification": "stable_markdown",
                    },
                    {
                        "cve": cve_id,
                        "published": "2024-04-12",
                        "qualification": "stable_markdown",
                    },
                ]
            }
        ).encode()
        default_robots = b"""User-agent: *
Allow: /
Disallow: /search/
Sitemap: https://security-recipes.ai/sitemap.xml
"""
        integrity_pages = {
            "https://security-recipes.ai/": (
                b'<!doctype html><html><body><h1 class="hero-title">'
                b"Search CVEs. Remediate vulnerabilities with AI agents</h1></body></html>"
            ),
            "https://security-recipes.ai/cve-database/": (
                b"<!doctype html><html><head>"
                b"<title>CVE Database | Security Recipes</title>"
                b'<meta name="description" content="Search a synchronized NVD and CISA '
                b"KEV CVE database with sourced facts, affected-version evidence, "
                b'canonical advisories, and bounded AI remediation.">'
                b'<meta name="robots" content="index,follow,max-image-preview:large">'
                b'<link rel="canonical" href="https://security-recipes.ai/'
                b'cve-database/">'
                b'<script type="application/ld+json">{"@context":"https://schema.org",'
                b'"@graph":[{"@type":"Dataset"}]}</script>'
                b'</head><body><h1 id="cve-database-heading">CVE Database</h1>'
                b'<script type="application/json" data-cve-qualified-routes>'
                b'{"qualified":{"CVE-2026-14956":"/cve/CVE-2026-14956/"},'
                b'"historical":{}}</script></body></html>'
            ),
            "https://security-recipes.ai/agentic-security/": (
                b"<!doctype html><html><head>"
                b"<title>AI Agent Security: How to Secure AI Agent Systems</title>"
                b'<meta name="description" content="Secure AI agent systems against '
                b"prompt injection, tool abuse, excessive permissions, unsafe memory, "
                b'connector risk, and weak incident response.">'
                b'<meta name="robots" content="index,follow,max-image-preview:large">'
                b'<link rel="canonical" href="https://security-recipes.ai/'
                b'agentic-security/">'
                b'<script type="application/ld+json">{"@context":"https://schema.org",'
                b'"@graph":[{"@type":"CollectionPage"}]}</script>'
                b'</head><body><h1 class="sr-page-title">'
                b"AI Agent Security: How to Secure AI Agent Systems</h1></body></html>"
            ),
            "https://security-recipes.ai/codex/": (
                b'<!doctype html><html><body><h1 class="sr-page-title">'
                b"Codex Vulnerability Remediation</h1></body></html>"
            ),
            "https://security-recipes.ai/automation/": (
                b'<!doctype html><html><body><h1 class="sr-page-title">'
                b"Automated Vulnerability Remediation Without AI Agents</h1></body></html>"
            ),
            "https://security-recipes.ai/security-remediation/": (
                b"<!doctype html><html><head>"
                b"<title>How to Remediate Vulnerabilities with AI Agents</title>"
                b'<meta name="description" content="Learn how to remediate software '
                b"vulnerabilities with AI coding agents using scoped playbooks, source "
                b'evidence, tests, rollback, and human review.">'
                b'<meta name="robots" content="index,follow,max-image-preview:large">'
                b'<link rel="canonical" href="https://security-recipes.ai/'
                b'security-remediation/">'
                b'<script type="application/ld+json">{"@context":"https://schema.org",'
                b'"@graph":[{"@type":"HowTo"}]}</script>'
                b'</head><body><h1 class="sr-page-title">'
                b"How to Remediate Vulnerabilities with AI Agents</h1></body></html>"
            ),
            "https://security-recipes.ai/agents/": (
                b"<!doctype html><html><head>"
                b"<title>AI Coding Agents for Vulnerability Remediation | "
                b"Security Recipes</title>"
                b'<meta name="description" content="Compare Codex, Claude Code, Cursor, '
                b"Copilot, Devin, Shiba Studio, Hermes, and OpenClaw for AI vulnerability "
                b'remediation with bounded instructions and review gates.">'
                b'<meta name="robots" content="index,follow,max-image-preview:large">'
                b'<link rel="canonical" href="https://security-recipes.ai/agents/">'
                b'</head><body><h1 class="sr-page-title">'
                b"AI Coding Agents for Vulnerability Remediation</h1></body></html>"
            ),
        }
        integrity_pages.update(content_overrides or {})
        googlebot_pages = dict(integrity_pages)
        googlebot_pages.update(googlebot_overrides or {})

        def open_request(request: Any, *, timeout: float) -> FakeResponse:
            self.assertGreater(timeout, 0)
            url = request.full_url
            if url == "https://www.security-recipes.ai/":
                return FakeResponse(
                    www_final_url,
                    b"<!doctype html><html>security recipes</html>",
                    "text/html; charset=utf-8",
                )
            if url.endswith("/api/cve-catalog/manifest.json"):
                payload = (
                    '{"catalog_updated_at":"'
                    + catalog_updated_at
                    + '","totals":{"catalog_records":100000}}'
                ).encode()
                return FakeResponse(url, payload, "application/json")
            if url.endswith("/api/cve-catalog/search-indexable.json"):
                return FakeResponse(
                    url,
                    search_indexable_json
                    if search_indexable_json is not None
                    else default_allowlist,
                    "application/json",
                )
            if url.endswith("/.well-known/deploy-revision"):
                return FakeResponse(url, revision_value.encode(), "text/plain")
            if url.endswith("/robots.txt"):
                return FakeResponse(
                    url,
                    robots_txt if robots_txt is not None else default_robots,
                    "text/plain; charset=utf-8",
                )
            if url.endswith("/sitemap.xml"):
                return FakeResponse(
                    url,
                    sitemap_xml if sitemap_xml is not None else default_sitemap,
                    "application/xml",
                )
            if url.endswith("/sitemaps/pages.xml"):
                return FakeResponse(
                    url,
                    pages_sitemap_xml
                    if pages_sitemap_xml is not None
                    else default_pages_sitemap,
                    "application/xml",
                )
            if url.endswith(f"/sitemaps/cves-{cve_sitemap_year}.xml"):
                return FakeResponse(
                    url,
                    cve_sitemap_xml
                    if cve_sitemap_xml is not None
                    else default_cve_sitemap,
                    "application/xml",
                )
            if url == cve_url:
                return FakeResponse(
                    url,
                    cve_html if cve_html is not None else default_cve_html,
                    "text/html; charset=utf-8",
                )
            if url == excluded_cve_url:
                return FakeResponse(
                    url,
                    excluded_cve_html
                    if excluded_cve_html is not None
                    else default_excluded_cve_html,
                    "text/html; charset=utf-8",
                )
            if url.endswith("/traffic/"):
                headers = (
                    {"X-Robots-Tag": traffic_x_robots_tag}
                    if traffic_x_robots_tag
                    else {}
                )
                return FakeResponse(
                    url,
                    b"<!doctype html><html>traffic</html>",
                    "text/html; charset=utf-8",
                    headers,
                )
            selected_pages = (
                googlebot_pages
                if request.get_header("User-agent") == production.GOOGLEBOT_USER_AGENT
                else integrity_pages
            )
            if url in selected_pages:
                return FakeResponse(
                    url,
                    selected_pages[url],
                    "text/html; charset=utf-8",
                )
            return FakeResponse(
                url, b"<!doctype html><html>security recipes</html>", "text/html"
            )

        return open_request

    def certificate(self, *_: object, **__: object) -> datetime:
        return self.NOW + timedelta(days=90)

    def test_healthy_site_catalog_revision_and_tls(self) -> None:
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(),
            certificate_expiry=self.certificate,
        )

        self.assertTrue(report["healthy"])
        self.assertEqual(report["failure_count"], 0)
        self.assertEqual(report["warning_count"], 0)
        self.assertEqual(
            {check["name"] for check in report["checks"]},
            {
                "homepage",
                "content_integrity",
                "canonical_host",
                "robots",
                "catalog",
                "sitemap",
                "cve_landing",
                "excluded_cve",
                "traffic_noindex",
                "revision",
                "tls",
            },
        )
        self.assertEqual(report["cve_probe_id"], production.DEFAULT_CVE_PROBE_ID)

    def test_recent_main_revision_gets_deployment_grace_warning(self) -> None:
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(minutes=10),
            now=self.NOW,
            opener=self.opener(revision="b" * 40),
            certificate_expiry=self.certificate,
        )

        self.assertTrue(report["healthy"])
        self.assertEqual(report["warning_count"], 1)

    def test_stale_catalog_ends_revision_grace_so_watchdog_can_heal_build(self) -> None:
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(minutes=10),
            revision_grace_minutes=1440,
            now=self.NOW,
            opener=self.opener(
                catalog_updated_at="2026-07-15T00:00:00Z",
                revision="b" * 40,
            ),
            certificate_expiry=self.certificate,
        )

        self.assertFalse(report["healthy"])
        failed = {check["name"] for check in report["checks"] if not check["ok"]}
        self.assertEqual(failed, {"catalog", "revision"})
        revision = next(
            check for check in report["checks"] if check["name"] == "revision"
        )
        self.assertFalse(revision["warning"])
        self.assertIn("no longer covered by the revision grace period", revision["message"])

    def test_stale_catalog_and_stuck_revision_fail(self) -> None:
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(
                catalog_updated_at="2026-07-15T00:00:00Z",
                revision="b" * 40,
            ),
            certificate_expiry=self.certificate,
        )

        self.assertFalse(report["healthy"])
        self.assertEqual(report["failure_count"], 2)
        failed = {check["name"] for check in report["checks"] if not check["ok"]}
        self.assertEqual(failed, {"catalog", "revision"})

    def test_non_indexable_cve_and_invalid_sitemap_fail_explicitly(self) -> None:
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(
                cve_html=b'<html><meta name="robots" content="noindex"></html>',
                sitemap_xml=b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"/>',
            ),
            certificate_expiry=self.certificate,
        )

        self.assertFalse(report["healthy"])
        failed = {check["name"] for check in report["checks"] if not check["ok"]}
        self.assertEqual(failed, {"sitemap", "cve_landing"})

    def test_old_generic_cve_renderer_fails_the_theme_contract(self) -> None:
        cve_id = production.DEFAULT_CVE_PROBE_ID
        cve_url = f"https://security-recipes.ai/cve/{cve_id}/"
        generic_page = f"""<!doctype html><html><head>
<title>{cve_id}: PAN-OS command injection</title>
<meta name="description" content="PAN-OS vulnerability record.">
<meta name="robots" content="index,follow,max-image-preview:large">
<link rel="canonical" href="{cve_url}">
<script type="application/ld+json">{{"@context":"https://schema.org","@type":"Article","additionalType":"https://schema.org/TechArticle"}}</script>
</head><body><h1>{cve_id}: PAN-OS command injection</h1>
<div data-cve-id="{cve_id}"><span id="remediation-authority-heading"></span><span id="use-ai-heading"></span></div></body></html>""".encode()
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(cve_html=generic_page),
            certificate_expiry=self.certificate,
        )

        failed = [check for check in report["checks"] if not check["ok"]]
        self.assertEqual([check["name"] for check in failed], ["cve_landing"])
        self.assertIn("CVE detail stylesheet", failed[0]["message"])
        self.assertIn("site-themed CVE body", failed[0]["message"])
        self.assertIn("CVE database breadcrumb", failed[0]["message"])
        self.assertIn("query-specific primary heading", failed[0]["message"])

    def test_www_must_resolve_over_https_and_consolidate_to_apex(self) -> None:
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(www_final_url="https://www.security-recipes.ai/"),
            certificate_expiry=self.certificate,
        )

        self.assertFalse(report["healthy"])
        failed = {check["name"] for check in report["checks"] if not check["ok"]}
        self.assertEqual(failed, {"canonical_host"})

    def test_robots_must_expose_noindex_routes_and_canonical_sitemap(self) -> None:
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(
                robots_txt=b"""User-agent: *
Disallow:
Disallow: /traffic/
"""
            ),
            certificate_expiry=self.certificate,
        )

        failed = [check for check in report["checks"] if not check["ok"]]
        self.assertEqual([check["name"] for check in failed], ["robots"])
        self.assertIn("blank Disallow", failed[0]["message"])

    def test_sitemap_membership_must_match_qualified_allowlist(self) -> None:
        excluded_url = (
            "https://security-recipes.ai/cve/"
            f"{production.DEFAULT_EXCLUDED_CVE_PROBE_ID}/"
        )
        bad_child = f"""<?xml version="1.0" encoding="utf-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>{excluded_url}</loc></url>
</urlset>""".encode()
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(cve_sitemap_xml=bad_child),
            certificate_expiry=self.certificate,
        )

        failed = [check for check in report["checks"] if not check["ok"]]
        self.assertEqual([check["name"] for check in failed], ["sitemap"])
        self.assertIn("unqualified record", failed[0]["message"])

    def test_sitemap_partition_uses_publication_year_not_cve_id_year(self) -> None:
        cve_id = production.DEFAULT_CVE_PROBE_ID
        allowlist = json.dumps(
            {
                "records": [
                    {
                        "cve": "CVE-2017-18342",
                        "published": "2018-06-27",
                        "qualification": "stable_markdown",
                    },
                    {
                        "cve": cve_id,
                        "published": "2023-12-31",
                        "qualification": "stable_markdown",
                    },
                ]
            }
        ).encode()
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(
                search_indexable_json=allowlist,
                cve_sitemap_year="2023",
            ),
            certificate_expiry=self.certificate,
        )

        sitemap = next(check for check in report["checks"] if check["name"] == "sitemap")
        self.assertTrue(sitemap["ok"], sitemap["message"])

    def test_each_cve_sitemap_is_bounded_below_fifty_thousand_urls(self) -> None:
        cve_url = (
            "https://security-recipes.ai/cve/"
            f"{production.DEFAULT_CVE_PROBE_ID}/"
        )
        oversized_child = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
            + f"<url><loc>{cve_url}</loc></url>" * 49_001
            + "</urlset>"
        ).encode()
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(cve_sitemap_xml=oversized_child),
            certificate_expiry=self.certificate,
        )

        failed = [check for check in report["checks"] if not check["ok"]]
        self.assertEqual([check["name"] for check in failed], ["sitemap"])
        self.assertIn("49,001 URLs", failed[0]["message"])

    def test_excluded_cve_and_traffic_dashboard_must_send_noindex(self) -> None:
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(
                excluded_cve_html=b"<html><head></head><body>generic CVE</body></html>",
                traffic_x_robots_tag="nofollow",
            ),
            certificate_expiry=self.certificate,
        )

        failed = {check["name"] for check in report["checks"] if not check["ok"]}
        self.assertEqual(failed, {"excluded_cve", "traffic_noindex"})

    def test_tls_expiry_covers_apex_and_www_names(self) -> None:
        hostnames: list[str] = []

        def certificate(hostname: str, *_: object, **__: object) -> datetime:
            hostnames.append(hostname)
            return self.NOW + timedelta(days=90)

        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(),
            certificate_expiry=certificate,
        )

        self.assertTrue(report["healthy"])
        self.assertEqual(hostnames, ["security-recipes.ai", "www.security-recipes.ai"])

    def test_search_spam_visible_to_googlebot_fails_content_integrity(self) -> None:
        codex_url = "https://security-recipes.ai/codex/"
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(
                googlebot_overrides={
                    codex_url: (
                        b'<!doctype html><html><body><h1 class="sr-page-title">'
                        b"Codex Vulnerability Remediation</h1><p>NADIMTOGEL</p>"
                        b"</body></html>"
                    )
                }
            ),
            certificate_expiry=self.certificate,
        )

        failed = [check for check in report["checks"] if not check["ok"]]
        self.assertEqual([check["name"] for check in failed], ["content_integrity"])
        self.assertIn("known search-spam signature", failed[0]["message"])

    def test_old_generic_remediation_page_fails_content_integrity(self) -> None:
        remediation_url = "https://security-recipes.ai/security-remediation/"
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(
                content_overrides={
                    remediation_url: (
                        b"<!doctype html><html><head>"
                        b"<title>Remediation Playbooks | Security Recipes</title>"
                        b'</head><body><h1 class="sr-page-title">'
                        b"Remediation Playbooks</h1></body></html>"
                    )
                }
            ),
            certificate_expiry=self.certificate,
        )

        failed = [check for check in report["checks"] if not check["ok"]]
        self.assertEqual([check["name"] for check in failed], ["content_integrity"])
        self.assertIn("AI remediation guide", failed[0]["message"])
        self.assertIn("expected primary heading", failed[0]["message"])

    def test_remediation_page_must_include_howto_search_contract(self) -> None:
        remediation_url = "https://security-recipes.ai/security-remediation/"
        page_without_howto = (
            b"<!doctype html><html><head>"
            b"<title>How to Remediate Vulnerabilities with AI Agents</title>"
            b'<meta name="description" content="Learn how to remediate software '
            b"vulnerabilities with AI coding agents using scoped playbooks, source "
            b'evidence, tests, rollback, and human review.">'
            b'<meta name="robots" content="index,follow,max-image-preview:large">'
            b'<link rel="canonical" href="https://security-recipes.ai/'
            b'security-remediation/">'
            b'</head><body><h1 class="sr-page-title">'
            b"How to Remediate Vulnerabilities with AI Agents</h1></body></html>"
        )
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(
                content_overrides={remediation_url: page_without_howto}
            ),
            certificate_expiry=self.certificate,
        )

        failed = [check for check in report["checks"] if not check["ok"]]
        self.assertEqual([check["name"] for check in failed], ["content_integrity"])
        self.assertIn("HowTo structured data", failed[0]["message"])

    def test_missing_agent_security_hub_fails_content_integrity(self) -> None:
        agentic_url = "https://security-recipes.ai/agentic-security/"
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(
                content_overrides={
                    agentic_url: (
                        b"<!doctype html><html><head><title>Not Found</title></head>"
                        b'<body><h1 class="sr-page-title">Page not found</h1></body></html>'
                    )
                }
            ),
            certificate_expiry=self.certificate,
        )

        failed = [check for check in report["checks"] if not check["ok"]]
        self.assertEqual([check["name"] for check in failed], ["content_integrity"])
        self.assertIn("AI agent security guide", failed[0]["message"])
        self.assertIn("expected primary heading", failed[0]["message"])

    def test_cve_database_must_keep_dataset_and_qualified_links(self) -> None:
        database_url = "https://security-recipes.ai/cve-database/"
        page_without_dataset = (
            b"<!doctype html><html><head>"
            b"<title>CVE Database | Security Recipes</title>"
            b'<meta name="description" content="Search a synchronized NVD and CISA '
            b"KEV CVE database with sourced facts, affected-version evidence, "
            b'canonical advisories, and bounded AI remediation.">'
            b'<meta name="robots" content="index,follow,max-image-preview:large">'
            b'<link rel="canonical" href="https://security-recipes.ai/cve-database/">'
            b'</head><body><h1 id="cve-database-heading">CVE Database</h1></body></html>'
        )
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(
                content_overrides={database_url: page_without_dataset}
            ),
            certificate_expiry=self.certificate,
        )

        failed = [check for check in report["checks"] if not check["ok"]]
        self.assertEqual([check["name"] for check in failed], ["content_integrity"])
        self.assertIn("Dataset structured data", failed[0]["message"])

    def test_cve_database_must_keep_evidence_qualified_links(self) -> None:
        database_url = "https://security-recipes.ai/cve-database/"
        page_without_qualified_links = (
            b"<!doctype html><html><head>"
            b"<title>CVE Database | Security Recipes</title>"
            b'<meta name="description" content="Search a synchronized NVD and CISA '
            b"KEV CVE database with sourced facts, affected-version evidence, "
            b'canonical advisories, and bounded AI remediation.">'
            b'<meta name="robots" content="index,follow,max-image-preview:large">'
            b'<link rel="canonical" href="https://security-recipes.ai/cve-database/">'
            b'<script type="application/ld+json">{"@context":"https://schema.org",'
            b'"@graph":[{"@type":"Dataset"}]}</script>'
            b'</head><body><h1 id="cve-database-heading">CVE Database</h1>'
            b'<a href="/cve/CVE-2026-14956/">CVE-2026-14956</a></body></html>'
        )
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(
                content_overrides={database_url: page_without_qualified_links}
            ),
            certificate_expiry=self.certificate,
        )

        failed = [check for check in report["checks"] if not check["ok"]]
        self.assertEqual([check["name"] for check in failed], ["content_integrity"])
        self.assertIn("evidence-qualified CVE route payload", failed[0]["message"])

    def test_old_generic_agents_page_fails_content_integrity(self) -> None:
        agents_url = "https://security-recipes.ai/agents/"
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(
                content_overrides={
                    agents_url: (
                        b"<!doctype html><html><head>"
                        b"<title>Agent Setup | Security Recipes</title>"
                        b'</head><body><h1 class="sr-page-title">'
                        b"Agent Setup</h1></body></html>"
                    )
                }
            ),
            certificate_expiry=self.certificate,
        )

        failed = [check for check in report["checks"] if not check["ok"]]
        self.assertEqual([check["name"] for check in failed], ["content_integrity"])
        self.assertIn("AI agent comparison", failed[0]["message"])
        self.assertIn("expected primary heading", failed[0]["message"])

    def test_cve_database_watchdog_contract_matches_source_description(self) -> None:
        source = (
            Path(__file__).resolve().parents[1]
            / "content"
            / "cve-database"
            / "_index.md"
        ).read_text(encoding="utf-8")
        probe = next(
            item
            for item in production.CONTENT_INTEGRITY_PROBES
            if item[0] == "CVE database"
        )
        required = dict(probe[3])
        description_lines = source.split("description: >", 1)[1].split("keywords:", 1)[0]
        description = " ".join(
            line.strip() for line in description_lines.splitlines() if line.strip()
        )

        self.assertRegex(
            f'<meta name="description" content="{description}">',
            required["database meta description"],
        )

    def test_agents_watchdog_contract_matches_source_title(self) -> None:
        source = (
            Path(__file__).resolve().parents[1] / "content" / "agents" / "_index.md"
        ).read_text(encoding="utf-8")
        title = next(
            line.removeprefix("title:").strip()
            for line in source.splitlines()
            if line.startswith("title:")
        )
        probe = next(
            item
            for item in production.CONTENT_INTEGRITY_PROBES
            if item[0] == "AI agent comparison"
        )
        required = dict(probe[3])
        description_lines = source.split("description: >", 1)[1].split("---", 1)[0]
        description = " ".join(
            line.strip() for line in description_lines.splitlines() if line.strip()
        )

        self.assertRegex(f'<h1 class="sr-page-title">{title}</h1>', probe[2])
        self.assertRegex(
            f"<title>{title} | Security Recipes</title>",
            required["query-specific page title"],
        )
        self.assertRegex(
            f'<meta name="description" content="{description}">',
            required["agent-comparison meta description"],
        )

    def test_clean_googlebot_variant_still_fails_cloaking_parity(self) -> None:
        automation_url = "https://security-recipes.ai/automation/"
        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(
                googlebot_overrides={
                    automation_url: (
                        b'<!doctype html><html><body><h1 class="sr-page-title">'
                        b"Automated Vulnerability Remediation Without AI Agents</h1>"
                        b"<!-- bot-only variant --></body></html>"
                    )
                }
            ),
            certificate_expiry=self.certificate,
        )

        failed = [check for check in report["checks"] if not check["ok"]]
        self.assertEqual([check["name"] for check in failed], ["content_integrity"])
        self.assertIn("differs between", failed[0]["message"])

    def test_stale_auto_merge_backlog_and_silent_shepherd_fail(self) -> None:
        stale = production.check_automation_backlog(
            now=self.NOW,
            pull_requests=[
                {
                    "number": 268,
                    "auto_merge": {"enabled_by": "bot"},
                    "labels": [{"name": "automation:content-refresh"}],
                    "created_at": "2026-07-13T00:00:00Z",
                }
            ],
            shepherd_last_started=self.NOW - timedelta(hours=7),
        )
        fresh = production.check_automation_backlog(
            now=self.NOW,
            pull_requests=[
                {
                    "number": 340,
                    "auto_merge": {"enabled_by": "bot"},
                    "labels": [{"name": "dependencies"}],
                    "created_at": "2026-07-17T10:00:00Z",
                }
            ],
            shepherd_last_started=self.NOW - timedelta(hours=2),
        )
        ignored = production.check_automation_backlog(
            now=self.NOW,
            pull_requests=[
                {
                    "number": 99,
                    "auto_merge": None,
                    "labels": [{"name": "automation:content-refresh"}],
                    "created_at": "2026-07-01T00:00:00Z",
                }
            ],
            shepherd_last_started=self.NOW - timedelta(hours=1),
        )

        self.assertFalse(stale.ok)
        self.assertIn("#268", stale.message)
        self.assertTrue(fresh.ok)
        self.assertTrue(ignored.ok)

        silent = production.check_automation_backlog(
            now=self.NOW,
            pull_requests=[],
            shepherd_last_started=None,
        )
        self.assertFalse(silent.ok)
        self.assertIn("no recorded runs", silent.message)

    def test_source_freshness_fails_when_review_due_is_past_grace(self) -> None:
        overdue = production.check_source_freshness(
            now=self.NOW,
            pack={
                "watch_sources": [
                    {
                        "id": "mcp-spec",
                        "review_due_at": "2026-07-10",
                    }
                ]
            },
            grace_days=3,
        )
        current = production.check_source_freshness(
            now=self.NOW,
            pack={
                "watch_sources": [
                    {
                        "id": "mcp-spec",
                        "review_due_at": "2026-07-16",
                    }
                ]
            },
            grace_days=3,
        )

        self.assertFalse(overdue.ok)
        self.assertIn("mcp-spec", overdue.message)
        self.assertTrue(current.ok)

    def test_run_probes_wires_backlog_and_source_freshness(self) -> None:
        def github_api(path: str) -> object:
            if path.startswith("repos/stevologic/security-recipes.ai/pulls"):
                return [
                    {
                        "number": 268,
                        "auto_merge": {"enabled_by": "bot"},
                        "labels": [{"name": "automation:content-refresh"}],
                        "created_at": "2026-07-13T00:00:00Z",
                    }
                ]
            if "automation-shepherd.yml" in path:
                return {
                    "workflow_runs": [
                        {"created_at": "2026-07-17T10:00:00Z"}
                    ]
                }
            raise AssertionError(path)

        report = production.run_probes(
            base_url="https://security-recipes.ai",
            expected_revision=self.SHA,
            expected_commit_time=self.NOW - timedelta(hours=2),
            now=self.NOW,
            opener=self.opener(),
            certificate_expiry=self.certificate,
            check_backlog=True,
            github_repository="stevologic/security-recipes.ai",
            github_token="test-token",
            github_api=github_api,
            source_freshness_pack={
                "watch_sources": [
                    {"id": "mcp-spec", "review_due_at": "2026-07-01"}
                ]
            },
        )

        by_name = {check["name"]: check for check in report["checks"]}
        self.assertFalse(by_name["backlog"]["ok"])
        self.assertFalse(by_name["source_freshness"]["ok"])
        self.assertFalse(report["healthy"])


if __name__ == "__main__":
    unittest.main()
