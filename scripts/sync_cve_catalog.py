#!/usr/bin/env python3
"""Build the complete, source-backed Medium/High/Critical CVE recipe catalog.

The catalog is intentionally separate from the hand-curated Markdown recipe
overrides. One normalized CVE record plus all applicable vetted remediation
archetypes is a complete, conservative recipe; a stable Markdown page may
override that composed recipe when a vulnerability needs product-specific
treatment.

Initial backfills use NVD's integrity-hashed annual JSON 2.0 feeds.  The feeds
are partitioned by CVE identifier year, so an exact publication-date window scans
every available identifier-year feed rather than assuming that the CVE year
and publication year are the same.  CISA KEV data is joined by CVE ID and is
never used to invent a severity.
"""

from __future__ import annotations

import argparse
import gc
import gzip
import hashlib
import heapq
import html
from contextvars import ContextVar
from http.client import HTTPConnection, HTTPException, HTTPSConnection, IncompleteRead
import itertools
import json
import os
import random
import re
import socket
import sys
import tempfile
import threading
import time
from collections import OrderedDict
from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Iterator
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlencode, urlparse
from urllib.request import HTTPHandler, HTTPSHandler, Request, build_opener
from urllib.request import urlopen as _stdlib_urlopen

try:
    from scripts.cve_ai_enrichment import (
        DEFAULT_CVE_ENRICH_MODEL,
        DEFAULT_REQUEST_LIMIT as DEFAULT_AI_ENRICHMENT_LIMIT,
        MAX_REQUEST_LIMIT as MAX_AI_ENRICHMENT_LIMIT,
        RECOMMENDED_DAYBREAK_SPEC,
        EnrichmentCache,
        OpenAIEnricher,
        XAIEnricher,
        canonical_priority_cve_ids,
        enrichment_errors,
        load_enrichment_carryover,
        parse_cve_enrich_model,
        probe_openai_credentials,
        probe_xai_credentials,
        recipe_ready,
        write_enrichment_carryover,
    )
    from scripts.cve_ai_recipe import GeneratedRecipeManager
    from scripts.cve_text_quality import clean_catalog_text
except ModuleNotFoundError:  # Direct ``python scripts/sync_cve_catalog.py`` execution.
    from cve_ai_enrichment import (  # type: ignore[no-redef]
        DEFAULT_CVE_ENRICH_MODEL,
        DEFAULT_REQUEST_LIMIT as DEFAULT_AI_ENRICHMENT_LIMIT,
        MAX_REQUEST_LIMIT as MAX_AI_ENRICHMENT_LIMIT,
        RECOMMENDED_DAYBREAK_SPEC,
        EnrichmentCache,
        OpenAIEnricher,
        XAIEnricher,
        canonical_priority_cve_ids,
        enrichment_errors,
        load_enrichment_carryover,
        parse_cve_enrich_model,
        probe_openai_credentials,
        probe_xai_credentials,
        recipe_ready,
        write_enrichment_carryover,
    )
    from cve_ai_recipe import GeneratedRecipeManager  # type: ignore[no-redef]
    from cve_text_quality import clean_catalog_text  # type: ignore[no-redef]


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONTENT_DIR = ROOT / "content" / "recipes" / "cve"
DEFAULT_ARCHETYPES = ROOT / "data" / "cve" / "remediation-archetypes.json"
DEFAULT_ENRICHMENT_CACHE = ROOT / "data" / "cve" / "ai-enrichments.json"
DEFAULT_ENRICHMENT_CARRYOVER = ROOT / "data" / "cve" / "enrichment-carryover.json"
DEFAULT_GENERATED_RECIPE_MANIFEST = ROOT / "data" / "cve" / "ai-generated-recipes.json"
DEFAULT_OUTPUT_DIR = ROOT / "static" / "api" / "cve-catalog"
DEFAULT_CACHE_DIR = ROOT / "tmp" / "nvd-cve-feeds"

NVD_FEED_ROOT = "https://nvd.nist.gov/feeds/json/cve/2.0"
NVD_DETAIL_ROOT = "https://nvd.nist.gov/vuln/detail"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REMOVAL_REASON_REJECTED = "rejected"
REMOVAL_REASON_RESCORED = "rescored-below-metric-policy"
REMOVAL_REASON_PUBLISHED = "published-out-of-window"
NVD_API_PAGE_SIZE = 2000
# 15 × 5 min/page + 43 min observed feeds + 11.3 min measured tail = 129.3 min
# against the 150-minute job (20.7 min headroom). 50 pages at 5 min is 250 min
# and would be cut off by the job timeout, not the URL deadline.
NVD_API_MAX_PAGES = 15
NVD_API_MAX_WINDOW = timedelta(days=120)
NVD_API_PUBLIC_INTERVAL = 6.1
NVD_API_AUTH_INTERVAL = 0.6
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
USER_AGENT = "security-recipes.ai/cve-catalog-sync"
# NVD's CDN can briefly return 404 while annual feed objects rotate. Cloudflare
# can also return 52x origin timeouts the same way it returns 502/504. A bounded
# retry is safer than abandoning a complete daily refresh.
RETRYABLE_HTTP_CODES = frozenset({404, 408, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524})
# Wall-clock cap for one URL. Without it, five 180s socket timeouts plus
# inter-attempt sleeps reach ~15.5 min/URL and can starve the 150-minute
# cve-catalog-sync job. urlopen's timeout is per socket read and resets on
# every recv, including inside response.read(n) and across redirect hops, so
# a timer closes the socket at the deadline and the body is pulled with
# read1() so each recv can re-check the remaining budget.
# See AUTOMATION.md "CVE catalog sync budget".
FETCH_DEADLINE_SECONDS = 300.0
FETCH_READ_CHUNK_SIZE = 64 * 1024
FETCH_APPLIED_TIMEOUTS: list[float] = []

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
BROWSER_SEVERITY_CODES = {"medium": 0, "high": 1, "critical": 2}
VERSION_RANK = {"2.0": 20, "3.0": 30, "3.1": 31, "4.0": 40}
BROWSER_INDEX_FIELDS = [
    "cve",
    "title",
    "severity",
    "score",
    "published",
    "ecosystem_index",
    "kev",
    "archetype_indexes",
    "has_markdown",
]
SEARCH_API_RUNTIME = {
    "schema_version": 1,
    "path": "search",
    "max_query_length": 120,
    "max_results": 100,
}
RECORD_API_RUNTIME = {
    "schema_version": 1,
    "path": "records/{cve}",
    "max_response_bytes": 512 * 1024,
}
MAX_STABLE_MARKDOWN_BYTES = 256 * 1024
ARCHETYPE_LIST_FIELDS = (
    "exposure_checks",
    "remediation_steps",
    "containment_steps",
    "verification_steps",
    "rollback_steps",
    "stop_conditions",
    "watch_for",
)
AGENTIC_CONTRACT_SCHEMA_VERSION = 1
AGENTIC_PHASES = (
    "discover",
    "assess",
    "mitigate",
    "remediate",
    "verify",
    "rollback",
    "triage",
)
AGENTIC_ACTION_FIELDS = (
    "id",
    "phase",
    "source_field",
    "operation",
    "target_kinds",
)
AGENTIC_OPERATION_VALUES = (
    "inspect",
    "assess",
    "edit",
    "test",
    "restore",
    "report",
)
AGENTIC_TARGET_KIND_VALUES = (
    "source_code",
    "dependency_manifest",
    "lockfile",
    "configuration",
    "build_definition",
    "deployment_manifest",
    "infrastructure_as_code",
    "runtime_policy",
    "inventory",
    "firmware_image",
    "binary_artifact",
    "test",
    "documentation",
    "triage_report",
)
AGENTIC_PHASE_CONTRACT_FIELDS = frozenset(
    {
        "source_field",
        "operation",
        "mutates_files",
        "requires_rollback_plan",
        "approval_gate",
        "on_failure",
        "required_evidence",
    }
)
AGENTIC_CONTRACT_FIELDS = frozenset(
    {
        "schema_version",
        "action_order",
        "operation_values",
        "target_kind_values",
        "phase_contracts",
        "required_outputs",
        "fixed_version_policy",
        "safety_boundaries",
    }
)
AGENTIC_PHASE_POLICIES = {
    "discover": ("exposure_checks", "inspect", False, False, "none", "triage"),
    "assess": ("watch_for", "assess", False, False, "none", "triage"),
    "mitigate": (
        "containment_steps",
        "edit",
        True,
        True,
        "before_external_or_production_change",
        "rollback_then_triage",
    ),
    "remediate": (
        "remediation_steps",
        "edit",
        True,
        True,
        "before_external_or_production_change",
        "rollback_then_triage",
    ),
    "verify": ("verification_steps", "test", False, False, "none", "triage"),
    "rollback": (
        "rollback_steps",
        "restore",
        True,
        False,
        "before_external_or_production_change",
        "stop_and_triage",
    ),
    "triage": ("stop_conditions", "report", True, False, "none", "stop"),
}
AGENTIC_REQUIRED_OUTPUTS = {
    "discover": "affected-surface-inventory",
    "assess": "exposure-decision",
    "mitigate": "mitigation-change-set",
    "remediate": "remediation-change-set",
    "verify": "verification-report",
    "rollback": "rollback-report",
    "triage": "TRIAGE.md",
}
INFERRED_ECOSYSTEMS = frozenset(
    {
        "apple/platform",
        "browser",
        "hardware/firmware",
        "java/maven",
        "javascript/npm",
        "linux/kernel",
        "operating-system",
        "php/wordpress",
        "python/pypi",
        "software/application",
        "windows/system",
    }
)
VENDOR_CONTROLLED_ECOSYSTEMS = frozenset(
    {
        "apple/platform",
        "browser",
        "hardware/firmware",
        "linux/kernel",
        "operating-system",
        "windows/system",
    }
)
# This ordering is deliberately independent of JSON object/CWE order.  It
# chooses the family that best communicates immediate impact while preserving
# every other applicable family in the full ordered list.
ARCHETYPE_RISK_PRECEDENCE = (
    "command_code_injection",
    "unsafe_deserialization",
    "prototype_pollution",
    "memory_corruption",
    "use_after_free",
    "privilege_escalation",
    "authentication_bypass",
    "session_lifecycle",
    "authorization_idor",
    "sql_query_injection",
    "ssrf",
    "xxe",
    "path_traversal_file_handling",
    "insecure_default_configuration",
    "supply_chain_update_integrity",
    "http_request_smuggling",
    "crypto_certificate_validation",
    "information_disclosure",
    "cross_site_scripting",
    "csrf_state_change",
    "input_validation_boundary",
    "race_lifetime",
    "resource_exhaustion_dos",
)
FRONTMATTER_RE = re.compile(r"\A---\s*\n(?P<body>.*?)\n---\s*\n", re.DOTALL)
FRONTMATTER_CVE_RE = re.compile(r'^cve:\s*["\']?(CVE-\d{4}-\d+)["\']?\s*$', re.MULTILINE | re.I)
FRONTMATTER_MATURITY_RE = re.compile(r'^maturity:\s*["\']?([^"\'\r\n]+)', re.MULTILINE | re.I)
FRONTMATTER_TITLE_RE = re.compile(r'^title:\s*(.+?)\s*$', re.MULTILINE | re.I)
FRONTMATTER_DESCRIPTION_RE = re.compile(r'^description:\s*(.+?)\s*$', re.MULTILINE | re.I)
FRONTMATTER_AUTHOR_RE = re.compile(r'^author:\s*(.+?)\s*$', re.MULTILINE | re.I)
FRONTMATTER_DATE_RE = re.compile(r'^date:\s*(.+?)\s*$', re.MULTILINE | re.I)
FRONTMATTER_LASTMOD_RE = re.compile(r'^lastmod:\s*(.+?)\s*$', re.MULTILINE | re.I)
FRONTMATTER_MODEL_RE = re.compile(r'^model:\s*(.+?)\s*$', re.MULTILINE | re.I)
FRONTMATTER_AI_ENRICHMENT_REVIEW_STATUS_RE = re.compile(
    r'^ai_enrichment_review_status:\s*(.+?)\s*$', re.MULTILINE | re.I
)
FRONTMATTER_SEVERITY_RE = re.compile(r'^severity:\s*(.+?)\s*$', re.MULTILINE | re.I)
FRONTMATTER_KEV_RE = re.compile(r'^kev:\s*(.+?)\s*$', re.MULTILINE | re.I)
MAX_FRONTMATTER_TITLE_CHARS = 200
MAX_FRONTMATTER_DESCRIPTION_CHARS = 500
MAX_FRONTMATTER_AUTHOR_CHARS = 120
MAX_FRONTMATTER_MODEL_CHARS = 120
MAX_FRONTMATTER_AI_ENRICHMENT_REVIEW_STATUS_CHARS = 64
MARKDOWN_DRIFT_CAP = 5
AI_ENRICHMENT_REVIEW_STATUS_HUMAN_DRAFT = "human-reviewed-development-draft"
AI_ENRICHMENT_REVIEW_STATUS_APPROVED = "approved-for-ai-authority"
AI_ENRICHMENT_REVIEW_STATUSES = frozenset(
    {
        AI_ENRICHMENT_REVIEW_STATUS_HUMAN_DRAFT,
        AI_ENRICHMENT_REVIEW_STATUS_APPROVED,
    }
)


@dataclass(frozen=True)
class Metric:
    version: str
    score: float
    severity: str
    vector: str
    source: str
    metric_type: str


@dataclass(frozen=True)
class ExistingRecipe:
    cve: str
    path: str
    maturity: str
    title: str
    content_markdown: str
    description: str = ""
    author: str = ""
    date: str = ""
    lastmod: str = ""
    model: str = ""
    ai_enrichment_review_status: str = ""
    severity: str = ""
    kev: bool | None = None


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def parse_date(value: str) -> date:
    return date.fromisoformat(value.strip()[:10])


def ten_year_cutoff(today: date) -> date:
    try:
        return today.replace(year=today.year - 10)
    except ValueError:  # February 29.
        return today.replace(year=today.year - 10, day=28)


def normalize_space(value: object, *, limit: int | None = None) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if limit and len(text) > limit:
        text = text[: max(1, limit - 1)].rstrip(" ,;:-") + "…"
    return text


def truncate_summary_at_sentence(value: object, *, limit: int) -> str:
    """Bound a summary at its last complete sentence when one fits."""
    text = clean_catalog_text(value)
    if len(text) <= limit:
        return text

    candidate = text[:limit].rstrip()
    endings = list(re.finditer(r"[.!?](?:[\"'\u2019\u201d)\]]+)?(?=\s|$)", candidate))
    if endings:
        return candidate[: endings[-1].end()].rstrip()

    # A small minority of source descriptions contain no complete sentence
    # inside the bound. Keep the existing explicit truncation marker rather
    # than manufacturing punctuation that could change the source's meaning.
    return normalize_space(text, limit=limit)


def trim_incomplete_summary_tail(value: object) -> str:
    """Remove an upstream truncation marker and its incomplete final sentence."""
    text = clean_catalog_text(value)
    if text.endswith("…"):
        candidate = text[:-1].rstrip()
    else:
        return text
    endings = list(re.finditer(r"[.!?](?:[\"'\u2019\u201d)\]]+)?(?=\s|$)", candidate))
    return candidate[: endings[-1].end()].rstrip() if endings else text


def _clean_nested_catalog_text(value: Any) -> Any:
    """Clean every string value in a JSON-compatible catalog subtree."""
    if isinstance(value, str):
        return clean_catalog_text(value)
    if isinstance(value, list):
        return [_clean_nested_catalog_text(item) for item in value]
    if isinstance(value, dict):
        return {
            key: _clean_nested_catalog_text(item)
            for key, item in value.items()
        }
    return value


def normalize_catalog_record_text(record: dict[str, Any]) -> dict[str, Any]:
    """Repair bounded user-visible source fields while preserving record structure."""
    normalized = dict(record)
    cve_id = str(normalized.get("cve") or "").strip().upper()
    canonical_cve = cve_id if re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id) else ""
    if isinstance(normalized.get("title"), str):
        normalized["title"] = clean_catalog_text(normalized["title"])
        if not normalized["title"]:
            normalized["title"] = (
                f"{canonical_cve} vulnerability"
                if canonical_cve
                else "Vulnerability record"
            )
    if isinstance(normalized.get("summary"), str):
        normalized["summary"] = trim_incomplete_summary_tail(normalized["summary"])
        if not normalized["summary"]:
            normalized["summary"] = (
                f"No English description is available for {canonical_cve}; "
                "consult the linked source references."
                if canonical_cve
                else "No English description is available; consult the linked source references."
            )

    for field in ("page_title", "page_description"):
        if isinstance(normalized.get(field), str):
            normalized[field] = clean_catalog_text(normalized[field])

    for field in ("products", "affected_data"):
        rows = normalized.get(field)
        if isinstance(rows, list):
            cleaned_rows = _clean_nested_catalog_text(rows)
            for index, row in enumerate(cleaned_rows):
                if not isinstance(row, dict):
                    continue
                vendor_identity = normalize_space(row.get("vendor"))
                product_identity = normalize_space(row.get("product"))
                if not vendor_identity and product_identity.casefold() in {
                    "",
                    "unspecified product",
                }:
                    row = dict(row)
                    row["product"] = "Unspecified"
                    cleaned_rows[index] = row
            normalized[field] = cleaned_rows

    kev_details = normalized.get("kev_details")
    if isinstance(kev_details, dict):
        normalized["kev_details"] = {
            key: value if key == "source" else _clean_nested_catalog_text(value)
            for key, value in kev_details.items()
        }

    references = normalized.get("references")
    if isinstance(references, list):
        cleaned_references: list[Any] = []
        for reference in references:
            if not isinstance(reference, dict):
                cleaned_references.append(reference)
                continue
            cleaned_reference = dict(reference)
            for label_field in ("title", "name"):
                if isinstance(cleaned_reference.get(label_field), str):
                    cleaned_reference[label_field] = clean_catalog_text(
                        cleaned_reference[label_field]
                    )
            cleaned_references.append(cleaned_reference)
        normalized["references"] = cleaned_references

    enrichment = normalized.get("ai_enrichment")
    if isinstance(enrichment, dict):
        cleaned_enrichment = dict(enrichment)
        if isinstance(cleaned_enrichment.get("business_risk"), str):
            cleaned_enrichment["business_risk"] = clean_catalog_text(
                cleaned_enrichment["business_risk"]
            )
        for field in (
            "exposure_conditions",
            "remediation_steps",
            "verification_steps",
            "uncertainty",
        ):
            values = cleaned_enrichment.get(field)
            if isinstance(values, list):
                cleaned_enrichment[field] = [
                    clean_catalog_text(value) if isinstance(value, str) else value
                    for value in values
                ]
        claims = cleaned_enrichment.get("claim_evidence")
        if isinstance(claims, list):
            cleaned_claims: list[Any] = []
            for claim in claims:
                if not isinstance(claim, dict):
                    cleaned_claims.append(claim)
                    continue
                cleaned_claim = dict(claim)
                if isinstance(cleaned_claim.get("claim"), str):
                    cleaned_claim["claim"] = clean_catalog_text(cleaned_claim["claim"])
                cleaned_claims.append(cleaned_claim)
            cleaned_enrichment["claim_evidence"] = cleaned_claims
        # Provenance and identity fields (URLs, fingerprints, model metadata,
        # schema identifiers) are deliberately byte-preserved.
        normalized["ai_enrichment"] = cleaned_enrichment
    return normalized


def normalize_catalog_output_record(record: dict[str, Any]) -> dict[str, Any]:
    """Prepare a record for publication without retaining stale AI evidence."""
    normalized = normalize_catalog_record_text(record)
    enrichment = normalized.get("ai_enrichment")
    if isinstance(enrichment, dict) and enrichment_errors(enrichment, normalized):
        normalized.pop("ai_enrichment", None)
    return normalized


def apply_valid_cached_enrichment(
    record: dict[str, Any], entries: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """Reconcile a valid cache update without blessing stale evidence."""
    if record.get("recipe_kind") == "markdown-override":
        refreshed = dict(record)
        refreshed.pop("ai_enrichment", None)
        return refreshed
    candidate = entries.get(str(record.get("cve") or ""))
    if candidate is None:
        return record
    normalized = normalize_catalog_record_text(record)
    if enrichment_errors(candidate, normalized):
        return record
    refreshed = dict(record)
    refreshed["ai_enrichment"] = candidate
    return refreshed


def safe_markdown_text(value: object, *, limit: int | None = None) -> str:
    return html.escape(normalize_space(clean_catalog_text(value), limit=limit), quote=False)


def _retry_sleep_seconds(base: float) -> float:
    """Equal jitter in ``[base / 2, base]`` so retries do not stampede."""
    return max(0.0, (base / 2.0) + (base * random.random() / 2.0))


def _retry_or_sleep(
    *,
    attempt: int,
    attempts: int,
    base: float,
    deadline: float | None,
) -> bool:
    """Sleep before another attempt. Return False when the budget is exhausted."""
    if attempt + 1 >= attempts:
        return False
    now = time.monotonic()
    if deadline is not None and now >= deadline:
        return False
    delay = _retry_sleep_seconds(min(max(0.0, base), 30.0))
    if deadline is not None:
        delay = min(delay, max(0.0, deadline - now))
    if delay > 0:
        time.sleep(delay)
    return True


def _declared_content_length(headers: Any) -> int | None:
    getter = getattr(headers, "get", None)
    raw = getter("Content-Length") if callable(getter) else None
    if raw is None:
        return None
    text = str(raw).strip()
    if not text.isdigit():
        return None
    return int(text)


def _note_applied_timeout(timeout: float) -> None:
    FETCH_APPLIED_TIMEOUTS.append(float(timeout))


def _close_socket(sock: Any) -> None:
    shutdown = getattr(sock, "shutdown", None)
    if callable(shutdown):
        try:
            shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    closer = getattr(sock, "close", None)
    if not callable(closer):
        return
    try:
        closer()
    except OSError:
        return


class _DeadlineGuard:
    """Close every registered socket when the overall URL deadline fires."""

    def __init__(self, deadline: float | None) -> None:
        self.deadline = deadline
        self.expired = False
        self._sockets: list[Any] = []
        self._timer: threading.Timer | None = None
        self._lock = threading.Lock()

    def remaining_timeout(self) -> float | None:
        if self.deadline is None:
            return None
        return max(0.0, self.deadline - time.monotonic())

    def register(self, sock: Any) -> None:
        with self._lock:
            self._sockets.append(sock)
            already_expired = self.expired
        if already_expired:
            _close_socket(sock)

    def start(self) -> None:
        if self.deadline is None:
            return
        remaining = self.remaining_timeout()
        if remaining is None:
            return
        if remaining <= 0:
            self._expire()
            return
        self._timer = threading.Timer(remaining, self._expire)
        self._timer.daemon = True
        self._timer.start()

    def _expire(self) -> None:
        with self._lock:
            self.expired = True
            sockets = list(self._sockets)
        for sock in sockets:
            _close_socket(sock)

    def cancel(self) -> None:
        timer = self._timer
        self._timer = None
        if timer is not None:
            timer.cancel()


_current_deadline_guard: ContextVar[_DeadlineGuard | None] = ContextVar(
    "cve_catalog_deadline_guard",
    default=None,
)


def _shrink_connection_timeout(kwargs: dict[str, Any]) -> None:
    guard = _current_deadline_guard.get()
    if guard is None:
        return
    remaining = guard.remaining_timeout()
    if remaining is None:
        return
    current = kwargs.get("timeout")
    if current is None:
        kwargs["timeout"] = remaining
    else:
        kwargs["timeout"] = min(float(current), remaining)
    _note_applied_timeout(float(kwargs["timeout"]))


def _attach_deadline_socket(connection: HTTPConnection) -> None:
    guard = _current_deadline_guard.get()
    sock = getattr(connection, "sock", None)
    if guard is None or sock is None:
        return
    guard.register(sock)
    remaining = guard.remaining_timeout()
    if remaining is None:
        return
    setter = getattr(sock, "settimeout", None)
    if callable(setter):
        setter(remaining)
        _note_applied_timeout(remaining)


class _DeadlineHTTPConnection(HTTPConnection):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        _shrink_connection_timeout(kwargs)
        super().__init__(*args, **kwargs)

    def connect(self) -> None:
        super().connect()
        _attach_deadline_socket(self)


class _DeadlineHTTPSConnection(HTTPSConnection):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        _shrink_connection_timeout(kwargs)
        super().__init__(*args, **kwargs)

    def connect(self) -> None:
        super().connect()
        _attach_deadline_socket(self)


class _DeadlineHTTPHandler(HTTPHandler):
    def http_open(self, req: Request) -> Any:
        return self.do_open(_DeadlineHTTPConnection, req)


class _DeadlineHTTPSHandler(HTTPSHandler):
    def https_open(self, req: Request) -> Any:
        return self.do_open(_DeadlineHTTPSConnection, req, context=self._context)


_DEADLINE_OPENER = build_opener(_DeadlineHTTPHandler, _DeadlineHTTPSHandler)


def urlopen(url: Any, data: Any = None, timeout: Any = None, **kwargs: Any) -> Any:
    """Stdlib ``urlopen`` unless a per-URL deadline guard is active.

    Tests patch this name. Production fetches install a timer that closes
    every socket on the connection, including redirect hops, when the
    overall deadline expires.
    """
    guard = _current_deadline_guard.get()
    if guard is None:
        if timeout is None:
            return _stdlib_urlopen(url, data, **kwargs)
        return _stdlib_urlopen(url, data, timeout, **kwargs)
    request_url = url.get_full_url() if hasattr(url, "get_full_url") else str(url)
    remaining = guard.remaining_timeout()
    if guard.expired or remaining == 0:
        raise _deadline_timeout_error(request_url)
    if remaining is not None:
        if timeout is None:
            timeout = remaining
        else:
            timeout = min(float(timeout), remaining)
        _note_applied_timeout(float(timeout))
    if data is None:
        return _DEADLINE_OPENER.open(url, timeout=timeout)
    return _DEADLINE_OPENER.open(url, data, timeout)


def _apply_socket_timeout(response: Any, timeout: float) -> None:
    """Tighten the next socket read to ``timeout`` seconds when a sock exists."""
    _note_applied_timeout(timeout)
    seen: set[int] = set()
    candidate: Any = response
    while candidate is not None and id(candidate) not in seen:
        seen.add(id(candidate))
        setter = getattr(candidate, "settimeout", None)
        if callable(setter):
            setter(timeout)
            return
        next_candidate = (
            getattr(candidate, "_sock", None)
            or getattr(candidate, "sock", None)
            or getattr(candidate, "raw", None)
            or getattr(candidate, "fp", None)
        )
        if next_candidate is candidate:
            return
        candidate = next_candidate


def _deadline_timeout_error(url: str) -> TimeoutError:
    return TimeoutError(f"fetch of {url} exceeded the per-URL deadline")


def _deadline_exceeded(deadline: float | None) -> bool:
    guard = _current_deadline_guard.get()
    if guard is not None and guard.expired:
        return True
    return deadline is not None and time.monotonic() >= deadline


def _is_timeout_exception(exc: BaseException) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    if isinstance(exc, URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, TimeoutError):
            return True
        text = f"{reason} {exc}".lower()
        return "timed out" in text
    return False


def _as_deadline_error(
    url: str,
    guard: _DeadlineGuard,
    exc: BaseException | None = None,
) -> TimeoutError | None:
    """Map a transport failure onto the URL deadline when the cap is spent.

    Closing a socket from the deadline timer can surface as URLError or
    a socket timeout a few milliseconds before the timer sets ``expired``.
    """
    if guard.expired:
        return _deadline_timeout_error(url)
    remaining = guard.remaining_timeout()
    if remaining == 0 and exc is not None and _is_timeout_exception(exc):
        return _deadline_timeout_error(url)
    return None


def _read_one_chunk(response: Any, chunk_size: int) -> bytes:
    """Prefer ``read1()`` so one recv cannot refill a 64 KiB ``read(n)`` loop."""
    read1 = getattr(response, "read1", None)
    if callable(read1):
        return read1(chunk_size)
    return response.read(chunk_size)


def _read_response_bytes(
    response: Any,
    *,
    url: str,
    timeout: float,
    deadline: float | None,
    chunk_size: int = FETCH_READ_CHUNK_SIZE,
) -> bytes:
    """Read ``response`` in ``read1`` chunks so a slow drip hits the deadline.

    ``urlopen(..., timeout=T)`` applies ``T`` per underlying socket read, and
    ``HTTPResponse.read(n)`` loops until ``n`` bytes arrive, resetting that
    timeout on every recv. A 1-byte-every-0.5s drip against a 3s deadline
    can therefore run for tens of seconds unless each recv is its own
    chunk and a timer closes the socket at the overall deadline.
    """
    chunks: list[bytes] = []
    while True:
        if _deadline_exceeded(deadline):
            raise _deadline_timeout_error(url)
        remaining = float(timeout)
        if deadline is not None:
            remaining = min(remaining, deadline - time.monotonic())
            if remaining <= 0:
                raise _deadline_timeout_error(url)
        _apply_socket_timeout(response, remaining)
        chunk = _read_one_chunk(response, chunk_size)
        if not chunk:
            break
        chunks.append(chunk)
        if _deadline_exceeded(deadline):
            raise _deadline_timeout_error(url)
    return b"".join(chunks)


def fetch_bytes(
    url: str,
    *,
    attempts: int = 5,
    timeout: int = 180,
    extra_headers: dict[str, str] | None = None,
    retryable_http_codes: frozenset[int] | None = None,
    deadline_seconds: float | None = FETCH_DEADLINE_SECONDS,
) -> bytes:
    """Fetch ``url`` with bounded retries and a wall-clock deadline.

    Five 180s socket timeouts plus sleeps after every attempt, including
    the last, reach ~15.5 min/URL. This helper never sleeps after the
    final attempt, applies equal jitter to 5xx and transport retries,
    reads the body with ``read1()`` so a slow drip cannot outrun the
    deadline, and starts a timer that closes the socket at
    ``deadline_seconds`` (default 5 min) covering connect, headers, the
    body, and every redirect hop.
    """
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json, text/plain, */*"}
    if extra_headers:
        headers.update(extra_headers)
    request = Request(url, headers=headers)
    retryable = RETRYABLE_HTTP_CODES if retryable_http_codes is None else retryable_http_codes
    deadline = (
        time.monotonic() + deadline_seconds if deadline_seconds is not None else None
    )
    FETCH_APPLIED_TIMEOUTS.clear()
    guard = _DeadlineGuard(deadline)
    token = _current_deadline_guard.set(guard)
    last_error: Exception | None = None
    try:
        guard.start()
        for attempt in range(attempts):
            now = time.monotonic()
            if _deadline_exceeded(deadline):
                break
            attempt_timeout: float | int = timeout
            if deadline is not None:
                remaining = deadline - now
                if remaining <= 0:
                    break
                attempt_timeout = min(float(timeout), remaining)
            try:
                with urlopen(request, timeout=attempt_timeout) as response:
                    payload = _read_response_bytes(
                        response,
                        url=url,
                        timeout=float(attempt_timeout),
                        deadline=deadline,
                    )
                    expected = _declared_content_length(getattr(response, "headers", None))
                    if expected is not None and len(payload) != expected:
                        # A closed socket can return a short body without raising
                        # ``IncompleteRead``. Treat a Content-Length shortfall as
                        # the same truncated read so the immutable URL is retried.
                        raise IncompleteRead(payload, expected - len(payload))
                    return payload
            except HTTPError as exc:
                deadline_error = _as_deadline_error(url, guard, exc)
                if deadline_error is not None:
                    last_error = deadline_error
                    break
                last_error = exc
                if exc.code not in retryable:
                    raise
                retry_after = exc.headers.get("Retry-After")
                base = (
                    float(retry_after)
                    if retry_after and retry_after.isdigit()
                    else float(2**attempt)
                )
                if not _retry_or_sleep(
                    attempt=attempt,
                    attempts=attempts,
                    base=base,
                    deadline=deadline,
                ):
                    break
            # ``IncompleteRead`` is not an ``OSError``. NVD's CDN can close a
            # large annual-feed response after sending only part of its declared
            # body, so retry the immutable URL instead of accepting partial data.
            except (IncompleteRead, ConnectionResetError, TimeoutError, URLError, OSError, HTTPException) as exc:
                deadline_error = _as_deadline_error(url, guard, exc)
                if deadline_error is not None:
                    last_error = deadline_error
                    break
                last_error = exc
                if not _retry_or_sleep(
                    attempt=attempt,
                    attempts=attempts,
                    base=float(2**attempt),
                    deadline=deadline,
                ):
                    break
            except Exception as exc:
                deadline_error = _as_deadline_error(url, guard, exc)
                if deadline_error is not None:
                    last_error = deadline_error
                    break
                raise
    finally:
        guard.cancel()
        _current_deadline_guard.reset(token)
    if last_error is None:
        raise _deadline_timeout_error(url)
    raise last_error


def write_if_changed(path: Path, payload: bytes, *, dry_run: bool = False) -> bool:
    if path.exists() and path.read_bytes() == payload:
        return False
    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        try:
            temporary.write_bytes(payload)
            os.replace(temporary, path)
        finally:
            # A normal write failure must not leave a second, unowned catalog
            # representation behind. Hard process termination is handled by
            # the whole-tree reconciliation at the start of the next sync.
            if temporary.is_symlink() or temporary.exists():
                temporary.unlink()
    return True


def json_bytes(value: object, *, pretty: bool = False) -> bytes:
    if pretty:
        rendered = json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)
    else:
        rendered = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return (rendered + "\n").encode("utf-8")


def deterministic_gzip(payload: bytes) -> bytes:
    """Compress with a stable header on every build platform.

    Python 3.12 exposes zlib's platform-specific gzip OS byte when ``mtime=0``.
    Pinning it to Unix preserves the repository's Linux-generated artifacts and
    prevents otherwise identical catalog files from changing on Windows.
    """
    compressed = bytearray(gzip.compress(payload, compresslevel=9, mtime=0))
    compressed[9] = 3
    return bytes(compressed)


def index_json_bytes(index: dict[str, Any]) -> bytes:
    """Serialize the large index with one compact record per diffable line."""
    lines = ["{"]
    metadata = {key: value for key, value in index.items() if key != "records"}
    metadata_items = sorted(metadata.items())
    for key, value in metadata_items:
        lines.append(
            "  "
            + json.dumps(key, ensure_ascii=False)
            + ": "
            + json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
            + ","
        )
    lines.append('  "records": [')
    records = index.get("records") or []
    for position, record in enumerate(records):
        suffix = "," if position + 1 < len(records) else ""
        lines.append("    " + json.dumps(record, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + suffix)
    lines.extend(["  ]", "}"])
    return ("\n".join(lines) + "\n").encode("utf-8")


def parse_meta(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw_line in text.splitlines():
        key, separator, value = raw_line.partition(":")
        if separator:
            result[key.strip()] = value.strip()
    if not result.get("sha256"):
        raise ValueError("NVD feed metadata did not include sha256")
    return result


def verify_gzip_payload(path: Path, expected_sha256: str) -> None:
    digest = hashlib.sha256()
    with gzip.open(path, "rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    actual = digest.hexdigest()
    if actual.lower() != expected_sha256.lower():
        raise ValueError(f"NVD feed integrity failure for {path.name}: expected {expected_sha256}, got {actual}")


def cache_feed(year: int, cache_dir: Path, *, offline: bool = False) -> tuple[Path, dict[str, str]]:
    stem = f"nvdcve-2.0-{year}"
    meta_path = cache_dir / f"{stem}.meta"
    gzip_path = cache_dir / f"{stem}.json.gz"
    verified_path = cache_dir / f"{stem}.verified"

    cached_meta_text = meta_path.read_text(encoding="utf-8") if meta_path.exists() else ""
    if offline:
        if not meta_path.exists() or not gzip_path.exists():
            raise FileNotFoundError(f"offline cache is missing {stem}")
        meta_text = cached_meta_text
    else:
        try:
            meta_text = fetch_bytes(f"{NVD_FEED_ROOT}/{stem}.meta").decode("utf-8", errors="strict")
        except (HTTPError, IncompleteRead, TimeoutError, URLError, OSError) as exc:
            # NVD's CDN can time out the .meta object itself (Cloudflare 522).
            # Serving the last independently verified feed for this year keeps
            # the refresh complete for every other year instead of discarding
            # the entire run.
            verified_sha = (
                verified_path.read_text(encoding="ascii").strip().lower()
                if verified_path.exists()
                else ""
            )
            if not gzip_path.exists() or not verified_sha or not cached_meta_text:
                raise
            cached_metadata = parse_meta(cached_meta_text)
            if cached_metadata["sha256"].lower() != verified_sha:
                raise
            verify_gzip_payload(gzip_path, verified_sha)
            print(
                f"::warning::[{year}] NVD feed metadata is not retrievable ({exc}); "
                f"this year keeps its last verified cached feed.",
                flush=True,
            )
            return gzip_path, cached_metadata

    metadata = parse_meta(meta_text)
    expected_sha = metadata["sha256"].lower()
    verified_sha = verified_path.read_text(encoding="ascii").strip().lower() if verified_path.exists() else ""
    if not gzip_path.exists() or verified_sha != expected_sha:
        if offline and not gzip_path.exists():
            raise FileNotFoundError(f"offline cache is missing {gzip_path}")
        if not offline:
            try:
                payload = fetch_bytes(f"{NVD_FEED_ROOT}/{stem}.json.gz")
            except (HTTPError, IncompleteRead, TimeoutError, URLError, OSError) as exc:
                # NVD periodically publishes a refreshed .meta while the
                # matching .json.gz object is still unreachable. Serving the
                # last independently verified feed for this year keeps the
                # refresh complete and honest for every other year instead of
                # discarding the entire run; the cached metadata, not the
                # newer upstream metadata, describes the bytes actually used.
                if not gzip_path.exists() or not verified_sha or not cached_meta_text:
                    raise
                cached_metadata = parse_meta(cached_meta_text)
                if cached_metadata["sha256"].lower() != verified_sha:
                    raise
                verify_gzip_payload(gzip_path, verified_sha)
                print(
                    f"::warning::[{year}] NVD published metadata for a feed object that is not "
                    f"retrievable ({exc}); this year keeps its last verified cached feed.",
                    flush=True,
                )
                return gzip_path, cached_metadata
            write_if_changed(gzip_path, payload)
    # The marker records which upstream metadata was checked; it is not proof
    # that cached bytes still match. Rehash decompressed feed contents on every
    # run, including offline runs and matching-marker fast paths.
    try:
        verify_gzip_payload(gzip_path, expected_sha)
    except (OSError, EOFError, ValueError):
        if offline:
            raise
        payload = fetch_bytes(f"{NVD_FEED_ROOT}/{stem}.json.gz")
        write_if_changed(gzip_path, payload)
        verify_gzip_payload(gzip_path, expected_sha)
    # Only record metadata once its feed object has been verified, so a cached
    # fallback on a later run still describes the bytes it actually serves.
    write_if_changed(meta_path, meta_text.encode("utf-8"))
    write_if_changed(verified_path, (expected_sha + "\n").encode("ascii"))
    return gzip_path, metadata


def load_feed(path: Path) -> dict[str, Any]:
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        payload = json.load(stream)
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError(f"invalid NVD JSON 2.0 feed: {path}")
    return payload


def cache_kev(cache_dir: Path, *, offline: bool = False) -> tuple[dict[str, Any], bytes]:
    path = cache_dir / "known_exploited_vulnerabilities.json"
    if offline:
        payload = path.read_bytes()
    else:
        payload = fetch_bytes(CISA_KEV_URL)
        write_if_changed(path, payload)
    data = json.loads(payload)
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("invalid CISA KEV JSON feed")
    return data, payload


def parse_nvd_datetime(value: object) -> datetime | None:
    if not isinstance(value, str) or "T" not in value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def nvd_api_headers() -> dict[str, str]:
    key = os.environ.get("NVD_API_KEY", "").strip()
    return {"apiKey": key} if key else {}


def nvd_api_sleep_interval() -> float:
    return NVD_API_AUTH_INTERVAL if os.environ.get("NVD_API_KEY", "").strip() else NVD_API_PUBLIC_INTERVAL


def nvd_feed_watermark(feed_sources: Iterable[dict[str, Any]]) -> datetime | None:
    stamps = [
        parse_nvd_datetime((source.get("metadata") or {}).get("lastModifiedDate"))
        for source in feed_sources
    ]
    valid = [stamp for stamp in stamps if stamp is not None]
    return max(valid) if valid else None


def nvd_datetime_text(value: datetime) -> str:
    return value.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def nvd_modified_at(record: dict[str, Any]) -> datetime | None:
    return parse_nvd_datetime(record.get("last_modified") or record.get("lastModified") or "")


def nvd_lastmod_windows(
    start: datetime,
    end: datetime,
    *,
    max_window: timedelta | None = None,
) -> list[tuple[datetime, datetime]]:
    """Split a lastMod range into NVD-legal windows of at most 120 days."""
    if end <= start:
        return []
    span = max_window if max_window is not None else NVD_API_MAX_WINDOW
    if span <= timedelta(0):
        raise ValueError("NVD lastMod window size must be positive")
    windows: list[tuple[datetime, datetime]] = []
    cursor = start
    while cursor < end:
        close = min(cursor + span, end)
        windows.append((cursor, close))
        cursor = close
    return windows


def catchup_replaces_feed(
    existing_modified: datetime | None,
    incoming_modified: datetime | None,
) -> bool:
    """Replace a feed row only when the catch-up lastModified is strictly newer."""
    if incoming_modified is None:
        return False
    if existing_modified is None:
        return True
    return incoming_modified > existing_modified


def select_nvd_catchup_merges(
    feed_modified: dict[str, datetime | None],
    catchup_records: dict[str, dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], datetime | None]:
    """Keep new catch-up rows and newer replacements; ignore dropped lastModified."""
    merged: dict[str, dict[str, Any]] = {}
    latest: datetime | None = None
    for cve_id, record in catchup_records.items():
        incoming = nvd_modified_at(record)
        if cve_id in feed_modified and not catchup_replaces_feed(
            feed_modified[cve_id], incoming
        ):
            continue
        merged[cve_id] = record
        if incoming is not None and (latest is None or incoming > latest):
            latest = incoming
    return merged, latest


def nvd_catchup_record_counts(
    feed_ids: dict[str, Any],
    merged_catchup: dict[str, Any],
) -> dict[str, int]:
    """Split catch-up merges into feed replacements versus newly accepted rows."""
    merged = len(merged_catchup)
    replaced = sum(1 for cve_id in merged_catchup if cve_id in feed_ids)
    return {
        "merged_records": merged,
        "replaced_records": replaced,
        "added_records": merged - replaced,
    }


def _prefer_newer_nvd_record(
    current: dict[str, Any] | None, incoming: dict[str, Any]
) -> dict[str, Any]:
    if current is None:
        return incoming
    if catchup_replaces_feed(nvd_modified_at(current), nvd_modified_at(incoming)):
        return incoming
    return current


def fetch_nvd_api_catchup(
    feed_sources: list[dict[str, Any]],
    *,
    end: datetime | None = None,
    fetch: Any = None,
    sleeper: Any = None,
    page_size: int | None = None,
    max_window: timedelta | None = None,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Pull official lastMod observations after the newest annual-feed watermark.

    Annual feeds can stall for days (Oct 16 hashes through Oct 20; see catalog
    sync 39553372858) while the NVD API keeps publishing. This catch-up uses
    lastModStartDate/lastModEndDate plus startIndex, chunked into windows of
    at most 120 days. It never invents a cursor and it fails closed on 403/429
    so a missing key or rate limit cannot look like a successful NVD ingest.
    A partial page aborts the whole catch-up so a truncated window cannot
    advance the catalog watermark. Transport truncation after retries skips
    catch-up the same way an unreachable annual feed keeps its last verified
    cache: the refresh continues from the feed watermark instead of
    discarding the entire run.
    """
    start = nvd_feed_watermark(feed_sources)
    finish = (end or utc_now()).astimezone(timezone.utc)
    if start is None or finish <= start:
        return {}, {
            "url": NVD_API_URL,
            "skipped": "annual feeds already at or past the catch-up window",
            "records": 0,
        }

    fetch_page = fetch or (
        lambda url: fetch_bytes(
            url,
            attempts=5,
            timeout=180,
            extra_headers=nvd_api_headers() or None,
            retryable_http_codes=RETRYABLE_HTTP_CODES - {429},
        )
    )
    pause = sleeper or time.sleep
    results_per_page = NVD_API_PAGE_SIZE if page_size is None else page_size
    if type(results_per_page) is not int or results_per_page <= 0:
        raise ValueError("NVD API lastMod catch-up page size must be a positive integer")
    records: dict[str, dict[str, Any]] = {}
    pages = 0
    expected_total = 0
    windows = nvd_lastmod_windows(start, finish, max_window=max_window)
    start_text = nvd_datetime_text(start)
    end_text = nvd_datetime_text(finish)

    for window_start, window_end in windows:
        window_start_text = nvd_datetime_text(window_start)
        window_end_text = nvd_datetime_text(window_end)
        offset = 0
        window_pages = 0
        window_total: int | None = None
        while True:
            if pages:
                pause(nvd_api_sleep_interval())
            if window_pages >= NVD_API_MAX_PAGES:
                raise ValueError("NVD API lastMod catch-up exceeded its page budget")
            query = urlencode(
                {
                    "lastModStartDate": window_start_text,
                    "lastModEndDate": window_end_text,
                    "resultsPerPage": results_per_page,
                    "startIndex": offset,
                }
            )
            url = f"{NVD_API_URL}?{query}"
            try:
                raw = fetch_page(url)
            except HTTPError as exc:
                if exc.code in {401, 403, 429}:
                    hint = (
                        "Set NVD_API_KEY for the authenticated rate limit."
                        if exc.code in {401, 403}
                        else "Rate limited; retry later or set NVD_API_KEY."
                    )
                    raise ValueError(
                        f"NVD API refused HTTP {exc.code} during lastMod catch-up "
                        f"({window_start_text}..{window_end_text}, startIndex={offset}). {hint}"
                    ) from exc
                raise
            except (IncompleteRead, ConnectionResetError, TimeoutError, URLError, OSError) as exc:
                # NVD's API can close a lastMod page after sending only part of
                # its declared body. Annual feeds already keep the last verified
                # cache in that case; catch-up has no equivalent page cache, so
                # skip it entirely rather than aborting a completed feed ingest
                # or publishing a truncated window.
                print(
                    f"::warning::NVD API lastMod catch-up is not retrievable ({exc}); "
                    "the catalog keeps the annual-feed watermark instead of "
                    "aborting the refresh.",
                    flush=True,
                )
                return {}, {
                    "url": NVD_API_URL,
                    "last_mod_start": start_text,
                    "last_mod_end": end_text,
                    "skipped": f"NVD API lastMod catch-up is not retrievable ({exc})",
                    "records": 0,
                }
            page = json.loads(raw)
            if not isinstance(page, dict):
                raise ValueError("NVD API lastMod catch-up response is not an object")
            total = page.get("totalResults")
            count = page.get("resultsPerPage")
            position = page.get("startIndex")
            rows = page.get("vulnerabilities")
            if (
                any(type(value) is not int or value < 0 for value in (total, count, position))
                or position != offset
                or not isinstance(rows, list)
                or count != len(rows)
                or count > results_per_page
                or (count == 0 and offset < int(total or 0))
                or (offset + count < int(total or 0) and count < results_per_page)
            ):
                raise ValueError("NVD API lastMod catch-up pagination is incomplete or malformed")
            if window_total is None:
                window_total = total
            elif total != window_total:
                raise ValueError("NVD API lastMod catch-up totalResults drifted mid-window")
            for row in rows:
                cve = row.get("cve") if isinstance(row, dict) else None
                if not isinstance(cve, dict):
                    raise ValueError("NVD API lastMod catch-up contains an invalid CVE row")
                identity = str(cve.get("id") or "")
                if not re.fullmatch(r"CVE-\d{4}-\d+", identity):
                    raise ValueError("NVD API lastMod catch-up contains an invalid CVE identity")
                records[identity] = _prefer_newer_nvd_record(records.get(identity), cve)
            pages += 1
            window_pages += 1
            offset += count
            if offset >= total:
                break
        expected_total += int(window_total or 0)

    latest = None
    for cve in records.values():
        modified = nvd_modified_at(cve)
        if modified is not None and (latest is None or modified > latest):
            latest = modified
    print(
        f"NVD API lastMod catch-up accepted {len(records):,} official records "
        f"from {start_text} to {end_text} ({expected_total} totalResults).",
        flush=True,
    )
    return records, {
        "url": NVD_API_URL,
        "last_mod_start": start_text,
        "last_mod_end": end_text,
        "windows": [
            {
                "last_mod_start": nvd_datetime_text(window_start),
                "last_mod_end": nvd_datetime_text(window_end),
            }
            for window_start, window_end in windows
        ],
        "total_results": expected_total,
        "records": len(records),
        "pages": pages,
        "latest_record_modified": nvd_datetime_text(latest) if latest is not None else None,
        "api_key_configured": bool(os.environ.get("NVD_API_KEY", "").strip()),
    }


def kev_by_cve(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for item in data.get("vulnerabilities", []):
        cve = str(item.get("cveID") or "").upper()
        if re.fullmatch(r"CVE-\d{4}-\d+", cve):
            result[cve] = item
    return result


def severity_for_score(version: str, score: float, supplied: object = "") -> str:
    supplied_severity = str(supplied or "").strip().lower()
    if supplied_severity in {"medium", "high", "critical"}:
        return supplied_severity
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if version.startswith("2"):
        return "high"
    return "critical" if score >= 9.0 else "high"


def extract_metrics(cve: dict[str, Any]) -> list[Metric]:
    metrics: list[Metric] = []
    seen: set[tuple[object, ...]] = set()
    for key, observations in (cve.get("metrics") or {}).items():
        if not str(key).startswith("cvssMetric") or not isinstance(observations, list):
            continue
        for observation in observations:
            if not isinstance(observation, dict):
                continue
            data = observation.get("cvssData") or {}
            try:
                score = float(data.get("baseScore"))
            except (TypeError, ValueError):
                continue
            version = normalize_space(data.get("version") or str(key).removeprefix("cvssMetricV").replace("1", ".1"))
            severity = severity_for_score(version, score, data.get("baseSeverity") or observation.get("baseSeverity"))
            metric = Metric(
                version=version,
                score=score,
                severity=severity,
                vector=normalize_space(data.get("vectorString"), limit=240),
                source=normalize_space(observation.get("source") or cve.get("sourceIdentifier"), limit=160),
                metric_type=normalize_space(observation.get("type"), limit=40),
            )
            identity = (metric.version, metric.score, metric.severity, metric.vector, metric.source, metric.metric_type)
            if identity not in seen:
                metrics.append(metric)
                seen.add(identity)
    metrics.sort(
        key=lambda metric: (
            SEVERITY_RANK.get(metric.severity, 0),
            metric.score,
            VERSION_RANK.get(metric.version, 0),
            metric.metric_type.lower() == "primary",
        ),
        reverse=True,
    )
    return metrics


def selected_metric(metrics: list[Metric]) -> Metric | None:
    return next((metric for metric in metrics if metric.score >= 4.0), None)


def english_description(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions") or []
    value = next(
        (item.get("value") for item in descriptions if isinstance(item, dict) and item.get("lang") == "en"),
        "",
    )
    if not value:
        value = next((item.get("value") for item in descriptions if isinstance(item, dict) and item.get("value")), "")
    return truncate_summary_at_sentence(value, limit=1200) or (
        "No description is present in the NVD record; consult the linked NVD entry and vendor references."
    )


def extract_cwes(cve: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        for description in weakness.get("description") or []:
            value = str(description.get("value") or "").upper()
            found.extend(re.findall(r"CWE-\d+", value))
    return list(dict.fromkeys(found))[:12]


def split_cpe(value: str) -> list[str]:
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    for character in value:
        if escaped:
            current.append(character)
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == ":":
            parts.append("".join(current))
            current = []
        else:
            current.append(character)
    parts.append("".join(current))
    return parts


def iter_cpe_matches(value: object) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        matches = value.get("cpeMatch")
        if isinstance(matches, list):
            for match in matches:
                if isinstance(match, dict) and match.get("vulnerable", True):
                    yield match
        for nested in value.values():
            yield from iter_cpe_matches(nested)
    elif isinstance(value, list):
        for nested in value:
            yield from iter_cpe_matches(nested)


def extract_products(cve: dict[str, Any]) -> tuple[list[dict[str, str]], int]:
    products: list[dict[str, str]] = []
    seen: set[tuple[str, ...]] = set()
    total = 0
    for match in iter_cpe_matches(cve.get("configurations") or []):
        total += 1
        criteria = normalize_space(match.get("criteria"), limit=500)
        parts = split_cpe(criteria)
        part = unquote(parts[2]) if len(parts) > 2 else ""
        vendor = unquote(parts[3]) if len(parts) > 3 else ""
        product = unquote(parts[4]) if len(parts) > 4 else ""
        version = unquote(parts[5]) if len(parts) > 5 else ""
        entry = {
            "part": part,
            "vendor": vendor,
            "product": product,
            "version": version,
            "version_start_including": normalize_space(match.get("versionStartIncluding"), limit=100),
            "version_start_excluding": normalize_space(match.get("versionStartExcluding"), limit=100),
            "version_end_including": normalize_space(match.get("versionEndIncluding"), limit=100),
            "version_end_excluding": normalize_space(match.get("versionEndExcluding"), limit=100),
            "cpe": criteria,
        }
        identity = tuple(entry.values())
        if identity not in seen and len(products) < 12:
            products.append(entry)
            seen.add(identity)
    return products, total


def _normalized_string_list(value: object, *, limit: int, item_limit: int) -> list[str]:
    if not isinstance(value, list):
        return []
    normalized: list[str] = []
    seen: set[str] = set()
    for item in value:
        text = normalize_space(item, limit=item_limit)
        identity = text.casefold()
        if not text or identity in seen:
            continue
        normalized.append(text)
        seen.add(identity)
        if len(normalized) >= limit:
            break
    return normalized


def _affected_containers(cve: dict[str, Any]) -> list[dict[str, Any]]:
    raw = cve.get("affected")
    containers = raw if isinstance(raw, list) else [raw]
    valid = [container for container in containers if isinstance(container, dict)]
    source_identifier = normalize_space(cve.get("sourceIdentifier"), limit=160).casefold()
    # The CNA-authored affected statement is the most direct source when NVD
    # also carries a normalized duplicate. Preserve other sources as fallbacks.
    return sorted(
        valid,
        key=lambda container: (
            normalize_space(container.get("source"), limit=160).casefold() != source_identifier,
        ),
    )


def extract_affected_data(cve: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    """Normalize NVD 2.0 ``cve.affected[].affectedData`` product statements.

    ``configurations``/CPE rows are not the only affected-product source in
    current NVD records. CNA statements can carry human-readable product names,
    exact affected bounds, platforms, and explicit status transitions. Keep
    those facts separate from CPE matching so renderers never have to infer a
    fixed version from a normalized CPE range.
    """

    merged: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []
    for container in _affected_containers(cve):
        source = normalize_space(container.get("source"), limit=160)
        raw_entries = container.get("affectedData")
        if not isinstance(raw_entries, list):
            continue
        for raw_entry in raw_entries:
            if not isinstance(raw_entry, dict):
                continue
            vendor = normalize_space(raw_entry.get("vendor"), limit=160)
            product = normalize_space(raw_entry.get("product"), limit=200)
            if not vendor and not product:
                continue
            identity = (
                re.sub(r"[^a-z0-9]+", "", vendor.casefold()),
                re.sub(r"[^a-z0-9]+", "", product.casefold()),
            )
            entry = merged.get(identity)
            if entry is None:
                entry = {
                    "vendor": vendor,
                    "product": product,
                    "default_status": normalize_space(
                        raw_entry.get("defaultStatus"), limit=40
                    ).lower(),
                    "source": source,
                    "platforms": [],
                    "cpes": [],
                    "versions": [],
                }
                merged[identity] = entry
                order.append(identity)
            elif not entry["default_status"]:
                entry["default_status"] = normalize_space(
                    raw_entry.get("defaultStatus"), limit=40
                ).lower()
            if not entry["source"]:
                entry["source"] = source

            for field_name, item_limit in (("platforms", 160), ("cpes", 500)):
                existing_values = entry[field_name]
                existing_identities = {value.casefold() for value in existing_values}
                for value in _normalized_string_list(
                    raw_entry.get(field_name), limit=16, item_limit=item_limit
                ):
                    if value.casefold() in existing_identities or len(existing_values) >= 16:
                        continue
                    existing_values.append(value)
                    existing_identities.add(value.casefold())

            raw_versions = raw_entry.get("versions")
            if not isinstance(raw_versions, list):
                continue
            versions = entry["versions"]
            version_identities = {
                (
                    version["version"].casefold(),
                    version["less_than"].casefold(),
                    version["less_than_or_equal"].casefold(),
                    version["version_type"].casefold(),
                    version["status"].casefold(),
                )
                for version in versions
            }
            for raw_version in raw_versions:
                if not isinstance(raw_version, dict):
                    continue
                version = {
                    "version": normalize_space(raw_version.get("version"), limit=100),
                    "less_than": normalize_space(raw_version.get("lessThan"), limit=100),
                    "less_than_or_equal": normalize_space(
                        raw_version.get("lessThanOrEqual"), limit=100
                    ),
                    "version_type": normalize_space(
                        raw_version.get("versionType"), limit=60
                    ),
                    "status": normalize_space(raw_version.get("status"), limit=40).lower(),
                    "changes": [],
                }
                version_identity = (
                    version["version"].casefold(),
                    version["less_than"].casefold(),
                    version["less_than_or_equal"].casefold(),
                    version["version_type"].casefold(),
                    version["status"].casefold(),
                )
                if not any(version_identity):
                    continue
                raw_changes = raw_version.get("changes")
                if isinstance(raw_changes, list):
                    change_seen: set[tuple[str, str]] = set()
                    for raw_change in raw_changes:
                        if not isinstance(raw_change, dict):
                            continue
                        change = {
                            "at": normalize_space(raw_change.get("at"), limit=100),
                            "status": normalize_space(
                                raw_change.get("status"), limit=40
                            ).lower(),
                        }
                        change_identity = (change["at"].casefold(), change["status"].casefold())
                        if not any(change_identity) or change_identity in change_seen:
                            continue
                        version["changes"].append(change)
                        change_seen.add(change_identity)
                        if len(version["changes"]) >= 8:
                            break
                if version_identity in version_identities:
                    existing_version = next(
                        candidate
                        for candidate in versions
                        if (
                            candidate["version"].casefold(),
                            candidate["less_than"].casefold(),
                            candidate["less_than_or_equal"].casefold(),
                            candidate["version_type"].casefold(),
                            candidate["status"].casefold(),
                        )
                        == version_identity
                    )
                    existing_changes = {
                        (change["at"].casefold(), change["status"].casefold())
                        for change in existing_version["changes"]
                    }
                    for change in version["changes"]:
                        change_identity = (change["at"].casefold(), change["status"].casefold())
                        if change_identity in existing_changes or len(existing_version["changes"]) >= 8:
                            continue
                        existing_version["changes"].append(change)
                        existing_changes.add(change_identity)
                    continue
                versions.append(version)
                version_identities.add(version_identity)

    order = [
        identity
        for identity in order
        if merged[identity]["default_status"] == "affected"
        or any(version.get("status") == "affected" for version in merged[identity]["versions"])
    ]
    total = len(order)
    affected: list[dict[str, Any]] = []
    for identity in order[:12]:
        entry = merged[identity]
        versions = entry["versions"]
        entry["version_count"] = len(versions)
        entry["versions_truncated"] = len(versions) > 24
        entry["versions"] = versions[:24]
        affected.append(entry)
    return affected, total


def affected_data_product_rows(affected_data: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Project structured affected statements into the legacy CPE-style rows."""

    products: list[dict[str, str]] = []
    for affected in affected_data:
        versions = affected.get("versions")
        affected_version = next(
            (
                version
                for version in versions
                if isinstance(version, dict) and version.get("status") == "affected"
            ),
            {},
        ) if isinstance(versions, list) else {}
        cpes = affected.get("cpes")
        cpe = normalize_space(cpes[0], limit=500) if isinstance(cpes, list) and cpes else ""
        parts = split_cpe(cpe)
        products.append(
            {
                "part": unquote(parts[2]) if len(parts) > 2 else "",
                "vendor": normalize_space(affected.get("vendor"), limit=160),
                "product": normalize_space(affected.get("product"), limit=200),
                "version": normalize_space(affected_version.get("version"), limit=100),
                "version_start_including": "",
                "version_start_excluding": "",
                "version_end_including": normalize_space(
                    affected_version.get("less_than_or_equal"), limit=100
                ),
                "version_end_excluding": normalize_space(
                    affected_version.get("less_than"), limit=100
                ),
                "cpe": cpe,
            }
        )
    return products


def extract_references(cve: dict[str, Any]) -> list[dict[str, Any]]:
    references: list[dict[str, Any]] = []
    seen: set[str] = set()
    for reference in cve.get("references") or []:
        if not isinstance(reference, dict):
            continue
        url = normalize_space(reference.get("url"), limit=2000)
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or url in seen:
            continue
        references.append({"url": url, "tags": sorted(str(tag) for tag in (reference.get("tags") or []))[:8]})
        seen.add(url)
    nvd_url = f"{NVD_DETAIL_ROOT}/{cve.get('id')}"
    if nvd_url not in seen:
        references.append({"url": nvd_url, "tags": ["NVD"]})

    priority_tags = {"Patch": 0, "Vendor Advisory": 1, "Release Notes": 2, "Mitigation": 3, "NVD": 9}

    def priority(reference: dict[str, Any]) -> tuple[int, str]:
        rank = min((priority_tags.get(tag, 5) for tag in reference["tags"]), default=5)
        return rank, reference["url"]

    references.sort(key=priority)
    return references[:16]


def _nonempty_string_list(value: object) -> bool:
    return isinstance(value, list) and bool(value) and all(
        isinstance(item, str) and bool(item.strip()) for item in value
    )


def _unique_nonempty_string_list(value: object) -> bool:
    return _nonempty_string_list(value) and len(value) == len(set(value))


def _archetype_definition_errors(archetype_id: object, archetype: object) -> list[str]:
    prefix = f"archetype {archetype_id!r}"
    if not isinstance(archetype_id, str) or not archetype_id.strip():
        return ["archetype IDs must be nonempty strings"]
    if not isinstance(archetype, dict):
        return [f"{prefix} must be an object"]

    errors: list[str] = []
    for field in ("title", "description"):
        if not isinstance(archetype.get(field), str) or not archetype[field].strip():
            errors.append(f"{prefix} has invalid {field}")
    for field in ARCHETYPE_LIST_FIELDS:
        values = archetype.get(field)
        if not _unique_nonempty_string_list(values):
            errors.append(f"{prefix} has invalid {field}: expected a nonempty unique string list")
    matching_cwes = archetype.get("matching_cwes", archetype.get("cwes", []))
    if not isinstance(matching_cwes, list) or any(
        not isinstance(cwe, str) or not re.fullmatch(r"CWE-\d+", cwe.upper()) for cwe in matching_cwes
    ) or len(matching_cwes) != len(set(matching_cwes)):
        errors.append(f"{prefix} has invalid matching_cwes")
    return errors


def _agentic_header_errors(payload: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    contract = payload.get("agentic_contract")
    if not isinstance(contract, dict):
        return ["agentic_contract must be an object"]
    if contract.get("schema_version") != AGENTIC_CONTRACT_SCHEMA_VERSION:
        errors.append(
            f"agentic_contract schema_version must be {AGENTIC_CONTRACT_SCHEMA_VERSION}"
        )
    if set(contract) != AGENTIC_CONTRACT_FIELDS:
        errors.append(
            "agentic_contract fields must exactly match the versioned contract: "
            f"expected={sorted(AGENTIC_CONTRACT_FIELDS)}, actual={sorted(contract)}"
        )
    if contract.get("action_order") != list(AGENTIC_PHASES):
        errors.append("agentic_contract action_order must contain the seven supported phases in order")
    if contract.get("operation_values") != list(AGENTIC_OPERATION_VALUES):
        errors.append("agentic_contract operation_values do not match the supported operations")
    if contract.get("target_kind_values") != list(AGENTIC_TARGET_KIND_VALUES):
        errors.append("agentic_contract target_kind_values do not match the supported target kinds")

    phase_contracts = contract.get("phase_contracts")
    if not isinstance(phase_contracts, dict) or list(phase_contracts) != list(AGENTIC_PHASES):
        errors.append("agentic_contract phase_contracts must cover exactly the seven supported phases")
    else:
        for phase in AGENTIC_PHASES:
            policy = phase_contracts[phase]
            prefix = f"agentic_contract phase {phase!r}"
            if not isinstance(policy, dict):
                errors.append(f"{prefix} must be an object")
                continue
            if set(policy) != AGENTIC_PHASE_CONTRACT_FIELDS:
                errors.append(f"{prefix} fields do not match the phase contract")
            if policy.get("source_field") not in ARCHETYPE_LIST_FIELDS:
                errors.append(f"{prefix} has invalid source_field")
            if policy.get("operation") not in AGENTIC_OPERATION_VALUES:
                errors.append(f"{prefix} has invalid operation")
            for field in ("mutates_files", "requires_rollback_plan"):
                if type(policy.get(field)) is not bool:
                    errors.append(f"{prefix} has invalid {field}: expected a boolean")
            if not isinstance(policy.get("approval_gate"), str) or not policy["approval_gate"].strip():
                errors.append(f"{prefix} has invalid approval_gate")
            if not isinstance(policy.get("on_failure"), str) or not policy["on_failure"].strip():
                errors.append(f"{prefix} has invalid on_failure")
            if not _unique_nonempty_string_list(policy.get("required_evidence")):
                errors.append(f"{prefix} has invalid required_evidence")
            expected_policy = AGENTIC_PHASE_POLICIES[phase]
            actual_policy = (
                policy.get("source_field"),
                policy.get("operation"),
                policy.get("mutates_files"),
                policy.get("requires_rollback_plan"),
                policy.get("approval_gate"),
                policy.get("on_failure"),
            )
            if actual_policy != expected_policy:
                errors.append(f"{prefix} does not match the version 1 safety policy")

    required_outputs = contract.get("required_outputs")
    if not isinstance(required_outputs, dict) or list(required_outputs) != list(AGENTIC_PHASES):
        errors.append("agentic_contract required_outputs must follow action_order")
    elif required_outputs != AGENTIC_REQUIRED_OUTPUTS:
        errors.append("agentic_contract required_outputs do not match the version 1 outputs")
    safety_boundaries = contract.get("safety_boundaries")
    if not _unique_nonempty_string_list(safety_boundaries):
        errors.append("agentic_contract has invalid safety_boundaries")
    else:
        boundary_text = " ".join(safety_boundaries).lower()
        for concept in (
            "scope", "exploit", "invent", "rollback", "secrets", "incident response",
            "untrusted evidence", "embedded commands",
        ):
            if concept not in boundary_text:
                errors.append(f"agentic_contract safety_boundaries do not cover {concept!r}")
    fixed_version_policy = contract.get("fixed_version_policy")
    if not isinstance(fixed_version_policy, dict) or set(fixed_version_policy) != {
        "allowed_sources",
        "require_source_record",
        "when_unknown",
    }:
        errors.append("agentic_contract has invalid fixed_version_policy")
    else:
        if not _unique_nonempty_string_list(fixed_version_policy.get("allowed_sources")):
            errors.append("agentic_contract fixed_version_policy has invalid allowed_sources")
        if fixed_version_policy.get("require_source_record") is not True:
            errors.append("agentic_contract fixed_version_policy must require a source record")
        when_unknown = fixed_version_policy.get("when_unknown")
        if not isinstance(when_unknown, str) or not when_unknown.strip():
            errors.append("agentic_contract fixed_version_policy has invalid when_unknown")
        else:
            lowered = when_unknown.lower()
            if (
                "do not" not in lowered
                or not all(term in lowered for term in ("invent", "infer", "guess"))
                or "triage.md" not in lowered
            ):
                errors.append(
                    "agentic_contract fixed_version_policy when_unknown must prohibit invention and require TRIAGE.md"
                )

    target_hints = payload.get("ecosystem_target_hints")
    if not isinstance(target_hints, dict):
        errors.append("ecosystem_target_hints must be an object")
    else:
        actual = set(target_hints)
        if actual != INFERRED_ECOSYSTEMS:
            missing = sorted(INFERRED_ECOSYSTEMS - actual)
            extra = sorted(actual - INFERRED_ECOSYSTEMS)
            errors.append(
                f"ecosystem_target_hints must exactly cover inferred ecosystems: missing={missing}, extra={extra}"
            )
        for ecosystem, hints in target_hints.items():
            prefix = f"ecosystem_target_hints {ecosystem!r}"
            if not isinstance(hints, dict) or set(hints) != {
                "file_globs",
                "target_kinds",
                "safe_edit_intent",
            }:
                errors.append(f"{prefix} must contain file_globs, target_kinds, and safe_edit_intent")
                continue
            if not _unique_nonempty_string_list(hints.get("file_globs")):
                errors.append(f"{prefix} has invalid file_globs")
            elif any(
                "\\" in glob
                or ":" in glob
                or PurePosixPath(glob).is_absolute()
                or ".." in PurePosixPath(glob).parts
                for glob in hints["file_globs"]
            ):
                errors.append(f"{prefix} contains an unsafe file glob")
            kinds = hints.get("target_kinds")
            if not _nonempty_string_list(kinds) or any(
                kind not in AGENTIC_TARGET_KIND_VALUES for kind in kinds
            ):
                errors.append(f"{prefix} has invalid target_kinds")
            elif ecosystem in VENDOR_CONTROLLED_ECOSYSTEMS and "source_code" in kinds:
                errors.append(f"{prefix} must not direct agents to edit vendor-controlled source")
            if not isinstance(hints.get("safe_edit_intent"), str) or not hints["safe_edit_intent"].strip():
                errors.append(f"{prefix} has invalid safe_edit_intent")
    return errors


def _agentic_archetype_errors(
    archetype_id: object, archetype: object, contract: object
) -> list[str]:
    prefix = f"archetype {archetype_id!r}"
    if not isinstance(archetype_id, str) or not isinstance(archetype, dict):
        return [f"{prefix} cannot carry agentic actions"]
    actions = archetype.get("agentic_actions")
    if not isinstance(actions, list) or not actions:
        return [f"{prefix} has invalid agentic_actions: expected a nonempty action list"]

    errors: list[str] = []
    phases: list[str] = []
    phase_contracts = contract.get("phase_contracts") if isinstance(contract, dict) else {}
    for position, action in enumerate(actions):
        action_prefix = f"{prefix} agentic_actions[{position}]"
        if not isinstance(action, dict):
            errors.append(f"{action_prefix} must be an object")
            continue
        if set(action) != set(AGENTIC_ACTION_FIELDS):
            errors.append(f"{action_prefix} fields do not match the action contract")
            continue
        action_id = action.get("id")
        if not isinstance(action_id, str) or re.fullmatch(r"[a-z0-9][a-z0-9._-]*", action_id) is None:
            errors.append(f"{action_prefix} has invalid id")
        phase = action.get("phase")
        if phase not in AGENTIC_PHASES:
            errors.append(f"{action_prefix} has unsupported phase {phase!r}")
        else:
            phases.append(phase)
            expected_id = f"{archetype_id}.{phase}"
            if action_id != expected_id:
                errors.append(f"{action_prefix} id must be {expected_id!r}")
        source_field = action.get("source_field")
        if source_field not in ARCHETYPE_LIST_FIELDS:
            errors.append(f"{action_prefix} has unsupported source_field {source_field!r}")
        elif not _nonempty_string_list(archetype.get(source_field)):
            errors.append(f"{action_prefix} source_field {source_field!r} is not resolvable")
        if action.get("operation") not in AGENTIC_OPERATION_VALUES:
            errors.append(f"{action_prefix} has invalid operation")
        target_kinds = action.get("target_kinds")
        if not _unique_nonempty_string_list(target_kinds) or any(
            target_kind not in AGENTIC_TARGET_KIND_VALUES for target_kind in (target_kinds or [])
        ):
            errors.append(f"{action_prefix} has invalid target_kinds")
        elif phase == "triage" and "triage_report" not in target_kinds:
            errors.append(f"{action_prefix} must target triage_report")
        elif phase in {"mitigate", "remediate"} and not (
            set(target_kinds) - {"test", "documentation", "triage_report"}
        ):
            errors.append(f"{action_prefix} has no mutable implementation target")
        phase_policy = phase_contracts.get(phase) if isinstance(phase_contracts, dict) else None
        if isinstance(phase_policy, dict) and (
            source_field != phase_policy.get("source_field")
            or action.get("operation") != phase_policy.get("operation")
        ):
            errors.append(f"{action_prefix} does not match its phase contract")

    if phases != list(AGENTIC_PHASES):
        errors.append(f"{prefix} agentic_actions must contain all seven supported phases in order")
    return errors


def archetype_contract_errors(payload: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if payload.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    definitions = payload.get("archetypes")
    if not isinstance(definitions, dict) or not definitions:
        return [*errors, "archetypes must be a nonempty object"]
    default = payload.get("default_archetype")
    if not isinstance(default, str) or default not in definitions:
        errors.append("default_archetype is not present in archetypes")

    errors.extend(_agentic_header_errors(payload))
    action_owners: dict[str, list[str]] = {}
    for archetype_id, archetype in definitions.items():
        errors.extend(_archetype_definition_errors(archetype_id, archetype))
        errors.extend(
            _agentic_archetype_errors(archetype_id, archetype, payload.get("agentic_contract"))
        )
        if isinstance(archetype_id, str) and isinstance(archetype, dict):
            for action in archetype.get("agentic_actions") or []:
                if isinstance(action, dict) and isinstance(action.get("id"), str):
                    action_owners.setdefault(action["id"], []).append(archetype_id)
    for action_id, owners in sorted(action_owners.items()):
        if len(owners) > 1:
            errors.append(f"agentic action id {action_id!r} is not globally unique: {owners}")
    target_hints = payload.get("ecosystem_target_hints")
    if isinstance(target_hints, dict):
        for archetype_id, archetype in definitions.items():
            if not isinstance(archetype_id, str) or not isinstance(archetype, dict):
                continue
            for action in archetype.get("agentic_actions") or []:
                if not isinstance(action, dict):
                    continue
                phase = str(action.get("phase") or "")
                raw_targets = set(action.get("target_kinds") or [])
                for ecosystem, hint in target_hints.items():
                    if not isinstance(hint, dict):
                        continue
                    effective = raw_targets & set(hint.get("target_kinds") or [])
                    if phase == "triage" and "triage_report" in raw_targets:
                        effective.add("triage_report")
                    if not effective:
                        errors.append(
                            f"agentic action {action.get('id')!r} has no effective target for ecosystem {ecosystem!r}"
                        )
    return errors


def valid_archetype_ids(payload: dict[str, Any]) -> set[str]:
    definitions = payload.get("archetypes")
    if not isinstance(definitions, dict):
        return set()
    valid: set[str] = set()
    for archetype_id, archetype in definitions.items():
        if not _archetype_definition_errors(archetype_id, archetype):
            valid.add(archetype_id)
    return valid


def valid_agentic_archetype_ids(payload: dict[str, Any]) -> set[str]:
    definitions = payload.get("archetypes")
    if not isinstance(definitions, dict) or _agentic_header_errors(payload):
        return set()
    valid = {
        archetype_id
        for archetype_id, archetype in definitions.items()
        if isinstance(archetype_id, str)
        and not _archetype_definition_errors(archetype_id, archetype)
        and not _agentic_archetype_errors(
            archetype_id, archetype, payload.get("agentic_contract")
        )
    }
    action_owners: dict[str, set[str]] = {}
    for archetype_id, archetype in definitions.items():
        if not isinstance(archetype_id, str) or not isinstance(archetype, dict):
            continue
        for action in archetype.get("agentic_actions") or []:
            if isinstance(action, dict) and isinstance(action.get("id"), str):
                action_owners.setdefault(action["id"], set()).add(archetype_id)
    for owners in action_owners.values():
        if len(owners) > 1:
            valid.difference_update(owners)
    return valid


def load_archetypes(path: Path) -> tuple[dict[str, Any], dict[str, list[str]]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    errors = archetype_contract_errors(payload)
    if errors:
        raise ValueError(f"invalid remediation archetypes in {path}: " + "; ".join(errors))
    mapping: dict[str, list[str]] = {}
    for archetype_id, archetype in payload["archetypes"].items():
        for cwe in archetype.get("matching_cwes") or archetype.get("cwes") or []:
            families = mapping.setdefault(str(cwe).upper(), [])
            if archetype_id not in families:
                families.append(archetype_id)
    return payload, mapping


KEYWORD_ARCHETYPES: list[tuple[str, tuple[str, ...]]] = [
    (
        "command_code_injection",
        (
            "command injection",
            "os command",
            "shell injection",
            "code injection",
            "remote code execution",
            "execute arbitrary code",
            "arbitrary code execution",
        ),
    ),
    ("sql_query_injection", ("sql injection", "sqli")),
    ("unsafe_deserialization", ("deserialization of untrusted", "unsafe deserialization")),
    ("authentication_bypass", ("authentication bypass", "improper authentication")),
    ("authorization_idor", ("missing authorization", "improper authorization", "idor")),
    ("path_traversal_file_handling", ("path traversal", "directory traversal", "arbitrary file")),
    ("ssrf", ("server-side request forgery", "ssrf")),
    ("cross_site_scripting", ("cross-site scripting", " xss ")),
    ("xxe", ("external entity", " xxe ")),
    ("http_request_smuggling", ("request smuggling",)),
    ("use_after_free", ("use-after-free", "use after free", "double free")),
    ("memory_corruption", ("buffer overflow", "out-of-bounds", "memory corruption", "integer overflow")),
    ("resource_exhaustion_dos", ("denial of service", "resource consumption", "infinite loop")),
    ("crypto_certificate_validation", ("certificate validation", "cryptographic", "signature verification")),
    ("information_disclosure", ("information disclosure", "information exposure", "sensitive information")),
    ("privilege_escalation", ("privilege escalation", "elevation of privilege")),
    ("prototype_pollution", ("prototype pollution",)),
    (
        "csrf_state_change",
        ("cross-site request forgery", " csrf ", "clickjacking", "ui redress"),
    ),
    (
        "session_lifecycle",
        ("session fixation", "session expiration", "password recovery"),
    ),
    (
        "insecure_default_configuration",
        ("insecure default", "default configuration", "default credential"),
    ),
    (
        "input_validation_boundary",
        ("improper input validation", "open redirect", "unvalidated redirect"),
    ),
]


def _mapped_families(mapping: dict[str, list[str] | str], cwe: str) -> list[str]:
    value = mapping.get(cwe, [])
    return [value] if isinstance(value, str) else list(value)


def choose_archetypes(
    cwes: list[str], summary: str, mapping: dict[str, list[str] | str], default: str
) -> list[str]:
    cwe_families: set[str] = set()
    for cwe in cwes:
        cwe_families.update(_mapped_families(mapping, cwe))
    candidates = set(cwe_families)
    # CWE evidence is authoritative for family composition. Keyword inference
    # is a fallback only when no CWE maps; mixing it into mapped records turns
    # impact phrases such as "remote code execution" into false injection
    # families for memory-safety defects.
    if not cwe_families:
        available = {
            family for value in mapping.values() for family in ([value] if isinstance(value, str) else value)
        }
        lowered = f" {summary.lower()} "
        keyword_candidates = {
            archetype_id
            for archetype_id, needles in KEYWORD_ARCHETYPES
            if archetype_id in available and any(needle in lowered for needle in needles)
        }
        precedence = {archetype_id: position for position, archetype_id in enumerate(ARCHETYPE_RISK_PRECEDENCE)}
        if keyword_candidates:
            candidates.add(
                min(
                    keyword_candidates,
                    key=lambda archetype_id: (precedence.get(archetype_id, len(precedence)), archetype_id),
                )
            )
    if not candidates:
        return [default]
    candidates.discard(default)
    precedence = {archetype_id: position for position, archetype_id in enumerate(ARCHETYPE_RISK_PRECEDENCE)}
    return sorted(candidates, key=lambda archetype_id: (precedence.get(archetype_id, len(precedence)), archetype_id))


def choose_archetype(cwes: list[str], summary: str, mapping: dict[str, list[str] | str], default: str) -> str:
    """Backward-compatible primary-family helper."""
    return choose_archetypes(cwes, summary, mapping, default)[0]


def normalized_tokens(value: object) -> set[str]:
    return {token for token in re.findall(r"[a-z0-9]+", unquote(str(value or "")).lower()) if token}


def infer_ecosystem(products: list[dict[str, str]], summary: str) -> str:
    # NVD configurations frequently list an OS CPE before the vulnerable
    # application. Taxonomy follows the first application CPE when one exists,
    # while retaining the first product as the fallback for OS/firmware CVEs.
    primary = next((entry for entry in products if str(entry.get("part") or "").lower() == "a"), None)
    primary = primary or (products[0] if products else {})
    part = str(primary.get("part") or "").lower()
    vendor_tokens = normalized_tokens(primary.get("vendor"))
    product_tokens = normalized_tokens(primary.get("product"))
    summary_tokens = normalized_tokens(summary)
    primary_tokens = vendor_tokens | product_tokens

    if vendor_tokens == {"linux"} and {"linux", "kernel"} <= product_tokens:
        return "linux/kernel"
    if "microsoft" in vendor_tokens or "windows" in product_tokens:
        return "windows/system"
    if "apple" in vendor_tokens:
        return "apple/platform"
    if primary_tokens & {"chrome", "chromium", "firefox", "webkit"}:
        return "browser"
    if "wordpress" in primary_tokens:
        return "php/wordpress"
    if primary_tokens & {"nodejs", "npm", "javascript"} or {"node", "js"} <= primary_tokens:
        return "javascript/npm"
    if primary_tokens & {"python", "pypi", "pip"}:
        return "python/pypi"
    if (
        primary_tokens & {"java", "maven", "log4j", "log4j2"}
        or {"spring", "framework"} <= primary_tokens
        or ("apache" in vendor_tokens and bool(product_tokens & {"log4j", "log4j2"}))
    ):
        return "java/maven"
    if part == "o":
        return "operating-system"
    if part == "h":
        return "hardware/firmware"

    # Description inference is a fallback only when the primary CPE does not
    # identify a platform/package family. Exact tokens prevent `ios` from
    # matching Nagios or BIOS, and a primary Cisco IOS CPE has already returned
    # as an operating system above.
    if {"linux", "kernel"} <= summary_tokens:
        return "linux/kernel"
    if "microsoft" in summary_tokens or "windows" in summary_tokens:
        return "windows/system"
    apple_products = {"ios", "ipados", "macos", "watchos", "tvos", "iphone"}
    if "apple" in summary_tokens and bool(summary_tokens & apple_products):
        return "apple/platform"
    if summary_tokens & {"chrome", "chromium", "firefox", "webkit"}:
        return "browser"
    if "wordpress" in summary_tokens:
        return "php/wordpress"
    if summary_tokens & {"nodejs", "npm", "javascript"} or {"node", "js"} <= summary_tokens:
        return "javascript/npm"
    if summary_tokens & {"python", "pypi", "pip"}:
        return "python/pypi"
    if summary_tokens & {"java", "maven", "log4j", "log4j2"} or {
        "spring",
        "framework",
    } <= summary_tokens:
        return "java/maven"
    return "software/application"


def display_product(products: list[dict[str, str]]) -> str:
    usable = [
        product
        for product in products
        if normalize_space(product.get("product")).lower() not in {"", "*", "-", "n/a", "na", "unknown"}
    ]
    if not usable:
        return ""

    # NVD configurations can list a platform CPE before the vulnerable
    # application. Prefer the application identity for a human-facing title,
    # matching the catalog's ecosystem-selection behavior.
    first = next(
        (product for product in usable if normalize_space(product.get("part")).lower() == "a"),
        usable[0],
    )
    vendor = normalize_space(first.get("vendor")).lower()
    product = normalize_space(first.get("product")).lower()
    values = []
    if vendor not in {"", "*", "-", "n/a", "na", "unknown"} and vendor != product:
        values.append(vendor)
    values.append(product)
    text = " ".join(value.replace("_", " ") for value in values)
    return normalize_space(text.title(), limit=72)


def summary_product(summary: str) -> str:
    """Return a conservative product label from a product-first source description."""

    text = normalize_space(summary)
    if not text:
        return ""

    wordpress = re.match(
        r"^(?:the\s+)?(.+?)\s+(?:plugin\s+for\s+wordpress|wordpress\s+plugin)\b",
        text,
        flags=re.I,
    )
    if wordpress:
        candidate = normalize_space(wordpress.group(1))
        # WordPress names often pair a concise brand with a long marketing
        # subtitle. Keep the short side without guessing from later prose.
        parts = [
            normalize_space(part)
            for part in re.split(r"\s+(?:[-–—\ufffd]|\|)\s+", candidate)
            if normalize_space(part)
        ]
        if len(parts) > 1:
            if len(parts[0]) <= 72:
                candidate = parts[0]
            elif len(parts[-1]) <= 72:
                candidate = parts[-1]
        return normalize_space(candidate, limit=72)

    boundary = re.search(
        r"\s+(?:"
        r"versions?\b|v(?=\d+\.)|(?=\d+\.\d)|before\b|prior\s+to\b|through\b|up\s+to\b|"
        r"[<>]=?\s*\d|contains?\b|is\s+vulnerable\b|are\s+vulnerable\b|allows?\b|"
        r"includes?\b|fails?\b|has\b|have\b|suffers?\b|exposes?\b|does\s+not\b|"
        r"provides?\b|describes?\b"
        r")",
        text,
        flags=re.I,
    )
    if not boundary:
        return ""
    candidate = re.sub(r"^the\s+", "", text[: boundary.start()], flags=re.I)
    candidate = normalize_space(candidate.strip(" ,;:[]{}"))
    lowered = candidate.lower()
    generic_leads = (
        "a ",
        "an ",
        "affected ",
        "certain ",
        "cross-site ",
        "directory traversal ",
        "improper ",
        "in ",
        "incorrect ",
        "insecure ",
        "insufficient ",
        "missing ",
        "multiple ",
        "os command ",
        "path traversal ",
        "sql injection ",
        "stack-based ",
        "unauthenticated ",
        "unrestricted ",
        "versions of ",
    )
    if (
        not candidate
        or len(candidate) > 120
        or "vulnerability" in lowered
        or "vulnerabilities" in lowered
        or lowered.startswith(generic_leads)
        or lowered
        in {
            "a",
            "an",
            "application",
            "affected product",
            "certain products",
            "product",
            "software",
            "the application",
            "the product",
        }
    ):
        return ""
    return normalize_space(candidate, limit=72)


def title_excerpt(value: object, *, limit: int = 140) -> str:
    """Clip source text at a word boundary without manufacturing a product name."""

    text = normalize_space(value)
    if len(text) <= limit:
        return text.rstrip(" .")
    prefix = text[: max(1, limit - 3)].rstrip()
    boundary = prefix.rfind(" ")
    if boundary >= max(20, limit // 2):
        prefix = prefix[:boundary].rstrip(" ,;:-")
    return prefix + "..."


def candidate_title(cve_id: str, summary: str, products: list[dict[str, str]], kev: dict[str, Any] | None) -> str:
    if kev and kev.get("vulnerabilityName"):
        return normalize_space(kev["vulnerabilityName"], limit=140)
    sentence = re.split(r"(?<=[.!?])\s+", summary, maxsplit=1)[0]
    sentence = re.sub(rf"^{re.escape(cve_id)}\s*[:—-]?\s*", "", sentence, flags=re.I)
    if sentence.startswith("No description is present in the NVD record") or sentence.lower().startswith(
        ("affected product", "the affected product")
    ):
        return f"{cve_id} vulnerability"
    if 20 <= len(sentence) <= 140:
        return sentence.rstrip(" .")
    product = display_product(products) or summary_product(sentence)
    if product:
        return normalize_space(f"{product} security vulnerability", limit=140)
    if sentence:
        return title_excerpt(sentence, limit=140)
    return f"{cve_id} vulnerability"


def normalize_kev(item: dict[str, Any] | None) -> dict[str, Any] | None:
    if not item:
        return None
    return {
        "date_added": item.get("dateAdded"),
        "due_date": item.get("dueDate"),
        "vendor_project": item.get("vendorProject"),
        "product": item.get("product"),
        "vulnerability_name": item.get("vulnerabilityName"),
        "required_action": item.get("requiredAction"),
        "known_ransomware_campaign_use": item.get("knownRansomwareCampaignUse"),
        "notes": item.get("notes"),
        "cwes": item.get("cwes") or [],
        "source": CISA_KEV_URL,
    }


def frontmatter_scalar(frontmatter: str, pattern: re.Pattern[str]) -> str:
    match = pattern.search(frontmatter)
    if not match:
        return ""
    value = match.group(1).strip()
    if value.startswith('"') and value.endswith('"'):
        try:
            parsed = json.loads(value)
            return normalize_space(parsed)
        except json.JSONDecodeError:
            pass
    return normalize_space(value.strip("\"'"))


def bounded_frontmatter_scalar(
    frontmatter: str,
    pattern: re.Pattern[str],
    *,
    field: str,
    path: Path,
    limit: int,
) -> str:
    value = frontmatter_scalar(frontmatter, pattern)
    if len(value) > limit:
        raise ValueError(
            f"frontmatter {field} exceeds {limit} characters: {path}"
        )
    return value


def frontmatter_iso_date(
    frontmatter: str,
    pattern: re.Pattern[str],
    *,
    field: str,
    path: Path,
) -> str:
    value = frontmatter_scalar(frontmatter, pattern)
    if not value:
        return ""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError(f"frontmatter {field} must be an ISO date (YYYY-MM-DD): {path}")
    try:
        date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(
            f"frontmatter {field} must be a valid ISO date (YYYY-MM-DD): {path}"
        ) from exc
    return value


def frontmatter_boolean(
    frontmatter: str,
    pattern: re.Pattern[str],
    *,
    field: str,
    path: Path,
) -> bool | None:
    value = frontmatter_scalar(frontmatter, pattern).casefold()
    if not value:
        return None
    if value not in {"true", "false"}:
        raise ValueError(f"frontmatter {field} must be true or false: {path}")
    return value == "true"


def markdown_inventory(content_dir: Path) -> dict[str, list[ExistingRecipe]]:
    inventory: dict[str, list[ExistingRecipe]] = {}
    # Historical static recipes live in a rendered subdirectory while the
    # immediate files remain catalog/editorial input only.
    for path in sorted(content_dir.rglob("*.md")):
        text = path.read_text(encoding="utf-8", errors="replace")
        frontmatter = FRONTMATTER_RE.match(text)
        if not frontmatter:
            continue
        body = frontmatter.group("body")
        cve_match = FRONTMATTER_CVE_RE.search(body)
        if not cve_match:
            continue
        maturity = frontmatter_scalar(body, FRONTMATTER_MATURITY_RE).lower()
        title = bounded_frontmatter_scalar(
            body,
            FRONTMATTER_TITLE_RE,
            field="title",
            path=path,
            limit=MAX_FRONTMATTER_TITLE_CHARS,
        )
        description = bounded_frontmatter_scalar(
            body,
            FRONTMATTER_DESCRIPTION_RE,
            field="description",
            path=path,
            limit=MAX_FRONTMATTER_DESCRIPTION_CHARS,
        )
        author = bounded_frontmatter_scalar(
            body,
            FRONTMATTER_AUTHOR_RE,
            field="author",
            path=path,
            limit=MAX_FRONTMATTER_AUTHOR_CHARS,
        )
        published_date = frontmatter_iso_date(
            body,
            FRONTMATTER_DATE_RE,
            field="date",
            path=path,
        )
        lastmod = frontmatter_iso_date(
            body,
            FRONTMATTER_LASTMOD_RE,
            field="lastmod",
            path=path,
        )
        model = bounded_frontmatter_scalar(
            body,
            FRONTMATTER_MODEL_RE,
            field="model",
            path=path,
            limit=MAX_FRONTMATTER_MODEL_CHARS,
        )
        ai_enrichment_review_status = bounded_frontmatter_scalar(
            body,
            FRONTMATTER_AI_ENRICHMENT_REVIEW_STATUS_RE,
            field="ai_enrichment_review_status",
            path=path,
            limit=MAX_FRONTMATTER_AI_ENRICHMENT_REVIEW_STATUS_CHARS,
        ).casefold()
        if (
            ai_enrichment_review_status
            and ai_enrichment_review_status not in AI_ENRICHMENT_REVIEW_STATUSES
        ):
            raise ValueError(
                "frontmatter ai_enrichment_review_status must be one of "
                f"{sorted(AI_ENRICHMENT_REVIEW_STATUSES)}: {path}"
            )
        severity = frontmatter_scalar(body, FRONTMATTER_SEVERITY_RE).casefold()
        if severity and severity not in SEVERITY_RANK:
            raise ValueError(
                f"frontmatter severity must be low, medium, high, or critical: {path}"
            )
        kev = frontmatter_boolean(
            body,
            FRONTMATTER_KEV_RE,
            field="kev",
            path=path,
        )
        content_markdown = text[frontmatter.end() :].strip() if maturity == "stable" else ""
        if len(content_markdown.encode("utf-8")) > MAX_STABLE_MARKDOWN_BYTES:
            raise ValueError(
                f"stable Markdown override exceeds {MAX_STABLE_MARKDOWN_BYTES} bytes: {path}"
            )
        cve = cve_match.group(1).upper()
        inventory.setdefault(cve, []).append(
            ExistingRecipe(
                cve=cve,
                path=path.relative_to(ROOT).as_posix(),
                maturity=maturity,
                title=title,
                content_markdown=content_markdown,
                description=description,
                author=author,
                date=published_date,
                lastmod=lastmod,
                model=model,
                ai_enrichment_review_status=ai_enrichment_review_status,
                severity=severity,
                kev=kev,
            )
        )
    return inventory


def serialize_markdown_recipe(recipe: ExistingRecipe) -> dict[str, str]:
    result = {
        "cve": recipe.cve,
        "path": recipe.path,
        "maturity": recipe.maturity,
        "title": recipe.title,
    }
    for field in (
        "description",
        "author",
        "date",
        "lastmod",
        "model",
        "ai_enrichment_review_status",
    ):
        value = getattr(recipe, field)
        if value:
            result[field] = value
    if recipe.maturity == "stable":
        result["content_markdown"] = recipe.content_markdown
    return result


def markdown_metadata_drift_entries(
    record: dict[str, Any], recipes: Iterable[ExistingRecipe]
) -> list[dict[str, Any]]:
    """Compare stable Markdown severity/KEV against a FINAL catalog record.

    The catalog record wins: this function never mutates ``record`` and never
    raises. Invalid frontmatter is rejected earlier by ``markdown_inventory``.
    Record KEV uses identity ``is True`` so a string ``"true"`` or ``null``
    coerces to False.
    """
    entries: list[dict[str, Any]] = []
    cve = str(record.get("cve") or "").upper()
    catalog_severity = str(record.get("severity") or "").strip().casefold()
    catalog_kev = record.get("kev") is True
    for recipe in recipes:
        if recipe.maturity != "stable":
            continue
        if recipe.severity and recipe.severity != catalog_severity:
            entries.append(
                {
                    "cve": cve,
                    "path": recipe.path,
                    "field": "severity",
                    "markdown": recipe.severity,
                    "catalog": catalog_severity,
                }
            )
        if recipe.kev is not None and recipe.kev != catalog_kev:
            entries.append(
                {
                    "cve": cve,
                    "path": recipe.path,
                    "field": "kev",
                    "markdown": recipe.kev,
                    "catalog": catalog_kev,
                }
            )
    return entries


def sort_markdown_metadata_drift(entries: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(entries, key=lambda entry: (entry["cve"], entry["path"], entry["field"]))


def distinct_markdown_drift_cves(entries: Iterable[dict[str, Any]]) -> list[str]:
    return sorted({str(entry["cve"]) for entry in entries})


def format_markdown_drift_cap_error(cves: list[str], cap: int) -> str:
    shown = cves[:10]
    ids = ", ".join(shown)
    extra = len(cves) - 10
    if extra > 0:
        ids += f", ... (+{extra} more)"
    return (
        f"markdown metadata drift on {len(cves)} distinct CVEs exceeds "
        f"MARKDOWN_DRIFT_CAP {cap}: {ids}"
    )


def enforce_markdown_drift_cap(entries: list[dict[str, Any]]) -> None:
    """Fail closed when distinct final-record drifting CVEs exceed the cap.

    Reads ``MARKDOWN_DRIFT_CAP`` at call time so tests can monkeypatch it.
    """
    cap = MARKDOWN_DRIFT_CAP
    cves = distinct_markdown_drift_cves(entries)
    if len(cves) > cap:
        raise ValueError(format_markdown_drift_cap_error(cves, cap))


def _format_drift_scalar(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def format_markdown_drift_warning(cve: str, entries: list[dict[str, Any]]) -> str:
    parts = [
        (
            f"{entry['field']} markdown={_format_drift_scalar(entry['markdown'])} "
            f"catalog={_format_drift_scalar(entry['catalog'])} ({entry['path']})"
        )
        for entry in entries
    ]
    joined = "; ".join(parts)
    return (
        f"::warning::Markdown metadata drift on {cve}: {joined}; "
        "catalog value published"
    )


def emit_markdown_drift_warnings(entries: list[dict[str, Any]]) -> None:
    grouped: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()
    for entry in entries:
        grouped.setdefault(str(entry["cve"]), []).append(entry)
    for cve, group in grouped.items():
        print(format_markdown_drift_warning(cve, group), flush=True)


def classify_cve_exclusion(
    cve: dict[str, Any],
    start_date: date,
    end_date: date,
) -> tuple[str, Any] | None:
    """Return (reason, upstream value) when an NVD CVE is out of catalog scope.

    The three legitimate in-window departures are rejected status, every
    NVD-supplied CVSS observation below 4.0, and a published date that no
    longer sits inside the rolling window. Invalid IDs and unparseable
    dates are not classified; ``normalize_cve`` still drops those rows.
    """
    cve_id = str(cve.get("id") or "").upper()
    if not re.fullmatch(r"CVE-\d{4}-\d+", cve_id):
        return None
    status = str(cve.get("vulnStatus") or "")
    if status.lower() in {"reject", "rejected"}:
        return REMOVAL_REASON_REJECTED, status
    try:
        published = parse_date(str(cve.get("published") or ""))
    except ValueError:
        return None
    if published < start_date or published > end_date:
        return REMOVAL_REASON_PUBLISHED, published.isoformat()
    if selected_metric(extract_metrics(cve)) is None:
        scores = [metric.score for metric in extract_metrics(cve)]
        return REMOVAL_REASON_RESCORED, max(scores) if scores else None
    return None


def previous_catalog_record_ids(output_dir: Path) -> set[str]:
    """CVE IDs from the catalog already on disk, before this run overwrites it."""
    try:
        manifest_path = _existing_catalog_file(output_dir, "manifest.json")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError):
        return set()
    if not isinstance(manifest, dict):
        return set()
    complete = manifest.get("complete_index")
    partitions = complete.get("partitions") if isinstance(complete, dict) else None
    if not isinstance(partitions, list):
        return set()
    ids: set[str] = set()
    for entry in partitions:
        if not isinstance(entry, dict):
            continue
        rel = entry.get("path")
        if not isinstance(rel, str) or not rel:
            continue
        try:
            path = _existing_catalog_file(output_dir, rel)
            index = json.loads(gzip.decompress(path.read_bytes()))
        except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError):
            continue
        records = index.get("records") if isinstance(index, dict) else None
        if not isinstance(records, list):
            continue
        for record in records:
            ident = record.get("cve") if isinstance(record, dict) else None
            if isinstance(ident, str) and ident.strip():
                ids.add(ident.strip().upper())
    return ids


def note_cve_exclusion(
    cve: dict[str, Any],
    *,
    previous_ids: set[str],
    exclusions: dict[str, dict[str, Any]],
    start_date: date,
    end_date: date,
) -> None:
    cve_id = str(cve.get("id") or "").upper()
    if cve_id not in previous_ids or cve_id in exclusions:
        return
    classified = classify_cve_exclusion(cve, start_date, end_date)
    if classified is None:
        return
    reason, upstream = classified
    exclusions[cve_id] = {"cve": cve_id, "reason": reason, "upstream": upstream}


def record_removals_for_catalog(
    previous_ids: set[str],
    kept_ids: set[str],
    exclusions: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Removal entries for IDs that left the catalog with a classified reason."""
    return [
        exclusions[cve_id]
        for cve_id in sorted(previous_ids - kept_ids)
        if cve_id in exclusions
    ]


def write_record_removals_sidecar(
    path: Path,
    removals: list[dict[str, Any]],
    *,
    output_dir: Path,
    dry_run: bool = False,
) -> None:
    """Write removal entries outside the published catalog tree.

    The published manifest contract must stay byte-for-byte unchanged, so this
    sidecar is never written under ``output_dir``.
    """
    dest = path.resolve()
    root = output_dir.resolve()
    if dest == root or root in dest.parents:
        raise ValueError(
            f"record-removals sidecar {dest} must be outside catalog output "
            f"directory {root}"
        )
    if dry_run:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(removals, indent=2, sort_keys=True) + "\n"
    temporary = dest.with_suffix(dest.suffix + ".tmp")
    temporary.write_text(payload, encoding="utf-8")
    os.replace(temporary, dest)


def apply_markdown_inventory(
    record: dict[str, Any], recipes: list[ExistingRecipe]
) -> dict[str, Any]:
    """Attach current Markdown metadata without changing normalized source facts."""
    stable_recipes = [recipe for recipe in recipes if recipe.maturity == "stable"]
    if stable_recipes:
        record.pop("ai_enrichment", None)
    record["recipe_kind"] = (
        "markdown-override" if stable_recipes else "markdown-draft" if recipes else "composed"
    )
    record["markdown"] = [serialize_markdown_recipe(recipe) for recipe in recipes]
    record["quality"] = "curated" if stable_recipes else "metadata-backed"
    return record


def normalize_cve(
    cve: dict[str, Any],
    *,
    start_date: date,
    end_date: date,
    kev_map: dict[str, dict[str, Any]],
    cwe_mapping: dict[str, list[str] | str],
    default_archetype: str,
    existing: dict[str, list[ExistingRecipe]],
) -> dict[str, Any] | None:
    cve_id = str(cve.get("id") or "").upper()
    if not re.fullmatch(r"CVE-\d{4}-\d+", cve_id):
        return None
    if classify_cve_exclusion(cve, start_date, end_date) is not None:
        return None
    try:
        published = parse_date(str(cve.get("published") or ""))
    except ValueError:
        return None
    if published < start_date or published > end_date:
        return None

    metrics = extract_metrics(cve)
    selected = selected_metric(metrics)
    if selected is None:
        return None

    summary = english_description(cve)
    cwes = extract_cwes(cve)
    products, product_match_count = extract_products(cve)
    affected_data, affected_data_count = extract_affected_data(cve)
    if not products and affected_data:
        products = affected_data_product_rows(affected_data)
        product_match_count = affected_data_count
    products_stored = len(products)
    references = extract_references(cve)
    kev_item = kev_map.get(cve_id)
    recipe_files = existing.get(cve_id, [])
    selected_archetypes = choose_archetypes(cwes, summary, cwe_mapping, default_archetype)
    archetype = selected_archetypes[0]
    record = {
        "cve": cve_id,
        "title": candidate_title(cve_id, summary, products, kev_item),
        "summary": summary,
        "published": published.isoformat(),
        "last_modified": normalize_space(cve.get("lastModified"), limit=64),
        "status": normalize_space(cve.get("vulnStatus"), limit=64),
        "source_identifier": normalize_space(cve.get("sourceIdentifier"), limit=160),
        "severity": selected.severity,
        "score": selected.score,
        "cvss_version": selected.version,
        "vector": selected.vector,
        "metric_source": selected.source,
        "metric_type": selected.metric_type,
        "metrics": [asdict(metric) for metric in metrics[:4]],
        "cwes": cwes,
        "products": products,
        "product_match_count": product_match_count,
        "products_stored": products_stored,
        "products_truncated": product_match_count > products_stored,
        "affected_data": affected_data,
        "affected_data_count": affected_data_count,
        "affected_data_stored": len(affected_data),
        "affected_data_truncated": affected_data_count > len(affected_data),
        "references": references,
        "kev": bool(kev_item),
        "kev_details": normalize_kev(kev_item),
        "ecosystem": infer_ecosystem(products, summary),
        "archetype": archetype,
        "archetypes": selected_archetypes,
        "nvd_url": f"{NVD_DETAIL_ROOT}/{cve_id}",
    }
    return apply_markdown_inventory(record, recipe_files)


def cve_shard(record: dict[str, Any]) -> str:
    match = re.fullmatch(r"CVE-(\d{4})-(\d+)", record["cve"])
    if not match:
        raise ValueError(f"invalid CVE ID in normalized record: {record['cve']}")
    year, sequence = match.groups()
    bucket = int(sequence) // 1000
    return f"shards/{year}/{bucket:04d}.jsonl.gz"


def stable_markdown_entry(record: dict[str, Any]) -> dict[str, Any] | None:
    cve = str(record.get("cve") or "")
    markdown = record.get("markdown")
    stable = [
        entry
        for entry in markdown
        if isinstance(entry, dict)
        and entry.get("cve") == cve
        and str(entry.get("maturity") or "").lower() == "stable"
    ] if isinstance(markdown, list) else []
    return stable[0] if len(stable) == 1 else None


def record_page_lastmod(record: dict[str, Any]) -> str:
    """Return a truthful editorial, synthesis, or source-fact update date."""

    significant_dates: list[str] = []
    stable = stable_markdown_entry(record)
    if stable:
        reviewed_date = str(stable.get("lastmod") or stable.get("date") or "")
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", reviewed_date):
            try:
                date.fromisoformat(reviewed_date)
            except ValueError:
                reviewed_date = ""
            if reviewed_date:
                significant_dates.append(reviewed_date)
    else:
        enrichment = record.get("ai_enrichment")
        if isinstance(enrichment, dict) and enrichment.get("status") == "complete":
            generated_at = str(enrichment.get("generated_at") or "").strip()
            match = re.match(r"^(\d{4}-\d{2}-\d{2})(?:T|$)", generated_at)
            if match:
                try:
                    date.fromisoformat(match.group(1))
                except ValueError:
                    pass
                else:
                    significant_dates.append(match.group(1))
    if not significant_dates:
        return ""

    source_modified = str(record.get("last_modified") or "").strip()
    source_match = re.match(r"^(\d{4}-\d{2}-\d{2})(?:T|$)", source_modified)
    if source_match:
        try:
            date.fromisoformat(source_match.group(1))
        except ValueError:
            pass
        else:
            significant_dates.append(source_match.group(1))
    return max(significant_dates)


def compact_index_record(record: dict[str, Any], shard: str) -> dict[str, Any]:
    compact = {
        "cve": record["cve"],
        "title": record["title"],
        "severity": record["severity"],
        "score": record["score"],
        "published": record["published"],
        "ecosystem": record["ecosystem"],
        "kev": record["kev"],
        "archetype": record["archetype"],
        "archetypes": record["archetypes"],
        # Authoritative override content is embedded only for stable Markdown.
        "has_markdown": record["recipe_kind"] == "markdown-override",
        "shard": shard,
    }
    reviewed = stable_markdown_entry(record)
    if reviewed:
        page_title = normalize_space(reviewed.get("title"), limit=MAX_FRONTMATTER_TITLE_CHARS)
        page_description = normalize_space(
            reviewed.get("description"),
            limit=MAX_FRONTMATTER_DESCRIPTION_CHARS,
        )
        if page_title:
            compact["page_title"] = page_title
        if page_description:
            compact["page_description"] = page_description
    page_lastmod = record_page_lastmod(record)
    if page_lastmod:
        compact["page_lastmod"] = page_lastmod
    return compact


def is_record_search_indexable(record: dict[str, Any]) -> bool:
    """Return the single source of truth for canonical CVE search eligibility."""

    if record.get("recipe_kind") == "markdown-override":
        return True
    return ai_enrichment_ready_for_authority(record)


def ai_enrichment_human_review_blocked(record: dict[str, Any]) -> bool:
    """Return whether development Markdown explicitly withholds AI authority."""

    markdown = record.get("markdown")
    if not isinstance(markdown, list):
        return False
    return any(
        isinstance(entry, dict)
        and str(entry.get("maturity") or "").strip().casefold() == "development"
        and str(entry.get("ai_enrichment_review_status") or "").strip().casefold()
        == AI_ENRICHMENT_REVIEW_STATUS_HUMAN_DRAFT
        for entry in markdown
    )


def ai_enrichment_ready_for_authority(record: dict[str, Any]) -> bool:
    """Apply both the deterministic evidence gate and explicit human review state."""

    return recipe_ready(
        record.get("ai_enrichment"), record
    ) and not ai_enrichment_human_review_blocked(record)


def search_index_record(record: dict[str, Any]) -> dict[str, Any]:
    """Project one qualified record into the compact search/build surface."""

    product_rows: list[dict[str, str]] = []
    product_seen: set[tuple[str, str]] = set()
    for product in record.get("products") or []:
        if not isinstance(product, dict):
            continue
        vendor = normalize_space(product.get("vendor"), limit=160)
        name = normalize_space(product.get("product"), limit=200)
        identity = (vendor.casefold(), name.casefold())
        if not any(identity) or identity in product_seen:
            continue
        product_rows.append({"vendor": vendor, "product": name})
        product_seen.add(identity)
        if len(product_rows) >= 8:
            break
    compact = {
        "cve": record["cve"],
        "title": record["title"],
        "severity": record["severity"],
        "score": record["score"],
        "published": record["published"],
        "ecosystem": record["ecosystem"],
        "kev": record["kev"] is True,
        "archetypes": list(record.get("archetypes") or []),
        "cwes": list(record.get("cwes") or [])[:12],
        "products": product_rows,
        "qualification": (
            "stable_markdown"
            if record.get("recipe_kind") == "markdown-override"
            else "recipe_ready_ai"
        ),
    }
    reviewed = stable_markdown_entry(record)
    if reviewed:
        page_title = normalize_space(reviewed.get("title"), limit=MAX_FRONTMATTER_TITLE_CHARS)
        page_description = normalize_space(
            reviewed.get("description"),
            limit=MAX_FRONTMATTER_DESCRIPTION_CHARS,
        )
        if page_title:
            compact["page_title"] = page_title
        if page_description:
            compact["page_description"] = page_description
    page_lastmod = record_page_lastmod(record)
    if page_lastmod:
        compact["page_lastmod"] = page_lastmod
    return compact


def browser_index_payload(index_records: list[dict[str, Any]]) -> tuple[bytes, bytes]:
    ecosystems = sorted({str(record["ecosystem"]) for record in index_records})
    archetypes = sorted({family for record in index_records for family in record["archetypes"]})
    ecosystem_indexes = {value: position for position, value in enumerate(ecosystems)}
    archetype_indexes = {value: position for position, value in enumerate(archetypes)}
    records = [
        [
            record["cve"],
            record["title"],
            BROWSER_SEVERITY_CODES[record["severity"]],
            record["score"],
            record["published"],
            ecosystem_indexes[record["ecosystem"]],
            record["kev"],
            [archetype_indexes[family] for family in record["archetypes"]],
            record["has_markdown"],
        ]
        for record in index_records
    ]
    uncompressed = json_bytes(
        {
            "schema_version": 2,
            "severity_codes": {str(code): severity for severity, code in BROWSER_SEVERITY_CODES.items()},
            "fields": BROWSER_INDEX_FIELDS,
            "ecosystems": ecosystems,
            "archetypes": archetypes,
            "records": records,
        }
    )
    return uncompressed, deterministic_gzip(uncompressed)


def hash_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def agentic_recipe_contract_payload(archetypes: dict[str, Any]) -> bytes:
    """Return the canonical shared agent contract without duplicating it per CVE."""
    definitions = archetypes.get("archetypes")
    recipes = {
        str(archetype_id): {
            "agentic_actions": archetype.get("agentic_actions"),
            "instruction_sources": {
                field: archetype.get(field) for field in ARCHETYPE_LIST_FIELDS
            },
        }
        for archetype_id, archetype in sorted(
            definitions.items() if isinstance(definitions, dict) else []
        )
        if isinstance(archetype, dict)
    }
    return json_bytes(
        {
            "agentic_contract": archetypes.get("agentic_contract"),
            "ecosystem_target_hints": archetypes.get("ecosystem_target_hints"),
            "archetypes": recipes,
        }
    )


def count_ecosystem_target_hints(archetypes: dict[str, Any]) -> int:
    target_hints = archetypes.get("ecosystem_target_hints")
    if not isinstance(target_hints, dict):
        return 0
    return sum(1 for hints in target_hints.values() if isinstance(hints, dict))


def catalog_timestamp(
    feed_metadata: Iterable[dict[str, str]],
    kev_data: dict[str, Any] | None = None,
) -> str:
    """Return the NVD sync watermark.

    Freshness is the newest NVD lastModifiedDate among annual-feed metadata
    and lastModified of catch-up records that were actually merged. CISA KEV
    dateReleased / catalogVersion must never advance this stamp; a KEV-only
    delta is not an NVD ingest. A fetched-but-dropped catch-up row must not
    advance it either.
    """
    del kev_data
    valid: list[datetime] = []
    for metadata in feed_metadata:
        parsed = parse_nvd_datetime(metadata.get("lastModifiedDate", ""))
        if parsed is not None:
            valid.append(parsed)
    return (max(valid) if valid else utc_now()).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def record_has_valid_composition(
    record: dict[str, Any], valid_ids: set[str], default_archetype: str
) -> bool:
    families = record.get("archetypes")
    if not isinstance(families, list) or not families or any(not isinstance(value, str) for value in families):
        return False
    if len(families) != len(set(families)) or record.get("archetype") != families[0]:
        return False
    if any(family not in valid_ids for family in families):
        return False
    if default_archetype in families and families != [default_archetype]:
        return False
    return True


def build_outputs(
    records: Iterable[dict[str, Any]],
    *,
    start_date: date,
    end_date: date,
    feed_sources: list[dict[str, Any]],
    kev_data: dict[str, Any],
    kev_payload: bytes,
    archetypes: dict[str, Any],
    existing: dict[str, list[ExistingRecipe]],
    presorted: bool = False,
    source_timestamp_override: str | None = None,
    sources_override: dict[str, Any] | None = None,
    nvd_api_catchup: dict[str, Any] | None = None,
) -> tuple[dict[Path, bytes], dict[str, Any]]:
    outputs: dict[Path, bytes] = {}
    index_records: list[dict[str, Any]] = []
    by_year: dict[str, dict[str, int]] = {}
    by_severity: dict[str, int] = {}
    in_scope_kev = 0
    record_count = 0
    composed_coverage = 0
    agentic_coverage = 0
    authoritative_markdown = 0
    markdown_drafts = 0
    markdown_pages = 0
    ai_enriched = 0
    ai_enrichment_complete = 0
    ai_enrichment_specific = 0
    ai_enrichment_evidence_ready = 0
    ai_enrichment_recipe_ready = 0
    ai_enrichment_human_review_blocked_count = 0
    ai_enrichment_insufficient = 0
    ai_enrichment_withheld = 0
    ai_enrichment_models: dict[str, int] = {}
    search_indexable_records: list[dict[str, Any]] = []
    valid_ids = valid_archetype_ids(archetypes)
    valid_agentic_ids = valid_agentic_archetype_ids(archetypes)
    default_archetype = str(archetypes.get("default_archetype") or "")
    shard_manifest: list[dict[str, Any]] = []
    shard_counts: dict[str, int] = {}

    ordered_records = records if presorted else sorted(records, key=lambda item: item["cve"])
    with tempfile.TemporaryDirectory(prefix="security-recipes-cve-shards-") as shard_tmp:
        shard_tmp_root = Path(shard_tmp)
        shard_spools: dict[str, Path] = {}
        open_spools: OrderedDict[str, Any] = OrderedDict()

        def append_shard_record(shard: str, payload: bytes) -> None:
            stream = open_spools.get(shard)
            if stream is None:
                if len(open_spools) >= 64:
                    _, oldest = open_spools.popitem(last=False)
                    oldest.close()
                spool = shard_spools.get(shard)
                if spool is None:
                    spool = shard_tmp_root / Path(shard).with_suffix("")
                    spool.parent.mkdir(parents=True, exist_ok=True)
                    shard_spools[shard] = spool
                stream = spool.open("ab")
                open_spools[shard] = stream
            else:
                open_spools.move_to_end(shard)
            stream.write(payload)

        try:
            for record in ordered_records:
                record = normalize_catalog_output_record(record)
                shard = cve_shard(record)
                append_shard_record(shard, json_bytes(record))
                shard_counts[shard] = shard_counts.get(shard, 0) + 1
                index_records.append(compact_index_record(record, shard))
                record_count += 1
                year = record["published"][:4]
                counts = by_year.setdefault(year, {"critical": 0, "high": 0, "medium": 0, "total": 0})
                counts[record["severity"]] = counts.get(record["severity"], 0) + 1
                counts["total"] += 1
                by_severity[record["severity"]] = by_severity.get(record["severity"], 0) + 1
                in_scope_kev += int(record["kev"])
                composed_coverage += int(
                    record_has_valid_composition(record, valid_ids, default_archetype)
                )
                agentic_coverage += int(
                    record_has_valid_composition(record, valid_agentic_ids, default_archetype)
                )
                authoritative_markdown += int(record["recipe_kind"] == "markdown-override")
                markdown_drafts += int(record["recipe_kind"] == "markdown-draft")
                markdown_pages += len(record["markdown"])
                enrichment = record.get("ai_enrichment")
                if isinstance(enrichment, dict):
                    ai_enriched += 1
                    ai_enrichment_complete += int(enrichment.get("status") == "complete")
                    ai_enrichment_specific += int(
                        enrichment.get("recipe_specificity") == "specific"
                    )
                    ai_enrichment_insufficient += int(enrichment.get("status") == "insufficient_evidence")
                    evidence_ready = recipe_ready(enrichment, record)
                    human_review_blocked = (
                        evidence_ready and ai_enrichment_human_review_blocked(record)
                    )
                    authority_ready = evidence_ready and not human_review_blocked
                    ai_enrichment_evidence_ready += int(evidence_ready)
                    ai_enrichment_recipe_ready += int(authority_ready)
                    ai_enrichment_human_review_blocked_count += int(human_review_blocked)
                    ai_enrichment_withheld += int(not authority_ready)
                    model = str(enrichment.get("model") or "").strip()
                    if model:
                        ai_enrichment_models[model] = ai_enrichment_models.get(model, 0) + 1
                if is_record_search_indexable(record):
                    search_indexable_records.append(search_index_record(record))
        finally:
            for stream in open_spools.values():
                stream.close()

        for shard, spool in sorted(shard_spools.items()):
            uncompressed = spool.read_bytes()
            payload = deterministic_gzip(uncompressed)
            outputs[Path(shard)] = payload
            shard_manifest.append(
                {
                    "path": shard,
                    "records": shard_counts[shard],
                    "sha256": hash_bytes(payload),
                    "bytes": len(payload),
                    "uncompressed_bytes": len(uncompressed),
                }
            )

    shard_set_payload = json_bytes(
        [
            {"path": entry["path"], "sha256": entry["sha256"]}
            for entry in shard_manifest
        ]
    )
    shard_set_sha256 = hash_bytes(shard_set_payload)
    archetypes_payload = json_bytes(archetypes, pretty=True)
    agentic_contract_payload = agentic_recipe_contract_payload(archetypes)
    definitions = archetypes.get("archetypes")
    action_count = sum(
        len(archetype.get("agentic_actions") or [])
        for archetype in (definitions.values() if isinstance(definitions, dict) else [])
        if isinstance(archetype, dict)
    )
    target_hints = archetypes.get("ecosystem_target_hints")
    agentic_contract = archetypes.get("agentic_contract")
    archetypes_manifest = {
        "path": "archetypes.json",
        "bytes": len(archetypes_payload),
        "sha256": hash_bytes(archetypes_payload),
        "agentic_contract": {
            "schema_version": (
                agentic_contract.get("schema_version")
                if isinstance(agentic_contract, dict)
                else None
            ),
            "sha256": hash_bytes(agentic_contract_payload),
            "bytes": len(agentic_contract_payload),
            "archetypes": len(valid_agentic_ids),
            "actions": action_count,
            "phases": len(AGENTIC_PHASES),
            "ecosystems": len(target_hints) if isinstance(target_hints, dict) else 0,
            "target_hints": count_ecosystem_target_hints(archetypes),
        },
    }

    source_metadata = [source["metadata"] for source in feed_sources]
    if nvd_api_catchup and nvd_api_catchup.get("latest_merged_record_modified"):
        source_metadata.append(
            {"lastModifiedDate": str(nvd_api_catchup["latest_merged_record_modified"])}
        )
    source_timestamp = (
        source_timestamp_override
        if source_timestamp_override is not None
        else catalog_timestamp(source_metadata)
    )
    duplicate_markdown = {
        cve: [recipe.path for recipe in recipes]
        for cve, recipes in sorted(existing.items())
        if len(recipes) > 1
    }
    coverage_percent = round((composed_coverage * 100.0 / record_count), 6) if record_count else 0.0
    agentic_coverage_percent = round((agentic_coverage * 100.0 / record_count), 6) if record_count else 0.0

    browser_uncompressed, browser_compressed = browser_index_payload(index_records)
    browser_path = "browser-index.json.gz"
    outputs[Path(browser_path)] = browser_compressed
    browser_manifest = {
        "path": browser_path,
        "records": len(index_records),
        "sha256": hash_bytes(browser_compressed),
        "bytes": len(browser_compressed),
        "uncompressed_bytes": len(browser_uncompressed),
    }
    search_indexable_records.sort(key=lambda item: item["cve"])
    search_index_path = "search-indexable.json"
    search_index_payload = json_bytes(
        {
            "schema_version": 2,
            "catalog_updated_at": source_timestamp,
            "policy": "stable-markdown-or-recipe-ready-v1",
            "records": search_indexable_records,
        },
        pretty=True,
    )
    outputs[Path(search_index_path)] = search_index_payload
    search_index_manifest = {
        "path": search_index_path,
        "schema_version": 2,
        "policy": "stable-markdown-or-recipe-ready-v1",
        "records": len(search_indexable_records),
        "sha256": hash_bytes(search_index_payload),
        "bytes": len(search_index_payload),
    }
    manifest = {
        "schema_version": 2,
        "catalog_updated_at": source_timestamp,
        "scope": {
            "published_start": start_date.isoformat(),
            "published_end": end_date.isoformat(),
            "statuses_excluded": ["Reject", "Rejected"],
            "metric_policy": "Any NVD-supplied CVSS v2/v3/v4 observation with baseScore >= 4.0; effective severity is the highest supplied/derived severity.",
            "recipe_policy": (
                "Every record composes with vetted remediation archetypes. Search indexing is limited "
                "to stable reviewed Markdown or AI enrichment that passes the deterministic recipe-ready "
                "evidence contract and is not explicitly withheld by development review."
            ),
        },
        "totals": {
            "catalog_records": record_count,
            "composed_recipe_coverage": composed_coverage,
            "coverage_percent": coverage_percent,
            "agentic_recipe_coverage": agentic_coverage,
            "agentic_coverage_percent": agentic_coverage_percent,
            "markdown_overrides": authoritative_markdown,
            "markdown_drafts": markdown_drafts,
            "markdown_pages": markdown_pages,
            "stable_markdown_overrides": authoritative_markdown,
            "ai_enriched_records": ai_enriched,
            "ai_enrichment_complete": ai_enrichment_complete,
            "ai_enrichment_specific": ai_enrichment_specific,
            "ai_enrichment_evidence_ready": ai_enrichment_evidence_ready,
            "ai_enrichment_recipe_ready": ai_enrichment_recipe_ready,
            "ai_enrichment_human_review_blocked": ai_enrichment_human_review_blocked_count,
            "ai_enrichment_insufficient_evidence": ai_enrichment_insufficient,
            "ai_enrichment_withheld": ai_enrichment_withheld,
            "search_indexable_records": len(search_indexable_records),
            "in_scope_kev": in_scope_kev,
            "shards": len(shard_manifest),
        },
        "by_severity": dict(sorted(by_severity.items())),
        "by_publication_year": dict(sorted(by_year.items())),
        "ai_enrichment_models": dict(sorted(ai_enrichment_models.items())),
        "sources": (
            deepcopy(sources_override)
            if sources_override is not None
            else {
                "nvd": {
                    "feed_root": NVD_FEED_ROOT,
                    "feeds": feed_sources,
                    **(
                        {"api_catchup": deepcopy(nvd_api_catchup)}
                        if nvd_api_catchup is not None
                        else {}
                    ),
                },
                "cisa_kev": {
                    "url": CISA_KEV_URL,
                    "catalog_version": kev_data.get("catalogVersion"),
                    "date_released": kev_data.get("dateReleased"),
                    "sha256": hash_bytes(kev_payload),
                    "catalog_records": len(kev_data.get("vulnerabilities") or []),
                },
            }
        ),
        "markdown_duplicate_ids": duplicate_markdown,
        "browser_index": browser_manifest,
        "search_index": search_index_manifest,
        "archetypes_asset": archetypes_manifest,
        "shard_set_sha256": shard_set_sha256,
        "shard_manifest": shard_manifest,
    }
    # The audit manifest intentionally carries every source and shard hash and
    # is therefore much larger than the metadata the interactive catalog needs
    # at startup.  Keep a compact, independently hashed bootstrap document so
    # the common page-load path does not transfer the full audit manifest.
    runtime_summary = {
        "schema_version": 2,
        "catalog_updated_at": source_timestamp,
        "scope": {
            "published_start": start_date.isoformat(),
            "published_end": end_date.isoformat(),
        },
        "totals": manifest["totals"],
        "by_severity": manifest["by_severity"],
        "by_publication_year": manifest["by_publication_year"],
        "ai_enrichment_models": manifest["ai_enrichment_models"],
        "search_api": SEARCH_API_RUNTIME,
        "record_api": RECORD_API_RUNTIME,
        "browser_index": browser_manifest,
        "archetypes": archetypes_manifest,
        "shard_set_sha256": shard_set_sha256,
    }
    runtime_summary_payload = json_bytes(runtime_summary)
    runtime_summary_path = "runtime-summary.json"
    outputs[Path(runtime_summary_path)] = runtime_summary_payload
    manifest["runtime_summary"] = {
        "path": runtime_summary_path,
        "bytes": len(runtime_summary_payload),
        "sha256": hash_bytes(runtime_summary_payload),
    }
    index_partitions: list[dict[str, Any]] = []
    records_by_year: dict[str, list[dict[str, Any]]] = {}
    for record in index_records:
        records_by_year.setdefault(str(record["published"])[:4], []).append(record)
    for year, year_records in sorted(records_by_year.items()):
        relative = Path("indexes") / f"{year}.json.gz"
        uncompressed = index_json_bytes(
            {
                "schema_version": 2,
                "catalog_updated_at": source_timestamp,
                "year": year,
                "total": len(year_records),
                "records": year_records,
            }
        )
        compressed = deterministic_gzip(uncompressed)
        outputs[relative] = compressed
        index_partitions.append(
            {
                "year": year,
                "path": relative.as_posix(),
                "records": len(year_records),
                "sha256": hash_bytes(compressed),
                "bytes": len(compressed),
                "uncompressed_bytes": len(uncompressed),
            }
        )
    index = {
        "schema_version": 2,
        "catalog_updated_at": source_timestamp,
        "total": len(index_records),
        "scope": manifest["scope"],
        "partition_key": "published_year",
        "partitions": index_partitions,
    }
    outputs[Path("index.json")] = json_bytes(index, pretty=True)
    manifest["complete_index"] = {
        "path": "index.json",
        "format": "published-year-partitions",
        "records": len(index_records),
        "partitions": index_partitions,
    }
    outputs[Path("manifest.json")] = json_bytes(manifest, pretty=True)
    outputs[Path("archetypes.json")] = archetypes_payload
    return outputs, manifest


def _is_link_or_junction(path: Path) -> bool:
    is_junction = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(is_junction and is_junction())


def _validated_output_paths(outputs: dict[Path, bytes]) -> dict[str, bytes]:
    expected: dict[str, bytes] = {}
    for relative_path, payload in outputs.items():
        relative = relative_path.as_posix()
        pure = PurePosixPath(relative)
        if (
            not relative
            or relative == "."
            or "\\" in relative
            or ":" in relative
            or pure.is_absolute()
            or ".." in pure.parts
        ):
            raise ValueError(f"unsafe generated catalog output path: {relative!r}")
        if relative in expected:
            raise ValueError(f"duplicate generated catalog output path: {relative}")
        expected[relative] = payload
    return expected


def _expected_output_dirs(expected: set[str]) -> set[str]:
    directories: set[str] = set()
    for relative in expected:
        for parent in PurePosixPath(relative).parents:
            if str(parent) != ".":
                directories.add(parent.as_posix())
    return directories


def _catalog_tree_entries(output_dir: Path) -> list[tuple[Path, str, str]]:
    """Return catalog entries post-order without following links or junctions."""
    if _is_link_or_junction(output_dir):
        raise ValueError(f"catalog output root must not be a link or junction: {output_dir}")
    if output_dir.exists() and not output_dir.is_dir():
        raise NotADirectoryError(f"catalog output root is not a directory: {output_dir}")
    if not output_dir.exists():
        return []

    entries: list[tuple[Path, str, str]] = []

    def visit(directory: Path) -> None:
        with os.scandir(directory) as scanned:
            children = sorted(scanned, key=lambda entry: entry.name)
        for child in children:
            path = Path(child.path)
            relative = path.relative_to(output_dir).as_posix()
            if child.is_symlink() or _is_link_or_junction(path):
                entries.append((path, relative, "link"))
            elif child.is_dir(follow_symlinks=False):
                visit(path)
                entries.append((path, relative, "directory"))
            elif child.is_file(follow_symlinks=False):
                entries.append((path, relative, "file"))
            else:
                entries.append((path, relative, "special"))

    visit(output_dir)
    return entries


def reconcile_output_tree(
    output_dir: Path,
    expected: set[str],
    *,
    dry_run: bool = False,
) -> int:
    """Remove every unowned node from the generated catalog tree.

    Links are never valid generated outputs, even when their path is expected:
    following one while updating the catalog could write outside ``output_dir``.
    Directories are retained only when they are parents of expected files.
    """
    expected_dirs = _expected_output_dirs(expected)
    removed = 0
    for path, relative, kind in _catalog_tree_entries(output_dir):
        should_remove = (
            kind in {"link", "special"}
            or (kind == "file" and relative not in expected)
            or (kind == "directory" and relative not in expected_dirs)
        )
        if not should_remove:
            continue
        removed += 1
        if dry_run:
            continue
        if kind == "directory":
            path.rmdir()
        elif kind == "link" and bool(
            getattr(path, "is_junction", lambda: False)()
        ) and not path.is_symlink():
            path.rmdir()
        else:
            path.unlink()
    return removed


def _current_output_matches(output_dir: Path, relative: str, payload: bytes) -> bool:
    current = output_dir
    for part in PurePosixPath(relative).parts[:-1]:
        current /= part
        if _is_link_or_junction(current) or not current.is_dir():
            return False
    target = output_dir / Path(relative)
    return (
        not _is_link_or_junction(target)
        and target.is_file()
        and target.read_bytes() == payload
    )


def write_outputs(output_dir: Path, outputs: dict[Path, bytes], *, dry_run: bool = False) -> dict[str, int]:
    expected_payloads = _validated_output_paths(outputs)
    expected = set(expected_payloads)
    removed = reconcile_output_tree(output_dir, expected, dry_run=dry_run)
    changed = 0
    unchanged = 0
    for relative, payload in expected_payloads.items():
        if dry_run:
            is_changed = not _current_output_matches(output_dir, relative, payload)
        else:
            is_changed = write_if_changed(output_dir / Path(relative), payload)
        if is_changed:
            changed += 1
        else:
            unchanged += 1
    return {"changed": changed, "unchanged": unchanged, "removed": removed}


def _existing_catalog_file(output_dir: Path, relative: str) -> Path:
    """Resolve one declared catalog file without traversing links or escaping the root."""

    pure = PurePosixPath(relative)
    if (
        not relative
        or relative == "."
        or "\\" in relative
        or ":" in relative
        or pure.is_absolute()
        or ".." in pure.parts
    ):
        raise ValueError(f"unsafe existing catalog path: {relative!r}")
    root = output_dir.resolve()
    if _is_link_or_junction(root) or not root.is_dir():
        raise FileNotFoundError(f"CVE catalog output directory is missing or unsafe: {output_dir}")
    current = root
    for part in pure.parts:
        current /= part
        if _is_link_or_junction(current):
            raise ValueError(f"CVE catalog path must not traverse a link or junction: {relative}")
    if not current.is_file():
        raise FileNotFoundError(f"CVE catalog file is missing: {relative}")
    return current


def _flush_markdown_refresh_chunk(
    records: list[dict[str, Any]], spool_root: Path, spool_paths: list[Path]
) -> None:
    if not records:
        return
    records.sort(key=lambda record: record["cve"])
    path = spool_root / f"{len(spool_paths):04d}.jsonl"
    with path.open("wb") as stream:
        for record in records:
            stream.write(json_bytes(record))
    spool_paths.append(path)
    records.clear()


def rebuild_markdown_inventory(
    output_dir: Path,
    content_dir: Path,
    *,
    enrichment_cache_path: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Reapply local Markdown to a verified catalog without refreshing source data."""

    if not content_dir.is_dir():
        raise FileNotFoundError(f"CVE Markdown directory is missing: {content_dir}")
    manifest_path = _existing_catalog_file(output_dir, "manifest.json")
    manifest = json.loads(manifest_path.read_bytes())
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 2:
        raise ValueError("unsupported CVE catalog manifest schema")

    catalog_updated_at = manifest.get("catalog_updated_at")
    if not isinstance(catalog_updated_at, str) or not catalog_updated_at.strip():
        raise ValueError("CVE catalog manifest is missing catalog_updated_at")
    scope = manifest.get("scope")
    if not isinstance(scope, dict):
        raise ValueError("CVE catalog manifest is missing its scope")
    published_dates: dict[str, date] = {}
    for key in ("published_start", "published_end"):
        value = scope.get(key)
        if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            raise ValueError(f"CVE catalog manifest has an invalid {key}")
        published_dates[key] = date.fromisoformat(value)
    if published_dates["published_start"] > published_dates["published_end"]:
        raise ValueError("CVE catalog manifest has an inverted publication scope")
    sources = manifest.get("sources")
    if not isinstance(sources, dict):
        raise ValueError("CVE catalog manifest is missing source metadata")

    archetype_manifest = manifest.get("archetypes_asset")
    if not isinstance(archetype_manifest, dict):
        raise ValueError("CVE catalog manifest is missing archetype metadata")
    archetype_relative = str(archetype_manifest.get("path") or "")
    archetype_digest = str(archetype_manifest.get("sha256") or "")
    archetype_bytes = archetype_manifest.get("bytes")
    if (
        archetype_relative != "archetypes.json"
        or not re.fullmatch(r"[0-9a-f]{64}", archetype_digest)
        or type(archetype_bytes) is not int
        or archetype_bytes < 1
    ):
        raise ValueError("CVE catalog manifest contains invalid archetype metadata")
    archetype_path = _existing_catalog_file(output_dir, archetype_relative)
    archetype_payload = archetype_path.read_bytes()
    if (
        len(archetype_payload) != archetype_bytes
        or hash_bytes(archetype_payload) != archetype_digest
    ):
        raise ValueError("CVE catalog archetype integrity mismatch")
    archetypes = json.loads(archetype_payload)
    if not isinstance(archetypes, dict):
        raise ValueError("CVE catalog archetype asset must contain an object")
    # Generated JSON is serialized with sorted keys. Restore the explicit
    # action order before applying the source archetype contract validator.
    agentic_contract = archetypes.get("agentic_contract")
    if isinstance(agentic_contract, dict):
        for field in ("phase_contracts", "required_outputs"):
            values = agentic_contract.get(field)
            if isinstance(values, dict) and set(values) == set(AGENTIC_PHASES):
                agentic_contract[field] = {phase: values[phase] for phase in AGENTIC_PHASES}
    archetype_errors = archetype_contract_errors(archetypes)
    if archetype_errors:
        raise ValueError(
            "invalid remediation archetypes in existing CVE catalog: "
            + "; ".join(archetype_errors)
        )

    raw_entries = manifest.get("shard_manifest")
    if not isinstance(raw_entries, list):
        raise ValueError("CVE catalog manifest is missing its shard inventory")
    totals = manifest.get("totals")
    expected_total = totals.get("catalog_records") if isinstance(totals, dict) else None
    expected_shards = totals.get("shards") if isinstance(totals, dict) else None
    if type(expected_total) is not int or expected_total < 0:
        raise ValueError("CVE catalog manifest has an invalid catalog record total")
    if type(expected_shards) is not int or expected_shards != len(raw_entries):
        raise ValueError("CVE catalog manifest has an invalid shard total")
    shard_set_payload = json_bytes(
        [
            {
                "path": entry.get("path"),
                "sha256": entry.get("sha256"),
            }
            for entry in raw_entries
            if isinstance(entry, dict)
        ]
    )
    if (
        len(raw_entries) != sum(isinstance(entry, dict) for entry in raw_entries)
        or hash_bytes(shard_set_payload) != manifest.get("shard_set_sha256")
    ):
        raise ValueError("CVE catalog shard-set integrity mismatch")

    inventory = markdown_inventory(content_dir)
    enrichment_entries = (
        EnrichmentCache.load(enrichment_cache_path).entries
        if enrichment_cache_path is not None
        else {}
    )
    markdown_drift: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    previous_shard = ""
    chunk: list[dict[str, Any]] = []
    chunk_limit = 5_000
    with tempfile.TemporaryDirectory(prefix="security-recipes-cve-markdown-refresh-") as tmpdir:
        spool_root = Path(tmpdir)
        spool_paths: list[Path] = []
        for entry in raw_entries:
            relative = str(entry.get("path") or "")
            digest = str(entry.get("sha256") or "")
            expected_bytes = entry.get("bytes")
            expected_uncompressed = entry.get("uncompressed_bytes")
            expected_records = entry.get("records")
            if (
                not re.fullmatch(r"shards/\d{4}/\d{4,}\.jsonl\.gz", relative)
                or relative <= previous_shard
                or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or type(expected_bytes) is not int
                or expected_bytes < 1
                or type(expected_uncompressed) is not int
                or expected_uncompressed < 1
                or type(expected_records) is not int
                or expected_records < 1
            ):
                raise ValueError(f"invalid CVE shard metadata: {relative or '(missing)'}")
            previous_shard = relative
            shard_path = _existing_catalog_file(output_dir, relative)
            compressed = shard_path.read_bytes()
            if len(compressed) != expected_bytes or hash_bytes(compressed) != digest:
                raise ValueError(f"CVE catalog shard integrity mismatch: {relative}")
            try:
                uncompressed = gzip.decompress(compressed)
            except (EOFError, OSError) as exc:
                raise ValueError(f"CVE catalog shard is not valid gzip: {relative}") from exc
            if len(uncompressed) != expected_uncompressed:
                raise ValueError(f"CVE catalog shard size mismatch: {relative}")
            lines = uncompressed.splitlines()
            if len(lines) != expected_records:
                raise ValueError(f"CVE catalog shard record count mismatch: {relative}")
            previous_cve = ""
            for line in lines:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError(f"CVE catalog shard contains a non-object record: {relative}")
                cve = str(record.get("cve") or "")
                if (
                    not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve)
                    or cve <= previous_cve
                    or cve in seen_ids
                    or cve_shard(record) != relative
                ):
                    raise ValueError(f"CVE catalog shard contains an invalid identity: {cve!r}")
                previous_cve = cve
                seen_ids.add(cve)
                recipes = inventory.get(cve, [])
                apply_markdown_inventory(record, recipes)
                record = apply_valid_cached_enrichment(record, enrichment_entries)
                markdown_drift.extend(markdown_metadata_drift_entries(record, recipes))
                chunk.append(record)
                if len(chunk) >= chunk_limit:
                    _flush_markdown_refresh_chunk(chunk, spool_root, spool_paths)
        _flush_markdown_refresh_chunk(chunk, spool_root, spool_paths)
        if len(seen_ids) != expected_total:
            raise ValueError(
                "CVE catalog record total does not match its verified shard inventory: "
                f"expected {expected_total}, found {len(seen_ids)}"
            )

        outputs, refreshed_manifest = build_outputs(
            merged_record_spools(spool_paths),
            start_date=published_dates["published_start"],
            end_date=published_dates["published_end"],
            feed_sources=[],
            kev_data={},
            kev_payload=b"",
            archetypes=archetypes,
            existing=inventory,
            presorted=True,
            source_timestamp_override=catalog_updated_at,
            sources_override=sources,
        )
    if refreshed_manifest["totals"]["catalog_records"] != expected_total:
        raise ValueError("Markdown refresh changed the CVE catalog record total")
    sorted_drift = sort_markdown_metadata_drift(markdown_drift)
    enforce_markdown_drift_cap(sorted_drift)
    emit_markdown_drift_warnings(sorted_drift)
    write_summary = write_outputs(output_dir, outputs, dry_run=dry_run)
    return {
        "catalog_records": expected_total,
        "stable_markdown_overrides": refreshed_manifest["totals"][
            "stable_markdown_overrides"
        ],
        "search_indexable_records": refreshed_manifest["totals"][
            "search_indexable_records"
        ],
        "changed": write_summary["changed"],
        "writes": write_summary,
        "dry_run": dry_run,
        "markdown_metadata_drift": sorted_drift,
    }


def rebuild_search_index(output_dir: Path, *, dry_run: bool = False) -> dict[str, Any]:
    """Rebuild only the evidence-qualified allowlist from verified catalog shards."""

    manifest_path = output_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"CVE catalog manifest is missing: {manifest_path}")
    manifest = json.loads(manifest_path.read_bytes())
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 2:
        raise ValueError("unsupported CVE catalog manifest schema")
    raw_entries = manifest.get("shard_manifest")
    if not isinstance(raw_entries, list):
        raise ValueError("CVE catalog manifest is missing its shard inventory")

    qualified_records: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    ai_enriched = 0
    ai_enrichment_complete = 0
    ai_enrichment_specific = 0
    ai_enrichment_evidence_ready = 0
    ai_enrichment_recipe_ready = 0
    ai_enrichment_human_review_blocked_count = 0
    ai_enrichment_insufficient = 0
    ai_enrichment_withheld = 0
    ai_enrichment_models: dict[str, int] = {}
    for entry in raw_entries:
        if not isinstance(entry, dict):
            raise ValueError("CVE catalog manifest contains an invalid shard entry")
        relative = str(entry.get("path") or "")
        digest = str(entry.get("sha256") or "")
        expected_bytes = entry.get("bytes")
        expected_uncompressed = entry.get("uncompressed_bytes")
        expected_records = entry.get("records")
        if (
            not re.fullmatch(r"shards/\d{4}/\d{4,}\.jsonl\.gz", relative)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or type(expected_bytes) is not int
            or expected_bytes < 1
            or type(expected_uncompressed) is not int
            or expected_uncompressed < 1
            or type(expected_records) is not int
            or expected_records < 1
        ):
            raise ValueError(f"invalid CVE shard metadata: {relative or '(missing)' }")
        root = output_dir.resolve()
        path = (root / Path(relative)).resolve()
        if root not in path.parents or not path.is_file():
            raise FileNotFoundError(f"CVE catalog shard is missing or unsafe: {relative}")
        compressed = path.read_bytes()
        if len(compressed) != expected_bytes or hashlib.sha256(compressed).hexdigest() != digest:
            raise ValueError(f"CVE catalog shard integrity mismatch: {relative}")
        uncompressed = gzip.decompress(compressed)
        if len(uncompressed) != expected_uncompressed:
            raise ValueError(f"CVE catalog shard size mismatch: {relative}")
        lines = uncompressed.splitlines()
        if len(lines) != expected_records:
            raise ValueError(f"CVE catalog shard record count mismatch: {relative}")
        for line in lines:
            record = json.loads(line)
            if not isinstance(record, dict):
                raise ValueError(f"CVE catalog shard contains a non-object record: {relative}")
            cve = str(record.get("cve") or "")
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve) or cve in seen_ids:
                raise ValueError(f"CVE catalog shard contains an invalid identity: {cve!r}")
            seen_ids.add(cve)
            enrichment = record.get("ai_enrichment")
            if isinstance(enrichment, dict):
                ai_enriched += 1
                ai_enrichment_complete += int(enrichment.get("status") == "complete")
                ai_enrichment_specific += int(
                    enrichment.get("recipe_specificity") == "specific"
                )
                ai_enrichment_insufficient += int(
                    enrichment.get("status") == "insufficient_evidence"
                )
                evidence_ready = recipe_ready(enrichment, record)
                human_review_blocked = (
                    evidence_ready and ai_enrichment_human_review_blocked(record)
                )
                authority_ready = evidence_ready and not human_review_blocked
                ai_enrichment_evidence_ready += int(evidence_ready)
                ai_enrichment_recipe_ready += int(authority_ready)
                ai_enrichment_human_review_blocked_count += int(human_review_blocked)
                ai_enrichment_withheld += int(not authority_ready)
                model = str(enrichment.get("model") or "").strip()
                if model:
                    ai_enrichment_models[model] = ai_enrichment_models.get(model, 0) + 1
            if is_record_search_indexable(record):
                qualified_records.append(search_index_record(record))

    qualified_records.sort(key=lambda item: item["cve"])
    catalog_updated_at = manifest.get("catalog_updated_at")
    policy = "stable-markdown-or-recipe-ready-v1"
    search_payload = json_bytes(
        {
            "schema_version": 2,
            "catalog_updated_at": catalog_updated_at,
            "policy": policy,
            "records": qualified_records,
        },
        pretty=True,
    )
    search_manifest = {
        "path": "search-indexable.json",
        "schema_version": 2,
        "policy": policy,
        "records": len(qualified_records),
        "sha256": hash_bytes(search_payload),
        "bytes": len(search_payload),
    }
    totals = dict(manifest.get("totals") or {})
    totals.update(
        {
            "ai_enriched_records": ai_enriched,
            "ai_enrichment_complete": ai_enrichment_complete,
            "ai_enrichment_specific": ai_enrichment_specific,
            "ai_enrichment_evidence_ready": ai_enrichment_evidence_ready,
            "ai_enrichment_recipe_ready": ai_enrichment_recipe_ready,
            "ai_enrichment_human_review_blocked": (
                ai_enrichment_human_review_blocked_count
            ),
            "ai_enrichment_insufficient_evidence": ai_enrichment_insufficient,
            "ai_enrichment_withheld": ai_enrichment_withheld,
            "search_indexable_records": len(qualified_records),
        }
    )
    manifest["totals"] = totals
    manifest["ai_enrichment_models"] = dict(sorted(ai_enrichment_models.items()))
    manifest["search_index"] = search_manifest
    scope = manifest.get("scope")
    if isinstance(scope, dict):
        scope["recipe_policy"] = (
            "Every record composes with vetted remediation archetypes. Search indexing is limited "
            "to stable reviewed Markdown or AI enrichment that passes the deterministic recipe-ready "
            "evidence contract and is not explicitly withheld by development review."
        )
    runtime_summary = {
        "schema_version": 2,
        "catalog_updated_at": catalog_updated_at,
        "scope": {
            "published_start": (scope or {}).get("published_start"),
            "published_end": (scope or {}).get("published_end"),
        },
        "totals": totals,
        "by_severity": manifest.get("by_severity"),
        "by_publication_year": manifest.get("by_publication_year"),
        "ai_enrichment_models": manifest.get("ai_enrichment_models"),
        "search_api": SEARCH_API_RUNTIME,
        "record_api": RECORD_API_RUNTIME,
        "browser_index": manifest.get("browser_index"),
        "archetypes": manifest.get("archetypes_asset"),
        "shard_set_sha256": manifest.get("shard_set_sha256"),
    }
    runtime_payload = json_bytes(runtime_summary)
    manifest["runtime_summary"] = {
        "path": "runtime-summary.json",
        "bytes": len(runtime_payload),
        "sha256": hash_bytes(runtime_payload),
    }
    index_path = output_dir / "index.json"
    if not index_path.is_file():
        raise FileNotFoundError(f"CVE catalog index is missing: {index_path}")
    index = json.loads(index_path.read_bytes())
    if not isinstance(index, dict) or index.get("schema_version") != 2:
        raise ValueError("unsupported CVE catalog index schema")
    index["scope"] = scope
    index_payload = json_bytes(index, pretty=True)
    manifest_payload = json_bytes(manifest, pretty=True)
    changed = sum(
        (
            write_if_changed(output_dir / "search-indexable.json", search_payload, dry_run=dry_run),
            write_if_changed(output_dir / "runtime-summary.json", runtime_payload, dry_run=dry_run),
            write_if_changed(index_path, index_payload, dry_run=dry_run),
            write_if_changed(manifest_path, manifest_payload, dry_run=dry_run),
        )
    )
    return {
        "catalog_records": len(seen_ids),
        "search_indexable_records": len(qualified_records),
        "changed": changed,
        "dry_run": dry_run,
    }


def configure_cve_enrichment(
    *,
    spec: str,
    xai_api_key: str = "",
    openai_api_key: str = "",
    disable: bool = False,
    offline: bool = False,
    dry_run: bool = False,
    opener: Any | None = None,
    limit: int | None = None,
    access_program: str | None = None,
) -> tuple[XAIEnricher | OpenAIEnricher | None, bool, str | None]:
    """Return ``(client, intended, provider_error)`` without logging secrets.

    Provider and model come from one ``CVE_ENRICH_MODEL`` value. A missing or
    unusable key skips enrichment. Source sync still continues.
    """

    try:
        target = parse_cve_enrich_model(spec, overlay_program=access_program)
    except ValueError:
        print(
            "CVE_ENRICH_MODEL is invalid; optional enrichment skipped and "
            "source sync will continue.",
            flush=True,
        )
        return None, True, "invalid_enrich_model"

    api_key = (
        openai_api_key if target.provider == "openai" else xai_api_key
    ).strip()
    intended = bool(api_key and not disable and not offline and not dry_run)
    if not intended:
        if not api_key:
            if target.provider == "openai":
                print(
                    "OPENAI_API_KEY is not set; source sync and valid cached "
                    "enrichments will continue.",
                    flush=True,
                )
            else:
                print(
                    "XAI_API_KEY is not set; source sync and valid cached "
                    "enrichments will continue.",
                    flush=True,
                )
        else:
            disabled_reason = (
                "--disable-ai-enrichment"
                if disable
                else "offline mode"
                if offline
                else "dry-run mode"
            )
            print(
                f"Optional {target.provider_label} requests are disabled by "
                f"{disabled_reason}.",
                flush=True,
            )
        return None, False, None

    client_kwargs: dict[str, Any] = {"model": target.model}
    if opener is not None:
        client_kwargs["opener"] = opener
    if target.provider == "openai":
        client: XAIEnricher | OpenAIEnricher = OpenAIEnricher(
            api_key,
            access_program=target.access_program,
            **client_kwargs,
        )
        credential_status = probe_openai_credentials(
            api_key,
            model=client.model,
            opener=client.opener,
            access_program=client.access_program,
        )
    else:
        client = XAIEnricher(api_key, **client_kwargs)
        credential_status = probe_xai_credentials(
            api_key,
            model=client.model,
            opener=client.opener,
        )
    if not credential_status.usable:
        if credential_status.reason == "daybreak_entitlement":
            print("Daybreak entitlement missing", flush=True)
        print(
            f"Optional {target.provider_label} enrichment is inactive "
            f"({credential_status.reason}); source sync and valid cached "
            "enrichments will continue.",
            flush=True,
        )
        return None, True, credential_status.reason
    limit_note = f" and limit {limit}" if limit is not None else ""
    program_note = (
        f" and Daybreak program {client.access_program!r}"
        if client.access_program
        else ""
    )
    print(
        f"Optional {target.provider_label} enrichment enabled with model "
        f"{client.model!r}{program_note}{limit_note}.",
        flush=True,
    )
    return client, True, None


def configure_openai_enrichment(
    *,
    api_key: str,
    model: str,
    disable: bool = False,
    offline: bool = False,
    dry_run: bool = False,
    opener: Any | None = None,
    limit: int | None = None,
    access_program: str | None = None,
) -> tuple[XAIEnricher | OpenAIEnricher | None, bool, str | None]:
    """Compatibility wrapper for the dormant OpenAI/Daybreak path."""

    return configure_cve_enrichment(
        spec=model,
        openai_api_key=api_key,
        disable=disable,
        offline=offline,
        dry_run=dry_run,
        opener=opener,
        limit=limit,
        access_program=access_program,
    )


def default_cve_enrich_model() -> str:
    return os.environ.get("CVE_ENRICH_MODEL", "").strip() or DEFAULT_CVE_ENRICH_MODEL


def default_ai_enrichment_limit() -> str:
    for name in (
        "CVE_ENRICHMENT_LIMIT",
        "OPENAI_ENRICHMENT_LIMIT",
        "XAI_ENRICHMENT_LIMIT",
    ):
        value = os.environ.get(name)
        if value:
            return value
    return str(DEFAULT_AI_ENRICHMENT_LIMIT)


def parse_ai_enrichment_limit(value: str) -> int:
    try:
        limit = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("AI enrichment limit must be an integer") from exc
    if not 0 <= limit <= MAX_AI_ENRICHMENT_LIMIT:
        raise argparse.ArgumentTypeError(
            f"AI enrichment limit must be between 0 and {MAX_AI_ENRICHMENT_LIMIT}"
        )
    return limit


def parse_priority_cve_ids(value: str) -> tuple[str, ...]:
    """Parse comma/whitespace-separated canonical CVE IDs for manual runs."""

    tokens = tuple(token for token in re.split(r"[\s,]+", value.strip()) if token)
    try:
        return canonical_priority_cve_ids(tokens)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    today = utc_now().date()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start-date", default=ten_year_cutoff(today).isoformat())
    parser.add_argument("--end-date", default=today.isoformat())
    parser.add_argument(
        "--feed-start-year",
        type=int,
        default=2002,
        help="Earliest NVD identifier-year feed to scan. Use 2002 for exact publication-window coverage.",
    )
    parser.add_argument("--feed-end-year", type=int, default=today.year)
    parser.add_argument("--content-dir", type=Path, default=DEFAULT_CONTENT_DIR)
    parser.add_argument("--archetypes", type=Path, default=DEFAULT_ARCHETYPES)
    parser.add_argument("--enrichment-cache", type=Path, default=DEFAULT_ENRICHMENT_CACHE)
    parser.add_argument(
        "--enrichment-carryover",
        type=Path,
        default=DEFAULT_ENRICHMENT_CARRYOVER,
        help="Persisted leftover enrichment candidates processed first on the next run.",
    )
    parser.add_argument(
        "--generated-recipe-manifest",
        type=Path,
        default=DEFAULT_GENERATED_RECIPE_MANIFEST,
        help="Ownership ledger for hash-protected AI-generated development recipes.",
    )
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument(
        "--cve-enrich-model",
        dest="cve_enrich_model",
        default=default_cve_enrich_model(),
        help=(
            "Single provider/model switch for optional enrichment. Default "
            f"{DEFAULT_CVE_ENRICH_MODEL} (xAI). Use {RECOMMENDED_DAYBREAK_SPEC} to "
            "switch to OpenAI Daybreak later."
        ),
    )
    parser.add_argument(
        "--openai-daybreak-program",
        dest="openai_daybreak_program",
        default=os.environ.get("OPENAI_DAYBREAK_PROGRAM", ""),
        help=(
            "Optional OpenAI overlay when CVE_ENRICH_MODEL is a gpt-* model: "
            "standard, daybreak_blue, or daybreak_red. Ignored for grok-*."
        ),
    )
    parser.add_argument(
        "--ai-enrichment-limit",
        type=parse_ai_enrichment_limit,
        default=parse_ai_enrichment_limit(default_ai_enrichment_limit()),
        help=(
            "Maximum new/source-changed CVEs enriched per run when the configured "
            f"provider key is set (0-{MAX_AI_ENRICHMENT_LIMIT})."
        ),
    )
    parser.add_argument(
        "--disable-ai-enrichment",
        action="store_true",
        help="Attach valid cached enrichments but make no provider requests.",
    )
    parser.add_argument("--offline", action="store_true", help="Use only cached NVD and KEV inputs.")
    parser.add_argument("--dry-run", action="store_true", help="Fetch and validate sources without writing catalog files.")
    refresh_mode = parser.add_mutually_exclusive_group()
    refresh_mode.add_argument(
        "--search-index-only",
        action="store_true",
        help="Rebuild the evidence-qualified search allowlist from existing verified shards.",
    )
    refresh_mode.add_argument(
        "--markdown-only",
        action="store_true",
        help=(
            "Reapply local Markdown to the existing verified catalog without fetching "
            "or changing source data."
        ),
    )
    parser.add_argument(
        "--priority-cve-ids",
        type=parse_priority_cve_ids,
        default=(),
        metavar="CVE_IDS",
        help=(
            "Comma/whitespace-separated canonical CVE IDs to select before ranked "
            "candidates without increasing --ai-enrichment-limit."
        ),
    )
    parser.add_argument("--limit", type=int, help="Development-only cap after normalization.")
    parser.add_argument(
        "--run-report",
        type=Path,
        help=(
            "Write the non-secret synchronization summary as JSON for automation "
            "health checks."
        ),
    )
    parser.add_argument(
        "--record-removals",
        type=Path,
        help=(
            "Write non-published removal entries (id, reason, upstream) outside "
            "the catalog output directory. The safety checker reads this sidecar; "
            "it is not part of the published manifest contract."
        ),
    )
    return parser.parse_args(argv)


def resolve_path(path: Path) -> Path:
    return path if path.is_absolute() else ROOT / path


def iter_record_spool(path: Path) -> Iterator[dict[str, Any]]:
    with path.open("rb") as stream:
        for line in stream:
            if line.strip():
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError(f"invalid normalized CVE spool record in {path}")
                yield record


def _record_modified_sort_key(record: dict[str, Any]) -> datetime:
    return nvd_modified_at(record) or datetime.min.replace(tzinfo=timezone.utc)


def merged_record_spools(paths: Iterable[Path]) -> Iterator[dict[str, Any]]:
    iterators = [iter_record_spool(path) for path in paths]
    ordered = heapq.merge(*iterators, key=lambda record: str(record.get("cve") or ""))
    for _, group in itertools.groupby(
        ordered, key=lambda record: str(record.get("cve") or "")
    ):
        records = list(group)
        if len(records) == 1:
            yield records[0]
            continue
        yield max(records, key=_record_modified_sort_key)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    start_date = parse_date(args.start_date)
    end_date = parse_date(args.end_date)
    if start_date > end_date:
        raise ValueError("--start-date must not be later than --end-date")
    if args.feed_start_year > args.feed_end_year:
        raise ValueError("--feed-start-year must not be later than --feed-end-year")
    if args.ai_enrichment_limit < 0:
        raise ValueError("--ai-enrichment-limit must not be negative")
    if args.priority_cve_ids:
        print(
            "Manual priority lane requested for "
            f"{len(args.priority_cve_ids)} canonical CVE ID(s) within the existing "
            f"enrichment limit of {args.ai_enrichment_limit}.",
            flush=True,
        )

    cache_dir = resolve_path(args.cache_dir)
    content_dir = resolve_path(args.content_dir)
    archetype_path = resolve_path(args.archetypes)
    enrichment_cache_path = resolve_path(args.enrichment_cache)
    enrichment_carryover_path = resolve_path(args.enrichment_carryover)
    generated_recipe_manifest_path = resolve_path(args.generated_recipe_manifest)
    output_dir = resolve_path(args.output_dir)
    if args.search_index_only:
        print(json.dumps(rebuild_search_index(output_dir, dry_run=args.dry_run), indent=2))
        return 0
    if args.markdown_only:
        print(
            json.dumps(
                rebuild_markdown_inventory(
                    output_dir,
                    content_dir,
                    enrichment_cache_path=enrichment_cache_path,
                    dry_run=args.dry_run,
                ),
                indent=2,
            )
        )
        return 0
    cache_dir.mkdir(parents=True, exist_ok=True)

    archetypes, cwe_mapping = load_archetypes(archetype_path)
    default_archetype = str(archetypes["default_archetype"])
    generated_recipes = GeneratedRecipeManager(
        content_dir,
        generated_recipe_manifest_path,
        dry_run=args.dry_run,
        partial=args.limit is not None,
    )
    managed_paths = {
        (content_dir / filename).relative_to(ROOT).as_posix()
        for filename in generated_recipes.managed_existing_paths()
    }
    full_inventory = markdown_inventory(content_dir)
    existing = {
        cve: [recipe for recipe in recipes if recipe.path not in managed_paths]
        for cve, recipes in full_inventory.items()
        if any(recipe.path not in managed_paths for recipe in recipes)
    }
    kev_data, kev_payload = cache_kev(cache_dir, offline=args.offline)
    kev_map = kev_by_cve(kev_data)
    enrichment_cache = EnrichmentCache.load(enrichment_cache_path)
    xai_key = os.environ.get("XAI_API_KEY", "").strip()
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    openai_client, intended_ai, provider_error = configure_cve_enrichment(
        spec=args.cve_enrich_model,
        xai_api_key=xai_key,
        openai_api_key=openai_key,
        disable=args.disable_ai_enrichment,
        offline=args.offline,
        dry_run=args.dry_run,
        limit=args.ai_enrichment_limit,
        access_program=args.openai_daybreak_program,
    )

    feed_sources: list[dict[str, Any]] = []
    previous_ids = previous_catalog_record_ids(output_dir)
    exclusions: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="normalized-cve-records-", dir=cache_dir) as spool_tmp:
        spool_root = Path(spool_tmp)
        spool_paths: list[Path] = []
        seen_cves: set[str] = set()
        seen_modified: dict[str, datetime | None] = {}
        years = range(args.feed_start_year, args.feed_end_year + 1)
        for year in years:
            print(f"[{year}] fetching and validating NVD feed", flush=True)
            feed_path, metadata = cache_feed(year, cache_dir, offline=args.offline)
            payload = load_feed(feed_path)
            year_records: dict[str, bytes] = {}
            for item in payload["vulnerabilities"]:
                cve = item.get("cve") if isinstance(item, dict) else None
                if not isinstance(cve, dict):
                    continue
                record = normalize_cve(
                    cve,
                    start_date=start_date,
                    end_date=end_date,
                    kev_map=kev_map,
                    cwe_mapping=cwe_mapping,
                    default_archetype=default_archetype,
                    existing=existing,
                )
                if record is None:
                    note_cve_exclusion(
                        cve,
                        previous_ids=previous_ids,
                        exclusions=exclusions,
                        start_date=start_date,
                        end_date=end_date,
                    )
                    continue
                # Canonicalize source text before cache selection or enrichment so
                # evidence fingerprints describe the same record we publish.
                record = normalize_catalog_record_text(record)
                cve_id = record["cve"]
                if cve_id in year_records or cve_id in seen_cves:
                    raise ValueError(f"NVD feeds contain duplicate normalized identity {cve_id}")
                year_records[cve_id] = json_bytes(record)
                seen_modified[cve_id] = nvd_modified_at(record)

            spool_path = spool_root / f"{year}.jsonl"
            with spool_path.open("wb") as stream:
                for cve_id in sorted(year_records):
                    stream.write(year_records[cve_id])
            spool_paths.append(spool_path)
            seen_cves.update(year_records)
            accepted = len(year_records)
            feed_sources.append(
                {
                    "year": year,
                    "url": f"{NVD_FEED_ROOT}/nvdcve-2.0-{year}.json.gz",
                    "accepted_records": accepted,
                    "metadata": metadata,
                }
            )
            print(f"[{year}] accepted {accepted:,} in-scope Medium/High/Critical records", flush=True)
            del payload, year_records
            gc.collect()

        api_records: dict[str, dict[str, Any]] = {}
        api_catchup: dict[str, Any] | None = None
        if not args.offline:
            api_records, api_catchup = fetch_nvd_api_catchup(feed_sources)
            catchup_catalog: dict[str, dict[str, Any]] = {}
            for cve in api_records.values():
                record = normalize_cve(
                    cve,
                    start_date=start_date,
                    end_date=end_date,
                    kev_map=kev_map,
                    cwe_mapping=cwe_mapping,
                    default_archetype=default_archetype,
                    existing=existing,
                )
                if record is None:
                    note_cve_exclusion(
                        cve,
                        previous_ids=previous_ids,
                        exclusions=exclusions,
                        start_date=start_date,
                        end_date=end_date,
                    )
                    continue
                record = normalize_catalog_record_text(record)
                catchup_catalog[record["cve"]] = record
            merged_catchup, merged_latest = select_nvd_catchup_merges(
                seen_modified, catchup_catalog
            )
            catchup_counts = nvd_catchup_record_counts(seen_modified, merged_catchup)
            if api_catchup is not None:
                api_catchup["latest_merged_record_modified"] = (
                    nvd_datetime_text(merged_latest) if merged_latest is not None else None
                )
                api_catchup.update(catchup_counts)
            if merged_catchup:
                spool_path = spool_root / "nvd-api-catchup.jsonl"
                with spool_path.open("wb") as stream:
                    for cve_id in sorted(merged_catchup):
                        stream.write(json_bytes(merged_catchup[cve_id]))
                spool_paths.append(spool_path)
                seen_cves.update(merged_catchup)
                print(
                    f"[nvd-api] merged {catchup_counts['merged_records']:,} in-scope "
                    "Medium/High/Critical records after the annual-feed watermark "
                    f"({catchup_counts['replaced_records']:,} replaced, "
                    f"{catchup_counts['added_records']:,} added).",
                    flush=True,
                )

        def output_records() -> Iterable[dict[str, Any]]:
            records: Iterable[dict[str, Any]] = merged_record_spools(spool_paths)
            if args.limit is not None:
                records = itertools.islice(records, max(0, args.limit))
            return records

        carryover_cve_ids = load_enrichment_carryover(enrichment_carryover_path)
        if carryover_cve_ids:
            print(
                f"Processing {len(carryover_cve_ids)} leftover enrichment "
                "candidate(s) first from the previous budget carry-over.",
                flush=True,
            )
        enrichment_cache.select_candidates(
            output_records(),
            limit=args.ai_enrichment_limit if openai_client is not None else 0,
            priority_cve_ids=args.priority_cve_ids,
            carryover_cve_ids=carryover_cve_ids,
        )
        effective_existing = {cve: list(recipes) for cve, recipes in existing.items()}
        markdown_drift: list[dict[str, Any]] = []

        def recipe_records() -> Iterator[dict[str, Any]]:
            enriched_records = enrichment_cache.apply(output_records(), client=openai_client)
            for record in enriched_records:
                # Generated Markdown must see the same Han-free, integrity-checked
                # enrichment that can be published in the catalog.
                record = normalize_catalog_output_record(record)
                draft = generated_recipes.consider(record, archetypes=archetypes)
                if draft is not None:
                    metadata = draft.metadata
                    recipe = ExistingRecipe(
                        cve=str(metadata["cve"]),
                        path=(content_dir / str(metadata["path"])).relative_to(ROOT).as_posix(),
                        maturity=str(metadata["maturity"]),
                        title=str(metadata["title"]),
                        content_markdown="",
                        description=str(metadata["description"]),
                        author=str(metadata["author"]),
                        date=str(metadata["date"]),
                        model=str(metadata["model"]),
                    )
                    effective_existing[recipe.cve] = [recipe]
                    apply_markdown_inventory(record, [recipe])
                # Drift is scored on the FINAL published record against the
                # original stable recipes. Superseded feed rows never reach
                # here (merged_record_spools emits one row per CVE). A draft
                # replacement cannot hide or add drift.
                markdown_drift.extend(
                    markdown_metadata_drift_entries(
                        record, existing.get(str(record.get("cve") or ""), [])
                    )
                )
                yield record

        outputs, manifest = build_outputs(
            recipe_records(),
            start_date=start_date,
            end_date=end_date,
            feed_sources=feed_sources,
            kev_data=kev_data,
            kev_payload=kev_payload,
            archetypes=archetypes,
            existing=effective_existing,
            presorted=True,
            nvd_api_catchup=api_catchup,
        )
        record_removals = record_removals_for_catalog(
            previous_ids, seen_cves, exclusions
        )
        sorted_drift = sort_markdown_metadata_drift(markdown_drift)
        enforce_markdown_drift_cap(sorted_drift)
        emit_markdown_drift_warnings(sorted_drift)
        generated_recipe_summary = generated_recipes.reconcile()
    write_summary = write_outputs(output_dir, outputs, dry_run=args.dry_run)
    if args.record_removals is not None:
        write_record_removals_sidecar(
            resolve_path(args.record_removals),
            record_removals,
            output_dir=output_dir,
            dry_run=args.dry_run,
        )
    enrichment_cache_changed = enrichment_cache.write(dry_run=args.dry_run)
    leftovers = canonical_priority_cve_ids(
        (*enrichment_cache.unprocessed_cves, *enrichment_cache.deferred_priority_cves)
    )
    carryover_reason = enrichment_cache.carryover_reason or ""
    carryover_changed = write_enrichment_carryover(
        enrichment_carryover_path,
        leftovers,
        reason=carryover_reason,
        dry_run=args.dry_run,
    )
    if leftovers:
        print(
            f"Persisted {len(leftovers)} leftover enrichment candidate(s) "
            f"({carryover_reason or 'incomplete'}) for the next sync; "
            "source catalog delivery will continue.",
            flush=True,
        )
    try:
        enrich_target = parse_cve_enrich_model(
            args.cve_enrich_model,
            overlay_program=args.openai_daybreak_program,
        )
    except ValueError:
        enrich_target = None
    run_report = {
        "scope": manifest["scope"],
        "totals": manifest["totals"],
        "output": str(output_dir),
        "writes": write_summary,
        "ai_enrichment": {
            **enrichment_cache.stats,
            "cache": str(enrichment_cache_path),
            "cache_changed": enrichment_cache_changed,
            "carryover": str(enrichment_carryover_path),
            "carryover_changed": carryover_changed,
            "carryover_persisted": bool(leftovers),
            "carryover_count": len(leftovers),
            **({"carryover_reason": carryover_reason} if carryover_reason else {}),
            "api_enabled": intended_ai,
            "model": enrich_target.model if enrich_target else args.cve_enrich_model,
            "provider": enrich_target.provider if enrich_target else None,
            **(
                {"provider_error": provider_error or enrichment_cache.provider_error}
                if provider_error or enrichment_cache.provider_error
                else {}
            ),
        },
        "generated_recipes": {
            **generated_recipe_summary,
            "manifest": str(generated_recipe_manifest_path),
        },
        "dry_run": args.dry_run,
        "markdown_metadata_drift": sorted_drift,
    }
    if args.run_report is not None:
        report_path = resolve_path(args.run_report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_payload = json.dumps(run_report, indent=2, sort_keys=True) + "\n"
        temporary_report = report_path.with_suffix(report_path.suffix + ".tmp")
        temporary_report.write_text(report_payload, encoding="utf-8")
        os.replace(temporary_report, report_path)
    print(json.dumps(run_report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
