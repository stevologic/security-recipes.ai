#!/usr/bin/env python3
"""Quarantine suspicious CVE catalog refreshes before they can auto-merge."""

from __future__ import annotations

import argparse
import gzip
import json
import logging
import os
import sys
import time
from dataclasses import asdict, dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlencode

try:
    from scripts.cve_ai_enrichment import (
        DEFAULT_CVE_ENRICH_MODEL,
        RECOMMENDED_DAYBREAK_SPEC,
    )
    from scripts.sync_cve_catalog import (
        NVD_API_URL,
        REMOVAL_REASON_PUBLISHED,
        REMOVAL_REASON_REJECTED,
        REMOVAL_REASON_RESCORED,
        extract_metrics,
        fetch_bytes,
        hash_bytes,
        json_bytes,
        nvd_api_headers,
        nvd_api_sleep_interval,
        parse_date,
        selected_metric,
        ten_year_cutoff,
    )
except ModuleNotFoundError:  # Direct ``python scripts/check_cve_catalog_update.py``.
    from cve_ai_enrichment import (  # type: ignore[no-redef]
        DEFAULT_CVE_ENRICH_MODEL,
        RECOMMENDED_DAYBREAK_SPEC,
    )
    from sync_cve_catalog import (  # type: ignore[no-redef]
        NVD_API_URL,
        REMOVAL_REASON_PUBLISHED,
        REMOVAL_REASON_REJECTED,
        REMOVAL_REASON_RESCORED,
        extract_metrics,
        fetch_bytes,
        hash_bytes,
        json_bytes,
        nvd_api_headers,
        nvd_api_sleep_interval,
        parse_date,
        selected_metric,
        ten_year_cutoff,
    )


SCHEMA_VERSION = 1
PUBLICATION_WINDOW_YEARS = 10
# Per-day cap is 2x the observed max of 6 in-window removals over the last
# 30 nightlies. Multiplied by elapsed days between baseline published_end
# and D, with days clamped to 14 (max 168).
REMOVAL_VERIFICATION_CAP = 12
BASELINE_WINDOW_STALE_DAYS = 14
NVD_LOOKUP_RETRY_STATUS = frozenset({403, 429, 503})
NVD_LOOKUP_ATTEMPTS = 4
NVD_LOOKUP_MAX_BACKOFF_SECONDS = 30.0
LOGGER = logging.getLogger(__name__)


class NvdLookupError(Exception):
    """NVD CVE API 2.0 lookup failed; callers must quarantine."""


def utc_now() -> datetime:
    """Clock seam. Tests inject ``now=``; production defaults to real UTC."""
    return datetime.now(timezone.utc)


def nvd_pause() -> None:
    """Public NVD interval is 6.1s; authenticated interval is 0.6s."""
    time.sleep(nvd_api_sleep_interval())


def nvd_backoff(seconds: float) -> None:
    """Retry delay seam so tests do not sleep."""
    if seconds > 0:
        time.sleep(seconds)


def _retry_after_seconds(exc: HTTPError, attempt: int) -> float:
    headers = getattr(exc, "headers", None)
    raw = headers.get("Retry-After") if headers is not None else None
    if isinstance(raw, str) and raw.strip().isdigit():
        return min(float(raw.strip()), NVD_LOOKUP_MAX_BACKOFF_SECONDS)
    return min(float(2**attempt), NVD_LOOKUP_MAX_BACKOFF_SECONDS)


def _parse_nvd_cve_payload(requested_id: str, payload: bytes) -> dict[str, Any]:
    try:
        data = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise NvdLookupError(
            f"NVD CVE API returned invalid JSON for {requested_id}."
        ) from exc
    if not isinstance(data, dict):
        raise NvdLookupError(
            f"NVD CVE API returned invalid JSON for {requested_id}."
        )
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list) or not vulns:
        raise NvdLookupError(
            f"NVD CVE API returned no record for {requested_id}."
        )
    if len(vulns) > 1:
        raise NvdLookupError(
            f"NVD CVE API returned {len(vulns)} records for {requested_id}."
        )
    cve = vulns[0].get("cve") if isinstance(vulns[0], dict) else None
    if not isinstance(cve, dict):
        raise NvdLookupError(
            f"NVD CVE API returned a malformed record for {requested_id}."
        )
    returned_id = cve.get("id")
    if returned_id != requested_id:
        raise NvdLookupError(
            f"NVD CVE API returned id {returned_id!r} for requested {requested_id}."
        )
    return cve


def fetch_nvd_cve(cve_id: str) -> dict[str, Any]:
    """Independent cveId lookup. Never use the candidate's upstream value.

    Keyless callers keep the 6.1s pacing via ``nvd_pause``. HTTP 403/429/503
    retry with bounded exponential backoff (honoring Retry-After), then fail
    closed. A mismatch, empty or multi-record body, non-JSON body, or
    non-200 status is ``NvdLookupError``, never a false safe.
    """
    url = f"{NVD_API_URL}?{urlencode({'cveId': cve_id})}"
    last_error: Exception | None = None
    for attempt in range(NVD_LOOKUP_ATTEMPTS):
        try:
            payload = fetch_bytes(
                url,
                extra_headers=nvd_api_headers(),
                attempts=1,
                timeout=30,
                deadline_seconds=60.0,
                retryable_http_codes=frozenset(),
            )
            return _parse_nvd_cve_payload(cve_id, payload)
        except NvdLookupError:
            raise
        except HTTPError as exc:
            last_error = exc
            retryable = exc.code in NVD_LOOKUP_RETRY_STATUS
            if not retryable or attempt + 1 >= NVD_LOOKUP_ATTEMPTS:
                raise NvdLookupError(
                    f"NVD CVE API returned HTTP {exc.code} for {cve_id}."
                ) from exc
            nvd_backoff(_retry_after_seconds(exc, attempt))
        except Exception as exc:
            raise NvdLookupError(
                f"NVD CVE API is unreachable for {cve_id}: {exc}."
            ) from exc
    raise NvdLookupError(
        f"NVD CVE API returned HTTP {getattr(last_error, 'code', 'unknown')} "
        f"for {cve_id}."
    ) from last_error


def removal_verification_cap(baseline_end: date | None, clock_date: date) -> int:
    """Per-day N multiplied by elapsed days, clamped to the 14-day stale bound."""
    elapsed = 1 if baseline_end is None else (clock_date - baseline_end).days
    days = min(BASELINE_WINDOW_STALE_DAYS, max(elapsed, 1))
    return REMOVAL_VERIFICATION_CAP * days


def _nvd_confirms_reason(
    reason: str,
    nvd_cve: dict[str, Any],
    cutoff: date,
    window_end: date | None,
) -> bool:
    if reason == REMOVAL_REASON_REJECTED:
        return str(nvd_cve.get("vulnStatus") or "").lower() in {"reject", "rejected"}
    if reason == REMOVAL_REASON_RESCORED:
        return selected_metric(extract_metrics(nvd_cve)) is None
    if reason == REMOVAL_REASON_PUBLISHED:
        try:
            published = parse_date(str(nvd_cve.get("published") or ""))
        except ValueError:
            return False
        if published < cutoff:
            return True
        return window_end is not None and published > window_end
    return False


def _aware_utc(now: datetime | None) -> datetime:
    clock = utc_now() if now is None else now
    if clock.tzinfo is None:
        clock = clock.replace(tzinfo=timezone.utc)
    return clock.astimezone(timezone.utc)


@dataclass(frozen=True)
class Finding:
    code: str
    message: str


_SHARD_SET_CACHE: dict[tuple[str, tuple[str, ...]], tuple[str | None, Finding | None]] = {}
_CANDIDATE_ID_CACHE: dict[
    tuple[str, tuple[str, ...], tuple[str, ...]],
    tuple[set[str] | None, Finding | None],
] = {}


def _load_object(path: Path, *, description: str) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{description} is not readable JSON: {path}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"{description} must be a JSON object: {path}")
    return payload


def _integer(mapping: object, key: str) -> int | None:
    if not isinstance(mapping, dict):
        return None
    value = mapping.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _drop_is_suspicious(
    before: int,
    after: int,
    *,
    relative: float,
    absolute: int,
) -> bool:
    return (
        before > 0
        and after < before
        and before - after >= absolute
        and (before - after) / before >= relative
    )


def _nvd_feed_counts(manifest: dict[str, Any]) -> dict[int, int]:
    sources = manifest.get("sources")
    nvd = sources.get("nvd") if isinstance(sources, dict) else None
    feeds = nvd.get("feeds") if isinstance(nvd, dict) else None
    if not isinstance(feeds, list):
        return {}
    result: dict[int, int] = {}
    for feed in feeds:
        if not isinstance(feed, dict):
            continue
        year = feed.get("year")
        accepted = feed.get("accepted_records")
        if (
            isinstance(year, int)
            and not isinstance(year, bool)
            and isinstance(accepted, int)
            and not isinstance(accepted, bool)
            and accepted >= 0
        ):
            result[year] = accepted
    return result


def _nvd_feed_timestamps(manifest: dict[str, Any]) -> dict[int, datetime]:
    sources = manifest.get("sources")
    nvd = sources.get("nvd") if isinstance(sources, dict) else None
    feeds = nvd.get("feeds") if isinstance(nvd, dict) else None
    if not isinstance(feeds, list):
        return {}
    result: dict[int, datetime] = {}
    for feed in feeds:
        if not isinstance(feed, dict):
            continue
        year = feed.get("year")
        metadata = feed.get("metadata")
        modified = (
            _timestamp(metadata.get("lastModifiedDate"))
            if isinstance(metadata, dict)
            else None
        )
        if isinstance(year, int) and not isinstance(year, bool) and modified is not None:
            result[year] = modified
    return result


def _year_totals(manifest: dict[str, Any]) -> dict[str, int]:
    raw = manifest.get("by_publication_year")
    if not isinstance(raw, dict):
        return {}
    result: dict[str, int] = {}
    for year, counts in raw.items():
        total = _integer(counts, "total")
        if isinstance(year, str) and total is not None and total >= 0:
            result[year] = total
    return result


def _publication_year_expired(year: str, published_start: date | None) -> bool:
    """True when the entire calendar year is before the independently derived start."""
    if published_start is None:
        return False
    try:
        year_number = int(year)
    except ValueError:
        return False
    return year_number < published_start.year


def _record_published_expired(published: date, cutoff: date) -> bool:
    """Exempt a removed record only when its own date is strictly earlier than cutoff."""
    return published < cutoff


def _scope_date(manifest: dict[str, Any], key: str) -> date | None:
    scope = manifest.get("scope")
    if not isinstance(scope, dict):
        return None
    value = scope.get(key)
    if not isinstance(value, str) or not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def _window_end(manifest: dict[str, Any]) -> date | None:
    return _scope_date(manifest, "published_end") or _scope_date(manifest, "window_end")


def _declared_window_years(manifest: dict[str, Any]) -> int | None:
    scope = manifest.get("scope")
    if not isinstance(scope, dict):
        return None
    for key in ("window_years", "years", "window_length_years"):
        value = _integer(scope, key)
        if value is not None:
            return value
    return None


def _iter_as_of(manifest: dict[str, Any]) -> list[tuple[str, object, datetime | None]]:
    """Yield candidate-supplied as-of/generated/updated fields used to derive windows."""
    found: list[tuple[str, object, datetime | None]] = []
    for key in ("catalog_updated_at", "generated_at", "updated_at"):
        raw = manifest.get(key)
        if raw in (None, ""):
            continue
        found.append((key, raw, _timestamp(raw)))
    return found


def _manifest_as_of(manifest: dict[str, Any]) -> datetime | None:
    for _key, _raw, parsed in _iter_as_of(manifest):
        if parsed is not None:
            return parsed
    return None


def _advance_window_start(start: date, as_of: datetime, now: datetime) -> date:
    """Advance the baseline start by elapsed calendar time from as-of to now."""
    return start + (now.date() - as_of.date())


def _iso(value: datetime | date) -> str:
    if isinstance(value, datetime):
        return (
            value.astimezone(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
    return value.isoformat()


def _independent_window(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    now: datetime,
) -> tuple[list[Finding], date]:
    """Pin the rolling window to the generator's ten_year_cutoff, never to candidate math.

    D is the candidate published_end. It must equal the injected clock's UTC
    date or the day before it. Candidate published_start must equal
    ten_year_cutoff(D) exactly. The baseline must satisfy the same start rule
    against its own published_end, and that end must be no later than D.
    """

    findings: list[Finding] = []
    clock_date = now.date()
    previous_date = clock_date - timedelta(days=1)
    clock_cutoff = ten_year_cutoff(clock_date)

    baseline_start = _scope_date(baseline, "published_start")
    baseline_end = _window_end(baseline)
    baseline_as_of = _manifest_as_of(baseline)
    candidate_start = _scope_date(candidate, "published_start")
    candidate_end = _window_end(candidate)
    window_end = candidate_end
    derived_start = ten_year_cutoff(window_end) if window_end is not None else clock_cutoff

    if baseline_start is None:
        findings.append(
            Finding(
                "catalog-window-start-unparseable",
                "Baseline published_start is missing or unparseable.",
            )
        )
    if baseline_end is None:
        findings.append(
            Finding(
                "catalog-window-end-unparseable",
                "Baseline published_end is missing or unparseable.",
            )
        )
    else:
        expected_baseline_start = ten_year_cutoff(baseline_end)
        if baseline_start is not None and baseline_start != expected_baseline_start:
            findings.append(
                Finding(
                    "catalog-window-baseline-rule-mismatch",
                    "Baseline published_start "
                    f"{baseline_start.isoformat()} is not ten_year_cutoff("
                    f"{baseline_end.isoformat()})={expected_baseline_start.isoformat()}.",
                )
            )
        if window_end is not None and baseline_end > window_end:
            findings.append(
                Finding(
                    "catalog-window-baseline-end-later-than-candidate",
                    "Baseline published_end "
                    f"{baseline_end.isoformat()} is later than candidate published_end "
                    f"{window_end.isoformat()}.",
                )
            )
        stale_days = (clock_date - baseline_end).days
        if stale_days > BASELINE_WINDOW_STALE_DAYS:
            findings.append(
                Finding(
                    "catalog-baseline-window-stale",
                    "Baseline published_end "
                    f"{baseline_end.isoformat()} is {stale_days} days before "
                    f"clock {clock_date.isoformat()} (limit "
                    f"{BASELINE_WINDOW_STALE_DAYS} days); quarantine for "
                    "manual review.",
                )
            )
    if baseline_as_of is None:
        findings.append(
            Finding(
                "catalog-window-as-of-unparseable",
                "Baseline catalog_updated_at/generated_at is missing or unparseable.",
            )
        )
    elif baseline_as_of > now:
        findings.append(
            Finding(
                "catalog-window-baseline-newer-than-clock",
                "Baseline as-of "
                f"{_iso(baseline_as_of)} is newer than the checker clock {_iso(now)}.",
            )
        )
    elif baseline_start is not None:
        start_a = _advance_window_start(baseline_start, baseline_as_of, now)
        start_b = clock_cutoff
        if start_a.year != start_b.year:
            findings.append(
                Finding(
                    "catalog-window-derivation-disagreement",
                    "Independent window starts disagree at year granularity: "
                    f"baseline-advanced={start_a.isoformat()} vs "
                    f"clock-minus-{PUBLICATION_WINDOW_YEARS}y={start_b.isoformat()}.",
                )
            )

    if candidate_start is None:
        findings.append(
            Finding(
                "catalog-window-start-unparseable",
                "Candidate published_start is missing or unparseable.",
            )
        )
    if window_end is None:
        findings.append(
            Finding(
                "catalog-window-end-unparseable",
                "Candidate published_end is missing or unparseable.",
            )
        )
    elif window_end != clock_date and window_end != previous_date:
        if window_end > clock_date:
            findings.append(
                Finding(
                    "catalog-window-end-in-the-future",
                    "Candidate published_end "
                    f"{window_end.isoformat()} is after the checker clock "
                    f"{clock_date.isoformat()}.",
                )
            )
        else:
            findings.append(
                Finding(
                    "catalog-window-end-earlier-than-derived",
                    "Candidate published_end "
                    f"{window_end.isoformat()} is earlier than allowed "
                    f"{previous_date.isoformat()} (clock {clock_date.isoformat()}).",
                )
            )

    window_start = derived_start
    if candidate_start is not None and candidate_start != derived_start:
        findings.append(
            Finding(
                "catalog-window-start-mismatch",
                "Candidate published_start "
                f"{candidate_start.isoformat()} is not ten_year_cutoff("
                f"{(window_end or clock_date).isoformat()})={derived_start.isoformat()}. "
                "A non-default generator --start-date is not a safe catalog refresh.",
            )
        )
    if candidate_start is not None and candidate_start > window_start:
        findings.append(
            Finding(
                "catalog-window-start-later-than-derived",
                "Candidate published_start "
                f"{candidate_start.isoformat()} is later than derived start "
                f"{window_start.isoformat()}.",
            )
        )
    length_mismatch = (
        candidate_start is not None
        and window_end is not None
        and ten_year_cutoff(window_end) != candidate_start
    )
    declared_years = _declared_window_years(candidate)
    if length_mismatch or (
        declared_years is not None and declared_years != PUBLICATION_WINDOW_YEARS
    ):
        window_label = (
            f"{candidate_start.isoformat()}..{window_end.isoformat()}"
            if candidate_start is not None and window_end is not None
            else "unparseable"
        )
        findings.append(
            Finding(
                "catalog-window-length-mismatch",
                f"Candidate window {window_label} is not the fixed "
                f"{PUBLICATION_WINDOW_YEARS}-year window.",
            )
        )

    as_of_fields = _iter_as_of(candidate)
    if not as_of_fields:
        findings.append(
            Finding(
                "catalog-window-as-of-unparseable",
                "Candidate catalog_updated_at/generated_at is missing or unparseable.",
            )
        )
    for key, raw, parsed in as_of_fields:
        if parsed is None:
            findings.append(
                Finding(
                    "catalog-window-as-of-unparseable",
                    f"Candidate {key} {raw!r} is missing or unparseable.",
                )
            )
            continue
        if parsed.date() > now.date():
            findings.append(
                Finding(
                    "catalog-window-as-of-forged",
                    f"Candidate {key} {_iso(parsed)} is after the checker clock "
                    f"{_iso(now)}.",
                )
            )
            continue
        if window_end is not None and parsed.date() > window_end:
            findings.append(
                Finding(
                    "catalog-window-as-of-forged",
                    f"Candidate {key} {_iso(parsed)} is inconsistent with window "
                    f"end {window_end.isoformat()}.",
                )
            )

    return findings, window_start


def _published_date_text(value: object) -> str | None:
    if not isinstance(value, str) or len(value) < 10:
        return None
    text = value[:10]
    try:
        date.fromisoformat(text)
    except ValueError:
        return None
    return text


def _published_dates(manifest: dict[str, Any]) -> list[str]:
    dates: list[str] = []
    raw_dates = manifest.get("published_dates")
    if isinstance(raw_dates, list):
        for item in raw_dates:
            if isinstance(item, dict):
                parsed = _published_date_text(item.get("published"))
            else:
                parsed = _published_date_text(item)
            if parsed is not None:
                dates.append(parsed)
        return dates
    records = manifest.get("records")
    if not isinstance(records, list):
        return []
    for record in records:
        if not isinstance(record, dict):
            continue
        parsed = _published_date_text(record.get("published"))
        if parsed is not None:
            dates.append(parsed)
    return dates


def _published_date_entries(manifest: dict[str, Any]) -> list[date | None] | None:
    """Per-record published dates, including None for missing/unparseable values.

    Returns None when the manifest has no per-record date list at all.
    Candidate dates are never used to decide removals; this helper remains
    only so a restored ``return []`` short-circuit is still a reachable mutant.
    """
    raw_dates = manifest.get("published_dates")
    if isinstance(raw_dates, list):
        entries: list[date | None] = []
        for item in raw_dates:
            raw = item.get("published") if isinstance(item, dict) else item
            text = _published_date_text(raw)
            entries.append(date.fromisoformat(text) if text else None)
        return entries
    records = manifest.get("records")
    if not isinstance(records, list):
        return None
    entries = []
    for record in records:
        if not isinstance(record, dict):
            entries.append(None)
            continue
        text = _published_date_text(record.get("published"))
        entries.append(date.fromisoformat(text) if text else None)
    return entries


def _partition_entries(manifest: dict[str, Any]) -> list[dict[str, Any]] | None:
    complete = manifest.get("complete_index")
    if not isinstance(complete, dict):
        return None
    raw = complete.get("partitions")
    if not isinstance(raw, list):
        return None
    return [entry for entry in raw if isinstance(entry, dict)]


def _shard_entries(manifest: dict[str, Any]) -> list[dict[str, Any]] | None:
    raw = manifest.get("shard_manifest")
    if not isinstance(raw, list):
        return None
    return [entry for entry in raw if isinstance(entry, dict)]


def _relative_file_path(entry: dict[str, Any]) -> str | None:
    rel = entry.get("path")
    if not isinstance(rel, str) or not rel.strip():
        return None
    return rel


def _cve_id(record: object) -> str | None:
    if not isinstance(record, dict):
        return None
    value = record.get("cve")
    if not isinstance(value, str):
        return None
    ident = value.strip()
    return ident or None


def _parse_published(value: object) -> date | None:
    text = _published_date_text(value)
    return date.fromisoformat(text) if text else None


def _ids_and_dates_from_shard(path: Path) -> dict[str, date | None]:
    records: dict[str, date | None] = {}
    payload = gzip.decompress(path.read_bytes())
    for raw_line in payload.splitlines():
        if not raw_line.strip():
            continue
        record = json.loads(raw_line)
        ident = _cve_id(record)
        if ident is None:
            continue
        published = _parse_published(record.get("published") if isinstance(record, dict) else None)
        if ident not in records or (records[ident] is None and published is not None):
            records[ident] = published
    return records


def _ids_and_dates_from_index(path: Path) -> dict[str, date | None]:
    index = json.loads(gzip.decompress(path.read_bytes()))
    if not isinstance(index, dict):
        raise ValueError(f"year index must be a JSON object: {path}")
    raw_records = index.get("records")
    records: dict[str, date | None] = {}
    if not isinstance(raw_records, list):
        return records
    for record in raw_records:
        ident = _cve_id(record)
        if ident is None:
            continue
        published = _parse_published(record.get("published") if isinstance(record, dict) else None)
        if ident not in records or (records[ident] is None and published is not None):
            records[ident] = published
    return records


def _merge_inventory(
    target: dict[str, date | None], incoming: dict[str, date | None]
) -> None:
    for ident, published in incoming.items():
        if ident not in target or (target[ident] is None and published is not None):
            target[ident] = published


def _enumeration_failed(message: str) -> Finding:
    return Finding("publication-record-enumeration-failed", message)


def _read_declared_files(
    catalog_dir: Path,
    entries: list[dict[str, Any]],
    *,
    kind: str,
) -> tuple[dict[str, date | None] | None, Finding | None]:
    inventory: dict[str, date | None] = {}
    reader = _ids_and_dates_from_shard if kind == "shard" else _ids_and_dates_from_index
    for entry in entries:
        rel = _relative_file_path(entry)
        if rel is None:
            return None, _enumeration_failed(
                f"Candidate {kind} inventory contains an unreadable path."
            )
        path = catalog_dir / rel
        try:
            _merge_inventory(inventory, reader(path))
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            return None, _enumeration_failed(
                f"Candidate {kind} {rel} is missing or unreadable: {exc}."
            )
    return inventory, None


def _candidate_record_ids(
    candidate: dict[str, Any],
    candidate_dir: Path | None,
) -> tuple[set[str] | None, Finding | None]:
    """Unique CVE IDs from the candidate's own shards and complete_index partitions.

    Duplicate IDs across shards are counted once. Movement between shards is
    not a removal. Never trust a manifest field of IDs or published_dates.
    """
    shards = _shard_entries(candidate)
    partitions = _partition_entries(candidate)
    if shards is None and partitions is None:
        return set(), None
    if candidate_dir is None:
        return None, _enumeration_failed(
            "Candidate catalog directory is missing, so record IDs cannot be enumerated."
        )
    shard_paths = tuple(_relative_file_path(entry) or "" for entry in (shards or []))
    partition_paths = tuple(_relative_file_path(entry) or "" for entry in (partitions or []))
    cache_key = (str(candidate_dir.resolve()), shard_paths, partition_paths)
    cached = _CANDIDATE_ID_CACHE.get(cache_key)
    if cached is not None:
        return cached
    if partitions is None:
        error = _enumeration_failed(
            "Candidate complete_index partitions are missing, so record IDs "
            "cannot be enumerated."
        )
        _CANDIDATE_ID_CACHE[cache_key] = (None, error)
        return None, error
    ids: set[str] = set()
    if shards is not None:
        shard_inventory, error = _read_declared_files(candidate_dir, shards, kind="shard")
        if error is not None:
            _CANDIDATE_ID_CACHE[cache_key] = (None, error)
            return None, error
        assert shard_inventory is not None
        ids.update(shard_inventory)
    partition_inventory, error = _read_declared_files(
        candidate_dir, partitions, kind="partition"
    )
    if error is not None:
        _CANDIDATE_ID_CACHE[cache_key] = (None, error)
        return None, error
    assert partition_inventory is not None
    ids.update(partition_inventory)
    _CANDIDATE_ID_CACHE[cache_key] = (ids, None)
    return ids, None


def _baseline_record_dates(baseline: dict[str, Any]) -> dict[str, date | None]:
    """Publish dates for baseline records. Candidate-supplied dates are ignored."""
    dates: dict[str, date | None] = {}
    raw_inventory = baseline.get("record_inventory")
    if isinstance(raw_inventory, dict):
        for ident, value in raw_inventory.items():
            if not isinstance(ident, str) or not ident.strip():
                continue
            if value is None:
                dates[ident] = None
            else:
                dates[ident] = _parse_published(value)
        return dates
    if isinstance(raw_inventory, list):
        for item in raw_inventory:
            if isinstance(item, dict):
                ident = _cve_id(item) or (
                    item.get("id") if isinstance(item.get("id"), str) else None
                )
                published = _parse_published(item.get("published"))
            elif isinstance(item, (list, tuple)) and item:
                ident = item[0] if isinstance(item[0], str) else None
                published = _parse_published(item[1] if len(item) > 1 else None)
            else:
                continue
            if not ident:
                continue
            dates[ident] = published
        return dates
    records = baseline.get("records")
    if isinstance(records, list):
        for record in records:
            ident = _cve_id(record)
            if ident is None:
                continue
            dates[ident] = _parse_published(
                record.get("published") if isinstance(record, dict) else None
            )
    return dates


def _recomputed_shard_set_sha256(
    catalog_dir: Path,
    entries: list[dict[str, Any]],
) -> tuple[str | None, Finding | None]:
    paths = tuple(_relative_file_path(entry) or "" for entry in entries)
    cache_key = (str(catalog_dir.resolve()), paths)
    cached = _SHARD_SET_CACHE.get(cache_key)
    if cached is not None:
        return cached
    inventory: list[dict[str, str]] = []
    for rel in paths:
        if not rel:
            result = (
                None,
                Finding(
                    "catalog-shard-missing-or-unreadable",
                    "Candidate shard inventory contains an unreadable path.",
                ),
            )
            _SHARD_SET_CACHE[cache_key] = result
            return result
        path = catalog_dir / rel
        try:
            digest = hash_bytes(path.read_bytes())
        except OSError as exc:
            result = (
                None,
                Finding(
                    "catalog-shard-missing-or-unreadable",
                    f"Candidate shard {rel} is missing or unreadable: {exc}.",
                ),
            )
            _SHARD_SET_CACHE[cache_key] = result
            return result
        inventory.append({"path": rel, "sha256": digest})
    result = (hash_bytes(json_bytes(inventory)), None)
    _SHARD_SET_CACHE[cache_key] = result
    return result


def _shard_integrity_findings(
    candidate: dict[str, Any],
    candidate_dir: Path | None,
) -> list[Finding]:
    """Recompute shard_set_sha256 from the candidate's actual shard files first."""
    raw = candidate.get("shard_manifest")
    if not isinstance(raw, list):
        return []
    if any(not isinstance(entry, dict) for entry in raw):
        return [
            Finding(
                "catalog-shard-missing-or-unreadable",
                "Candidate shard inventory contains an unreadable entry.",
            )
        ]
    if candidate_dir is None:
        return [
            Finding(
                "catalog-shard-missing-or-unreadable",
                "Candidate catalog directory is missing, so shard integrity "
                "cannot be verified.",
            )
        ]
    digest, error = _recomputed_shard_set_sha256(candidate_dir, raw)
    if error is not None:
        return [error]
    declared = candidate.get("shard_set_sha256")
    if not isinstance(declared, str) or not declared or digest != declared:
        return [
            Finding(
                "catalog-shard-set-mismatch",
                "Recomputed shard_set_sha256 from the candidate shard files "
                "does not match the manifest.",
            )
        ]
    return []


def _inventory_present(baseline: dict[str, Any]) -> bool:
    raw = baseline.get("record_inventory")
    return isinstance(raw, (dict, list))


def _sidecar_missing_finding(detail: str) -> Finding:
    return Finding(
        "removal-sidecar-missing",
        "Removal sidecar is missing or unreadable, so in-window removals "
        f"cannot be verified. {detail}",
    )


def _removal_sidecar_entries(raw: list[Any]) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        ident = item.get("cve") or item.get("id")
        reason = item.get("reason")
        if not isinstance(ident, str) or not ident.strip():
            continue
        if not isinstance(reason, str) or not reason.strip():
            continue
        entries.append({"cve": ident.strip().upper(), "reason": reason.strip()})
    return entries


def _load_removal_sidecar(
    path: Path | None,
) -> tuple[list[dict[str, str]] | None, Finding | None]:
    """Load generator removal entries. Never read them from the candidate manifest."""
    if path is None:
        return None, _sidecar_missing_finding("No --record-removals path was provided.")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return None, _sidecar_missing_finding(f"{path}: {exc}.")
    if not isinstance(payload, list):
        return None, _sidecar_missing_finding(f"{path} is not a JSON array.")
    return _removal_sidecar_entries(payload), None


def _removed_record_findings(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    cutoff: date,
    *,
    clock: datetime,
    candidate_dir: Path | None = None,
    record_removals_path: Path | None = None,
) -> list[Finding]:
    """Quarantine a removed record unless it expired or NVD confirms the reason.

    The removed set is baseline IDs minus candidate IDs. Candidate IDs come
    from shard files and complete_index partitions, never from a manifest
    field alone. Dates come only from the baseline. A candidate-supplied
    published_dates list, including a forged date for a dropped record, is
    ignored. If candidate IDs cannot be enumerated, fail closed. In-window
    removals need a generator sidecar entry whose reason is confirmed by an
    independent NVD CVE API 2.0 cveId lookup, never by the sidecar's
    upstream value or any candidate manifest field. A missing sidecar
    quarantines when in-window removals exist. Verification is capped;
    NVD failures fail closed.
    """
    if not _inventory_present(baseline):
        return [
            Finding(
                "baseline-inventory-missing",
                "Baseline snapshot has no record_inventory, so removals "
                "cannot be checked.",
            )
        ]
    candidate_ids, error = _candidate_record_ids(candidate, candidate_dir)
    if error is not None or candidate_ids is None:
        return [
            error
            or _enumeration_failed(
                "Candidate records cannot be enumerated from shard files and "
                "complete_index partitions."
            )
        ]
    baseline_dates = _baseline_record_dates(baseline)
    findings: list[Finding] = []
    in_window: list[str] = []
    for ident in sorted(set(baseline_dates) - candidate_ids):
        published = baseline_dates[ident]
        if published is None:
            findings.append(
                Finding(
                    "publication-record-undated-removal",
                    "A removed record has no published date in the baseline, "
                    "so it cannot be treated as expired.",
                )
            )
            continue
        if _record_published_expired(published, cutoff):
            continue
        in_window.append(ident)
    sidecar_entries, sidecar_error = _load_removal_sidecar(record_removals_path)
    if sidecar_error is not None:
        if in_window:
            findings.append(sidecar_error)
            return findings
        sidecar_entries = []
    assert sidecar_entries is not None
    entries_by_id: dict[str, dict[str, str]] = {}
    for entry in sidecar_entries:
        ident = entry["cve"]
        if ident in candidate_ids or ident not in baseline_dates:
            findings.append(
                Finding(
                    "removal-forged",
                    f"Removal entry for {ident} is forged because "
                    "the record is still in the candidate shards or is not "
                    "in the baseline.",
                )
            )
            continue
        entries_by_id[ident] = entry
    cap = removal_verification_cap(_window_end(baseline), clock.date())
    if len(in_window) > cap:
        findings.append(
            Finding(
                "removal-verification-cap",
                "In-window removals "
                f"{len(in_window)} exceed verification cap "
                f"{cap}.",
            )
        )
        return findings
    window_end = _window_end(candidate)
    for index, ident in enumerate(in_window):
        entry = entries_by_id.get(ident)
        published = baseline_dates[ident]
        if entry is None:
            findings.append(
                Finding(
                    "publication-record-not-expired",
                    "Removed record published "
                    f"{published.isoformat() if published else 'unknown'} "
                    "is not strictly earlier than "
                    f"{cutoff.isoformat()}.",
                )
            )
            continue
        if index:
            nvd_pause()
        try:
            nvd_cve = fetch_nvd_cve(ident)
        except NvdLookupError as exc:
            findings.append(Finding("nvd-lookup-failed", str(exc)))
            continue
        if not _nvd_confirms_reason(entry["reason"], nvd_cve, cutoff, window_end):
            findings.append(
                Finding(
                    "nvd-removal-unconfirmed",
                    "NVD did not confirm removal reason "
                    f"{entry['reason']!r} for {ident}.",
                )
            )
    return findings


def _expired_start_year_count(
    published_dates: list[str],
    published_start: date,
) -> int:
    """Count parseable start-year dates that fell before the new window."""
    start = published_start.isoformat()
    start_year = f"{published_start.year:04d}"
    expired = 0
    for published in published_dates:
        if published[:4] != start_year:
            continue
        if published < start:
            expired += 1
    return expired


def _comparable_year_totals(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    cutoff: date | None = None,
) -> dict[str, int]:
    """Adjust only the shared start year by subtracting expired window records.

    Start from the stored previous total so missing or unparseable published
    dates cannot shrink the baseline. Later years keep their stored totals.
    When the window rolls into a new year, leave every year untouched.
    """
    before_years = _year_totals(baseline)
    old_start = _scope_date(baseline, "published_start")
    new_start = cutoff or _scope_date(candidate, "published_start")
    if old_start is None or new_start is None or old_start.year != new_start.year:
        return before_years
    start_year = f"{new_start.year:04d}"
    if start_year not in before_years:
        return before_years
    published_dates = _published_dates(baseline)
    if not published_dates:
        return before_years
    expired = _expired_start_year_count(published_dates, new_start)
    comparable = dict(before_years)
    comparable[start_year] = max(0, before_years[start_year] - expired)
    return comparable


def published_dates_from_year_index(path: Path) -> list[str]:
    try:
        index = json.loads(gzip.decompress(path.read_bytes()))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"year index is not readable JSON: {path}: {exc}") from exc
    if not isinstance(index, dict):
        raise ValueError(f"year index must be a JSON object: {path}")
    records = index.get("records")
    if not isinstance(records, list):
        return []
    dates: list[str] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        parsed = _published_date_text(record.get("published"))
        if parsed is not None:
            dates.append(parsed)
    return dates


def attach_baseline_published_dates(
    manifest: dict[str, Any],
    catalog_dir: Path,
) -> dict[str, Any]:
    """Copy start-year published dates onto a baseline snapshot for like-for-like compares."""
    start = _scope_date(manifest, "published_start")
    if start is None:
        return manifest
    index_path = catalog_dir / "indexes" / f"{start.year:04d}.json.gz"
    if not index_path.is_file():
        return manifest
    try:
        dates = published_dates_from_year_index(index_path)
    except ValueError as exc:
        LOGGER.warning(
            "CVE baseline snapshot fell back without published dates; "
            "start-year index is corrupt: %s",
            exc,
        )
        return manifest
    if not dates:
        return manifest
    enriched = dict(manifest)
    enriched["published_dates"] = dates
    return enriched


def attach_baseline_record_inventory(
    manifest: dict[str, Any],
    catalog_dir: Path,
) -> dict[str, Any]:
    """Copy unique CVE IDs and baseline published dates onto the snapshot."""
    shards = _shard_entries(manifest) or []
    partitions = _partition_entries(manifest) or []
    inventory: dict[str, date | None] = {}
    sources = (
        (shards, "shard", _ids_and_dates_from_shard),
        (partitions, "partition", _ids_and_dates_from_index),
    )
    for entries, kind, reader in sources:
        for entry in entries:
            rel = _relative_file_path(entry)
            if rel is None:
                continue
            path = catalog_dir / rel
            try:
                _merge_inventory(inventory, reader(path))
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                LOGGER.warning(
                    "CVE baseline snapshot could not read %s %s: %s",
                    kind,
                    path,
                    exc,
                )
    enriched = dict(manifest)
    enriched["record_inventory"] = {
        ident: published.isoformat() if published is not None else None
        for ident, published in inventory.items()
    }
    return enriched


def write_baseline_snapshot(catalog_dir: Path, dest: Path) -> Path:
    manifest = _load_object(catalog_dir / "manifest.json", description="baseline manifest")
    snapshot = attach_baseline_published_dates(manifest, catalog_dir)
    snapshot = attach_baseline_record_inventory(snapshot, catalog_dir)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(
        json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return dest


def catalog_anomalies(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    sync_report: dict[str, Any],
    now: datetime | None = None,
    candidate_dir: Path | None = None,
    record_removals_path: Path | None = None,
) -> list[Finding]:
    """Return conservative signals that require a person to inspect the refresh."""

    shard_findings = _shard_integrity_findings(candidate, candidate_dir)
    if shard_findings:
        return shard_findings

    findings: list[Finding] = []
    clock = _aware_utc(now)
    before_totals = baseline.get("totals")
    after_totals = candidate.get("totals")
    before_records = _integer(before_totals, "catalog_records")
    after_records = _integer(after_totals, "catalog_records")
    if after_records is None or after_records <= 0:
        findings.append(
            Finding("catalog-empty", "Candidate catalog record count is missing or empty.")
        )
    elif before_records is not None:
        if after_records < max(1_000, int(before_records * 0.80)):
            findings.append(
                Finding(
                    "catalog-implausibly-small",
                    f"Catalog fell from {before_records:,} to {after_records:,} records.",
                )
            )
        elif _drop_is_suspicious(
            before_records, after_records, relative=0.005, absolute=250
        ):
            findings.append(
                Finding(
                    "catalog-record-drop",
                    f"Catalog lost {before_records - after_records:,} records "
                    f"({before_records:,} → {after_records:,}).",
                )
            )

    baseline_time = _timestamp(baseline.get("catalog_updated_at"))
    candidate_time = _timestamp(candidate.get("catalog_updated_at"))
    if candidate_time is None:
        findings.append(
            Finding(
                "catalog-timestamp-invalid",
                "Candidate catalog_updated_at is absent or not an ISO-8601 timestamp.",
            )
        )
    elif baseline_time is not None and candidate_time < baseline_time:
        findings.append(
            Finding(
                "catalog-timestamp-regressed",
                "Catalog source timestamp moved backward "
                f"({baseline.get('catalog_updated_at')} → "
                f"{candidate.get('catalog_updated_at')}).",
            )
        )

    before_years = _year_totals(baseline)
    after_years = _year_totals(candidate)
    window_findings, window_start = _independent_window(baseline, candidate, clock)
    findings.extend(window_findings)
    # Per-record removal is authoritative: year-missing exemptions and
    # year-drop thresholds cannot suppress a quarantined record.
    findings.extend(
        _removed_record_findings(
            baseline,
            candidate,
            window_start,
            clock=clock,
            candidate_dir=candidate_dir,
            record_removals_path=record_removals_path,
        )
    )
    missing_years = sorted(
        year
        for year in set(before_years) - set(after_years)
        if not _publication_year_expired(year, window_start)
    )
    if missing_years:
        findings.append(
            Finding(
                "publication-years-missing",
                "Publication-year partitions disappeared: " + ", ".join(missing_years),
            )
        )
    comparable_before = _comparable_year_totals(
        baseline, candidate, cutoff=window_start
    )
    for year in sorted(set(comparable_before) & set(after_years)):
        before = comparable_before[year]
        after = after_years[year]
        if _drop_is_suspicious(before, after, relative=0.10, absolute=100):
            findings.append(
                Finding(
                    "publication-year-drop",
                    f"Publication year {year} lost {before - after:,} records "
                    f"({before:,} → {after:,}).",
                )
            )

    before_kev = _integer(before_totals, "in_scope_kev")
    after_kev = _integer(after_totals, "in_scope_kev")
    if after_kev is None or after_kev <= 0:
        findings.append(
            Finding("in-scope-kev-empty", "In-scope CISA KEV count became empty.")
        )
    elif before_kev is not None and _drop_is_suspicious(
        before_kev, after_kev, relative=0.05, absolute=25
    ):
        findings.append(
            Finding(
                "in-scope-kev-drop",
                f"In-scope CISA KEV count fell from {before_kev:,} to {after_kev:,}.",
            )
        )

    before_sources = baseline.get("sources")
    after_sources = candidate.get("sources")
    before_cisa = (
        before_sources.get("cisa_kev") if isinstance(before_sources, dict) else None
    )
    after_cisa = (
        after_sources.get("cisa_kev") if isinstance(after_sources, dict) else None
    )
    before_kev_source = _integer(before_cisa, "catalog_records")
    after_kev_source = _integer(after_cisa, "catalog_records")
    if after_kev_source is None or after_kev_source <= 0:
        findings.append(
            Finding("kev-feed-empty", "CISA KEV source feed became empty or malformed.")
        )
    elif before_kev_source is not None and _drop_is_suspicious(
        before_kev_source, after_kev_source, relative=0.05, absolute=25
    ):
        findings.append(
            Finding(
                "kev-feed-drop",
                f"CISA KEV source feed fell from {before_kev_source:,} to "
                f"{after_kev_source:,} records.",
            )
        )
    before_kev_time = (
        _timestamp(before_cisa.get("date_released"))
        if isinstance(before_cisa, dict)
        else None
    )
    after_kev_time = (
        _timestamp(after_cisa.get("date_released"))
        if isinstance(after_cisa, dict)
        else None
    )
    if before_kev_time is not None and (
        after_kev_time is None or after_kev_time < before_kev_time
    ):
        findings.append(
            Finding(
                "kev-source-timestamp-regressed",
                "CISA KEV date_released disappeared or moved backward.",
            )
        )

    before_feeds = _nvd_feed_counts(baseline)
    after_feeds = _nvd_feed_counts(candidate)
    missing_feeds = sorted(set(before_feeds) - set(after_feeds))
    if missing_feeds:
        findings.append(
            Finding(
                "nvd-feeds-missing",
                "NVD identifier-year feeds disappeared: "
                + ", ".join(str(year) for year in missing_feeds),
            )
        )
    for year in sorted(set(before_feeds) & set(after_feeds)):
        before = before_feeds[year]
        after = after_feeds[year]
        if _drop_is_suspicious(before, after, relative=0.25, absolute=50):
            findings.append(
                Finding(
                    "nvd-feed-record-drop",
                    f"NVD feed {year} accepted count fell from {before:,} to "
                    f"{after:,}.",
                )
            )
    before_feed_times = _nvd_feed_timestamps(baseline)
    after_feed_times = _nvd_feed_timestamps(candidate)
    regressed_feed_times = [
        year
        for year in sorted(set(before_feed_times) & set(after_feed_times))
        if after_feed_times[year] < before_feed_times[year]
    ]
    if regressed_feed_times:
        findings.append(
            Finding(
                "nvd-source-timestamp-regressed",
                "NVD lastModifiedDate moved backward for feeds: "
                + ", ".join(str(year) for year in regressed_feed_times),
            )
        )

    for key, label, relative, absolute in (
        ("shards", "Catalog shard", 0.05, 10),
        ("markdown_drafts", "Generated recipe draft", 0.05, 25),
        ("markdown_pages", "Recipe page", 0.05, 25),
    ):
        before = _integer(before_totals, key)
        after = _integer(after_totals, key)
        if (
            before is not None
            and after is not None
            and _drop_is_suspicious(
                before, after, relative=relative, absolute=absolute
            )
        ):
            findings.append(
                Finding(
                    f"{key.replace('_', '-')}-drop",
                    f"{label} count fell from {before:,} to {after:,}.",
                )
            )

    recipes = sync_report.get("generated_recipes")
    deleted = _integer(recipes, "deleted")
    if deleted is not None and deleted >= 25:
        findings.append(
            Finding(
                "generated-recipe-deletion-spike",
                f"The generator proposes deleting {deleted:,} owned recipe drafts.",
            )
        )
    return findings


def enrichment_health(sync_report: dict[str, Any]) -> dict[str, Any]:
    raw = sync_report.get("ai_enrichment")
    if not isinstance(raw, dict):
        return {
            "healthy": False,
            "metrics": {},
            "alerts": ["Synchronization report is missing AI enrichment metrics."],
            "warnings": [],
        }

    metrics = {
        key: _integer(raw, key) or 0
        for key in (
            "eligible",
            "cached",
            "refresh_due",
            "refresh_forced",
            "selected",
            "generated",
            "failed",
        )
    }
    api_enabled = raw.get("api_enabled") is True
    metrics["api_enabled"] = api_enabled
    provider_error = raw.get("provider_error")
    if isinstance(provider_error, str) and provider_error.strip():
        metrics["provider_error"] = provider_error.strip()
    else:
        provider_error = ""
    alerts: list[str] = []
    warnings: list[str] = []
    if provider_error == "insufficient_quota":
        alerts.append(
            "CVE enrichment quota or credits are exhausted; add billing credits to resume enrichment."
        )
    elif provider_error == "daybreak_entitlement":
        alerts.append(
            f"Daybreak entitlement missing; keep CVE_ENRICH_MODEL={DEFAULT_CVE_ENRICH_MODEL} until "
            "Daybreak is enabled, or set "
            f"CVE_ENRICH_MODEL={RECOMMENDED_DAYBREAK_SPEC} "
            "once the OpenAI project is entitled."
        )
    elif provider_error == "invalid_key":
        alerts.append(
            "The enrichment provider rejected the API key; replace XAI_API_KEY or "
            "OPENAI_API_KEY for the configured CVE_ENRICH_MODEL."
        )
    elif provider_error:
        alerts.append(
            f"CVE enrichment stopped after a provider error ({provider_error})."
        )
    elif not api_enabled:
        alerts.append(
            "CVE enrichment was not enabled; verify XAI_API_KEY for the default "
            f"{DEFAULT_CVE_ENRICH_MODEL} model, or OPENAI_API_KEY if CVE_ENRICH_MODEL "
            "is an OpenAI model."
        )
    selected = int(metrics["selected"])
    generated = int(metrics["generated"])
    failed = int(metrics["failed"])
    unprocessed = max(0, selected - generated - failed)
    metrics["unprocessed"] = unprocessed
    carryover_persisted = raw.get("carryover_persisted") is True
    metrics["carryover_persisted"] = carryover_persisted
    metrics["carryover_count"] = _integer(raw, "carryover_count") or 0
    if selected > 0 and generated == 0:
        if carryover_persisted and failed == 0:
            warnings.append(
                f"Zero of {selected} selected enrichment candidates completed "
                "before the request or time budget ended; leftovers were carried over."
            )
        else:
            alerts.append(
                f"Zero of {selected} selected enrichment candidates completed."
            )
    if failed >= 3 or (selected > 0 and failed / selected >= 0.5):
        alerts.append(
            f"{failed} of {selected} selected enrichment requests failed; "
            "the provider circuit breaker may have opened."
        )
    elif failed:
        warnings.append(f"{failed} enrichment request(s) failed but the run continued.")
    if unprocessed >= max(2, selected // 4):
        if provider_error:
            alerts.append(
                f"{unprocessed} selected enrichment candidates were skipped after "
                "the provider became unavailable."
            )
        elif carryover_persisted:
            warnings.append(
                f"{unprocessed} selected enrichment candidates were carried over after "
                "the request budget or time budget ended; they will run first next sync."
            )
        else:
            alerts.append(
                f"{unprocessed} selected enrichment candidates were not processed before "
                "the request budget or time budget ended."
            )
    elif unprocessed:
        warnings.append(
            f"{unprocessed} selected enrichment candidate(s) were not processed."
        )
    return {
        "healthy": not alerts,
        "metrics": metrics,
        "alerts": alerts,
        "warnings": warnings,
    }


def build_report(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    sync_report: dict[str, Any],
    now: datetime | None = None,
    candidate_dir: Path | None = None,
    record_removals_path: Path | None = None,
) -> dict[str, Any]:
    clock = _aware_utc(now)
    anomalies = catalog_anomalies(
        baseline,
        candidate,
        sync_report,
        now=clock,
        candidate_dir=candidate_dir,
        record_removals_path=record_removals_path,
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "checked_at": clock.replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "safe_to_merge": not anomalies,
        "anomalies": [asdict(item) for item in anomalies],
        "enrichment": enrichment_health(sync_report),
        "baseline": {
            "catalog_updated_at": baseline.get("catalog_updated_at"),
            "catalog_records": _integer(baseline.get("totals"), "catalog_records"),
            "in_scope_kev": _integer(baseline.get("totals"), "in_scope_kev"),
        },
        "candidate": {
            "catalog_updated_at": candidate.get("catalog_updated_at"),
            "catalog_records": _integer(candidate.get("totals"), "catalog_records"),
            "in_scope_kev": _integer(candidate.get("totals"), "in_scope_kev"),
        },
    }


def markdown_report(report: dict[str, Any]) -> str:
    safe = report.get("safe_to_merge") is True
    lines = [
        "## CVE refresh safety report",
        "",
        f"- Merge disposition: **{'safe' if safe else 'QUARANTINED'}**",
        (
            f"- Catalog records: {report['baseline']['catalog_records']:,} → "
            f"{report['candidate']['catalog_records']:,}"
            if isinstance(report["baseline"]["catalog_records"], int)
            and isinstance(report["candidate"]["catalog_records"], int)
            else "- Catalog records: unavailable"
        ),
        (
            f"- In-scope CISA KEVs: {report['baseline']['in_scope_kev']:,} → "
            f"{report['candidate']['in_scope_kev']:,}"
            if isinstance(report["baseline"]["in_scope_kev"], int)
            and isinstance(report["candidate"]["in_scope_kev"], int)
            else "- In-scope CISA KEVs: unavailable"
        ),
    ]
    anomalies = report.get("anomalies")
    if isinstance(anomalies, list) and anomalies:
        lines.extend(["", "### Quarantine reasons", ""])
        lines.extend(
            f"- `{item['code']}`: {item['message']}"
            for item in anomalies
            if isinstance(item, dict)
        )
    enrichment = report.get("enrichment")
    if isinstance(enrichment, dict):
        metrics = enrichment.get("metrics")
        lines.extend(
            [
                "",
                "### Optional enrichment health",
                "",
                f"- Status: **{'healthy' if enrichment.get('healthy') else 'attention required'}**",
            ]
        )
        if isinstance(metrics, dict):
            lines.append(
                "- Requests: "
                f"{metrics.get('selected', 0)} selected, "
                f"{metrics.get('generated', 0)} generated, "
                f"{metrics.get('failed', 0)} failed; "
                f"{metrics.get('unprocessed', 0)} unprocessed; "
                f"{metrics.get('cached', 0)} cached; "
                f"{metrics.get('refresh_due', 0)} refresh-due, "
                f"{metrics.get('refresh_forced', 0)} manually prioritized"
            )
        for alert in enrichment.get("alerts") or []:
            lines.append(f"- Alert: {alert}")
        for warning in enrichment.get("warnings") or []:
            lines.append(f"- Warning: {warning}")
    return "\n".join(lines) + "\n"


def _write_github_output(path: Path, report: dict[str, Any]) -> None:
    enrichment = report.get("enrichment")
    healthy = isinstance(enrichment, dict) and enrichment.get("healthy") is True
    with path.open("a", encoding="utf-8") as stream:
        stream.write(
            f"safe_to_merge={'true' if report.get('safe_to_merge') else 'false'}\n"
        )
        stream.write(f"enrichment_healthy={'true' if healthy else 'false'}\n")
        stream.write(f"anomaly_count={len(report.get('anomalies') or [])}\n")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument(
        "--candidate-dir",
        type=Path,
        help=(
            "Catalog directory holding the candidate shard files and "
            "complete_index partitions. Defaults to the candidate manifest's "
            "parent when that file is named manifest.json."
        ),
    )
    parser.add_argument(
        "--record-removals",
        type=Path,
        help=(
            "Non-published sidecar of generator removal entries (id, reason, "
            "upstream). Never taken from the candidate manifest."
        ),
    )
    parser.add_argument("--sync-report", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--markdown", type=Path)
    parser.add_argument("--github-output", type=Path)
    parser.add_argument("--fail-on-anomaly", action="store_true")
    parser.add_argument(
        "--now",
        help="ISO-8601 UTC clock overlay. Defaults to real UTC time.",
    )
    parser.add_argument(
        "--start-date",
        help=(
            "Optional generator --start-date overlay. A value that is not "
            "ten_year_cutoff of the clock (or of published_end) quarantines."
        ),
    )
    return parser.parse_args(argv)


def _explicit_start_date_finding(
    start_date: str, clock: datetime, candidate: dict[str, Any]
) -> Finding | None:
    parsed = _scope_date({"scope": {"published_start": start_date}}, "published_start")
    if parsed is None:
        try:
            parsed = date.fromisoformat(start_date.strip()[:10])
        except ValueError:
            return Finding(
                "catalog-window-nondefault-start-date",
                f"Explicit --start-date {start_date!r} is not a parseable date. "
                "A non-default generator --start-date is not a safe catalog refresh.",
            )
    window_end = _window_end(candidate)
    expected = ten_year_cutoff(window_end) if window_end is not None else ten_year_cutoff(
        clock.date()
    )
    if parsed != expected:
        return Finding(
            "catalog-window-nondefault-start-date",
            "Explicit --start-date "
            f"{parsed.isoformat()} is not the generator default "
            f"ten_year_cutoff({(window_end or clock.date()).isoformat()})"
            f"={expected.isoformat()}. A non-default --start-date cannot auto-merge; "
            "it is a manual rebuild that needs human review.",
        )
    return None


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        clock = None
        if args.now:
            clock = _timestamp(args.now)
            if clock is None:
                raise ValueError(f"--now is not an ISO-8601 timestamp: {args.now}")
        baseline = _load_object(args.baseline, description="baseline manifest")
        candidate = _load_object(args.candidate, description="candidate manifest")
        sync_report = _load_object(
            args.sync_report, description="synchronization report"
        )
        candidate_dir = args.candidate_dir
        if candidate_dir is None and args.candidate.name == "manifest.json":
            candidate_dir = args.candidate.parent
        report = build_report(
            baseline,
            candidate,
            sync_report,
            now=clock,
            candidate_dir=candidate_dir,
            record_removals_path=args.record_removals,
        )
        if args.start_date:
            extra = _explicit_start_date_finding(
                args.start_date, _aware_utc(clock), candidate
            )
            if extra is not None:
                anomalies = list(report.get("anomalies") or [])
                anomalies.append(asdict(extra))
                report["anomalies"] = anomalies
                report["safe_to_merge"] = False
    except ValueError as exc:
        message = str(exc)
        print(message, file=sys.stderr)
        report = {
            "schema_version": SCHEMA_VERSION,
            "checked_at": _aware_utc(None)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
            "safe_to_merge": False,
            "anomalies": [
                asdict(
                    Finding(
                        "catalog-safety-check-failed",
                        f"The safety checker could not validate this refresh: {message}",
                    )
                )
            ],
            "enrichment": {
                "healthy": False,
                "metrics": {},
                "alerts": ["Enrichment health could not be evaluated."],
                "warnings": [],
            },
            "baseline": {
                "catalog_updated_at": None,
                "catalog_records": None,
                "in_scope_kev": None,
            },
            "candidate": {
                "catalog_updated_at": None,
                "catalog_records": None,
                "in_scope_kev": None,
            },
        }

    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    rendered = markdown_report(report)
    if args.markdown is not None:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(rendered, encoding="utf-8")
    output_path = args.github_output
    if output_path is None and os.environ.get("GITHUB_OUTPUT"):
        output_path = Path(os.environ["GITHUB_OUTPUT"])
    if output_path is not None:
        _write_github_output(output_path, report)
    print(rendered, end="")
    if args.fail_on_anomaly and not report["safe_to_merge"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
