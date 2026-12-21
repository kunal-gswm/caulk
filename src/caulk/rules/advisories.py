"""Dependency vulnerability advisory interfaces and OSV.dev integration.

Queries external vulnerability databases ONLY when explicitly enabled by user configuration.
Never sends source code, repository names, or secret credentials.
"""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from caulk import __version__
from caulk.models import Confidence, Finding, FindingCategory, Severity

logger = logging.getLogger("caulk.advisories")


@dataclass(frozen=True)
class PackageDependency:
    """An inventoried software dependency."""

    name: str
    version: str | None
    ecosystem: str  # "PyPI" or "npm"
    manifest_path: str
    is_direct: bool = True

    @property
    def is_exact_version(self) -> bool:
        """Check if the dependency specifies an exact, pinned version."""
        if not self.version:
            return False
        v = self.version.strip()
        # Non-exact if starts with ^, ~, >=, <=, >, <, *, or latest
        if any(v.startswith(prefix) for prefix in ("^", "~", ">", "<", "*", "!")):
            return False
        return v.lower() not in ("*", "latest")


@dataclass(frozen=True)
class VulnerabilityAdvisory:
    """A verified security advisory from an external database."""

    advisory_id: str
    package_name: str
    ecosystem: str
    installed_version: str
    summary: str
    details: str
    severity: Severity
    fixed_versions: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    manifest_path: str = ""

    def to_finding(self) -> Finding:
        """Convert advisory to a Caulk finding."""
        fix_text = (
            f"Upgrade {self.package_name} to version {', '.join(self.fixed_versions)}"
            if self.fixed_versions
            else f"Review security advisory {self.advisory_id} and update to a patched version."
        )

        return Finding(
            rule_id="DEP003",
            title=f"Known Vulnerability in Dependency: {self.package_name} ({self.advisory_id})",
            description=self.summary
            or f"Vulnerability {self.advisory_id} affects {self.package_name}.",
            severity=self.severity,
            confidence=Confidence.CONFIRMED,
            category=FindingCategory.DEPENDENCY,
            file_path=self.manifest_path,
            line_number=None,
            evidence=f"Package: {self.package_name}=={self.installed_version} [{self.ecosystem}]",
            impact=(
                f"Vulnerability {self.advisory_id} was reported for {self.package_name}@{self.installed_version}. "
                + (
                    f"Details: {self.details[:300]}..."
                    if len(self.details) > 300
                    else (self.details or "No additional advisory details provided.")
                )
            ),
            remediation=f"1. {fix_text}\n2. Verify compatibility with existing application code.",
            references=list(self.references),
            detected_by="caulk-osv-provider",
            content=f"{self.advisory_id}:{self.package_name}=={self.installed_version}[{self.ecosystem}]",
        )


class AdvisoryProvider(ABC):
    """Abstract interface for vulnerability advisory lookups."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Name of the provider."""

    @abstractmethod
    def query(
        self, packages: list[PackageDependency]
    ) -> tuple[list[VulnerabilityAdvisory], list[str]]:
        """Query advisories for a list of dependencies.

        Returns (list_of_advisories, list_of_error_messages).
        """


class OfflineAdvisoryProvider(AdvisoryProvider):
    """Default offline provider when network access is disabled."""

    @property
    def name(self) -> str:
        return "offline"

    def query(
        self, packages: list[PackageDependency]
    ) -> tuple[list[VulnerabilityAdvisory], list[str]]:
        # Does not perform any network queries
        return [], []


class OSVAdvisoryProvider(AdvisoryProvider):
    """Queries OSV.dev batch API and hydrates full advisory records."""

    _API_URL = "https://api.osv.dev/v1/querybatch"
    _VULN_URL_TEMPLATE = "https://api.osv.dev/v1/vulns/{vuln_id}"
    _TIMEOUT_SECONDS = 6.0
    _MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB limit
    _MAX_RETRIES = 2
    _RETRY_BACKOFF_SECONDS = 0.25

    def __init__(self) -> None:
        self._vuln_cache: dict[str, dict[str, Any]] = {}
        self._batch_cache: dict[tuple[str, str, str], list[dict[str, Any]]] = {}

    @property
    def name(self) -> str:
        return "osv"

    def _request_json(self, req: urllib.request.Request) -> dict[str, Any]:
        """Execute an HTTP request with bounded retries and response size limits."""
        last_err: Exception | None = None
        for attempt in range(self._MAX_RETRIES + 1):
            try:
                with urllib.request.urlopen(req, timeout=self._TIMEOUT_SECONDS) as response:
                    raw_data = response.read(self._MAX_RESPONSE_BYTES)
                    parsed = json.loads(raw_data.decode("utf-8"))
                    if not isinstance(parsed, dict):
                        raise ValueError("OSV API response payload must be a JSON object")
                    return parsed
            except urllib.error.HTTPError as err:
                last_err = err
                if err.code in (429, 500, 502, 503, 504) and attempt < self._MAX_RETRIES:
                    time.sleep(self._RETRY_BACKOFF_SECONDS * (attempt + 1))
                    continue
                raise
            except (urllib.error.URLError, TimeoutError, OSError) as err:
                last_err = err
                if attempt < self._MAX_RETRIES:
                    time.sleep(self._RETRY_BACKOFF_SECONDS * (attempt + 1))
                    continue
                raise
        assert last_err is not None
        raise last_err

    def _hydrate_vuln(self, vuln_id: str, errors: list[str]) -> dict[str, Any] | None:
        """Fetch full advisory details from /v1/vulns/{id} with caching."""
        if vuln_id in self._vuln_cache:
            return self._vuln_cache[vuln_id]

        encoded_id = urllib.parse.quote(vuln_id, safe="")
        url = self._VULN_URL_TEMPLATE.format(vuln_id=encoded_id)
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": f"Caulk-Security-Checker/{__version__}",
            },
            method="GET",
        )
        try:
            data = self._request_json(req)
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            json.JSONDecodeError,
            ValueError,
        ) as err:
            msg = f"Failed to hydrate OSV advisory {vuln_id}: {err}"
            logger.warning(msg)
            if msg not in errors:
                errors.append(msg)
            return None

        self._vuln_cache[vuln_id] = data
        return data

    def query(
        self, packages: list[PackageDependency]
    ) -> tuple[list[VulnerabilityAdvisory], list[str]]:
        # Filter to packages with exact resolved versions
        queryable = [p for p in packages if p.is_exact_version and p.version]
        if not queryable:
            return [], []

        advisories: list[VulnerabilityAdvisory] = []
        errors: list[str] = []

        # Deduplicate package coordinate queries while preserving per-manifest attribution
        uncached_coords: list[tuple[str, str, str]] = []
        seen_coords: set[tuple[str, str, str]] = set()
        for pkg in queryable:
            coord = (pkg.ecosystem, pkg.name, pkg.version or "")
            if coord not in self._batch_cache and coord not in seen_coords:
                seen_coords.add(coord)
                uncached_coords.append(coord)

        chunk_size = 100
        for i in range(0, len(uncached_coords), chunk_size):
            chunk = uncached_coords[i : i + chunk_size]
            queries_payload = [
                {
                    "package": {
                        "name": name,
                        "ecosystem": ecosystem,
                    },
                    "version": version,
                }
                for ecosystem, name, version in chunk
            ]

            payload_data = json.dumps({"queries": queries_payload}).encode("utf-8")
            req = urllib.request.Request(
                self._API_URL,
                data=payload_data,
                headers={
                    "Content-Type": "application/json",
                    "User-Agent": f"Caulk-Security-Checker/{__version__}",
                },
                method="POST",
            )

            try:
                response_json = self._request_json(req)
            except (urllib.error.URLError, TimeoutError, OSError) as err:
                msg = f"Failed to query OSV advisory database: {err}"
                logger.warning(msg)
                errors.append(msg)
                continue
            except (json.JSONDecodeError, ValueError) as err:
                msg = f"Invalid JSON response from OSV advisory API: {err}"
                logger.warning(msg)
                errors.append(msg)
                continue

            results = response_json.get("results", [])
            if not isinstance(results, list):
                msg = "Invalid OSV advisory API response: 'results' is not a list"
                logger.warning(msg)
                errors.append(msg)
                continue

            for coord, res in zip(chunk, results, strict=False):
                if isinstance(res, dict):
                    vulns = res.get("vulns", [])
                    self._batch_cache[coord] = vulns if isinstance(vulns, list) else []
                else:
                    self._batch_cache[coord] = []

        for pkg in queryable:
            coord = (pkg.ecosystem, pkg.name, pkg.version or "")
            vulns = self._batch_cache.get(coord, [])
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = str(vuln.get("id", "")).strip()
                if not vuln_id:
                    continue

                # /v1/querybatch returns minimal {id, modified} stubs; hydrate via /v1/vulns/{id}
                # when summary, details, and affected ranges are absent.
                has_full_details = any(k in vuln for k in ("summary", "details", "affected"))
                vuln_data = vuln
                if not has_full_details:
                    hydrated = self._hydrate_vuln(vuln_id, errors)
                    if hydrated is not None:
                        vuln_data = hydrated
                    else:
                        vuln_data = {
                            "id": vuln_id,
                            "summary": f"Vulnerability {vuln_id} (advisory details unavailable)",
                        }

                adv = self._parse_osv_vuln(pkg, vuln_data)
                if adv:
                    advisories.append(adv)

        return advisories, errors

    def _parse_osv_vuln(
        self, pkg: PackageDependency, data: dict[str, Any]
    ) -> VulnerabilityAdvisory | None:
        """Parse an individual OSV vulnerability entry."""
        vuln_id = str(data.get("id", ""))
        if not vuln_id:
            return None

        summary = str(data.get("summary", "")).strip()
        details = str(data.get("details", "")).strip()

        # Extract fixed versions from affected ranges
        fixed_versions: list[str] = []
        for affected in data.get("affected", []):
            for r in affected.get("ranges", []):
                for event in r.get("events", []):
                    if "fixed" in event:
                        fixed_versions.append(str(event["fixed"]))

        # Extract references
        references: list[str] = []
        for ref in data.get("references", []):
            url = ref.get("url")
            if url:
                references.append(str(url))

        # Determine severity from database_specific or CVSS if available
        severity = Severity.HIGH  # Default for confirmed vulnerabilities
        for sev_entry in data.get("severity", []):
            score_type = sev_entry.get("type")
            score = sev_entry.get("score")
            if (
                score_type == "CVSS_V3"
                and isinstance(score, str)
                and "AV:N" in score
                and "C:H" in score
            ):
                severity = Severity.CRITICAL

        return VulnerabilityAdvisory(
            advisory_id=vuln_id,
            package_name=pkg.name,
            ecosystem=pkg.ecosystem,
            installed_version=pkg.version or "unknown",
            summary=summary or f"Vulnerability {vuln_id}",
            details=details,
            severity=severity,
            fixed_versions=fixed_versions,
            references=references[:5],
            manifest_path=pkg.manifest_path,
        )
