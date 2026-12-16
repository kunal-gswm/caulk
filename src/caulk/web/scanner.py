"""Web Security Inspector orchestrator."""

from __future__ import annotations

import ssl
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from caulk import __version__
from caulk.models import Finding, ScanResult, ScanSummary, Severity
from caulk.redaction import redact_url, sanitize_evidence
from caulk.web.browser_checks import (
    inspect_cookies,
    inspect_cors,
    inspect_directory_listing,
    inspect_mixed_content,
    inspect_public_files_and_metadata,
    inspect_source_maps,
)
from caulk.web.crawler import crawl_website
from caulk.web.http_tls import (
    evaluate_tls_findings,
    inspect_https_and_redirects,
    inspect_response_headers_and_status,
    inspect_tls_endpoint,
)
from caulk.web.safety import (
    ResolverFn,
    SafeHttpClient,
    UnsafeTargetError,
    authorize_target_url,
)


@dataclass(frozen=True)
class WebScanConfig:
    """Configuration for a bounded, passive Web Security Inspector scan."""

    max_pages: int = 25
    max_depth: int = 2
    timeout: float = 10.0
    rate_limit: float = 5.0
    max_redirects: int = 10
    max_bytes: int = 2_000_000
    allow_private_targets: bool = False


class WebSecurityScanner:
    """Orchestrates safe, bounded URL-based HTTP, TLS, and browser-facing checks."""

    def __init__(
        self,
        config: WebScanConfig | None = None,
        *,
        resolver: ResolverFn | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.config = config or WebScanConfig()
        self.resolver = resolver
        self.ssl_context = ssl_context

    def scan(self, target_url: str) -> ScanResult:
        """Inspect `target_url` safely and return a structured ScanResult."""
        start_time = time.perf_counter()
        target = authorize_target_url(
            target_url,
            allow_private_targets=self.config.allow_private_targets,
        )

        # Reserve extra request budget for auxiliary checks (HTTP counterpart, CORS, public files, maps)
        total_budget = max(self.config.max_pages + 15, self.config.max_pages * 2)
        client = SafeHttpClient(
            timeout=self.config.timeout,
            max_requests=total_budget,
            max_redirects=self.config.max_redirects,
            max_bytes=self.config.max_bytes,
            rate_limit=self.config.rate_limit,
            allow_private_targets=self.config.allow_private_targets,
            resolver=self.resolver,
            ssl_context=self.ssl_context,
        )

        findings: list[Finding] = []
        errors: list[str] = []
        checks_not_performed: list[str] = [
            "Authenticated application flows (scan is unauthenticated)",
            "Destructive HTTP methods and form submissions (read-only GET/HEAD only)",
            "Server-side source code and server logs (not accessible from URL alone)",
        ]
        is_complete = True

        # 1. Crawl bounded same-origin pages (starting with target.url)
        crawl = crawl_website(
            client,
            target.url,
            max_pages=self.config.max_pages,
            max_depth=self.config.max_depth,
        )
        errors.extend(sanitize_evidence(err) for err in crawl.errors)
        if not crawl.pages:
            is_complete = False
            if not errors:
                errors.append(f"Failed to retrieve primary target URL: {redact_url(target.url)}")
        elif crawl.errors:
            is_complete = False

        # 2. TLS inspection if final or initial URL is HTTPS
        tls_checked = False
        if crawl.pages:
            primary_resp = crawl.pages[0]
            final_parsed = urlsplit(primary_resp.final_url)
            https_target = (
                authorize_target_url(
                    primary_resp.final_url,
                    allow_private_targets=self.config.allow_private_targets,
                )
                if final_parsed.scheme == "https"
                else (target if target.scheme == "https" else None)
            )
            if https_target is not None:
                try:
                    tls_info = inspect_tls_endpoint(
                        https_target.hostname,
                        https_target.port,
                        timeout=self.config.timeout,
                        allow_private_targets=self.config.allow_private_targets,
                        resolver=self.resolver,
                        ssl_context=self.ssl_context,
                    )
                    tls_checked = True
                    findings.extend(evaluate_tls_findings(https_target, tls_info))
                except (UnsafeTargetError, OSError) as err:
                    is_complete = False
                    errors.append(f"TLS inspection failed: {sanitize_evidence(str(err))}")
            else:
                checks_not_performed.append(
                    "TLS certificate and protocol inspection (target did not serve HTTPS)"
                )

            # 3. HTTPS enforcement & redirects
            https_findings, checked_http = inspect_https_and_redirects(client, target, primary_resp)
            findings.extend(https_findings)
            if target.scheme == "https" and target.port == 443 and not checked_http:
                checks_not_performed.append(
                    "HTTP-to-HTTPS redirect check inconclusive (HTTP counterpart unavailable or returned 5xx)"
                )

            # 4. Per-page HTTP headers, status, cookies, mixed content, directory listings, source maps
            base_origin = f"{final_parsed.scheme}://{final_parsed.netloc}"
            inconclusive_5xx_pages: list[str] = []
            for page in crawl.pages:
                findings.extend(inspect_response_headers_and_status(page))
                if page.status_code >= 500:
                    is_complete = False
                    page_url = redact_url(page.final_url)
                    inconclusive_5xx_pages.append(page_url)
                    checks_not_performed.append(
                        f"Application header, cookie, and content checks skipped/inconclusive on HTTP {page.status_code} response at {page_url}"
                    )
                    continue
                findings.extend(inspect_cookies(page))
                findings.extend(inspect_mixed_content(page))
                findings.extend(inspect_directory_listing(page))
                findings.extend(inspect_source_maps(client, page, base_origin))

            # 5. Origin-level CORS & public config/metadata probes
            if primary_resp.status_code >= 500:
                checks_not_performed.append(
                    f"Origin CORS, security.txt, robots.txt, and exposed-file checks skipped/inconclusive because primary target returned HTTP {primary_resp.status_code}"
                )
            else:
                findings.extend(inspect_cors(client, primary_resp.final_url))
                findings.extend(inspect_public_files_and_metadata(client, base_origin))

        # Deduplicate & sort deterministically
        deduped: dict[str, Finding] = {}
        for f in findings:
            if f.fingerprint not in deduped:
                deduped[f.fingerprint] = f

        sorted_findings = sorted(
            deduped.values(),
            key=lambda f: (-f.severity.rank, f.category.value, f.file_path, f.rule_id),
        )

        severity_counts = {sev.value: 0 for sev in Severity}
        for f in sorted_findings:
            severity_counts[f.severity.value] += 1

        duration = round(time.perf_counter() - start_time, 3)
        summary = ScanSummary(
            targets_scanned=1,
            files_scanned=len(crawl.pages),
            files_skipped=0,
            duration_seconds=duration,
            total_findings=len(sorted_findings),
            severity_counts=severity_counts,
            ecosystems_detected=["web"],
            checks_not_performed=checks_not_performed,
            scan_mode="web",
            scan_scope={
                "target_url": redact_url(target.url),
                "pages_inspected": len(crawl.pages),
                "requests_made": client.requests_made,
                "max_pages": self.config.max_pages,
                "max_depth": self.config.max_depth,
                "timeout_seconds": self.config.timeout,
                "rate_limit_rps": self.config.rate_limit,
                "budget_reached": crawl.budget_reached,
                "depth_limited": crawl.depth_limited,
                "tls_inspected": tls_checked,
            },
            is_complete=is_complete,
        )

        return ScanResult(
            caulk_version=__version__,
            target_path=redact_url(target.url),
            findings=sorted_findings,
            summary=summary,
            errors=errors,
        )
