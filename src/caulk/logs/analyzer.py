"""Phase 4: Offline Nginx and Apache log security analyzer."""

from __future__ import annotations

import re
import time
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote_plus

from caulk import __version__
from caulk.logs.parser import ParsedLogEntry, parse_log_line
from caulk.models import (
    Confidence,
    Finding,
    FindingCategory,
    FindingStatus,
    ScanResult,
    ScanSummary,
    Severity,
)
from caulk.redaction import redact_url, sanitize_evidence

_TRAVERSAL_RE = re.compile(
    r"(?:\.\./|\.\.\\|%2e%2e|%252e%252e|/etc/passwd|/etc/shadow|win\.ini|boot\.ini)",
    re.IGNORECASE,
)
_SQLI_PROBE_RE = re.compile(
    r"(?:union\s+(?:all\s+)?select|(?:'|%27)\s*or\s+1\s*=\s*1|sleep\s*\(|"
    r"benchmark\s*\(|information_schema|waitfor\s+delay)",
    re.IGNORECASE,
)
_UNUSUAL_METHODS = frozenset({"TRACE", "TRACK", "CONNECT", "DEBUG", "PROPFIND", "MKCOL"})
_SCANNER_UA_RE = re.compile(
    r"(?:sqlmap|nikto|gobuster|dirbuster|masscan|wpscan|nuclei|nmap|acunetix|nessus)",
    re.IGNORECASE,
)
_AUTH_PATH_RE = re.compile(
    r"^/(?:login|signin|auth|oauth|token|admin|wp-login\.php|xmlrpc\.php|api/auth)\b",
    re.IGNORECASE,
)
_ERROR_AUTH_RE = re.compile(
    r"(?:password mismatch|authentication failure|invalid credentials|"
    r"user\s+[\"']?[^\"'\s]+[\"']?\s+was not found|AH01617|AH01797|no user file)",
    re.IGNORECASE,
)


class LogAnalyzer:
    """Offline analyzer for Nginx and Apache access and error logs.

    All findings are explicitly classified as suspicious indicators; a log line
    alone does not prove successful exploitation.
    """

    def analyze_file(self, log_path: str | Path) -> ScanResult:
        """Analyze a user-supplied log file offline and return a ScanResult."""
        start_time = time.perf_counter()
        path = Path(log_path)
        target_str = str(path)

        findings: list[Finding] = []
        errors: list[str] = []
        is_complete = True

        total_lines = 0
        parsed_entries: list[ParsedLogEntry] = []
        unparsed_lines = 0

        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for line_no, raw_line in enumerate(fh, start=1):
                    if not raw_line.strip():
                        continue
                    total_lines += 1
                    entry = parse_log_line(raw_line, line_no)
                    if entry is None:
                        unparsed_lines += 1
                    else:
                        parsed_entries.append(entry)
        except OSError as err:
            is_complete = False
            errors.append(f"Failed to read log file: {sanitize_evidence(str(err))}")

        if parsed_entries:
            findings.extend(self._evaluate_entries(target_str, parsed_entries))

        if total_lines > 0 and not parsed_entries:
            is_complete = False
            errors.append("No log entries matched supported Nginx/Apache access or error formats.")

        deduped: dict[str, Finding] = {}
        for f in findings:
            if f.fingerprint not in deduped:
                deduped[f.fingerprint] = f

        sorted_findings = sorted(
            deduped.values(),
            key=lambda f: (-f.severity.rank, f.file_path, f.line_number or 0, f.rule_id),
        )
        severity_counts = {sev.value: 0 for sev in Severity}
        for f in sorted_findings:
            severity_counts[f.severity.value] += 1

        duration = round(time.perf_counter() - start_time, 3)
        summary = ScanSummary(
            targets_scanned=1,
            files_scanned=1 if not errors or parsed_entries else 0,
            files_skipped=0 if parsed_entries or not errors else 1,
            duration_seconds=duration,
            total_findings=len(sorted_findings),
            severity_counts=severity_counts,
            ecosystems_detected=["logs"],
            checks_not_performed=[
                "Active runtime verification (offline log inspection only; indicators do not prove compromise)"
            ],
            scan_mode="logs",
            scan_scope={
                "total_non_empty_lines": total_lines,
                "parsed_entries": len(parsed_entries),
                "unparsed_lines": unparsed_lines,
                "log_kinds": sorted({e.log_kind for e in parsed_entries}),
            },
            is_complete=is_complete,
        )

        return ScanResult(
            caulk_version=__version__,
            target_path=target_str,
            findings=sorted_findings,
            summary=summary,
            errors=errors,
        )

    def _evaluate_entries(
        self,
        log_path: str,
        entries: list[ParsedLogEntry],
    ) -> list[Finding]:
        findings: list[Finding] = []
        suspicious_by_ip: Counter[str] = Counter()
        suspicious_first_line: dict[str, int] = {}
        auth_fail_by_ip: dict[str, list[ParsedLogEntry]] = defaultdict(list)

        access_entries = [e for e in entries if e.log_kind == "access"]
        error_entries = [e for e in entries if e.log_kind in ("nginx_error", "apache_error")]

        for entry in access_entries:
            redacted_req = sanitize_evidence(redact_url(entry.path))[:160]
            decoded_path = unquote_plus(entry.path)
            is_suspicious = False

            # LOG003: Path traversal probe
            if _TRAVERSAL_RE.search(entry.path) or _TRAVERSAL_RE.search(decoded_path):
                is_suspicious = True
                findings.append(
                    Finding(
                        rule_id="LOG003",
                        title="Suspicious Path Traversal Probe in Access Log",
                        description=(
                            f"Log line {entry.line_number} records a path-traversal-like request from {entry.client_ip}. "
                            "This is a suspicious indicator and does not by itself prove exploitation."
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        category=FindingCategory.LOGS,
                        file_path=log_path,
                        line_number=entry.line_number,
                        evidence=f"ip={entry.client_ip} status={entry.status_code} path={redacted_req}",
                        impact="Automated scanners or actors may be probing for arbitrary file read vulnerabilities.",
                        remediation="Verify the target path is rejected with 400/403/404 and never concatenated into filesystem paths.",
                        detected_by="caulk-log-analyzer",
                        status=FindingStatus.DETECTED,
                        classification="suspicious_indicator",
                    )
                )

            # LOG004: SQL injection-like pattern
            if _SQLI_PROBE_RE.search(entry.path) or _SQLI_PROBE_RE.search(decoded_path):
                is_suspicious = True
                findings.append(
                    Finding(
                        rule_id="LOG004",
                        title="Suspicious SQL Injection-Like Pattern in Access Log",
                        description=(
                            f"Log line {entry.line_number} contains SQL injection-like syntax from {entry.client_ip}. "
                            "This is a suspicious indicator and does not by itself prove database compromise."
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        category=FindingCategory.LOGS,
                        file_path=log_path,
                        line_number=entry.line_number,
                        evidence=f"ip={entry.client_ip} status={entry.status_code} path={redacted_req}",
                        impact="Indicates active probing for SQL injection vulnerabilities.",
                        remediation="Confirm affected endpoints use parameterized queries and monitor for anomalous DB activity.",
                        detected_by="caulk-log-analyzer",
                        status=FindingStatus.DETECTED,
                        classification="suspicious_indicator",
                    )
                )

            # LOG005: Unusual HTTP method
            if entry.method in _UNUSUAL_METHODS:
                is_suspicious = True
                findings.append(
                    Finding(
                        rule_id="LOG005",
                        title=f"Unusual HTTP Method Observed ({entry.method})",
                        description=(
                            f"Log line {entry.line_number} shows HTTP method '{entry.method}' from {entry.client_ip}. "
                            "This is a suspicious indicator."
                        ),
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.LOGS,
                        file_path=log_path,
                        line_number=entry.line_number,
                        evidence=f"ip={entry.client_ip} method={entry.method} status={entry.status_code} path={redacted_req}",
                        impact="Methods such as TRACE or CONNECT may indicate proxy abuse or XST probing.",
                        remediation="Disable unneeded HTTP methods at the web server or reverse proxy.",
                        detected_by="caulk-log-analyzer",
                        status=FindingStatus.DETECTED,
                        classification="suspicious_indicator",
                    )
                )

            # LOG006: Suspicious scanner User-Agent
            if entry.user_agent and _SCANNER_UA_RE.search(entry.user_agent):
                is_suspicious = True
                findings.append(
                    Finding(
                        rule_id="LOG006",
                        title="Automated Security Scanner User-Agent Observed",
                        description=(
                            f"Log line {entry.line_number} records a known scanner User-Agent from {entry.client_ip}."
                        ),
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.LOGS,
                        file_path=log_path,
                        line_number=entry.line_number,
                        evidence=f"ip={entry.client_ip} ua={sanitize_evidence(entry.user_agent)[:100]}",
                        impact="Indicates automated reconnaissance or vulnerability scanning against the web server.",
                        remediation="Review accompanying requests from this source IP and apply WAF/rate-limiting rules if unauthorized.",
                        detected_by="caulk-log-analyzer",
                        status=FindingStatus.DETECTED,
                        classification="suspicious_indicator",
                    )
                )

            # Track auth failures
            if entry.status_code in (401, 403) and _AUTH_PATH_RE.search(entry.path):
                is_suspicious = True
                auth_fail_by_ip[entry.client_ip].append(entry)

            if is_suspicious:
                suspicious_by_ip[entry.client_ip] += 1
                suspicious_first_line.setdefault(entry.client_ip, entry.line_number)

        # Error log auth failures & 5xx error indicators
        for entry in error_entries:
            if _ERROR_AUTH_RE.search(entry.message):
                auth_fail_by_ip[entry.client_ip].append(entry)
                suspicious_by_ip[entry.client_ip] += 1
                suspicious_first_line.setdefault(entry.client_ip, entry.line_number)

        # LOG001: Repeated suspicious requests per client IP
        for ip, count in suspicious_by_ip.items():
            if count >= 5:
                findings.append(
                    Finding(
                        rule_id="LOG001",
                        title="Repeated Suspicious Requests from Single Client IP",
                        description=(
                            f"Client IP {ip} generated {count} suspicious log events. "
                            "Classified as a suspicious indicator requiring investigation."
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        category=FindingCategory.LOGS,
                        file_path=log_path,
                        line_number=suspicious_first_line[ip],
                        evidence=f"client_ip={ip} suspicious_events={count}",
                        impact="Sustained probing from one source may indicate automated scanning or brute-force attempts.",
                        remediation="Investigate full request history for this IP and consider rate-limiting or blocking if unauthorized.",
                        detected_by="caulk-log-analyzer",
                        status=FindingStatus.DETECTED,
                        classification="suspicious_indicator",
                    )
                )

        # LOG002: High rates of HTTP 401/403/404/5xx
        if len(access_entries) >= 10:
            error_status_counts: Counter[int] = Counter(
                e.status_code
                for e in access_entries
                if e.status_code is not None and e.status_code in (401, 403, 404)
            )
            five_xx_count = sum(
                1
                for e in access_entries
                if e.status_code is not None and 500 <= e.status_code < 600
            )
            total_acc = len(access_entries)
            for code, cnt in error_status_counts.items():
                if cnt >= 5 and (cnt / total_acc) >= 0.30:
                    findings.append(
                        Finding(
                            rule_id="LOG002",
                            title=f"High Rate of HTTP {code} Responses",
                            description=(
                                f"{cnt}/{total_acc} access log entries ({cnt * 100 // total_acc}%) returned HTTP {code}."
                            ),
                            severity=Severity.MEDIUM,
                            confidence=Confidence.MEDIUM,
                            category=FindingCategory.LOGS,
                            file_path=log_path,
                            line_number=None,
                            evidence=f"HTTP {code}: {cnt} of {total_acc} requests ({cnt * 100 // total_acc}%)",
                            impact="Elevated 401/403/404 rates can indicate directory brute-forcing or credential stuffing.",
                            remediation="Inspect top source IPs and requested paths; add rate limiting if anomalous.",
                            detected_by="caulk-log-analyzer",
                            status=FindingStatus.DETECTED,
                            classification="suspicious_indicator",
                        )
                    )
            if five_xx_count >= 5 and (five_xx_count / total_acc) >= 0.20:
                findings.append(
                    Finding(
                        rule_id="LOG002",
                        title="High Rate of HTTP 5xx Server Errors",
                        description=(
                            f"{five_xx_count}/{total_acc} access log entries ({five_xx_count * 100 // total_acc}%) returned 5xx errors."
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.LOGS,
                        file_path=log_path,
                        line_number=None,
                        evidence=f"HTTP 5xx: {five_xx_count} of {total_acc} requests",
                        impact="High 5xx rates may reflect unhandled application faults triggered by malformed probes or instability.",
                        remediation="Inspect matching application/error logs for root causes.",
                        detected_by="caulk-log-analyzer",
                        status=FindingStatus.DETECTED,
                        classification="suspicious_indicator",
                    )
                )

        # LOG007: Repeated authentication failures
        for ip, fail_entries in auth_fail_by_ip.items():
            if len(fail_entries) >= 5:
                findings.append(
                    Finding(
                        rule_id="LOG007",
                        title="Repeated Authentication Failures Observed",
                        description=(
                            f"{len(fail_entries)} authentication failure events associated with client {ip}. "
                            "Classified as a suspicious indicator."
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.LOGS,
                        file_path=log_path,
                        line_number=fail_entries[0].line_number,
                        evidence=f"client_ip={ip} auth_failures={len(fail_entries)}",
                        impact="Repeated failed logins may indicate credential stuffing or password brute-force activity.",
                        remediation="Verify account lockout, MFA, and rate limiting on authentication endpoints.",
                        detected_by="caulk-log-analyzer",
                        status=FindingStatus.DETECTED,
                        classification="suspicious_indicator",
                    )
                )

        return findings
