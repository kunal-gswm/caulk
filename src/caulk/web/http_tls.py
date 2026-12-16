"""Phase 1: Passive HTTP and TLS security inspection.

Inspects HTTPS enforcement, HTTP->HTTPS redirects, redirect chains, TLS
certificate validity/expiry, TLS protocol versions, security response headers,
server information disclosure, and HTTP response status anomalies.
"""

from __future__ import annotations

import re
import socket
import ssl
import warnings
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from caulk.models import Confidence, Finding, FindingCategory, FindingStatus, Severity
from caulk.redaction import redact_url, sanitize_evidence
from caulk.web.safety import (
    HttpFetchResult,
    ParsedTarget,
    ResolverFn,
    SafeHttpClient,
    UnsafeTargetError,
    authorize_target_url,
    resolve_and_validate_host,
)

_SERVER_VERSION_RE = re.compile(r"[A-Za-z0-9._-]+/\d+(?:\.\d+)+")
_STACK_TRACE_RE = re.compile(
    r"(?:Traceback \(most recent call last\)|System\.NullReferenceException|"
    r"Fatal error:.*in\s+/|Exception in thread\s+\"|django\.core\.exceptions)",
    re.IGNORECASE,
)


@dataclass
class TLSInspectionResult:
    """Structured result from a TLS handshake and certificate probe."""

    protocol_version: str | None = None
    cipher_name: str | None = None
    cert_verified: bool = False
    verification_error: str | None = None
    not_after: datetime | None = None
    not_before: datetime | None = None
    subject_cn: str | None = None
    issuer_cn: str | None = None
    legacy_protocols_accepted: list[str] | None = None
    probe_notes: list[str] | None = None


def _parse_ssl_cert_time(time_str: str | None) -> datetime | None:
    if not time_str:
        return None
    try:
        ts = ssl.cert_time_to_seconds(time_str)
        return datetime.fromtimestamp(ts, tz=UTC)
    except (ValueError, OverflowError):
        return None


def _extract_cn(rdn_seq: Any) -> str | None:
    if not isinstance(rdn_seq, (tuple, list)):
        return None
    for rdn in rdn_seq:
        if not isinstance(rdn, (tuple, list)):
            continue
        for item in rdn:
            if isinstance(item, tuple) and len(item) == 2 and item[0] == "commonName":
                return str(item[1])
    return None


def inspect_tls_endpoint(
    hostname: str,
    port: int,
    *,
    timeout: float = 10.0,
    allow_private_targets: bool = False,
    resolver: ResolverFn | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> TLSInspectionResult:
    """Inspect TLS certificate validity, expiry, and supported protocols via pinned IP."""
    ips = resolve_and_validate_host(
        hostname,
        port,
        allow_private_targets=allow_private_targets,
        resolver=resolver,
    )
    pinned_ip = ips[0]

    result = TLSInspectionResult(legacy_protocols_accepted=[], probe_notes=[])

    # 1. Verified TLS handshake
    ctx = ssl_context or ssl.create_default_context()
    try:
        with (
            socket.create_connection((pinned_ip, port), timeout=timeout) as raw_sock,
            ctx.wrap_socket(raw_sock, server_hostname=hostname) as ssock,
        ):
            result.cert_verified = True
            result.protocol_version = ssock.version()
            cipher = ssock.cipher()
            result.cipher_name = cipher[0] if cipher else None
            cert = ssock.getpeercert() or {}
            result.not_after = _parse_ssl_cert_time(cert.get("notAfter"))  # type: ignore[arg-type]
            result.not_before = _parse_ssl_cert_time(cert.get("notBefore"))  # type: ignore[arg-type]
            result.subject_cn = _extract_cn(cert.get("subject"))
            result.issuer_cn = _extract_cn(cert.get("issuer"))
    except ssl.SSLCertVerificationError as err:
        result.cert_verified = False
        result.verification_error = str(err.verify_message or err)
        # Probe without cert verification solely to gather protocol & expiry metadata
        unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified_ctx.check_hostname = False
        unverified_ctx.verify_mode = ssl.CERT_NONE
        try:
            with (
                socket.create_connection((pinned_ip, port), timeout=timeout) as raw_sock,
                unverified_ctx.wrap_socket(raw_sock, server_hostname=hostname) as ssock,
            ):
                result.protocol_version = ssock.version()
                cipher = ssock.cipher()
                result.cipher_name = cipher[0] if cipher else None
        except OSError:
            pass
    except ssl.SSLError as err:
        result.cert_verified = False
        result.verification_error = f"TLS handshake failed: {err}"
        return result

    # 2. Probe legacy TLS 1.0 / 1.1 support when supported by host OpenSSL
    for proto_label, tls_ver_attr in (("TLSv1", "TLSv1"), ("TLSv1.1", "TLSv1_1")):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            tls_ver = getattr(ssl.TLSVersion, tls_ver_attr, None)
            if tls_ver is None:
                continue
            try:
                probe_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                probe_ctx.check_hostname = False
                probe_ctx.verify_mode = ssl.CERT_NONE
                probe_ctx.minimum_version = tls_ver
                probe_ctx.maximum_version = tls_ver
                with (
                    socket.create_connection(
                        (pinned_ip, port), timeout=min(timeout, 3.0)
                    ) as raw_sock,
                    probe_ctx.wrap_socket(raw_sock, server_hostname=hostname),
                ):
                    if result.legacy_protocols_accepted is not None:
                        result.legacy_protocols_accepted.append(proto_label)
            except (ValueError, ssl.SSLError, OSError):
                # Expected when either the server rejects legacy TLS or local OpenSSL disables it
                continue

    return result


def evaluate_tls_findings(
    target: ParsedTarget,
    tls_info: TLSInspectionResult,
) -> list[Finding]:
    """Produce deterministic findings from a TLSInspectionResult."""
    findings: list[Finding] = []
    now = datetime.now(UTC)
    url = target.url

    if not tls_info.cert_verified and tls_info.verification_error:
        findings.append(
            Finding(
                rule_id="WEB004",
                title="Invalid or Untrusted TLS Certificate",
                description=(
                    f"TLS certificate verification failed for {target.hostname}: "
                    f"{tls_info.verification_error}"
                ),
                severity=Severity.CRITICAL,
                confidence=Confidence.CONFIRMED,
                category=FindingCategory.WEB,
                file_path=url,
                line_number=None,
                evidence=sanitize_evidence(tls_info.verification_error)[:200],
                impact=(
                    "Clients cannot verify the server's identity, enabling man-in-the-middle "
                    "interception and causing browser security warnings."
                ),
                remediation=(
                    "Install a valid certificate issued by a trusted Certificate Authority "
                    "matching the target hostname and serving the complete intermediate chain."
                ),
                references=["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="verified_vulnerability",
            )
        )

    if tls_info.not_after is not None:
        days_remaining = (tls_info.not_after - now).days
        if days_remaining < 0:
            findings.append(
                Finding(
                    rule_id="WEB004",
                    title="Expired TLS Certificate",
                    description=f"The TLS certificate for {target.hostname} expired on {tls_info.not_after.date().isoformat()}.",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.CONFIRMED,
                    category=FindingCategory.WEB,
                    file_path=url,
                    line_number=None,
                    evidence=f"notAfter={tls_info.not_after.isoformat()}",
                    impact="Browsers block connections with expired certificates, breaking availability and trust.",
                    remediation="Renew and deploy a valid TLS certificate immediately.",
                    detected_by="caulk-web-inspector",
                    status=FindingStatus.VERIFIED,
                    classification="verified_vulnerability",
                )
            )
        elif days_remaining <= 30:
            findings.append(
                Finding(
                    rule_id="WEB004",
                    title="TLS Certificate Expiring Soon",
                    description=(
                        f"The TLS certificate for {target.hostname} expires in {days_remaining} day(s) "
                        f"({tls_info.not_after.date().isoformat()})."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    category=FindingCategory.WEB,
                    file_path=url,
                    line_number=None,
                    evidence=f"notAfter={tls_info.not_after.isoformat()} ({days_remaining}d remaining)",
                    impact="Imminent expiration will cause browser connection failures.",
                    remediation="Automate certificate renewal (e.g., ACME/Let's Encrypt) before expiration.",
                    detected_by="caulk-web-inspector",
                    status=FindingStatus.VERIFIED,
                    classification="configuration_weakness",
                )
            )

    legacy = tls_info.legacy_protocols_accepted or []
    if legacy or tls_info.protocol_version in {"TLSv1", "TLSv1.1", "SSLv3"}:
        versions = sorted(
            set(
                legacy
                + (
                    [tls_info.protocol_version]
                    if tls_info.protocol_version in {"TLSv1", "TLSv1.1", "SSLv3"}
                    else []
                )
            )
        )
        findings.append(
            Finding(
                rule_id="WEB005",
                title="Deprecated TLS Protocol Version Supported",
                description=f"The server accepted deprecated TLS protocol(s): {', '.join(versions)}.",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                category=FindingCategory.WEB,
                file_path=url,
                line_number=None,
                evidence=f"Accepted legacy protocol(s): {', '.join(versions)}",
                impact="TLS 1.0/1.1 have known cryptographic weaknesses and fail modern compliance standards.",
                remediation="Disable TLS 1.0 and TLS 1.1; configure the server to support only TLS 1.2 and TLS 1.3.",
                references=["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="configuration_weakness",
            )
        )

    return findings


def inspect_https_and_redirects(
    client: SafeHttpClient,
    initial_target: ParsedTarget,
    primary_response: HttpFetchResult,
) -> tuple[list[Finding], bool]:
    """Check HTTPS enforcement, HTTP-to-HTTPS redirect, and redirect chain safety.

    Returns (findings, http_counterpart_checked).
    """
    findings: list[Finding] = []
    final_parsed = urlsplit(primary_response.final_url)
    checked_http = False

    # 1. Target stayed on plain HTTP
    if final_parsed.scheme == "http":
        findings.append(
            Finding(
                rule_id="WEB001",
                title="Site Served Over Unencrypted HTTP",
                description="The target responded over plain HTTP instead of enforcing HTTPS.",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                category=FindingCategory.WEB,
                file_path=redact_url(primary_response.final_url),
                line_number=None,
                evidence=f"Final URL: {redact_url(primary_response.final_url)} (HTTP {primary_response.status_code})",
                impact="Traffic, session cookies, and credentials can be intercepted or tampered with on the network.",
                remediation="Configure TLS on the server and redirect all HTTP requests permanently (301/308) to HTTPS.",
                references=["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="verified_vulnerability",
            )
        )

    # 2. Redirect chain checks (downgrades & excessive hops)
    if primary_response.redirect_chain:
        for hop in primary_response.redirect_chain:
            from_scheme = urlsplit(hop.from_url).scheme
            to_scheme = urlsplit(hop.to_url).scheme
            if from_scheme == "https" and to_scheme == "http":
                findings.append(
                    Finding(
                        rule_id="WEB003",
                        title="HTTPS-to-HTTP Protocol Downgrade Redirect",
                        description="An HTTPS URL redirected to an unencrypted HTTP destination.",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        category=FindingCategory.WEB,
                        file_path=redact_url(hop.from_url),
                        line_number=None,
                        evidence=f"{hop.status_code} {redact_url(hop.from_url)} -> {redact_url(hop.to_url)}",
                        impact="Downgrading from HTTPS to HTTP exposes subsequent requests and tokens in plaintext.",
                        remediation="Ensure all redirect Location targets use HTTPS.",
                        detected_by="caulk-web-inspector",
                        status=FindingStatus.VERIFIED,
                        classification="verified_vulnerability",
                    )
                )
        if len(primary_response.redirect_chain) > 5:
            findings.append(
                Finding(
                    rule_id="WEB003",
                    title="Excessive Redirect Chain Length",
                    description=f"The request traversed {len(primary_response.redirect_chain)} redirect hops.",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    category=FindingCategory.WEB,
                    file_path=redact_url(primary_response.requested_url),
                    line_number=None,
                    evidence=f"Redirect hops: {len(primary_response.redirect_chain)}",
                    impact="Long redirect chains increase latency and can mask unintended cross-origin hops.",
                    remediation="Consolidate redirects to point directly to the canonical HTTPS URL.",
                    detected_by="caulk-web-inspector",
                    status=FindingStatus.VERIFIED,
                    classification="configuration_weakness",
                )
            )

    # 3. If initial target was HTTPS on standard port, check whether HTTP redirects to HTTPS
    if initial_target.scheme == "https" and initial_target.port == 443:
        http_url = f"http://{initial_target.hostname}{initial_target.path_and_query}"
        try:
            http_resp = client.fetch(http_url, method="HEAD", follow_redirects=False)
            checked_http = True
            location = http_resp.get_header("Location") or ""
            if http_resp.status_code >= 500:
                checked_http = False
            elif http_resp.status_code not in (
                301,
                302,
                303,
                307,
                308,
            ) or not location.lower().startswith("https://"):
                findings.append(
                    Finding(
                        rule_id="WEB002",
                        title="HTTP Counterpart Does Not Redirect to HTTPS",
                        description="Plaintext HTTP endpoint did not redirect clients to HTTPS.",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.WEB,
                        file_path=redact_url(http_url),
                        line_number=None,
                        evidence=f"HTTP {http_resp.status_code} Location={location or '(none)'}",
                        impact="Users typing the bare domain without https:// may remain on unencrypted HTTP.",
                        remediation="Configure HTTP port 80 to respond with 301/308 redirecting to https://<host>.",
                        detected_by="caulk-web-inspector",
                        status=FindingStatus.VERIFIED,
                        classification="configuration_weakness",
                    )
                )
        except (UnsafeTargetError, OSError):
            # Port 80 closed/unreachable is acceptable when HTTPS is enforced
            pass

    return findings, checked_http


def inspect_response_headers_and_status(response: HttpFetchResult) -> list[Finding]:
    """Inspect security headers, server information disclosure, and HTTP status."""
    findings: list[Finding] = []
    url = redact_url(response.final_url)

    # WEB014: HTTP response status analysis (5xx / stack trace)
    if response.status_code >= 500:
        body_text = response.body.decode("utf-8", errors="replace")[:4000]
        has_trace = bool(_STACK_TRACE_RE.search(body_text))
        findings.append(
            Finding(
                rule_id="WEB014",
                title="Server Error Response (5xx) Observed"
                + (" with Stack Trace" if has_trace else ""),
                description=f"The endpoint returned HTTP {response.status_code}"
                + (" containing error/stack-trace text." if has_trace else "."),
                severity=Severity.HIGH if has_trace else Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                category=FindingCategory.WEB,
                file_path=url,
                line_number=None,
                evidence=f"HTTP {response.status_code}"
                + (" (stack trace indicator matched)" if has_trace else ""),
                impact="Unhandled server errors and stack traces leak internal implementation details.",
                remediation="Fix the underlying server error and disable verbose error pages in production.",
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="configuration_weakness",
            )
        )
        # Do not interpret absent application security headers on a 5xx error page
        # as confirmed application weaknesses.
        return findings

    parsed = urlsplit(response.final_url)
    is_https = parsed.scheme == "https"
    is_html = "html" in response.content_type or response.content_type == ""

    # WEB006: Strict-Transport-Security
    if is_https:
        hsts = response.get_header("Strict-Transport-Security")
        if not hsts:
            findings.append(
                Finding(
                    rule_id="WEB006",
                    title="Missing Strict-Transport-Security (HSTS) Header",
                    description="HTTPS response does not include a Strict-Transport-Security header.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    category=FindingCategory.WEB,
                    file_path=url,
                    line_number=None,
                    evidence="Missing Strict-Transport-Security header",
                    impact="Without HSTS, clients may be vulnerable to SSL stripping on initial HTTP requests.",
                    remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
                    references=[
                        "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html"
                    ],
                    detected_by="caulk-web-inspector",
                    status=FindingStatus.VERIFIED,
                    classification="configuration_weakness",
                )
            )
        else:
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
            if not m or int(m.group(1)) < 31536000:
                findings.append(
                    Finding(
                        rule_id="WEB006",
                        title="Weak Strict-Transport-Security (HSTS) max-age",
                        description="HSTS max-age is missing or shorter than 1 year (31536000 seconds).",
                        severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        category=FindingCategory.WEB,
                        file_path=url,
                        line_number=None,
                        evidence=f"Strict-Transport-Security: {hsts[:120]}",
                        impact="Short HSTS lifetimes reduce protection against protocol downgrade attacks.",
                        remediation="Increase HSTS max-age to at least 31536000 seconds.",
                        detected_by="caulk-web-inspector",
                        status=FindingStatus.VERIFIED,
                        classification="configuration_weakness",
                    )
                )

    # WEB007: Content-Security-Policy (check on HTML responses)
    csp = response.get_header("Content-Security-Policy")
    if is_html:
        if not csp:
            findings.append(
                Finding(
                    rule_id="WEB007",
                    title="Missing Content-Security-Policy (CSP) Header",
                    description="HTML response does not define a Content-Security-Policy header.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    category=FindingCategory.WEB,
                    file_path=url,
                    line_number=None,
                    evidence="Missing Content-Security-Policy header",
                    impact="Lack of CSP removes browser defense-in-depth against Cross-Site Scripting (XSS) and data injection.",
                    remediation="Define a restrictive Content-Security-Policy (e.g. default-src 'self'; object-src 'none'; frame-ancestors 'none').",
                    references=[
                        "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"
                    ],
                    detected_by="caulk-web-inspector",
                    status=FindingStatus.VERIFIED,
                    classification="configuration_weakness",
                )
            )
        else:
            lower_csp = csp.lower()
            weak_tokens = [tok for tok in ("'unsafe-inline'", "'unsafe-eval'") if tok in lower_csp]
            if weak_tokens:
                findings.append(
                    Finding(
                        rule_id="WEB007",
                        title="Permissive Content-Security-Policy Directives",
                        description=f"Content-Security-Policy permits unsafe directives: {', '.join(weak_tokens)}.",
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.WEB,
                        file_path=url,
                        line_number=None,
                        evidence=f"Content-Security-Policy: {sanitize_evidence(csp)[:160]}",
                        impact="Allowing unsafe-inline or unsafe-eval weakens XSS mitigation.",
                        remediation="Replace unsafe-inline/unsafe-eval with nonces or cryptographic hashes.",
                        detected_by="caulk-web-inspector",
                        status=FindingStatus.VERIFIED,
                        classification="configuration_weakness",
                    )
                )

    # WEB008: X-Frame-Options (unless CSP frame-ancestors is set)
    if is_html:
        xfo = response.get_header("X-Frame-Options")
        has_frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
        if not xfo and not has_frame_ancestors:
            findings.append(
                Finding(
                    rule_id="WEB008",
                    title="Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)",
                    description="HTML response lacks both X-Frame-Options and CSP frame-ancestors directives.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    category=FindingCategory.WEB,
                    file_path=url,
                    line_number=None,
                    evidence="Missing X-Frame-Options and CSP frame-ancestors",
                    impact="Pages may be embedded in invisible iframes to perform clickjacking attacks.",
                    remediation="Set 'X-Frame-Options: DENY' (or 'SAMEORIGIN') and CSP 'frame-ancestors'.",
                    detected_by="caulk-web-inspector",
                    status=FindingStatus.VERIFIED,
                    classification="configuration_weakness",
                )
            )

    # WEB009: X-Content-Type-Options
    xcto = response.get_header("X-Content-Type-Options")
    if not xcto or xcto.strip().lower() != "nosniff":
        findings.append(
            Finding(
                rule_id="WEB009",
                title="Missing or Invalid X-Content-Type-Options Header",
                description="Response does not set 'X-Content-Type-Options: nosniff'.",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                category=FindingCategory.WEB,
                file_path=url,
                line_number=None,
                evidence=f"X-Content-Type-Options: {xcto or '(missing)'}",
                impact="Browsers may MIME-sniff non-executable responses into executable scripts or HTML.",
                remediation="Set 'X-Content-Type-Options: nosniff' on all HTTP responses.",
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="configuration_weakness",
            )
        )

    # WEB010: Referrer-Policy
    ref_pol = response.get_header("Referrer-Policy")
    if is_html and (not ref_pol or ref_pol.strip().lower() == "unsafe-url"):
        findings.append(
            Finding(
                rule_id="WEB010",
                title="Missing or Unsafe Referrer-Policy Header",
                description="HTML response omits Referrer-Policy or sets 'unsafe-url'.",
                severity=Severity.LOW,
                confidence=Confidence.CONFIRMED,
                category=FindingCategory.WEB,
                file_path=url,
                line_number=None,
                evidence=f"Referrer-Policy: {ref_pol or '(missing)'}",
                impact="Full URLs including sensitive paths or query parameters may leak in Referer headers.",
                remediation="Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="configuration_weakness",
            )
        )

    # WEB011: Permissions-Policy
    if is_html and not response.get_header("Permissions-Policy"):
        findings.append(
            Finding(
                rule_id="WEB011",
                title="Missing Permissions-Policy Header",
                description="HTML response does not specify a Permissions-Policy header.",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                category=FindingCategory.WEB,
                file_path=url,
                line_number=None,
                evidence="Missing Permissions-Policy header",
                impact="Browser features (camera, microphone, geolocation) are not explicitly restricted.",
                remediation="Add a Permissions-Policy header restricting unused browser APIs.",
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="configuration_weakness",
            )
        )

    # WEB012: Cross-Origin-Resource-Policy
    if is_html and not response.get_header("Cross-Origin-Resource-Policy"):
        findings.append(
            Finding(
                rule_id="WEB012",
                title="Missing Cross-Origin-Resource-Policy Header",
                description="Response does not set a Cross-Origin-Resource-Policy (CORP) header.",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                category=FindingCategory.WEB,
                file_path=url,
                line_number=None,
                evidence="Missing Cross-Origin-Resource-Policy header",
                impact="Without CORP, cross-origin documents may embed resources depending on browser defaults.",
                remediation="Set 'Cross-Origin-Resource-Policy: same-origin' or 'same-site' where appropriate.",
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="configuration_weakness",
            )
        )

    # WEB013: Server information disclosure
    disclosed_headers: list[str] = []
    for hdr in ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"):
        val = response.get_header(hdr)
        if not val:
            continue
        if hdr != "Server" or _SERVER_VERSION_RE.search(val):
            disclosed_headers.append(f"{hdr}: {val[:80]}")
    if disclosed_headers:
        findings.append(
            Finding(
                rule_id="WEB013",
                title="Server Software Version Disclosed in Response Headers",
                description="Response headers reveal specific server or framework version details.",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                category=FindingCategory.WEB,
                file_path=url,
                line_number=None,
                evidence="; ".join(disclosed_headers),
                impact="Exposing exact software versions helps attackers target known version-specific vulnerabilities.",
                remediation="Configure the web server/proxy to suppress version tokens and X-Powered-By headers.",
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="configuration_weakness",
            )
        )

    return findings


def validate_same_origin_target(url: str) -> ParsedTarget:
    """Helper to parse and authorize a URL using default rules."""
    return authorize_target_url(url)
