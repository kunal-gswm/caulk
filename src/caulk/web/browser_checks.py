"""Phase 2: Browser-facing web security checks.

Inspects cookies (Secure, HttpOnly, SameSite), mixed content, CORS headers,
directory listings, exposed configuration/metadata files, security.txt,
robots.txt, and public JavaScript source maps without leaking secret contents.
"""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from caulk.models import Confidence, Finding, FindingCategory, FindingStatus, Severity
from caulk.redaction import redact_cookie_header, redact_url, sanitize_evidence
from caulk.web.safety import (
    HttpFetchResult,
    RequestBudgetExceededError,
    SafeHttpClient,
    UnsafeTargetError,
)

_DIR_LISTING_RE = re.compile(
    r"(?:<title>\s*(?:Index of /|Directory listing for\s)|<h1>\s*Index of /)",
    re.IGNORECASE,
)
_SOURCE_MAP_COMMENT_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"<>]+)")
_SENSITIVE_ROBOTS_PATH_RE = re.compile(
    r"^/(?:admin|administrator|wp-admin|backup|backups|private|internal|config|db|database|\.env|\.git)\b",
    re.IGNORECASE,
)
_ENV_LINE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S+", re.MULTILINE)


class _HtmlAssetParser(HTMLParser):
    """Extract asset URLs, form actions, and script tags from HTML safely."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.active_refs: list[tuple[str, str]] = []  # (tag, url)
        self.passive_refs: list[tuple[str, str]] = []
        self.script_srcs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        lower_tag = tag.lower()
        if lower_tag == "script" and attr_map.get("src"):
            src = attr_map["src"].strip()
            self.active_refs.append(("script", src))
            self.script_srcs.append(src)
        elif lower_tag == "iframe" and attr_map.get("src"):
            self.active_refs.append(("iframe", attr_map["src"].strip()))
        elif lower_tag == "link" and attr_map.get("href"):
            rel = attr_map.get("rel", "").lower()
            if "stylesheet" in rel or "preload" in rel or "modulepreload" in rel:
                self.active_refs.append(("link", attr_map["href"].strip()))
        elif lower_tag in ("object", "embed"):
            url_val = (attr_map.get("data") or attr_map.get("src") or "").strip()
            if url_val:
                self.active_refs.append((lower_tag, url_val))
        elif lower_tag == "form" and attr_map.get("action"):
            self.active_refs.append(("form", attr_map["action"].strip()))
        elif lower_tag in ("img", "video", "audio", "source") and attr_map.get("src"):
            self.passive_refs.append((lower_tag, attr_map["src"].strip()))


def inspect_cookies(response: HttpFetchResult) -> list[Finding]:
    """Inspect Set-Cookie headers for missing Secure, HttpOnly, and SameSite flags."""
    findings: list[Finding] = []
    set_cookies = response.get_headers("Set-Cookie")
    if not set_cookies:
        return findings

    url = redact_url(response.final_url)
    is_https = urlsplit(response.final_url).scheme == "https"

    for raw_cookie in set_cookies:
        redacted = redact_cookie_header(raw_cookie)
        parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
        if not parts:
            continue
        cookie_name = parts[0].split("=", 1)[0].strip() if "=" in parts[0] else "unknown"
        attrs_lower = {p.lower().split("=", 1)[0].strip(): p for p in parts[1:]}

        has_secure = "secure" in attrs_lower
        has_httponly = "httponly" in attrs_lower
        samesite_raw = attrs_lower.get("samesite", "")
        samesite_val = samesite_raw.split("=", 1)[1].strip().lower() if "=" in samesite_raw else ""

        issues: list[str] = []
        if not has_secure:
            issues.append("missing Secure")
        if not has_httponly:
            issues.append("missing HttpOnly")
        if not samesite_val:
            issues.append("missing SameSite")
        elif samesite_val == "none" and not has_secure:
            issues.append("SameSite=None without Secure")

        if issues:
            severity = Severity.HIGH if (not has_secure and is_https) else Severity.MEDIUM
            findings.append(
                Finding(
                    rule_id="WEB015",
                    title=f"Insecure Cookie Configuration ({cookie_name})",
                    description=f"Cookie '{cookie_name}' is missing security attributes: {', '.join(issues)}.",
                    severity=severity,
                    confidence=Confidence.CONFIRMED,
                    category=FindingCategory.WEB,
                    file_path=url,
                    line_number=None,
                    evidence=f"Set-Cookie: {redacted}",
                    impact="Cookies lacking Secure, HttpOnly, or SameSite are exposed to interception, XSS theft, or CSRF.",
                    remediation="Set 'Secure; HttpOnly; SameSite=Lax' (or 'Strict') on sensitive and session cookies.",
                    references=["https://owasp.org/www-community/controls/SecureCookieAttribute"],
                    detected_by="caulk-web-inspector",
                    status=FindingStatus.VERIFIED,
                    classification="configuration_weakness",
                )
            )
    return findings


def inspect_mixed_content(response: HttpFetchResult) -> list[Finding]:
    """Detect http:// subresources referenced by HTTPS HTML pages."""
    findings: list[Finding] = []
    if urlsplit(response.final_url).scheme != "https":
        return findings
    if "html" not in response.content_type and response.content_type != "":
        return findings

    html_text = response.body.decode("utf-8", errors="replace")
    parser = _HtmlAssetParser()
    try:
        parser.feed(html_text)
    except Exception:
        return findings

    page_url = redact_url(response.final_url)
    seen_evidence: set[str] = set()

    for tag, raw_ref in parser.active_refs:
        if raw_ref.lower().startswith("http://"):
            redacted_ref = redact_url(raw_ref)
            if redacted_ref in seen_evidence:
                continue
            seen_evidence.add(redacted_ref)
            findings.append(
                Finding(
                    rule_id="WEB016",
                    title="Active Mixed Content on HTTPS Page",
                    description=f"HTTPS page loads active <{tag}> resource over unencrypted http://.",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    category=FindingCategory.WEB,
                    file_path=page_url,
                    line_number=None,
                    evidence=f"<{tag}> -> {redacted_ref}",
                    impact="Network attackers can tamper with active http:// scripts or frames inside the HTTPS origin.",
                    remediation="Serve all subresources over https:// or use CSP 'upgrade-insecure-requests'.",
                    detected_by="caulk-web-inspector",
                    status=FindingStatus.VERIFIED,
                    classification="verified_vulnerability",
                )
            )

    for tag, raw_ref in parser.passive_refs:
        if raw_ref.lower().startswith("http://"):
            redacted_ref = redact_url(raw_ref)
            if redacted_ref in seen_evidence:
                continue
            seen_evidence.add(redacted_ref)
            findings.append(
                Finding(
                    rule_id="WEB016",
                    title="Passive Mixed Content on HTTPS Page",
                    description=f"HTTPS page references <{tag}> media over unencrypted http://.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    category=FindingCategory.WEB,
                    file_path=page_url,
                    line_number=None,
                    evidence=f"<{tag}> -> {redacted_ref}",
                    impact="Passive http:// media leaks navigation context and weakens HTTPS integrity.",
                    remediation="Update all media references to https://.",
                    detected_by="caulk-web-inspector",
                    status=FindingStatus.VERIFIED,
                    classification="configuration_weakness",
                )
            )

    return findings


def inspect_directory_listing(response: HttpFetchResult) -> list[Finding]:
    """Detect public web server directory index listings."""
    if response.status_code != 200 or "html" not in response.content_type:
        return []
    body_text = response.body[:16384].decode("utf-8", errors="replace")
    if _DIR_LISTING_RE.search(body_text):
        return [
            Finding(
                rule_id="WEB018",
                title="Public Directory Listing Enabled",
                description="The web server returned an automatic directory index page.",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                category=FindingCategory.WEB,
                file_path=redact_url(response.final_url),
                line_number=None,
                evidence="Directory listing HTML marker detected ('Index of /' / 'Directory listing for')",
                impact="Directory indexing exposes internal filenames, backups, and static assets.",
                remediation="Disable directory indexing (e.g. 'autoindex off;' in Nginx or 'Options -Indexes' in Apache).",
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="configuration_weakness",
            )
        ]
    return []


def inspect_cors(client: SafeHttpClient, target_url: str) -> list[Finding]:
    """Inspect CORS configuration using a safe untrusted Origin probe."""
    findings: list[Finding] = []
    probe_origin = "https://caulk-cors-probe.example"
    try:
        resp = client.fetch(
            target_url,
            method="GET",
            extra_headers={"Origin": probe_origin},
            follow_redirects=False,
        )
    except (UnsafeTargetError, RequestBudgetExceededError, OSError):
        return findings

    acao = (resp.get_header("Access-Control-Allow-Origin") or "").strip()
    acac = (resp.get_header("Access-Control-Allow-Credentials") or "").strip().lower()
    url = redact_url(resp.final_url)

    if acao == "*" and acac == "true":
        findings.append(
            Finding(
                rule_id="WEB017",
                title="Permissive Wildcard CORS with Credentials",
                description="Server returned Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                category=FindingCategory.WEB,
                file_path=url,
                line_number=None,
                evidence=f"Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac}",
                impact="Over-permissive CORS policies risk cross-origin data exposure.",
                remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="configuration_weakness",
            )
        )
    elif acao == probe_origin and acac == "true":
        findings.append(
            Finding(
                rule_id="WEB017",
                title="Arbitrary Origin Reflected in CORS with Credentials",
                description="Server reflected an untrusted Origin header with Access-Control-Allow-Credentials: true.",
                severity=Severity.HIGH,
                confidence=Confidence.CONFIRMED,
                category=FindingCategory.WEB,
                file_path=url,
                line_number=None,
                evidence=f"Reflected Origin with credentials: Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: true",
                impact="Any third-party website can read authenticated responses from this endpoint in a victim's browser.",
                remediation="Validate Origin against a strict static allowlist before echoing it; never reflect arbitrary origins with credentials.",
                references=["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="verified_vulnerability",
            )
        )
    elif acao == probe_origin:
        findings.append(
            Finding(
                rule_id="WEB017",
                title="Untrusted Origin Reflected in CORS Header",
                description="Server reflected an arbitrary Origin header in Access-Control-Allow-Origin (without credentials).",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                category=FindingCategory.WEB,
                file_path=url,
                line_number=None,
                evidence=f"Access-Control-Allow-Origin: {acao}",
                impact="Dynamic Origin reflection without an allowlist can lead to unintended cross-origin data access if credentials are later enabled.",
                remediation="Use Access-Control-Allow-Origin: * only for public unauthenticated assets, or enforce an explicit origin allowlist.",
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="configuration_weakness",
            )
        )

    return findings


def inspect_public_files_and_metadata(
    client: SafeHttpClient,
    base_origin: str,
) -> list[Finding]:
    """Check exposed config/metadata files, security.txt, and robots.txt safely."""
    findings: list[Finding] = []

    # 1. Exposed sensitive public files (signature-verified, redacted evidence)
    exposed_probes: list[tuple[str, str, Severity]] = [
        ("/.env", "env", Severity.CRITICAL),
        ("/.git/HEAD", "git_head", Severity.HIGH),
        ("/.git/config", "git_config", Severity.HIGH),
        ("/config.json", "json", Severity.MEDIUM),
    ]
    for path, kind, severity in exposed_probes:
        probe_url = urljoin(base_origin, path)
        try:
            resp = client.fetch(probe_url, method="GET", follow_redirects=False)
        except (UnsafeTargetError, RequestBudgetExceededError, OSError):
            continue
        if resp.status_code != 200 or not resp.body:
            continue
        if "html" in resp.content_type:
            # Ignore SPA HTML fallback pages
            continue

        text = resp.body[:8192].decode("utf-8", errors="replace")
        matched = False
        evidence_note = ""
        if kind == "git_head" and (
            text.lstrip().startswith("ref: ") or re.fullmatch(r"[0-9a-f]{40}\s*", text.strip())
        ):
            matched = True
            evidence_note = sanitize_evidence(text.splitlines()[0][:80])
        elif kind == "git_config" and "[core]" in text:
            matched = True
            evidence_note = "HTTP 200 containing Git '[core]' configuration section"
        elif kind == "env" and _ENV_LINE_RE.search(text):
            matched = True
            key_names = [
                ln.split("=", 1)[0].strip() for ln in text.splitlines() if _ENV_LINE_RE.match(ln)
            ]
            evidence_note = (
                f"HTTP 200 exposing environment keys (values redacted): {', '.join(key_names[:5])}"
            )
        elif kind == "json":
            try:
                parsed = json.loads(resp.body.decode("utf-8", errors="replace"))
                if isinstance(parsed, dict) and parsed:
                    matched = True
                    evidence_note = f"HTTP 200 exposing JSON keys (values redacted): {', '.join(list(parsed.keys())[:5])}"
            except ValueError:
                matched = False

        if matched:
            findings.append(
                Finding(
                    rule_id="WEB019",
                    title=f"Publicly Exposed Configuration or Metadata File ({path})",
                    description=f"Sensitive file '{path}' is publicly readable over HTTP without authentication.",
                    severity=severity,
                    confidence=Confidence.CONFIRMED,
                    category=FindingCategory.WEB,
                    file_path=redact_url(resp.final_url),
                    line_number=None,
                    evidence=evidence_note,
                    impact="Exposed repository metadata or environment files can leak source history, credentials, and internal configuration.",
                    remediation=f"Block public web server access to '{path}' and rotate any exposed credentials immediately.",
                    detected_by="caulk-web-inspector",
                    status=FindingStatus.VERIFIED,
                    classification="verified_vulnerability",
                )
            )

    # 2. security.txt discovery
    sec_txt_found = False
    for sec_path in ("/.well-known/security.txt", "/security.txt"):
        sec_url = urljoin(base_origin, sec_path)
        try:
            resp = client.fetch(sec_url, method="GET", follow_redirects=True)
        except (UnsafeTargetError, RequestBudgetExceededError, OSError):
            continue
        if resp.status_code == 200 and "html" not in resp.content_type:
            body_text = resp.body[:4096].decode("utf-8", errors="replace")
            if "contact:" in body_text.lower():
                sec_txt_found = True
                break
    if not sec_txt_found:
        findings.append(
            Finding(
                rule_id="WEB020",
                title="Missing security.txt Disclosure Policy",
                description="Neither /.well-known/security.txt nor /security.txt was found with a Contact directive.",
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                category=FindingCategory.WEB,
                file_path=urljoin(base_origin, "/.well-known/security.txt"),
                line_number=None,
                evidence="No valid security.txt at /.well-known/security.txt or /security.txt",
                impact="Security researchers lack a standardized contact channel to report vulnerabilities.",
                remediation="Publish RFC 9116 security.txt at /.well-known/security.txt with Contact and Expires fields.",
                references=["https://securitytxt.org/"],
                detected_by="caulk-web-inspector",
                status=FindingStatus.VERIFIED,
                classification="configuration_weakness",
            )
        )

    # 3. robots.txt inspection
    robots_url = urljoin(base_origin, "/robots.txt")
    try:
        robots_resp = client.fetch(robots_url, method="GET", follow_redirects=True)
        if robots_resp.status_code == 200 and "html" not in robots_resp.content_type:
            robots_text = robots_resp.body[:16384].decode("utf-8", errors="replace")
            sensitive_disallows: list[str] = []
            for line in robots_text.splitlines():
                stripped = line.strip()
                if stripped.lower().startswith("disallow:"):
                    disallowed = stripped.split(":", 1)[1].strip()
                    if _SENSITIVE_ROBOTS_PATH_RE.match(disallowed):
                        sensitive_disallows.append(disallowed)
            if sensitive_disallows:
                findings.append(
                    Finding(
                        rule_id="WEB021",
                        title="Sensitive Paths Listed in robots.txt",
                        description="robots.txt Disallow directives reveal potentially sensitive administrative or internal paths.",
                        severity=Severity.INFO,
                        confidence=Confidence.HIGH,
                        category=FindingCategory.WEB,
                        file_path=redact_url(robots_resp.final_url),
                        line_number=None,
                        evidence=f"Disallow paths: {', '.join(sensitive_disallows[:8])}",
                        impact="robots.txt is public; listing sensitive paths advertises them to automated scanners without enforcing access control.",
                        remediation="Enforce authentication/IP restrictions on sensitive endpoints rather than relying on robots.txt.",
                        detected_by="caulk-web-inspector",
                        status=FindingStatus.VERIFIED,
                        classification="configuration_weakness",
                    )
                )
    except (UnsafeTargetError, RequestBudgetExceededError, OSError):
        pass

    return findings


def inspect_source_maps(
    client: SafeHttpClient,
    html_response: HttpFetchResult,
    base_origin: str,
) -> list[Finding]:
    """Check whether HTML-referenced scripts expose public .map source maps."""
    findings: list[Finding] = []
    if "html" not in html_response.content_type and html_response.content_type != "":
        return findings

    html_text = html_response.body.decode("utf-8", errors="replace")
    parser = _HtmlAssetParser()
    try:
        parser.feed(html_text)
    except Exception:
        return findings

    checked_maps: set[str] = set()
    # Check inline sourceMappingURL comments or <script src="...js"> -> "...js.map"
    candidate_maps: list[str] = [
        urljoin(html_response.final_url, m.group(1).strip())
        for m in _SOURCE_MAP_COMMENT_RE.finditer(html_text)
    ]
    for src in parser.script_srcs[:5]:
        abs_js = urljoin(html_response.final_url, src)
        if abs_js.split("?", 1)[0].endswith(".js"):
            candidate_maps.append(abs_js.split("?", 1)[0] + ".map")

    for map_url in candidate_maps:
        if urlsplit(map_url).netloc != urlsplit(base_origin).netloc:
            continue
        if map_url in checked_maps:
            continue
        checked_maps.add(map_url)
        try:
            resp = client.fetch(map_url, method="GET", follow_redirects=False)
        except (UnsafeTargetError, RequestBudgetExceededError, OSError):
            continue
        if resp.status_code != 200 or "html" in resp.content_type:
            continue
        preview = resp.body[:2048].decode("utf-8", errors="replace")
        if '"version"' in preview and '"sources"' in preview:
            findings.append(
                Finding(
                    rule_id="WEB022",
                    title="Public JavaScript Source Map Exposed",
                    description="A production JavaScript source map (.map) is publicly downloadable.",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    category=FindingCategory.WEB,
                    file_path=redact_url(resp.final_url),
                    line_number=None,
                    evidence="HTTP 200 containing JSON source map fields ('version', 'sources')",
                    impact="Public source maps reveal unminified frontend source code, internal comments, and API structure.",
                    remediation="Remove sourceMappingURL comments or restrict .map files from public production hosting.",
                    detected_by="caulk-web-inspector",
                    status=FindingStatus.VERIFIED,
                    classification="configuration_weakness",
                )
            )
    return findings
