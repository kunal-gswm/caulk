"""Static, non-repo-derived rule metadata (why, triage_hints, fix_hint) for all Caulk rules."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleMetadata:
    """Static triage and remediation guidance for a deterministic rule."""

    rule_id: str
    title: str
    category: str
    default_severity: str
    why: str
    triage_hints: tuple[str, ...]
    fix_hint: str

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "default_severity": self.default_severity,
            "why": self.why,
            "triage_hints": list(self.triage_hints),
            "fix_hint": self.fix_hint,
        }


ALL_RULE_METADATA: dict[str, RuleMetadata] = {
    "SEC001": RuleMetadata(
        rule_id="SEC001",
        title="Private Key Material Exposed",
        category="SECRET",
        default_severity="CRITICAL",
        why="Committed PEM/OpenSSH/PGP private key material allows anyone with repository access to impersonate services, decrypt traffic, or sign artifacts.",
        triage_hints=(
            "Check whether the key is a real production/staging key or an intentionally synthetic test fixture.",
            "Verify if the corresponding public key or certificate is still trusted in any environment.",
        ),
        fix_hint="Remove the key from source control, revoke/rotate the keypair immediately, and load private keys from a secret manager or runtime mount.",
    ),
    "SEC002": RuleMetadata(
        rule_id="SEC002",
        title="AWS Access Key ID Exposed",
        category="SECRET",
        default_severity="CRITICAL",
        why="An AWS access key ID paired with an active secret key grants programmatic IAM access to AWS accounts and resources.",
        triage_hints=(
            "Confirm whether the key is an active IAM/STS key or a documented synthetic example.",
            "Check AWS CloudTrail for recent usage of the access key ID.",
        ),
        fix_hint="Deactivate and delete the IAM access key in AWS IAM, rotate credentials, and use IAM roles (OIDC/instance profiles) instead of static keys.",
    ),
    "SEC003": RuleMetadata(
        rule_id="SEC003",
        title="GitHub Personal Access or App Token Exposed",
        category="SECRET",
        default_severity="CRITICAL",
        why="GitHub tokens grant API and repository read/write access according to their scopes, enabling source exfiltration or supply-chain tampering.",
        triage_hints=(
            "Check token prefix (ghp_, gho_, github_pat_, etc.) and whether it appears in test fixtures or live code.",
            "Check GitHub audit logs for unexpected API or git activity.",
        ),
        fix_hint="Revoke the token in GitHub Settings immediately, issue a minimal-scope replacement via GitHub Actions secrets or OIDC, and remove it from code.",
    ),
    "SEC004": RuleMetadata(
        rule_id="SEC004",
        title="Google API Key Exposed",
        category="SECRET",
        default_severity="MEDIUM",
        why="Unrestricted Google API keys can incur quota abuse or expose enabled Google Cloud APIs if not locked down by referrer or API restrictions.",
        triage_hints=(
            "Verify which Google Cloud APIs are enabled for the project and whether HTTP referrer/IP restrictions are enforced.",
            "Confirm if the key is a public client key (e.g., Maps/Firebase) with strict restrictions or an unrestricted server key.",
        ),
        fix_hint="Restrict the key in Google Cloud Console by API and application/IP, or move server-side calls behind a backend using ADC/service accounts.",
    ),
    "SEC005": RuleMetadata(
        rule_id="SEC005",
        title="Slack Webhook URL or Token Exposed",
        category="SECRET",
        default_severity="CRITICAL",
        why="Exposed Slack bot/user/app tokens or incoming webhook URLs allow unauthorized message posting or workspace API access.",
        triage_hints=(
            "Distinguish xox*/xapp- API tokens (workspace access) from incoming webhook URLs (channel posting).",
            "Check whether the finding is in production code, CI config, or a test/doc path.",
        ),
        fix_hint="Revoke/regenerate the Slack token or webhook URL in Slack App settings and inject it via environment variables or a secret store.",
    ),
    "SEC006": RuleMetadata(
        rule_id="SEC006",
        title="Database Connection String with Embedded Credentials",
        category="SECRET",
        default_severity="MEDIUM",
        why="Database URIs containing inline passwords expose database credentials to anyone who can read the repository or logs.",
        triage_hints=(
            "Check if the host is a local dev/docker-compose service with a default password or a reachable staging/production database.",
            "Verify whether the URI is in a template, example, or runtime config.",
        ),
        fix_hint="Rotate the database password and inject the connection string at runtime via environment variables or a secret manager.",
    ),
    "SEC007": RuleMetadata(
        rule_id="SEC007",
        title="Hardcoded Credential Assignment",
        category="SECRET",
        default_severity="MEDIUM",
        why="Assigning literal secrets to credential-named variables or keys risks leaking API keys, tokens, or passwords into version control.",
        triage_hints=(
            "Inspect the assigned value to distinguish real credentials from dummy placeholders, config labels, or test-only strings.",
            "Check if the variable is referenced in production authentication or external API calls.",
        ),
        fix_hint="Replace the literal value with an environment variable or secret-manager lookup and rotate the credential if it was ever real.",
    ),
    "SEC008": RuleMetadata(
        rule_id="SEC008",
        title="Tracked Sensitive .env File",
        category="SECRET",
        default_severity="MEDIUM",
        why="Committing .env files with credential-like values exposes environment secrets to everyone with repository access.",
        triage_hints=(
            "Check whether the file contains real environment secrets or safe local development defaults.",
            "Verify .env patterns are listed in .gitignore.",
        ),
        fix_hint="Remove the .env file from git tracking, add .env to .gitignore, commit only a sanitized .env.example, and rotate any real values.",
    ),
    "SEC009": RuleMetadata(
        rule_id="SEC009",
        title="Provider-Prefixed API Token Exposed",
        category="SECRET",
        default_severity="CRITICAL",
        why="Well-known provider token prefixes (Stripe, OpenAI, Anthropic, SendGrid, PyPI, npm, etc.) indicate high-value external service credentials.",
        triage_hints=(
            "Identify the provider from the token prefix and check whether it is a live/production token or a test/sandbox token.",
            "Check provider audit logs for unauthorized usage.",
        ),
        fix_hint="Revoke and rotate the token in the provider's dashboard, remove it from source control, and load it from a runtime secret store.",
    ),
    "CFG001": RuleMetadata(
        rule_id="CFG001",
        title="Debug Mode Enabled",
        category="CONFIGURATION",
        default_severity="HIGH",
        why="Running web frameworks with debug mode enabled can expose interactive debuggers, stack traces, and environment variables to attackers.",
        triage_hints=(
            "Check whether the setting is gated behind an environment check or only used in local development/test settings.",
            "Verify production entrypoints do not inherit DEBUG=True.",
        ),
        fix_hint="Set DEBUG=False by default and enable debug mode only when explicitly configured in local development.",
    ),
    "CFG002": RuleMetadata(
        rule_id="CFG002",
        title="Permissive CORS Configuration",
        category="CONFIGURATION",
        default_severity="HIGH",
        why="Wildcard CORS origins, especially combined with credentials, allow untrusted websites to make cross-origin requests and read responses.",
        triage_hints=(
            "Check if Access-Control-Allow-Credentials is also enabled alongside wildcard origins.",
            "Verify whether the endpoint serves public unauthenticated data or sensitive user data.",
        ),
        fix_hint="Restrict CORS allowed origins to an explicit allowlist of trusted domains and avoid wildcard origins with credentials.",
    ),
    "CFG003": RuleMetadata(
        rule_id="CFG003",
        title="Container Running as Root User",
        category="CONFIGURATION",
        default_severity="HIGH",
        why="Containers running as root increase the blast radius of an application compromise or container breakout.",
        triage_hints=(
            "Check the final build stage of the Dockerfile for a USER directive switching to a non-root UID.",
            "Note that builder stages often need root for package installation, whereas the final runtime stage should drop privileges.",
        ),
        fix_hint="Add a non-root user and switch to it with `USER <non-root>` in the final stage of the Dockerfile.",
    ),
    "CFG004": RuleMetadata(
        rule_id="CFG004",
        title="Sensitive File Copied into Container Image",
        category="CONFIGURATION",
        default_severity="HIGH",
        why="Copying .env files, private keys, or credential stores into a container image bakes secrets into image layers.",
        triage_hints=(
            "Check whether the copied file is an actual secret file (.env, id_rsa) or a harmless template (.env.example, id_rsa.pub).",
            "Check .dockerignore to ensure secret files are excluded from the build context.",
        ),
        fix_hint="Remove secret files from COPY/ADD instructions, add them to .dockerignore, and mount or inject secrets at container runtime.",
    ),
    "DEP001": RuleMetadata(
        rule_id="DEP001",
        title="Unpinned Dependency Specification",
        category="DEPENDENCY",
        default_severity="MEDIUM",
        why="Unpinned or open-ended dependency ranges allow non-deterministic builds and automatic pickup of compromised or breaking releases.",
        triage_hints=(
            "Check whether a lockfile (poetry.lock, uv.lock, package-lock.json) pins exact versions in CI/deployment.",
            "Distinguish reusable libraries (which intentionally use ranges) from deployed applications.",
        ),
        fix_hint="Pin exact dependency versions or enforce installs from a verified lockfile with hashes.",
    ),
    "DEP002": RuleMetadata(
        rule_id="DEP002",
        title="Missing Dependency Lockfile",
        category="DEPENDENCY",
        default_severity="MEDIUM",
        why="Without a lockfile, dependency resolution can drift between developer machines, CI, and production.",
        triage_hints=(
            "Confirm whether the repository is a deployable application or a library package that intentionally omits a lockfile.",
        ),
        fix_hint="Generate and commit a lockfile (uv.lock, poetry.lock, or package-lock.json) for reproducible builds.",
    ),
    "DEP003": RuleMetadata(
        rule_id="DEP003",
        title="Known Vulnerable Dependency (OSV Advisory)",
        category="DEPENDENCY",
        default_severity="HIGH",
        why="The resolved package version matches a published security advisory in the OSV database.",
        triage_hints=(
            "Check whether the vulnerable function or code path is reachable in your application.",
            "Check the advisory's fixed version and whether it is a direct or transitive dependency.",
        ),
        fix_hint="Upgrade the dependency (and regenerate the lockfile) to a version that patches the reported advisory.",
    ),
    "NPM001": RuleMetadata(
        rule_id="NPM001",
        title="npm Lifecycle Script Fetching or Executing Remote Code",
        category="DEPENDENCY",
        default_severity="MEDIUM",
        why="npm lifecycle hooks (preinstall/postinstall) that download and execute remote scripts run automatically during install and pose supply-chain risk.",
        triage_hints=(
            "Inspect the lifecycle script command to verify if it fetches external binaries/scripts via curl, wget, or piped shell execution.",
        ),
        fix_hint="Avoid fetching remote code in npm lifecycle scripts; ship verified packages or build artifacts directly.",
    ),
    "NPM002": RuleMetadata(
        rule_id="NPM002",
        title="npm Non-Registry Dependency Specifier",
        category="DEPENDENCY",
        default_severity="MEDIUM",
        why="Dependencies pointing to unpinned git branches, HTTP URLs, or tarballs bypass npm registry integrity and immutability guarantees.",
        triage_hints=(
            "Check whether a git dependency is pinned to a full 40-character commit SHA or tracks a mutable branch/tag.",
            "Verify cleartext http:// URLs are replaced with https:// registry packages.",
        ),
        fix_hint="Replace git/tarball/http specifiers with versioned npm registry packages, or pin git dependencies to an immutable full commit SHA.",
    ),
    "NPM003": RuleMetadata(
        rule_id="NPM003",
        title="npm Lockfile Insecure URL or Missing Integrity Hash",
        category="DEPENDENCY",
        default_severity="HIGH",
        why="Cleartext http:// resolved URLs allow MITM tampering during install, and missing integrity hashes disable tarball verification.",
        triage_hints=(
            "Check whether the lockfile entry uses http:// (HIGH) or lacks an integrity SRI hash on an https registry tarball (MEDIUM).",
        ),
        fix_hint="Regenerate the lockfile against an https npm registry so all entries use https:// URLs and SHA-512 integrity hashes.",
    ),
    "SAST001": RuleMetadata(
        rule_id="SAST001",
        title="SQL Injection Risk",
        category="SAST",
        default_severity="HIGH",
        why="Constructing SQL queries with string formatting, concatenation, or f-strings allows attackers to alter query structure and read or modify data.",
        triage_hints=(
            "Check whether the dynamic SQL parts are user-controlled values or internal table/column identifiers.",
            "Verify if parameterized placeholders (%s, ?, :name) or safe SQL builders (sql.Identifier) are used.",
        ),
        fix_hint="Pass user values as bound query parameters to cursor.execute(sql, params) and use allowlists or sql.Identifier for identifiers.",
    ),
    "SAST002": RuleMetadata(
        rule_id="SAST002",
        title="OS Command Injection Risk",
        category="SAST",
        default_severity="HIGH",
        why="Passing untrusted input or unescaped variables to os.system, os.popen, or subprocess with shell=True enables arbitrary shell command execution.",
        triage_hints=(
            "Trace whether the command string originates from HTTP/CLI input or a fixed internal constant.",
            "Check if shlex.quote() is applied to every dynamic argument or if shell=False with an argument list can be used.",
        ),
        fix_hint="Use subprocess.run([...], shell=False) with an explicit argument list instead of shell=True or os.system/os.popen.",
    ),
    "SAST003": RuleMetadata(
        rule_id="SAST003",
        title="Code Injection via eval/exec/compile",
        category="SAST",
        default_severity="MEDIUM",
        why="Calling eval(), exec(), or compile() on non-constant expressions can lead to arbitrary Python code execution if any part is attacker-influenced.",
        triage_hints=(
            "Determine whether the argument is tainted by external input (CRITICAL/HIGH) or comes from internal configuration/expressions (MEDIUM advisory).",
            "Check if ast.literal_eval() or a structured lookup table can replace dynamic evaluation.",
        ),
        fix_hint="Replace eval/exec/compile with ast.literal_eval() for data parsing or explicit dispatch mappings.",
    ),
    "SAST004": RuleMetadata(
        rule_id="SAST004",
        title="Unsafe Deserialization",
        category="SAST",
        default_severity="MEDIUM",
        why="Deserializing untrusted data with pickle, marshal, or unsafe yaml.load loaders can execute arbitrary code during object reconstruction.",
        triage_hints=(
            "Check whether the serialized payload comes from an untrusted source (network, upload, external cache) or internal trusted state.",
            "For yaml.load, check whether SafeLoader/CSafeLoader or yaml.safe_load is used.",
        ),
        fix_hint="Use JSON or yaml.safe_load() for data interchange; avoid pickle/marshal on untrusted inputs.",
    ),
    "WEB001": RuleMetadata(
        rule_id="WEB001",
        title="HTTP Endpoint Without HTTPS",
        category="WEB",
        default_severity="HIGH",
        why="Serving traffic over unencrypted HTTP exposes credentials, cookies, and responses to network eavesdropping and tampering.",
        triage_hints=(
            "Check if an HTTP endpoint redirects immediately to HTTPS or serves content directly over cleartext.",
        ),
        fix_hint="Serve the endpoint exclusively over HTTPS and redirect all HTTP requests to HTTPS.",
    ),
    "WEB002": RuleMetadata(
        rule_id="WEB002",
        title="HTTP Redirects to Insecure HTTP Location",
        category="WEB",
        default_severity="HIGH",
        why="Redirecting from HTTPS to HTTP downgrades the connection and exposes subsequent requests to interception.",
        triage_hints=("Inspect the Location header of the redirect response.",),
        fix_hint="Update redirect targets to use https:// URLs.",
    ),
    "WEB003": RuleMetadata(
        rule_id="WEB003",
        title="Missing HTTPS Redirect on HTTP Endpoint",
        category="WEB",
        default_severity="MEDIUM",
        why="An HTTP endpoint that does not redirect to HTTPS leaves users on an unencrypted connection.",
        triage_hints=("Test whether http:// requests return 301/308 to https://.",),
        fix_hint="Configure a permanent 301/308 redirect from HTTP to HTTPS.",
    ),
    "WEB004": RuleMetadata(
        rule_id="WEB004",
        title="TLS Certificate or Handshake Issue",
        category="WEB",
        default_severity="CRITICAL",
        why="Expired, self-signed, or untrusted TLS certificates prevent clients from verifying server identity.",
        triage_hints=("Check certificate expiration, hostname SANs, and chain completeness.",),
        fix_hint="Install a valid certificate signed by a trusted CA matching the endpoint hostname.",
    ),
    "WEB005": RuleMetadata(
        rule_id="WEB005",
        title="Deprecated TLS Protocol Version",
        category="WEB",
        default_severity="HIGH",
        why="Legacy TLS versions (TLS 1.0/1.1) have known cryptographic weaknesses and are deprecated.",
        triage_hints=("Verify which TLS protocol versions the server negotiates.",),
        fix_hint="Disable TLS 1.0 and 1.1; require TLS 1.2 or TLS 1.3.",
    ),
    "WEB006": RuleMetadata(
        rule_id="WEB006",
        title="Missing or Weak Strict-Transport-Security Header",
        category="WEB",
        default_severity="MEDIUM",
        why="Without HSTS, browsers may initially connect over HTTP before redirecting, allowing SSL-stripping attacks.",
        triage_hints=(
            "Check for Strict-Transport-Security with a sufficient max-age (e.g. >= 31536000).",
        ),
        fix_hint="Set `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses.",
    ),
    "WEB007": RuleMetadata(
        rule_id="WEB007",
        title="Missing or Weak Content-Security-Policy Header",
        category="WEB",
        default_severity="MEDIUM",
        why="A missing or overly permissive CSP weakens defense-in-depth against XSS and unauthorized script execution.",
        triage_hints=(
            "Check HTML responses for a Content-Security-Policy header and unsafe-inline/unsafe-eval directives.",
        ),
        fix_hint="Define a strict Content-Security-Policy restricting script-src, object-src, and frame-ancestors.",
    ),
    "WEB008": RuleMetadata(
        rule_id="WEB008",
        title="Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
        category="WEB",
        default_severity="MEDIUM",
        why="Pages embeddable in third-party frames can be abused for clickjacking attacks.",
        triage_hints=("Check both X-Frame-Options and CSP frame-ancestors.",),
        fix_hint="Set `X-Frame-Options: DENY` (or `SAMEORIGIN`) and CSP `frame-ancestors 'none'` or `'self'`.",
    ),
    "WEB009": RuleMetadata(
        rule_id="WEB009",
        title="Missing X-Content-Type-Options Header",
        category="WEB",
        default_severity="LOW",
        why="Without `nosniff`, browsers may MIME-sniff responses and execute non-script content as scripts.",
        triage_hints=("Check response headers for `X-Content-Type-Options: nosniff`.",),
        fix_hint="Add `X-Content-Type-Options: nosniff` to all responses.",
    ),
    "WEB010": RuleMetadata(
        rule_id="WEB010",
        title="Missing Referrer-Policy Header",
        category="WEB",
        default_severity="LOW",
        why="Without an explicit Referrer-Policy, sensitive URL paths or query parameters may leak in Referer headers.",
        triage_hints=("Check response headers for Referrer-Policy.",),
        fix_hint="Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
    ),
    "WEB011": RuleMetadata(
        rule_id="WEB011",
        title="Missing Permissions-Policy Header",
        category="WEB",
        default_severity="INFO",
        why="Permissions-Policy restricts browser features (camera, microphone, geolocation) from embedded content.",
        triage_hints=("Verify whether browser feature restrictions are needed for the endpoint.",),
        fix_hint="Add a restrictive `Permissions-Policy` header disabling unused browser APIs.",
    ),
    "WEB012": RuleMetadata(
        rule_id="WEB012",
        title="Missing Cross-Origin-Resource-Policy Header",
        category="WEB",
        default_severity="INFO",
        why="CORP helps protect resources from being loaded cross-origin by untrusted sites.",
        triage_hints=("Check whether the endpoint serves sensitive user-specific assets.",),
        fix_hint="Set `Cross-Origin-Resource-Policy: same-origin` or `same-site` where appropriate.",
    ),
    "WEB013": RuleMetadata(
        rule_id="WEB013",
        title="Server Version Disclosure Header",
        category="WEB",
        default_severity="LOW",
        why="Exposing exact server or framework versions in headers aids targeted vulnerability reconnaissance.",
        triage_hints=("Inspect Server and X-Powered-By headers.",),
        fix_hint="Strip or genericize Server and X-Powered-By headers at the web server or proxy.",
    ),
    "WEB014": RuleMetadata(
        rule_id="WEB014",
        title="5xx Error or Stack Trace Disclosure",
        category="WEB",
        default_severity="HIGH",
        why="Returning unhandled 5xx responses or stack traces can leak internal paths, library versions, or secrets.",
        triage_hints=("Inspect the response body for tracebacks or framework error pages.",),
        fix_hint="Configure generic error pages in production and log detailed tracebacks server-side only.",
    ),
    "WEB015": RuleMetadata(
        rule_id="WEB015",
        title="Sensitive Form Without CSRF Protection Indicator",
        category="WEB",
        default_severity="MEDIUM",
        why="State-changing forms lacking anti-CSRF tokens may be vulnerable to cross-site request forgery.",
        triage_hints=(
            "Verify whether the form uses a hidden CSRF token or relies on SameSite cookies / custom headers.",
        ),
        fix_hint="Include a per-session or double-submit CSRF token in state-changing HTML forms.",
    ),
    "WEB016": RuleMetadata(
        rule_id="WEB016",
        title="Insecure Cookie Attributes",
        category="WEB",
        default_severity="MEDIUM",
        why="Session or auth cookies missing Secure, HttpOnly, or SameSite flags risk theft via XSS, cleartext HTTP, or CSRF.",
        triage_hints=("Inspect Set-Cookie attributes on authentication and session cookies.",),
        fix_hint="Mark sensitive cookies with `Secure; HttpOnly; SameSite=Lax` (or `Strict`).",
    ),
    "WEB017": RuleMetadata(
        rule_id="WEB017",
        title="Insecure Client-Side Storage or Inline Script Risk",
        category="WEB",
        default_severity="MEDIUM",
        why="Storing tokens in localStorage/sessionStorage or using unsafe inline scripts increases XSS impact.",
        triage_hints=(
            "Verify whether sensitive tokens are stored in Web Storage instead of HttpOnly cookies.",
        ),
        fix_hint="Prefer HttpOnly cookies for session tokens and avoid inline scripts/unsafe DOM sinks.",
    ),
    "WEB018": RuleMetadata(
        rule_id="WEB018",
        title="Mixed Content Loaded Over HTTP",
        category="WEB",
        default_severity="HIGH",
        why="Loading scripts, styles, or resources over HTTP on an HTTPS page allows active/passive MITM tampering.",
        triage_hints=("Check which subresources reference http:// URLs.",),
        fix_hint="Load all subresources over HTTPS.",
    ),
    "WEB019": RuleMetadata(
        rule_id="WEB019",
        title="Insecure Password or Sensitive Input Handling",
        category="WEB",
        default_severity="MEDIUM",
        why="Password fields transmitted over HTTP or configured insecurely expose user credentials.",
        triage_hints=("Check form action URLs and transport security.",),
        fix_hint="Submit credential forms only over HTTPS.",
    ),
    "WEB020": RuleMetadata(
        rule_id="WEB020",
        title="Exposed Debug or Admin Endpoint",
        category="WEB",
        default_severity="HIGH",
        why="Publicly reachable debug consoles, metrics, or admin panels expose sensitive operational controls.",
        triage_hints=(
            "Verify whether authentication and network ACLs protect the discovered path.",
        ),
        fix_hint="Restrict debug/admin endpoints to internal networks and enforce strong authentication.",
    ),
    "WEB021": RuleMetadata(
        rule_id="WEB021",
        title="Suspicious Third-Party Script Without Subresource Integrity",
        category="WEB",
        default_severity="LOW",
        why="External CDN scripts without `integrity` attributes execute whatever the remote host serves if compromised.",
        triage_hints=(
            "Check external `<script src=...>` tags for `integrity` and `crossorigin` attributes.",
        ),
        fix_hint="Add Subresource Integrity (`integrity='sha384-...'`) to third-party script tags or self-host.",
    ),
    "WEB022": RuleMetadata(
        rule_id="WEB022",
        title="Client-Side Redirect or Open Redirect Indicator",
        category="WEB",
        default_severity="MEDIUM",
        why="Unvalidated redirect targets can be abused in phishing flows.",
        triage_hints=("Check whether redirect parameters are validated against an allowlist.",),
        fix_hint="Validate redirect targets against an explicit allowlist of relative paths or trusted hosts.",
    ),
    "LOG001": RuleMetadata(
        rule_id="LOG001",
        title="Repeated Suspicious Requests from Single IP",
        category="LOGS",
        default_severity="HIGH",
        why="High volumes of probe/error requests from one IP indicate automated scanning or brute-force reconnaissance.",
        triage_hints=(
            "Check the source IP, targeted paths, and response status codes in the log window.",
        ),
        fix_hint="Rate-limit or block abusive source IPs at the WAF/reverse proxy and review affected endpoints.",
    ),
    "LOG002": RuleMetadata(
        rule_id="LOG002",
        title="Elevated HTTP 401/403/404/5xx Error Rate",
        category="LOGS",
        default_severity="MEDIUM",
        why="Spikes in authorization, not-found, or server errors can indicate credential stuffing, path enumeration, or service instability.",
        triage_hints=(
            "Distinguish 401/403 spikes (auth probing) from 5xx spikes (application failures).",
        ),
        fix_hint="Investigate the top failing endpoints and add rate limiting or fix underlying 5xx errors.",
    ),
    "LOG003": RuleMetadata(
        rule_id="LOG003",
        title="Path Traversal Probe in Access Log",
        category="LOGS",
        default_severity="HIGH",
        why="Log entries containing `../` or encoded traversal sequences indicate active directory-traversal probing.",
        triage_hints=(
            "Check the HTTP status code: 200 requires urgent investigation; 400/403/404 indicates blocked probes.",
        ),
        fix_hint="Verify path normalization and file-serving handlers reject traversal sequences and monitor for repeat probes.",
    ),
    "LOG004": RuleMetadata(
        rule_id="LOG004",
        title="SQL Injection Pattern in Access Log",
        category="LOGS",
        default_severity="HIGH",
        why="Requests containing SQL keywords/operators in query strings indicate automated or manual SQLi probing.",
        triage_hints=("Review the targeted endpoint and verify parameterized queries are used.",),
        fix_hint="Ensure the targeted endpoint uses parameterized queries and consider WAF filtering for repeated probes.",
    ),
    "LOG005": RuleMetadata(
        rule_id="LOG005",
        title="Unusual HTTP Method in Access Log",
        category="LOGS",
        default_severity="LOW",
        why="Unexpected methods (TRACE, TRACK, PROPFIND, etc.) often indicate server fingerprinting or WebDAV probing.",
        triage_hints=(
            "Verify whether the server rejects unsupported HTTP methods with 405 Method Not Allowed.",
        ),
        fix_hint="Disable unused HTTP methods at the web server or reverse proxy.",
    ),
    "LOG006": RuleMetadata(
        rule_id="LOG006",
        title="Known Security Scanner User-Agent",
        category="LOGS",
        default_severity="MEDIUM",
        why="Requests bearing scanner User-Agents (sqlmap, nikto, nuclei, etc.) indicate active automated reconnaissance.",
        triage_hints=(
            "Check which endpoints were hit and whether any returned unexpected 200 or 5xx responses.",
        ),
        fix_hint="Audit endpoints targeted by the scan and apply rate limiting or WAF rules as appropriate.",
    ),
    "LOG007": RuleMetadata(
        rule_id="LOG007",
        title="Repeated Authentication Failures",
        category="LOGS",
        default_severity="HIGH",
        why="Clusters of failed login or auth events indicate brute-force or credential-stuffing attacks.",
        triage_hints=(
            "Check whether failures target a single account (brute force) or many accounts from one IP (credential stuffing).",
        ),
        fix_hint="Enforce account/IP rate limiting, MFA, and lockout/backoff policies on authentication endpoints.",
    ),
}


def get_rule_metadata(rule_id: str) -> RuleMetadata | None:
    """Return static metadata for a rule_id (case-insensitive)."""
    return ALL_RULE_METADATA.get(rule_id.strip().upper())
