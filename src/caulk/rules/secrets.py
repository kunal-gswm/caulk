"""Deterministic rules for secret and credential exposure detection.

All detected secrets are sanitized so raw credential values never appear in evidence.
Heuristics suppress obvious examples, placeholders, and dummy values.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
from pathlib import Path

from caulk.discovery import DiscoveredFile
from caulk.git_exec import run_git
from caulk.models import Confidence, Finding, FindingCategory, Severity
from caulk.redaction import (
    is_sensitive_credential_name,
    mask_secret,
    normalize_credential_tokens,
    redact_connection_string,
    redact_line,
)
from caulk.rules.base import Rule, ScanContext

# Exact values that represent dummy placeholders
DUMMY_EXACT_VALUES = {
    "your_api_key",
    "your-api-key",
    "your_api_key_here",
    "your_key",
    "your_secret",
    "your_secret_key",
    "your_token",
    "my_api_key",
    "changeme",
    "change_me",
    "dummy",
    "fake",
    "placeholder",
    "test_key",
    "test_secret",
    "sample",
    "insert_key",
    "insert_key_here",
    "replace_me",
    "none",
    "null",
    "undefined",
    "true",
    "false",
}

DUMMY_SUBSTRINGS = (
    "change-me",
    "change_me",
    "changeme",
    "placeholder",
    "not-a-real-secret",
    "not_a_real_secret",
    "do-not-use",
    "do_not_use",
)

DUMMY_CONNECTION_PATTERNS = [
    ":password@localhost",
    ":password@127.0.0.1",
    ":pass@localhost",
    ":pass@127.0.0.1",
    ":root@localhost",
    ":postgres@localhost",
    ":admin@localhost",
    ":password@db",
    ":test@localhost",
    ":<password>@",
]


def is_placeholder_string(value: str) -> bool:
    """Check if a string is an obvious placeholder or dummy value."""
    val_clean = value.strip().strip("'\"`")
    val_lower = val_clean.lower()

    if not val_clean or len(val_clean) < 4:
        return True

    # Check for template expressions like ${FOO} or <KEY> or {{KEY}} or %s
    if val_clean.startswith(("${", "<", "{{", "%")) and val_clean.endswith(("}", ">", "}}", "s")):
        return True

    # Exact match on known placeholder names
    if val_lower in DUMMY_EXACT_VALUES:
        return True

    if any(
        val_lower == sub
        or val_lower.startswith((f"{sub}-", f"{sub}_"))
        or val_lower.endswith((f"-{sub}", f"_{sub}"))
        for sub in DUMMY_SUBSTRINGS
    ):
        return True

    if val_lower.endswith("examplekey"):
        return True

    if not any(c.isdigit() for c in val_clean) and (
        (
            val_lower.startswith(("your_", "your-"))
            and any(kw in val_lower for kw in ("key", "token", "secret", "password", "pass"))
        )
        or val_lower.endswith(("_goes_here", "-goes-here"))
    ):
        return True

    # Repeating single character (e.g. '000000000000' or 'xxxxxxxxxxxx')
    return len(val_clean) >= 8 and len(set(val_lower)) <= 2


class PrivateKeyRule(Rule):
    """Detects embedded cryptographic private key material."""

    rule_id = "SEC001"
    title = "Private Key Material Exposed"
    description = (
        "An unencrypted private cryptographic key was detected in repository files. "
        "Private keys allow unauthorized parties to decrypt confidential data, impersonate "
        "services, or access infrastructure."
    )
    severity = Severity.CRITICAL
    confidence = Confidence.CONFIRMED
    category = FindingCategory.SECRET
    impact = (
        "Compromise of the private key enables unauthorized identity assumption, data decryption, "
        "or arbitrary access to infrastructure associated with the certificate or SSH key."
    )
    remediation = (
        "1. Immediately revoke the exposed key and generate a new key pair.\n"
        "2. Remove the key file or string from the repository and git history.\n"
        "3. Store private keys in a secret manager or environment variable, never in source code."
    )
    references = [
        "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key",
        "https://cwe.mitre.org/data/definitions/321.html",
    ]

    _PATTERN = re.compile(
        r"-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP|ENCRYPTED)?\s*PRIVATE\s+KEY-----",
        re.IGNORECASE,
    )
    _BODY_RE = re.compile(r"[A-Za-z0-9+/=]{16,}")

    @classmethod
    def _has_pem_body(cls, lines: list[str], header_idx: int, match_end: int) -> bool:
        """Return True when a PEM header is followed by actual base64-like key material."""
        trailing = lines[header_idx][match_end:].strip().strip("'\"`")
        if trailing:
            # Handle inline escaped PEMs like "-----BEGIN PRIVATE KEY-----\nMIIE..."
            inline_part = trailing.replace("\\n", " ").replace("\\r", " ")
            for token in inline_part.split():
                if token.startswith("-----END"):
                    return False
                if cls._BODY_RE.search(token):
                    return True
            if trailing.endswith(("'", '"', "`")):
                return False

        for next_line in lines[header_idx + 1 : header_idx + 12]:
            stripped = next_line.strip().lstrip("#").strip()
            if not stripped:
                continue
            if stripped.startswith("-----END"):
                return False
            if stripped.startswith(("Proc-Type:", "DEK-Info:", "Version:", "Comment:")):
                continue
            if stripped in ("...", "...=", '"""', "'''"):
                return False
            return bool(cls._BODY_RE.search(stripped))
        return False

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        lines = context.get_lines(file)

        for idx, line in enumerate(lines):
            line_num = idx + 1
            line_str = line.strip()
            # Skip regex definitions or string pattern constants
            if "re.compile" in line_str or "[A-Z" in line_str or "_PATTERN" in line_str:
                continue

            match = self._PATTERN.search(line)
            if match and self._has_pem_body(lines, idx, match.end()):
                pem_block = "\n".join(lines[idx : idx + 12])
                findings.append(
                    self.create_finding(
                        file_path=file.rel_path,
                        line_number=line_num,
                        evidence="-----BEGIN [PRIVATE KEY HEADER]----- [REDACTED]",
                        column=match.start(),
                        content=pem_block,
                    )
                )
                break

        return findings


class AWSAccessKeyRule(Rule):
    """Detects hardcoded AWS Access Key IDs."""

    rule_id = "SEC002"
    title = "AWS Access Key ID Detected"
    description = (
        "A 20-character AWS Access Key ID (AKIA or ASIA prefix) was detected in repository code. "
        "Exposing AWS credentials can lead to complete cloud account takeover."
    )
    severity = Severity.CRITICAL
    confidence = Confidence.HIGH
    category = FindingCategory.SECRET
    impact = (
        "An attacker can use this key to authenticate against AWS APIs, access S3 buckets, "
        "provision compute resources, and read sensitive cloud data."
    )
    remediation = (
        "1. Deactivate and delete this access key in the AWS IAM Console immediately.\n"
        "2. Audit AWS CloudTrail logs for unauthorized API calls.\n"
        "3. Use AWS IAM Roles or Secrets Manager instead of static long-term keys."
    )
    references = [
        "https://docs.aws.amazon.com/general/latest/gr/aws-access-keys-best-practices.html",
        "https://cwe.mitre.org/data/definitions/798.html",
    ]

    _PATTERN = re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        lines = context.get_lines(file)

        for line_num, line in enumerate(lines, start=1):
            for match in self._PATTERN.finditer(line):
                key = match.group(1)
                # Suppress exact documented AWS example key and repeating characters
                if key == "AKIAIOSFODNN7EXAMPLE":
                    continue
                suffix = key[4:]
                if len(set(suffix)) <= 1:
                    continue

                masked = mask_secret(key, unmasked_prefix=4, unmasked_suffix=4)
                findings.append(
                    self.create_finding(
                        file_path=file.rel_path,
                        line_number=line_num,
                        evidence=f"AWS Key detected: {masked}",
                        column=match.start(1),
                        content=key,
                    )
                )

        return findings


class GitHubTokenRule(Rule):
    """Detects exposed GitHub personal access tokens and OAuth tokens."""

    rule_id = "SEC003"
    title = "GitHub Personal Access Token Detected"
    description = (
        "A GitHub authentication token (personal access token or OAuth token) was detected. "
        "Exposed tokens allow unauthorized access to GitHub repositories, workflows, and packages."
    )
    severity = Severity.CRITICAL
    confidence = Confidence.HIGH
    category = FindingCategory.SECRET
    impact = (
        "Attackers can clone private repositories, inject malicious commits or releases, "
        "and modify GitHub Actions workflows."
    )
    remediation = (
        "1. Revoke the token immediately in GitHub Settings > Developer settings.\n"
        "2. Review recent audit logs for unauthorized repository access or tokens created.\n"
        "3. Use GitHub Actions secrets or environment variables for token delivery."
    )
    references = [
        "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github",
        "https://cwe.mitre.org/data/definitions/798.html",
    ]

    _PATTERNS = [
        re.compile(r"\b(ghp_[A-Za-z0-9_]{36,})\b"),
        re.compile(r"\b(github_pat_[A-Za-z0-9_]{82})\b"),
        re.compile(r"\b(gho_[A-Za-z0-9_]{36,})\b"),
        re.compile(r"\b(ghs_[A-Za-z0-9_]{36,})\b"),
    ]

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        lines = context.get_lines(file)

        for line_num, line in enumerate(lines, start=1):
            for pattern in self._PATTERNS:
                for match in pattern.finditer(line):
                    token = match.group(1)
                    token_body = token.split("_", 1)[1] if "_" in token else token
                    if len(set(token_body)) <= 1:
                        continue

                    masked = mask_secret(token, unmasked_prefix=4, unmasked_suffix=2)
                    findings.append(
                        self.create_finding(
                            file_path=file.rel_path,
                            line_number=line_num,
                            evidence=f"GitHub token: {masked}",
                            column=match.start(1),
                            content=token,
                        )
                    )

        return findings


class GoogleAPIKeyRule(Rule):
    """Detects hardcoded Google Cloud / Maps / Firebase API keys."""

    rule_id = "SEC004"
    title = "Google Cloud API Key Detected"
    description = (
        "A Google Cloud or Firebase API key was detected in code. "
        "Depending on key restrictions, this can allow unauthorized use of Google Cloud APIs "
        "at your expense."
    )
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.SECRET
    impact = (
        "Unrestricted Google API keys can be abused to consume billable quotas, access Firebase databases, "
        "or query maps/translation APIs."
    )
    remediation = (
        "1. Restrict the API key in Google Cloud Console (HTTP referrer / IP restrictions and API restrictions).\n"
        "2. Move the key to an environment variable or Secret Manager.\n"
        "3. Rotate the key if it was published to a public repository."
    )
    references = [
        "https://cloud.google.com/docs/authentication/api-keys#securing-an-api-key",
    ]

    _PATTERN = re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        lines = context.get_lines(file)

        for line_num, line in enumerate(lines, start=1):
            for match in self._PATTERN.finditer(line):
                key = match.group(1)
                suffix = key[4:]
                if len(set(suffix)) <= 1:
                    continue

                masked = mask_secret(key, unmasked_prefix=4, unmasked_suffix=2)
                findings.append(
                    self.create_finding(
                        file_path=file.rel_path,
                        line_number=line_num,
                        evidence=f"Google API Key: {masked}",
                        column=match.start(1),
                        content=key,
                    )
                )

        return findings


class SlackWebhookRule(Rule):
    """Detects exposed Slack incoming webhook URLs."""

    rule_id = "SEC005"
    title = "Slack Incoming Webhook URL Detected"
    description = (
        "A Slack incoming webhook URL was detected. Webhooks allow sending messages to specific "
        "Slack channels without further authentication."
    )
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    category = FindingCategory.SECRET
    impact = (
        "Anyone who possesses this URL can post arbitrary messages to the configured Slack channel, "
        "enabling phishing or spoofed operational alerts."
    )
    remediation = (
        "1. Invalidate the webhook URL in Slack App settings.\n"
        "2. Generate a new webhook URL and store it as a protected environment variable."
    )
    references = [
        "https://api.slack.com/messaging/webhooks#security",
    ]

    _PATTERN = re.compile(
        r"https://hooks\.slack\.com/services/(T[A-Za-z0-9_]+)/(B[A-Za-z0-9_]+)/([A-Za-z0-9_]+)"
    )

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        lines = context.get_lines(file)

        for line_num, line in enumerate(lines, start=1):
            for match in self._PATTERN.finditer(line):
                team_id, bot_id, token = match.group(1), match.group(2), match.group(3)
                if is_placeholder_string(token):
                    continue
                if team_id in ("T00000000", "T1234") and bot_id in ("B00000000", "B5678"):
                    continue
                if token.lower().startswith("abcdefgh") or len(token) < 12:
                    continue

                findings.append(
                    self.create_finding(
                        file_path=file.rel_path,
                        line_number=line_num,
                        evidence=f"https://hooks.slack.com/services/{match.group(1)}/{match.group(2)}/[REDACTED_WEBHOOK]",
                        column=match.start(0),
                        content=match.group(0),
                    )
                )

        return findings


class DatabaseConnectionStringRule(Rule):
    """Detects database connection URIs containing hardcoded passwords."""

    rule_id = "SEC006"
    title = "Database Connection String with Embedded Password"
    description = (
        "A database connection string with embedded authentication credentials was detected. "
        "Exposing database passwords directly in source code allows direct unauthorized database access."
    )
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.SECRET
    impact = (
        "Direct access to production or staging databases allows exfiltration of customer data, "
        "data tampering, or deletion."
    )
    remediation = (
        "1. Rotate the database user password immediately.\n"
        "2. Provide connection parameters via environment variables (e.g. DATABASE_URL) injected at runtime.\n"
        "3. Never commit real database credentials to version control."
    )
    references = [
        "https://cwe.mitre.org/data/definitions/798.html",
        "https://12factor.net/config",
    ]
    file_patterns = [
        "*.py",
        "*.js",
        "*.ts",
        "*.json",
        "*.env*",
        "*.toml",
        "*.yaml",
        "*.yml",
        "*.ini",
        "*.conf",
        "*.md",
        "*.rst",
    ]

    _PATTERN = re.compile(
        r"""\b((?:postgres|postgresql|mysql|mongodb|redis|amqp|amqps)(?:\+[a-z0-9._-]+)?://)([^:\s@'"]+):([^@\s'"]+)@([^\s/'"]+)""",
        re.IGNORECASE,
    )

    @staticmethod
    def _extract_host_only(host: str) -> str:
        """Extract hostname/IP from host[:port], handling bracketed IPv6 literals."""
        if host.startswith("[") and "]" in host:
            return host[1 : host.index("]")].lower()
        return host.split(":", 1)[0].lower()

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        lines = context.get_lines(file)

        for line_num, line in enumerate(lines, start=1):
            is_commented = line.strip().startswith("#")
            for match in self._PATTERN.finditer(line):
                raw_match = match.group(0)
                user = match.group(2)
                password = match.group(3)
                host = match.group(4)

                # Check dummy or interpolated passwords
                if is_placeholder_string(password) or is_placeholder_string(user):
                    continue
                if (password.startswith("{") and password.endswith("}")) or (
                    password.startswith("${") and password.endswith("}")
                ):
                    continue
                if any(dummy in raw_match.lower() for dummy in DUMMY_CONNECTION_PATTERNS):
                    continue
                host_only = self._extract_host_only(host)
                user_low = user.lower()
                pass_low = password.lower()
                if (
                    user_low in ("username", "user")
                    and pass_low in ("password", "pass", "pwd")
                    and (
                        host_only in ("host", "hostname", "dbhost", "example.com")
                        or (user_low == "username" and pass_low == "password")
                    )
                ):
                    continue
                if (user_low.startswith("dummy") and pass_low.startswith("dummy")) or pass_low in (
                    "dummypassword",
                    "dummy_password",
                    "dummy-password",
                ):
                    continue
                if host_only in (
                    "localhost",
                    "127.0.0.1",
                    "0.0.0.0",
                    "::1",
                    "db",
                    "postgres",
                    "postgresql",
                    "mysql",
                    "mariadb",
                    "redis",
                    "mongo",
                    "mongodb",
                    "rabbitmq",
                    "amqp",
                    "database",
                    "cache",
                ) and (
                    user.lower() == password.lower()
                    or password.lower()
                    in (
                        "root",
                        "password",
                        "postgres",
                        "admin",
                        "pass",
                        "test",
                    )
                ):
                    continue

                masked_evidence = redact_connection_string(raw_match)
                findings.append(
                    self.create_finding(
                        file_path=file.rel_path,
                        line_number=line_num,
                        evidence=masked_evidence,
                        severity=Severity.LOW if is_commented else None,
                        column=match.start(0),
                        content=raw_match,
                    )
                )

        return findings


class HardcodedCredentialAssignmentRule(Rule):
    """Detects credential variable assignments containing likely real secrets."""

    rule_id = "SEC007"
    title = "Hardcoded Secret Assigned to Credential Variable"
    description = (
        "A variable whose name suggests a secret or token (e.g., api_key, auth_token, secret_key) "
        "was assigned a hardcoded literal value."
    )
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.SECRET
    impact = (
        "Hardcoded secrets in application source code become visible to anyone with read access "
        "to the codebase or build artifacts."
    )
    remediation = (
        "1. Extract the secret into an environment variable loaded via process.env or os.environ.\n"
        "2. Add the configuration file or local .env to .gitignore.\n"
        "3. Rotate the compromised key if it was committed."
    )
    references = [
        "https://cwe.mitre.org/data/definitions/798.html",
    ]

    _QUOTED_PATTERN = re.compile(
        r"""(?:^|(?<=[^A-Za-z0-9_]))(["']?)([A-Za-z_][A-Za-z0-9_]*)\1\s*[:=]\s*(["'])([^"'\r\n]{6,})\3""",
    )
    _UNQUOTED_PATTERN = re.compile(
        r"""(?:^|(?<=[\s{,;]))([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*([^\s'"#,}]+)(?:\s*(?:#.*)?)$""",
    )
    _CONFIG_UNQUOTED_EXTS = {
        ".yaml",
        ".yml",
        ".ini",
        ".conf",
        ".properties",
        ".sh",
        ".bash",
        ".zsh",
    }

    _DOTTED_PATH_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
    _ROUTE_PATH_RE = re.compile(r"^(?:[A-Za-z0-9_.:-]+/)+[A-Za-z0-9_.:-]*/?$")
    _OS_ENVIRON_REF_RE = re.compile(r"^os\.environ/[A-Z][A-Z0-9_]*$")
    _UPPER_CONST_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")
    _LOWER_CONST_RE = re.compile(r"^[a-z][a-z0-9_]+$")
    _PASSWORD_HASH_PREFIXES = (
        "pbkdf2_",
        "argon2$",
        "$argon2",
        "$2a$",
        "$2b$",
        "$2y$",
        "scrypt$",
        "bcrypt$",
        "$5$",
        "$6$",
    )

    @classmethod
    def _is_plausible_secret(cls, value: str, var_name: str = "") -> bool:
        """Evaluate whether a credential literal has sufficient complexity and is not a placeholder."""
        if is_placeholder_string(value):
            return False

        lowered = value.lower()
        if any(ch.isspace() for ch in value):
            return False
        if lowered.startswith(("http://", "https://", "/", "./", "../", "$", "${", "{{", "<")):
            return False
        if "$$" in value or ("${" in value and "}" in value):
            return False
        if cls._OS_ENVIRON_REF_RE.match(value):
            return False
        if var_name and (cls._UPPER_CONST_RE.match(value) or cls._LOWER_CONST_RE.match(value)):
            norm_val = normalize_credential_tokens(value)
            effective_var = var_name[4:] if var_name.upper().startswith("ENV_") else var_name
            if norm_val == normalize_credential_tokens(var_name) or (
                effective_var != var_name and norm_val == normalize_credential_tokens(effective_var)
            ):
                return False
        if lowered.startswith(cls._PASSWORD_HASH_PREFIXES):
            return False
        # Dotted Python/config paths without digits (e.g. audio.tts.openai.api_key, allauth.account.forms.ChangePasswordForm)
        if (
            not value.startswith("eyJ")
            and not any(c.isdigit() for c in value)
            and cls._DOTTED_PATH_RE.match(value)
        ):
            return False
        # Relative URL routes (e.g. user/:id/set-password/)
        if ("/:" in value or "/{" in value or value.endswith("/")) and cls._ROUTE_PATH_RE.match(
            value
        ):
            return False
        if len(value) < 6 or len(set(lowered)) < 4:
            return False

        has_digit = any(c.isdigit() for c in value)
        has_alpha = any(c.isalpha() for c in value)
        has_upper = any(c.isupper() for c in value)
        has_lower = any(c.islower() for c in value)

        if has_digit and has_alpha:
            return True
        if has_upper and has_lower and len(value) >= 12:
            return True
        if has_digit and len(value) >= 12 and len(set(value)) >= 5:
            return True
        return bool(has_alpha and len(value) >= 20 and len(set(value)) >= 8)

    @staticmethod
    @staticmethod
    def _iter_ipynb_text_lines(value: object) -> list[str]:
        """Extract logical text lines from a notebook string or list-of-strings field."""
        if isinstance(value, list):
            extracted: list[str] = []
            for item in value:
                if isinstance(item, str):
                    extracted.extend(item.rstrip("\r\n").splitlines() or [""])
            return extracted
        if isinstance(value, str):
            return value.splitlines()
        return []

    @classmethod
    def _extract_ipynb_lines(cls, raw_text: str) -> list[tuple[int, str]]:
        """Extract (1-based raw line number, text) pairs from Jupyter notebook cells and outputs."""
        try:
            nb = json.loads(raw_text)
        except Exception:
            return []
        if not isinstance(nb, dict):
            return []
        cells = nb.get("cells")
        if not isinstance(cells, list):
            return []

        raw_lines = raw_text.splitlines()
        extracted: list[tuple[int, str]] = []
        cell_cursor = 0

        def _locate_raw_line(logical_line: str, start_idx: int) -> int:
            needle_ascii = json.dumps(logical_line)[1:-1]
            needle_utf8 = json.dumps(logical_line, ensure_ascii=False)[1:-1]
            for idx in range(start_idx, len(raw_lines)):
                raw_line = raw_lines[idx]
                if (
                    (needle_ascii and needle_ascii in raw_line)
                    or (needle_utf8 and needle_utf8 in raw_line)
                    or (logical_line and logical_line in raw_line)
                ):
                    return idx
            return start_idx

        for cell in cells:
            if not isinstance(cell, dict):
                continue
            sections: list[list[str]] = [cls._iter_ipynb_text_lines(cell.get("source"))]
            outputs = cell.get("outputs")
            if isinstance(outputs, list):
                for output in outputs:
                    if not isinstance(output, dict):
                        continue
                    text_lines = cls._iter_ipynb_text_lines(output.get("text"))
                    if text_lines:
                        sections.append(text_lines)
                    data = output.get("data")
                    if isinstance(data, dict):
                        for mime_val in data.values():
                            data_lines = cls._iter_ipynb_text_lines(mime_val)
                            if data_lines:
                                sections.append(data_lines)

            max_idx = cell_cursor
            for section_lines in sections:
                sec_cursor = cell_cursor
                for logical_line in section_lines:
                    if logical_line.strip():
                        found_idx = _locate_raw_line(logical_line, sec_cursor)
                        sec_cursor = found_idx
                        if found_idx > max_idx:
                            max_idx = found_idx
                        extracted.append((found_idx + 1, logical_line))
                    else:
                        extracted.append((sec_cursor + 1, logical_line))
            cell_cursor = max_idx

        return extracted

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        # Do not flag inside documentation or lock files
        fname = Path(file.rel_path).name.lower()
        ext = Path(file.rel_path).suffix.lower()
        if ext in (".md", ".txt", ".rst", ".lock"):
            return []

        allow_unquoted = (
            ext in self._CONFIG_UNQUOTED_EXTS
            or fname == "dockerfile"
            or fname.startswith("dockerfile.")
            or fname == ".env"
            or (
                fname.startswith(".env.")
                and not fname.endswith((".example", ".sample", ".template", ".test"))
            )
        )

        findings: list[Finding] = []
        lines = context.get_lines(file)
        if ext == ".ipynb":
            numbered_lines = self._extract_ipynb_lines(context.read_text(file)) or list(
                enumerate(lines, start=1)
            )
        else:
            numbered_lines = list(enumerate(lines, start=1))
        flagged_lines: set[int] = set()
        annotation_spans: list[tuple[int, int, int, int]] = []

        if ext in (".py", ".pyi"):
            tree: ast.AST | None = None
            if ext == ".py":
                tree = context.get_ast(file)
            else:
                try:
                    tree = ast.parse(context.read_text(file), filename=str(file.path))
                except (SyntaxError, RecursionError, ValueError, TypeError):
                    tree = None

            def _record_annotation_strings(annotation_node: ast.AST | None) -> None:
                if annotation_node is None:
                    return
                for sub in ast.walk(annotation_node):
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                        annotation_spans.append(
                            (
                                sub.lineno,
                                sub.col_offset,
                                sub.end_lineno or sub.lineno,
                                sub.end_col_offset
                                if sub.end_col_offset is not None
                                else sub.col_offset,
                            )
                        )

            if tree is not None:
                for node in ast.walk(tree):
                    if isinstance(node, ast.AnnAssign):
                        _record_annotation_strings(node.annotation)
                        if (
                            isinstance(node.target, ast.Name)
                            and isinstance(node.value, ast.Constant)
                            and isinstance(node.value.value, str)
                            and len(node.value.value) >= 6
                        ):
                            var_name = node.target.id
                            value = node.value.value
                            if is_sensitive_credential_name(var_name) and self._is_plausible_secret(
                                value, var_name
                            ):
                                ln = node.lineno
                                if ln not in flagged_lines and 1 <= ln <= len(lines):
                                    flagged_lines.add(ln)
                                    masked_line = redact_line(lines[ln - 1].strip())
                                    findings.append(
                                        self.create_finding(
                                            file_path=file.rel_path,
                                            line_number=ln,
                                            evidence=f"Credential assignment '{var_name}': {masked_line}",
                                            severity=Severity.MEDIUM if len(value) < 12 else None,
                                            column=getattr(node, "col_offset", 0),
                                            content=value,
                                        )
                                    )
                    elif isinstance(node, ast.arg) and node.annotation is not None:
                        _record_annotation_strings(node.annotation)
                    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                        node.returns is not None
                    ):
                        _record_annotation_strings(node.returns)

        def _in_annotation_span(ln: int, col_byte: int) -> bool:
            for s_ln, s_col, e_ln, e_col in annotation_spans:
                if s_ln == e_ln == ln and s_col <= col_byte < e_col:
                    return True
                if s_ln < ln < e_ln:
                    return True
                if s_ln == ln < e_ln and col_byte >= s_col:
                    return True
                if s_ln < ln == e_ln and col_byte < e_col:
                    return True
            return False

        for line_num, line in numbered_lines:
            if line_num in flagged_lines:
                continue
            stripped = line.strip()
            if (
                stripped.startswith("#")
                or stripped.startswith(">>>")
                or stripped == "..."
                or stripped.startswith("... ")
            ):
                continue

            matched = False
            for match in self._QUOTED_PATTERN.finditer(line):
                if annotation_spans:
                    col_byte = len(line[: match.start(3)].encode("utf-8"))
                    if _in_annotation_span(line_num, col_byte):
                        continue
                var_name = match.group(2)
                value = match.group(4)
                if not is_sensitive_credential_name(var_name):
                    continue
                if not self._is_plausible_secret(value, var_name):
                    continue
                matched = True
                masked_line = redact_line(stripped)
                findings.append(
                    self.create_finding(
                        file_path=file.rel_path,
                        line_number=line_num,
                        evidence=f"Credential assignment '{var_name}': {masked_line}",
                        severity=Severity.MEDIUM if len(value) < 12 else None,
                        column=match.start(4),
                        content=value,
                    )
                )

            if not matched and allow_unquoted:
                match_unquoted = self._UNQUOTED_PATTERN.search(line)
                if match_unquoted:
                    var_name = match_unquoted.group(1)
                    value = match_unquoted.group(2)
                    if is_sensitive_credential_name(var_name) and self._is_plausible_secret(
                        value, var_name
                    ):
                        masked_line = redact_line(stripped)
                        findings.append(
                            self.create_finding(
                                file_path=file.rel_path,
                                line_number=line_num,
                                evidence=f"Credential assignment '{var_name}': {masked_line}",
                                severity=Severity.MEDIUM if len(value) < 12 else None,
                                column=match_unquoted.start(2),
                                content=value,
                            )
                        )

        return findings


class SensitiveEnvFileRule(Rule):
    """Detects presence of sensitive environment files (.env, .env.local, .env.production)."""

    rule_id = "SEC008"
    title = "Sensitive Environment File Committed to Repository"
    description = (
        "An environment file (.env, .env.local, .env.production) containing configuration was found "
        "in the repository. Real .env files often contain production secrets and should be excluded from Git."
    )
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.SECRET
    impact = (
        "Committing .env files exposes database URLs, third-party API credentials, and application secrets "
        "to all contributors and in version control history."
    )
    remediation = (
        "1. Add '.env*' and '!*.example' to your project's .gitignore file.\n"
        "2. Provide an '.env.example' file containing variable names with dummy placeholders instead.\n"
        "3. Rotate any production keys that were placed inside this file."
    )
    references = [
        "https://12factor.net/config",
        "https://owasp.org/www-project-top-ten/2017/A3_2017-Sensitive_Data_Exposure",
    ]

    _ENV_FILENAMES = {
        ".env",
        ".env.local",
        ".env.production",
        ".env.prod",
        ".env.staging",
        ".env.development.local",
    }

    def applies_to_file(self, file: DiscoveredFile) -> bool:
        fname = Path(file.rel_path).name.lower()
        if fname.endswith((".example", ".sample", ".template", ".test")):
            return False
        return fname in self._ENV_FILENAMES or (
            fname.startswith(".env.")
            and not fname.endswith((".example", ".sample", ".template", ".test"))
        )

    @staticmethod
    def _load_repo_git_state(
        root_path: Path, context: ScanContext
    ) -> tuple[bool, set[str], set[str]]:
        """Query and cache tracked and ignored paths once per ScanContext."""
        if context._repo_git_env_state is not None:
            return context._repo_git_env_state

        try:
            inside = run_git(root_path, ["rev-parse", "--is-inside-work-tree"], timeout=5)
            if inside.returncode != 0 or inside.stdout.strip().lower() != "true":
                state: tuple[bool, set[str], set[str]] = (False, set(), set())
                context._repo_git_env_state = state
                return state

            tracked_res = run_git(root_path, ["ls-files", "-z"], timeout=5)
            ignored_res = run_git(
                root_path,
                ["ls-files", "--others", "--ignored", "--exclude-standard", "-z"],
                timeout=5,
            )
            if tracked_res.returncode != 0 or ignored_res.returncode != 0:
                state = (False, set(), set())
                context._repo_git_env_state = state
                return state

            tracked_set = {p for p in tracked_res.stdout.split("\0") if p}
            ignored_set = {p for p in ignored_res.stdout.split("\0") if p}
            state = (True, tracked_set, ignored_set)
            context._repo_git_env_state = state
            return state
        except (OSError, subprocess.TimeoutExpired):
            state = (False, set(), set())
            context._repo_git_env_state = state
            return state

    @classmethod
    def _classify_git_status(cls, context: ScanContext, rel_path: str) -> str:
        """Determine whether rel_path is git-tracked, git-ignored, untracked, or unverified."""
        is_git, tracked_set, ignored_set = cls._load_repo_git_state(
            context.inventory.root_path, context
        )
        if not is_git:
            return "unverified"
        norm_rel = rel_path.replace("\\", "/")
        if norm_rel in tracked_set:
            return "tracked"
        if norm_rel in ignored_set:
            return "ignored"
        return "untracked"

    @staticmethod
    def _has_plausible_credential(text: str) -> bool:
        """Return True if any assignment in text passes SEC007's credential plausibility check."""

        def _is_env_cred_name(name: str) -> bool:
            if is_sensitive_credential_name(name, include_generic=True):
                return True
            tokens = normalize_credential_tokens(name)
            return bool(tokens and tokens[-1] == "pass")

        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("export "):
                stripped = stripped[7:].strip()
            for match in HardcodedCredentialAssignmentRule._QUOTED_PATTERN.finditer(stripped):
                var_name, value = match.group(2), match.group(4)
                if _is_env_cred_name(
                    var_name
                ) and HardcodedCredentialAssignmentRule._is_plausible_secret(value, var_name):
                    return True
            match_unquoted = HardcodedCredentialAssignmentRule._UNQUOTED_PATTERN.search(stripped)
            if match_unquoted:
                var_name, value = match_unquoted.group(1), match_unquoted.group(2)
                if _is_env_cred_name(
                    var_name
                ) and HardcodedCredentialAssignmentRule._is_plausible_secret(value, var_name):
                    return True
        return False

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        if not self.applies_to_file(file):
            return []

        text = context.read_text(file)
        # Verify file is not empty and contains actual key=value assignments
        has_assignments = False
        for line in text.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                has_assignments = True
                break

        if not has_assignments:
            return []

        if context.is_history_scan:
            return [
                self.create_finding(
                    file_path=file.rel_path,
                    line_number=1,
                    evidence=f"Environment file with active assignments committed in Git history: {file.rel_path}",
                    title="Sensitive Environment File Committed in Git History",
                    confidence=Confidence.MEDIUM,
                    content=text,
                )
            ]

        git_status = self._classify_git_status(context, file.rel_path)
        if git_status == "ignored":
            return []
        if git_status == "tracked":
            if not self._has_plausible_credential(text):
                return []
            return [
                self.create_finding(
                    file_path=file.rel_path,
                    line_number=1,
                    evidence=f"Git-tracked environment file with active assignments: {file.rel_path}",
                    confidence=Confidence.MEDIUM,
                    content=text,
                )
            ]
        if git_status == "untracked":
            return [
                self.create_finding(
                    file_path=file.rel_path,
                    line_number=1,
                    evidence=f"Untracked environment file (not excluded by .gitignore) with active assignments: {file.rel_path}",
                    title="Untracked Environment File Not Excluded by .gitignore",
                    description=(
                        "An untracked environment file containing configuration assignments is present "
                        "in the repository and is not ignored by .gitignore, risking accidental commit."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    content=text,
                )
            ]
        return [
            self.create_finding(
                file_path=file.rel_path,
                line_number=1,
                evidence=f"Environment file with active assignments (Git tracking status unavailable/unverified): {file.rel_path}",
                title="Sensitive Environment File Present (Git Status Unverified)",
                description=(
                    "An environment file containing configuration assignments was found, "
                    "but Git tracking status could not be verified."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                content=text,
            )
        ]


class ProviderTokenRule(Rule):
    """Detects high-signal provider-specific API and registry tokens."""

    rule_id = "SEC009"
    title = "Provider API or Package Registry Token Detected"
    description = "A high-signal third-party provider token (Stripe, Slack, PyPI, or npm) was detected in source code."
    severity = Severity.CRITICAL
    confidence = Confidence.HIGH
    category = FindingCategory.SECRET
    impact = (
        "Exposed provider tokens enable unauthorized billing actions, workspace impersonation, "
        "or malicious package publication."
    )
    remediation = (
        "1. Immediately revoke and rotate the exposed token in the provider dashboard.\n"
        "2. Inject credentials via environment variables or a secret manager."
    )
    references = [
        "https://cwe.mitre.org/data/definitions/798.html",
    ]

    _PATTERNS: list[tuple[str, re.Pattern[str]]] = [
        ("Stripe Live Key", re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b")),
        ("Slack Token", re.compile(r"\b(xox[bpoas]-[0-9]{10,}-[0-9a-zA-Z\-]{10,})\b")),
        ("PyPI API Token", re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,})\b")),
        ("npm Access Token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
        ("OpenAI API Key", re.compile(r"\b(sk-(?:proj|svcacct)-[A-Za-z0-9\-_]{20,})\b")),
        ("Anthropic API Key", re.compile(r"\b(sk-ant-(?:api03-)?[A-Za-z0-9\-_]{20,})\b")),
    ]

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        lines = context.get_lines(file)

        for line_num, line in enumerate(lines, start=1):
            for label, pattern in self._PATTERNS:
                for match in pattern.finditer(line):
                    token = match.group(1)
                    if is_placeholder_string(token):
                        continue
                    masked = mask_secret(token, unmasked_prefix=5, unmasked_suffix=3)
                    findings.append(
                        self.create_finding(
                            file_path=file.rel_path,
                            line_number=line_num,
                            evidence=f"{label}: {masked}",
                            column=match.start(1),
                            content=token,
                        )
                    )
        return findings


class BrowserExposedSecretRule(Rule):
    """Detects secret-named frontend environment variables bundled into client code."""

    rule_id = "SEC010"
    title = "Secret-Named Browser-Exposed Environment Variable"
    description = (
        "A frontend-exposed environment variable (NEXT_PUBLIC_, VITE_, REACT_APP_, or PUBLIC_) "
        "has a secret-like name and a plausible hardcoded value."
    )
    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    category = FindingCategory.SECRET
    impact = (
        "Frontend bundlers inline variables with NEXT_PUBLIC_, VITE_, REACT_APP_, and PUBLIC_ "
        "prefixes into client-side JavaScript bundles, exposing them to every user."
    )
    remediation = (
        "1. Remove sensitive credentials from browser-exposed prefixes and move them to server-only env vars.\n"
        "2. Rotate any exposed credential if it is a private key or secret token."
    )
    references = [
        "https://nextjs.org/docs/app/building-your-application/configuring/environment-variables#bundling-environment-variables-for-the-browser",
        "https://cwe.mitre.org/data/definitions/200.html",
    ]
    file_patterns = [
        "*.env*",
        "*.js",
        "*.jsx",
        "*.ts",
        "*.tsx",
        "*.mjs",
        "*.cjs",
        "*.json",
        "*.yaml",
        "*.yml",
        "*.toml",
    ]

    _PREFIX_PATTERN = re.compile(
        r"""(?:['"])?\b((?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)[A-Z0-9_]*"""
        r"""(?:SECRET|PRIVATE_KEY|PASSWORD|PASSWD|TOKEN|API_KEY|APIKEY|AUTH_KEY|SIGNING_KEY|ACCESS_KEY)"""
        r"""[A-Z0-9_]*)(?:['"])?\s*[:=]\s*(['"`]?)([^\s'"`#,;}{]+)\2""",
        re.IGNORECASE,
    )
    _PUBLIC_VALUE_PREFIXES = ("pk_live_", "pk_test_", "phc_", "pk.")
    _SENTRY_DSN_RE = re.compile(r"^https?://[0-9a-f]{16,}@[^/]*sentry\.io/", re.IGNORECASE)

    @classmethod
    def _is_known_public_value(cls, var_name: str, value: str) -> bool:
        lower_val = value.lower()
        if any(lower_val.startswith(p) for p in cls._PUBLIC_VALUE_PREFIXES):
            return True
        if "firebase" in var_name.lower() and value.startswith("AIza"):
            return True
        return bool(cls._SENTRY_DSN_RE.match(value))

    def scan_file(self, file: DiscoveredFile, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        lines = context.get_lines(file)
        for line_num, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            for match in self._PREFIX_PATTERN.finditer(line):
                var_name = match.group(1)
                value = match.group(3).strip().rstrip(",")
                if len(value) < 6:
                    continue
                if value.startswith(("${", "{{", "process.env", "import.meta.env")):
                    continue
                if is_placeholder_string(value) or self._is_known_public_value(var_name, value):
                    continue
                masked = mask_secret(value, unmasked_prefix=3, unmasked_suffix=2)
                findings.append(
                    self.create_finding(
                        file_path=file.rel_path,
                        line_number=line_num,
                        evidence=f"Browser-exposed variable '{var_name}': {masked}",
                        column=match.start(3),
                        content=value,
                    )
                )
        return findings
