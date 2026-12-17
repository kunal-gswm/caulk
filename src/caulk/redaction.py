"""Secret redaction and sanitization utilities.

Ensures no raw credential, token, or private key material leaks into reports,
logs, terminal output, or diagnostic exceptions.
"""

from __future__ import annotations

import re

_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP|ENCRYPTED)?\s*PRIVATE\s+KEY-----",
    re.IGNORECASE,
)
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN(?:\s+[A-Z0-9]+)*\s+PRIVATE\s+KEY-----.*?-----END(?:\s+[A-Z0-9]+)*\s+PRIVATE\s+KEY-----",
    re.DOTALL | re.IGNORECASE,
)

_CAMEL_SPLIT_1_RE = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_SPLIT_2_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")

_CREDENTIAL_TWO_TOKEN_SUFFIXES: frozenset[tuple[str, str]] = frozenset(
    {
        ("api", "key"),
        ("secret", "key"),
        ("client", "secret"),
        ("auth", "token"),
        ("private", "key"),
        ("access", "token"),
        ("jwt", "secret"),
        ("jwt", "token"),
        ("access", "key"),
    }
)


def normalize_credential_tokens(identifier: str) -> tuple[str, ...]:
    """Split snake_case and camelCase/PascalCase identifiers into lowercase tokens."""
    step1 = _CAMEL_SPLIT_1_RE.sub(r"\1_\2", identifier)
    step2 = _CAMEL_SPLIT_2_RE.sub(r"\1_\2", step1)
    return tuple(tok for tok in step2.lower().split("_") if tok)


def is_sensitive_credential_name(identifier: str, *, include_generic: bool = False) -> bool:
    """Return True if identifier normalizes to a known credential/secret variable name."""
    tokens = normalize_credential_tokens(identifier)
    if not tokens:
        return False
    last = tokens[-1]
    if last in ("password", "passwd"):
        return True
    if include_generic and last in ("secret", "token", "credential"):
        return True
    if len(tokens) >= 2:
        pair = (tokens[-2], tokens[-1])
        if pair == ("access", "key"):
            return len(tokens) >= 3 and tokens[-3] in ("secret", "private", "aws")
        if pair in _CREDENTIAL_TWO_TOKEN_SUFFIXES:
            return True
    return False


_QUOTED_ASSIGN_RE = re.compile(
    r"""(?:^|(?<=[^A-Za-z0-9_]))(["']?)([A-Za-z_][A-Za-z0-9_]*)\1(\s*[:=]\s*)(["'])([^"'\r\n]{6,})\4""",
)
_UNQUOTED_ASSIGN_RE = re.compile(
    r"""(?:^|(?<=[\s{,;]))([A-Za-z_][A-Za-z0-9_]*)(\s*[:=]\s*)([^\s"'#,}]+)(?!\s*[:=])""",
)
_UNQUOTED_SKIP_VALUES = {"null", "none", "true", "false", "undefined", "[redacted]", "[empty]"}


def mask_secret(secret: str, unmasked_prefix: int = 4, unmasked_suffix: int = 2) -> str:
    """Mask a sensitive secret string, preserving minimal prefix/suffix for identification.

    If the string is short, masks it completely with [REDACTED].
    """
    secret = secret.strip()
    if not secret:
        return "[EMPTY]"

    length = len(secret)
    if length <= 8:
        return "[REDACTED]"

    if unmasked_prefix + unmasked_suffix >= length:
        # Too short for the requested unmasked amounts
        return secret[:2] + ("*" * (length - 4)) + secret[-2:]

    prefix = secret[:unmasked_prefix]
    suffix = secret[-unmasked_suffix:] if unmasked_suffix > 0 else ""
    masked_count = length - unmasked_prefix - unmasked_suffix
    return f"{prefix}{'*' * min(masked_count, 16)}{suffix}"


def redact_connection_string(uri: str) -> str:
    """Mask the password component in a database or protocol connection URI."""
    pattern = re.compile(r"([a-zA-Z][a-zA-Z0-9+\-.]*://[^:\s@]+):([^@\s]+)@")
    return pattern.sub(r"\1:[REDACTED]@", uri)


def redact_line(line: str) -> str:
    """Sanitize a code or log line by replacing known secret tokens with masked versions."""
    sanitized = line

    # 0. Private key headers
    sanitized = _PRIVATE_KEY_HEADER_RE.sub(
        "-----BEGIN [PRIVATE KEY HEADER]----- [REDACTED]",
        sanitized,
    )

    # 1. AWS Key
    sanitized = re.sub(
        r"\b(AKIA|ASIA)([0-9A-Z]{16})\b",
        lambda m: f"{m.group(1)}{'*' * 12}{m.group(2)[-4:]}",
        sanitized,
    )

    # 2. GitHub PAT
    sanitized = re.sub(
        r"\b(ghp_)[A-Za-z0-9_]{36,}\b",
        r"\1[REDACTED_TOKEN]",
        sanitized,
    )
    sanitized = re.sub(
        r"\b(github_pat_)[A-Za-z0-9_]{82}\b",
        r"\1[REDACTED_TOKEN]",
        sanitized,
    )
    sanitized = re.sub(
        r"\b(gho_|ghs_)[A-Za-z0-9_]{36,}\b",
        r"\1[REDACTED_TOKEN]",
        sanitized,
    )

    # 3. Google API Key
    sanitized = re.sub(
        r"\bAIza[0-9A-Za-z\-_]{35}\b",
        "AIza[REDACTED_KEY]",
        sanitized,
    )

    # 4. Provider token prefixes (Stripe, Slack bot/user, PyPI, npm)
    sanitized = re.sub(
        r"\b(sk_live_|rk_live_)[A-Za-z0-9]{16,}\b",
        r"\1[REDACTED_KEY]",
        sanitized,
    )
    sanitized = re.sub(
        r"\b(xox[bpoas]-)[A-Za-z0-9\-]{10,}\b",
        r"\1[REDACTED_TOKEN]",
        sanitized,
    )
    sanitized = re.sub(
        r"\b(pypi-|npm_)[A-Za-z0-9_\-]{16,}\b",
        r"\1[REDACTED_TOKEN]",
        sanitized,
    )
    sanitized = re.sub(
        r"\b(sk-ant-(?:api03-)?)[A-Za-z0-9\-_]{20,}\b",
        r"\1[REDACTED_TOKEN]",
        sanitized,
    )
    sanitized = re.sub(
        r"\b(sk-(?:proj|svcacct)-)[A-Za-z0-9\-_]{20,}\b",
        r"\1[REDACTED_TOKEN]",
        sanitized,
    )

    # 5. Slack webhooks
    sanitized = re.sub(
        r"(https://hooks\.slack\.com/services/T[0-9A-Z_]+/B[0-9A-Z_]+/)[0-9A-Za-z_]+",
        r"\1[REDACTED_WEBHOOK]",
        sanitized,
    )

    # 6. Connection string credentials
    sanitized = redact_connection_string(sanitized)

    # 7. Quoted credential assignments in code / JSON / YAML
    def _mask_quoted(m: re.Match[str]) -> str:
        key_quote, key, sep, quote, val = (
            m.group(1),
            m.group(2),
            m.group(3),
            m.group(4),
            m.group(5),
        )
        if not is_sensitive_credential_name(key, include_generic=True):
            return m.group(0)
        if val.startswith(("${", "{{", "<")) or val.lower() in _UNQUOTED_SKIP_VALUES:
            return m.group(0)
        if "[REDACTED" in val or "****" in val:
            return m.group(0)
        masked_val = mask_secret(val, unmasked_prefix=2, unmasked_suffix=2)
        return f"{key_quote}{key}{key_quote}{sep}{quote}{masked_val}{quote}"

    sanitized = _QUOTED_ASSIGN_RE.sub(_mask_quoted, sanitized)

    # 8. Unquoted credential assignments in .env / YAML / config
    def _mask_unquoted(m: re.Match[str]) -> str:
        key, sep, val = m.group(1), m.group(2), m.group(3)
        if not is_sensitive_credential_name(key, include_generic=True):
            return m.group(0)
        if len(val) < 6 or val.startswith(("$", "{{", "<")) or val.lower() in _UNQUOTED_SKIP_VALUES:
            return m.group(0)
        # Skip already-masked values
        if "*" in val and ("[REDACTED" in val or val.count("*") >= 4):
            return m.group(0)
        masked_val = mask_secret(val, unmasked_prefix=2, unmasked_suffix=2)
        return f"{key}{sep}{masked_val}"

    sanitized = _UNQUOTED_ASSIGN_RE.sub(_mask_unquoted, sanitized)

    return sanitized


def sanitize_evidence(evidence: str) -> str:
    """Sanitize multi-line evidence snippet to eliminate any credentials."""
    cleaned = _PRIVATE_KEY_BLOCK_RE.sub(
        "-----BEGIN [PRIVATE KEY HEADER]-----\n[REDACTED PRIVATE KEY MATERIAL]\n-----END [PRIVATE KEY HEADER]-----",
        evidence,
    )
    lines = cleaned.splitlines()
    sanitized_lines = [redact_line(ln) for ln in lines]
    return "\n".join(sanitized_lines)


_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth",
        "apikey",
        "api_key",
        "key",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "session",
        "sessionid",
        "sid",
        "jwt",
        "sig",
        "signature",
        "code",
        "credential",
    }
)


def redact_cookie_header(header_value: str) -> str:
    """Mask the secret value in a Set-Cookie header while keeping cookie name and flags."""
    parts = [part.strip() for part in header_value.split(";") if part.strip()]
    if not parts:
        return ""
    name_val = parts[0]
    if "=" in name_val:
        name, _ = name_val.split("=", 1)
        redacted_head = f"{name.strip()}=[REDACTED]"
    else:
        redacted_head = "[REDACTED]"
    if len(parts) == 1:
        return redacted_head
    return "; ".join([redacted_head, *parts[1:]])


def redact_url(url: str) -> str:
    """Redact credentials and sensitive query parameter values in a URL."""
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

    try:
        parsed = urlsplit(url)
    except ValueError:
        return redact_line(url)

    netloc = parsed.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"[REDACTED]@{host_part}"

    query = parsed.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            if k.strip().lower() in _SENSITIVE_QUERY_KEYS and v:
                redacted_pairs.append((k, "[REDACTED]"))
            else:
                redacted_pairs.append((k, redact_line(v)))
        query = urlencode(redacted_pairs)

    return redact_line(urlunsplit((parsed.scheme, netloc, parsed.path, query, "")))
