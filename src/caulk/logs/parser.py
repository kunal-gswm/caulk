"""Parsers for Nginx and Apache access and error logs."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Common / Combined Log Format (Apache & Nginx access logs)
# Example: 203.0.113.10 - alice [10/Oct/2026:13:55:36 +0000] "GET /login HTTP/1.1" 401 512 "-" "Mozilla/5.0"
_ACCESS_LOG_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<timestamp>[^\]]+)\]\s+"
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)

# Nginx error log:
# Example: 2026/10/10 13:55:36 [error] 1234#0: *56 user "admin": password mismatch, client: 203.0.113.10, server: ...
_NGINX_ERROR_RE = re.compile(
    r"^(?P<timestamp>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<level>[a-z]+)\]\s+\d+#\d+:\s+(?P<message>.+)$",
    re.IGNORECASE,
)

# Apache error log:
# Example: [Sat Oct 10 13:55:36.123456 2026] [auth_basic:error] [pid 1234] [client 203.0.113.10:54321] AH01617: user admin: authentication failure
_APACHE_ERROR_RE = re.compile(
    r"^\[(?P<timestamp>[^\]]+)\]\s+\[(?P<level>[^\]]+)\](?:\s+\[pid\s+\d+(?::tid\s+\d+)?\])?"
    r"(?:\s+\[client\s+(?P<client>[^\]]+)\])?\s+(?P<message>.+)$"
)

_CLIENT_IP_RE = re.compile(r"client:\s*([^\s,]+)")


@dataclass(frozen=True)
class ParsedLogEntry:
    """Normalized representation of a single access or error log line."""

    line_number: int
    log_kind: str  # "access" | "nginx_error" | "apache_error"
    client_ip: str
    timestamp: str
    method: str = ""
    path: str = ""
    status_code: int | None = None
    user_agent: str = ""
    level: str = ""
    message: str = ""
    raw_line: str = ""


def parse_log_line(line: str, line_number: int) -> ParsedLogEntry | None:
    """Parse a single Nginx/Apache access or error log line. Returns None if unrecognized."""
    stripped = line.rstrip("\r\n")
    if not stripped.strip():
        return None

    m_acc = _ACCESS_LOG_RE.match(stripped)
    if m_acc:
        req = m_acc.group("request")
        req_parts = req.split()
        method = req_parts[0].upper() if len(req_parts) >= 1 else ""
        path = req_parts[1] if len(req_parts) >= 2 else req
        return ParsedLogEntry(
            line_number=line_number,
            log_kind="access",
            client_ip=m_acc.group("ip"),
            timestamp=m_acc.group("timestamp"),
            method=method,
            path=path,
            status_code=int(m_acc.group("status")),
            user_agent=m_acc.group("user_agent") or "",
            raw_line=stripped,
        )

    m_ngx = _NGINX_ERROR_RE.match(stripped)
    if m_ngx:
        msg = m_ngx.group("message")
        ip_m = _CLIENT_IP_RE.search(msg)
        return ParsedLogEntry(
            line_number=line_number,
            log_kind="nginx_error",
            client_ip=ip_m.group(1) if ip_m else "unknown",
            timestamp=m_ngx.group("timestamp"),
            level=m_ngx.group("level").lower(),
            message=msg,
            raw_line=stripped,
        )

    m_apa = _APACHE_ERROR_RE.match(stripped)
    if m_apa:
        client = m_apa.group("client") or "unknown"
        client_ip = (
            client.rsplit(":", 1)[0] if ":" in client and not client.startswith("[") else client
        )
        return ParsedLogEntry(
            line_number=line_number,
            log_kind="apache_error",
            client_ip=client_ip,
            timestamp=m_apa.group("timestamp"),
            level=m_apa.group("level").lower(),
            message=m_apa.group("message"),
            raw_line=stripped,
        )

    return None
