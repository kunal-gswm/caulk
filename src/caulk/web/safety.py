"""Security safeguards for the Caulk Web Security Inspector.

Enforces explicit target authorization, SSRF protection, private/loopback/metadata
IP blocking, DNS rebinding protection (pin-on-resolve), manual redirect validation,
strict timeouts, request budgets, rate limiting, and secret/cookie redaction.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from caulk.redaction import redact_url

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_ALLOWED_METHODS = frozenset({"GET", "HEAD"})
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)
_BLOCKED_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

ResolverFn = Callable[[str, int], list[tuple[Any, Any, Any, Any, tuple[Any, ...]]]]


class UnsafeTargetError(ValueError):
    """Raised when a target URL, resolved IP, or redirect destination is unsafe."""


class RequestBudgetExceededError(RuntimeError):
    """Raised when the configured maximum request budget is exhausted."""


@dataclass(frozen=True)
class ParsedTarget:
    """Validated and normalized HTTP/HTTPS target."""

    url: str
    scheme: str
    hostname: str
    port: int
    path_and_query: str


@dataclass(frozen=True)
class RedirectHop:
    """Single hop recorded in a redirect chain."""

    from_url: str
    to_url: str
    status_code: int


@dataclass
class HttpFetchResult:
    """Result of a single safe HTTP/HTTPS fetch."""

    requested_url: str
    final_url: str
    status_code: int
    headers: list[tuple[str, str]]
    body: bytes
    content_type: str
    redirect_chain: list[RedirectHop] = field(default_factory=list)
    truncated: bool = False
    resolved_ips: list[str] = field(default_factory=list)

    def get_headers(self, name: str) -> list[str]:
        """Return all header values matching `name` case-insensitively."""
        target = name.lower()
        return [v for k, v in self.headers if k.lower() == target]

    def get_header(self, name: str) -> str | None:
        """Return the first header value matching `name` case-insensitively."""
        vals = self.get_headers(name)
        return vals[0] if vals else None


def validate_ip_address(
    ip_str: str,
    *,
    allow_private_targets: bool = False,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate an IP address against SSRF, loopback, private, and metadata blocks."""
    try:
        raw_ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError as err:
        raise UnsafeTargetError(f"Invalid IP address '{ip_str}'.") from err

    ip: ipaddress.IPv4Address | ipaddress.IPv6Address = raw_ip
    if isinstance(raw_ip, ipaddress.IPv6Address) and raw_ip.ipv4_mapped is not None:
        ip = raw_ip.ipv4_mapped

    if ip in _BLOCKED_METADATA_IPS:
        raise UnsafeTargetError(f"Blocked cloud metadata IP address: {ip}")

    if allow_private_targets:
        return ip

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        raise UnsafeTargetError(f"Blocked non-public IP address: {ip}")

    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK:
        raise UnsafeTargetError(f"Blocked carrier-grade NAT IP address: {ip}")

    return ip


def authorize_target_url(
    url: str,
    *,
    allow_private_targets: bool = False,
) -> ParsedTarget:
    """Validate target URL syntax, scheme, host, and authorization rules."""
    cleaned = url.strip()
    if not cleaned:
        raise UnsafeTargetError("Target URL must not be empty.")
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise UnsafeTargetError("Target URL contains invalid whitespace or control characters.")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as err:
        raise UnsafeTargetError(f"Malformed target URL: {redact_url(cleaned)}") from err

    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise UnsafeTargetError(
            f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed."
        )

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise UnsafeTargetError("Embedded credentials in target URLs are not permitted.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise UnsafeTargetError(f"Target URL has no hostname: {redact_url(cleaned)}")

    if hostname in _BLOCKED_METADATA_HOSTS:
        raise UnsafeTargetError(f"Blocked cloud metadata hostname: {hostname}")

    if not allow_private_targets and (
        hostname == "localhost"
        or hostname.endswith(".localhost")
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
    ):
        raise UnsafeTargetError(f"Blocked local/internal hostname: {hostname}")

    # Check IP literals immediately
    try:
        validate_ip_address(hostname, allow_private_targets=allow_private_targets)
    except UnsafeTargetError as err:
        if "Invalid IP address" not in str(err):
            raise

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as err:
        raise UnsafeTargetError(f"Invalid port in URL: {redact_url(cleaned)}") from err

    path = parsed.path or "/"
    path_and_query = f"{path}?{parsed.query}" if parsed.query else path
    normalized_url = (
        f"{scheme}://{hostname}"
        f"{'' if (scheme == 'http' and port == 80) or (scheme == 'https' and port == 443) else f':{port}'}"
        f"{path_and_query}"
    )

    return ParsedTarget(
        url=normalized_url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        path_and_query=path_and_query,
    )


def resolve_and_validate_host(
    hostname: str,
    port: int,
    *,
    allow_private_targets: bool = False,
    resolver: ResolverFn | None = None,
) -> list[str]:
    """Resolve `hostname` and validate every returned IP address against SSRF/rebinding."""
    # If hostname is already an IP literal, validate and return it directly
    try:
        ip_obj = validate_ip_address(hostname, allow_private_targets=allow_private_targets)
        return [str(ip_obj)]
    except UnsafeTargetError as err:
        if "Invalid IP address" not in str(err):
            raise

    resolve_fn = resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    try:
        addrinfo = resolve_fn(hostname, port)
    except OSError as err:
        raise UnsafeTargetError(f"DNS resolution failed for '{hostname}': {err}") from err

    if not addrinfo:
        raise UnsafeTargetError(f"DNS resolution returned no addresses for '{hostname}'.")

    validated_ips: list[str] = []
    seen: set[str] = set()
    for entry in addrinfo:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        # Validate EVERY returned address (blocks DNS rebinding / mixed public+private answers)
        validate_ip_address(ip_str, allow_private_targets=allow_private_targets)
        if ip_str not in seen:
            seen.add(ip_str)
            validated_ips.append(ip_str)

    if not validated_ips:
        raise UnsafeTargetError(f"No valid IP addresses resolved for '{hostname}'.")

    return validated_ips


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that connects directly to a pre-validated IP (prevents DNS rebinding)."""

    def __init__(
        self,
        host: str,
        port: int,
        pinned_ip: str,
        timeout: float,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to a pre-validated IP while preserving SNI and Host."""

    def __init__(
        self,
        host: str,
        port: int,
        pinned_ip: str,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._sni_hostname = host
        self._ssl_ctx = context

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._ssl_ctx.wrap_socket(raw_sock, server_hostname=self._sni_hostname)


class SafeHttpClient:
    """Rate-limited, SSRF-safe, pin-on-resolve HTTP/HTTPS client."""

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        max_requests: int = 50,
        max_redirects: int = 10,
        max_bytes: int = 2_000_000,
        rate_limit: float = 5.0,
        allow_private_targets: bool = False,
        resolver: ResolverFn | None = None,
        ssl_context: ssl.SSLContext | None = None,
        user_agent: str = "Caulk-Web-Inspector/0.9.0 (+https://github.com/kunal-gswm/caulk)",
    ) -> None:
        self.timeout = max(0.5, timeout)
        self.max_requests = max(1, max_requests)
        self.max_redirects = max(0, max_redirects)
        self.max_bytes = max(1024, max_bytes)
        self.rate_limit = max(0.0, rate_limit)
        self.allow_private_targets = allow_private_targets
        self.resolver = resolver
        self.ssl_context = ssl_context or ssl.create_default_context()
        self.user_agent = user_agent

        self._lock = threading.Lock()
        self._requests_made = 0
        self._last_request_time = 0.0

    @property
    def requests_made(self) -> int:
        with self._lock:
            return self._requests_made

    def _consume_budget_and_rate_limit(self) -> None:
        with self._lock:
            if self._requests_made >= self.max_requests:
                raise RequestBudgetExceededError(
                    f"Maximum request budget ({self.max_requests}) exceeded."
                )
            if self.rate_limit > 0 and self._last_request_time > 0:
                min_interval = 1.0 / self.rate_limit
                elapsed = time.monotonic() - self._last_request_time
                if elapsed < min_interval:
                    time.sleep(min_interval - elapsed)
            self._requests_made += 1
            self._last_request_time = time.monotonic()

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        extra_headers: dict[str, str] | None = None,
        follow_redirects: bool = True,
    ) -> HttpFetchResult:
        """Perform a safe, bounded HTTP/HTTPS request with SSRF and redirect validation."""
        upper_method = method.upper()
        if upper_method not in _ALLOWED_METHODS:
            raise ValueError(
                f"HTTP method '{method}' is not permitted; only GET and HEAD are allowed."
            )

        current_url = url
        redirect_chain: list[RedirectHop] = []
        hops = 0

        while True:
            target = authorize_target_url(
                current_url,
                allow_private_targets=self.allow_private_targets,
            )
            resolved_ips = resolve_and_validate_host(
                target.hostname,
                target.port,
                allow_private_targets=self.allow_private_targets,
                resolver=self.resolver,
            )
            pinned_ip = resolved_ips[0]

            self._consume_budget_and_rate_limit()

            headers = {
                "User-Agent": self.user_agent,
                "Accept": "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.5",
                "Accept-Encoding": "identity",
                "Connection": "close",
            }
            if extra_headers:
                for k, v in extra_headers.items():
                    headers[k] = v

            conn: http.client.HTTPConnection
            if target.scheme == "https":
                conn = _PinnedHTTPSConnection(
                    host=target.hostname,
                    port=target.port,
                    pinned_ip=pinned_ip,
                    timeout=self.timeout,
                    context=self.ssl_context,
                )
            else:
                conn = _PinnedHTTPConnection(
                    host=target.hostname,
                    port=target.port,
                    pinned_ip=pinned_ip,
                    timeout=self.timeout,
                )

            try:
                conn.request(upper_method, target.path_and_query, headers=headers)
                resp = conn.getresponse()
                status_code = resp.status
                raw_headers = resp.getheaders()

                if follow_redirects and status_code in (301, 302, 303, 307, 308):
                    location = resp.getheader("Location")
                    if location:
                        if hops >= self.max_redirects:
                            raise UnsafeTargetError(
                                f"Redirect limit ({self.max_redirects}) exceeded."
                            )
                        next_url = urljoin(target.url, location.strip())
                        # Validate next redirect destination immediately before continuing
                        authorize_target_url(
                            next_url,
                            allow_private_targets=self.allow_private_targets,
                        )
                        redirect_chain.append(
                            RedirectHop(
                                from_url=target.url,
                                to_url=next_url,
                                status_code=status_code,
                            )
                        )
                        current_url = next_url
                        hops += 1
                        continue

                if upper_method == "HEAD":
                    body = b""
                    truncated = False
                else:
                    chunk = resp.read(self.max_bytes + 1)
                    truncated = len(chunk) > self.max_bytes
                    body = chunk[: self.max_bytes]

                content_type = (
                    (resp.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
                )
                return HttpFetchResult(
                    requested_url=url,
                    final_url=target.url,
                    status_code=status_code,
                    headers=raw_headers,
                    body=body,
                    content_type=content_type,
                    redirect_chain=redirect_chain,
                    truncated=truncated,
                    resolved_ips=resolved_ips,
                )
            finally:
                conn.close()
