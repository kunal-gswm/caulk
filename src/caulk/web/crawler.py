"""Phase 3: Bounded, same-origin website discovery crawler."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

from caulk.web.safety import (
    HttpFetchResult,
    RequestBudgetExceededError,
    SafeHttpClient,
    UnsafeTargetError,
)

_SKIP_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".mp4",
        ".mp3",
        ".webm",
    }
)


class _LinkExtractor(HTMLParser):
    """Extract safe navigational <a href> links from HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        for k, v in attrs:
            if k.lower() == "href" and v:
                self.links.append(v.strip())


def canonicalize_url(url: str) -> str:
    """Normalize a URL for deduplication (strip fragment, normalize scheme/host/path)."""
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        netloc = hostname
    else:
        netloc = f"{hostname}:{port}"
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def is_same_origin(candidate_url: str, origin_url: str) -> bool:
    """Check whether `candidate_url` shares origin (or upgraded https on same host) with `origin_url`."""
    c = urlsplit(canonicalize_url(candidate_url))
    o = urlsplit(canonicalize_url(origin_url))
    if c.scheme not in ("http", "https"):
        return False
    return c.netloc == o.netloc and (
        c.scheme == o.scheme or (o.scheme == "http" and c.scheme == "https")
    )


@dataclass
class CrawlResult:
    """Bounded crawl output."""

    pages: list[HttpFetchResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    budget_reached: bool = False
    depth_limited: bool = False


def crawl_website(
    client: SafeHttpClient,
    seed_url: str,
    *,
    max_pages: int = 25,
    max_depth: int = 2,
) -> CrawlResult:
    """Perform a safe, bounded BFS crawl starting from `seed_url`."""
    result = CrawlResult()
    canonical_seed = canonicalize_url(seed_url)
    queue: deque[tuple[str, int]] = deque([(canonical_seed, 0)])
    visited: set[str] = set()
    enqueued: set[str] = {canonical_seed}
    origin_ref = canonical_seed

    while queue:
        if len(result.pages) >= max_pages:
            result.budget_reached = True
            break

        current_url, depth = queue.popleft()
        if current_url in visited:
            continue
        visited.add(current_url)

        try:
            resp = client.fetch(current_url, method="GET", follow_redirects=True)
        except RequestBudgetExceededError:
            result.budget_reached = True
            break
        except UnsafeTargetError as err:
            result.errors.append(f"Blocked unsafe URL during crawl: {err}")
            continue
        except OSError as err:
            result.errors.append(f"Network error fetching {current_url}: {err}")
            continue

        canonical_final = canonicalize_url(resp.final_url)
        # Update origin reference if seed upgraded http -> https on same host
        if depth == 0 and is_same_origin(canonical_final, origin_ref):
            origin_ref = canonical_final

        if not is_same_origin(canonical_final, origin_ref):
            result.errors.append(f"Skipped cross-origin redirect destination: {canonical_final}")
            continue

        result.pages.append(resp)

        if depth >= max_depth:
            if resp.body and "html" in resp.content_type:
                result.depth_limited = True
            continue

        if "html" not in resp.content_type:
            continue

        extractor = _LinkExtractor()
        try:
            extractor.feed(resp.body.decode("utf-8", errors="replace"))
        except Exception:
            continue

        for raw_href in extractor.links:
            if raw_href.startswith(("#", "mailto:", "javascript:", "tel:", "data:")):
                continue
            resolved = urljoin(resp.final_url, raw_href)
            try:
                canon = canonicalize_url(resolved)
            except ValueError:
                continue
            path_lower = urlsplit(canon).path.lower()
            if any(path_lower.endswith(ext) for ext in _SKIP_EXTENSIONS):
                continue
            if not is_same_origin(canon, origin_ref):
                continue
            if canon not in visited and canon not in enqueued:
                enqueued.add(canon)
                queue.append((canon, depth + 1))

    return result
