"""SSRF-safe fetching for public research URLs (GitHub / arXiv).

Security properties:
- Only https URLs on an explicit host allow-list are accepted.
- Redirects are followed manually: every hop must pass the same allow-list,
  credentials in URLs are rejected, and ports other than 443 are rejected.
- Response bodies are streamed and hard-capped, so an oversized download is
  aborted as soon as it crosses the limit instead of being buffered in memory.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

import httpx

ALLOWED_FETCH_HOSTS = {
    "arxiv.org",
    "www.arxiv.org",
    "export.arxiv.org",
    "github.com",
    "www.github.com",
    "api.github.com",
    "codeload.github.com",
}
ALLOWED_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
USER_AGENT = "ZeroTrust-ReproLab/1.0 (+Fly.io Hack-mas)"


class PublicFetchError(Exception):
    """Raised when a remote resource cannot be validated or fetched safely."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def validate_public_host(url: str, *, base: str | None = None) -> str:
    """Return the normalized URL if it is an allowed https research URL, else raise."""
    raw = urllib.parse.urljoin(base, url) if base else url.strip()
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme != "https":
        raise PublicFetchError(400, "Only https:// URLs are allowed.")
    if parsed.username or parsed.password:
        raise PublicFetchError(400, "URLs with embedded credentials are not allowed.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise PublicFetchError(400, "Invalid URL port.") from exc
    if port not in (None, 443):
        raise PublicFetchError(400, "Only the default https port (443) is allowed.")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_FETCH_HOSTS:
        raise PublicFetchError(
            400,
            "Redirect or resource host is not on the public research allow-list "
            f"({', '.join(sorted(ALLOWED_FETCH_HOSTS))}).",
        )
    return raw


def resolve_public_research_url(raw_url: str) -> tuple[str, str, str]:
    """Validate a public GitHub repo or arXiv URL and return (download_url, filename, mime)."""
    parsed = urllib.parse.urlparse(raw_url.strip())
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in ALLOWED_FETCH_HOSTS:
        raise PublicFetchError(
            400,
            "Only public https://arxiv.org/... or https://github.com/<owner>/<repo> URLs are allowed.",
        )
    if parsed.username or parsed.password:
        raise PublicFetchError(400, "URLs with embedded credentials are not allowed.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise PublicFetchError(400, "Invalid URL port.") from exc
    if port not in (None, 443):
        raise PublicFetchError(400, "Only the default https port (443) is allowed.")

    host = (parsed.hostname or "").lower()
    path = parsed.path.strip("/")

    if host in {"arxiv.org", "www.arxiv.org", "export.arxiv.org"}:
        m = re.match(r"^(?:abs|pdf)/([0-9]{4}\.[0-9]{4,5}(?:v\d+)?)(?:\.pdf)?$", path)
        if not m:
            raise PublicFetchError(
                400,
                "Unrecognized arXiv URL. Example: https://arxiv.org/abs/2310.06825",
            )
        aid = m.group(1)
        return (
            f"https://arxiv.org/pdf/{aid}.pdf",
            f"arxiv_{aid.replace('.', '_')}.pdf",
            "application/pdf",
        )

    if host not in {"github.com", "www.github.com"}:
        raise PublicFetchError(
            400,
            "Only repository pages on github.com like https://github.com/owner/repo are supported.",
        )
    parts = [p for p in path.split("/") if p]
    if len(parts) < 2:
        raise PublicFetchError(
            400,
            "Unrecognized GitHub repo URL. Example: https://github.com/owner/repo",
        )
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]+", repo):
        raise PublicFetchError(400, "Invalid GitHub repository owner/name.")
    return (
        f"https://api.github.com/repos/{owner}/{repo}/zipball",
        f"github_{owner}_{repo}.zip",
        "application/zip",
    )


async def fetch_public_bytes(
    url: str,
    *,
    max_bytes: int,
    max_redirects: int = 5,
    timeout: float = 30.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[bytes, str, int]:
    """Fetch an allow-listed public URL, validating every redirect hop and capping bytes.

    Returns (body, final_url, final_status_code).
    """
    current = validate_public_host(url)
    client_kwargs: dict[str, Any] = {
        "timeout": timeout,
        "follow_redirects": False,
        "headers": {"User-Agent": USER_AGENT},
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        for _hop in range(max_redirects + 1):
            async with client.stream("GET", current) as resp:
                if resp.status_code in ALLOWED_REDIRECT_STATUSES:
                    location = resp.headers.get("location")
                    if not location:
                        raise PublicFetchError(502, "Remote server returned a redirect without a location.")
                    current = validate_public_host(location, base=current)
                    continue
                if resp.status_code >= 400:
                    raise PublicFetchError(
                        502,
                        f"Could not fetch public resource (HTTP {resp.status_code}). Check the URL is public.",
                    )
                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise PublicFetchError(
                            413,
                            f"Remote resource exceeds the {max_bytes / (1024 * 1024):.0f} MB public demo limit.",
                        )
                    chunks.append(chunk)
                return b"".join(chunks), str(resp.url), resp.status_code

    raise PublicFetchError(502, f"Too many redirects (max {max_redirects}).")
