from __future__ import annotations

import asyncio

import httpx
import pytest

from app.fetch_guard import (
    PublicFetchError,
    fetch_public_bytes,
    resolve_public_research_url,
    validate_public_host,
)


@pytest.mark.parametrize(
    ("url", "expected_download"),
    [
        (
            "https://arxiv.org/abs/2310.06825",
            "https://arxiv.org/pdf/2310.06825.pdf",
        ),
        (
            "https://arxiv.org/pdf/2310.06825v2.pdf",
            "https://arxiv.org/pdf/2310.06825v2.pdf",
        ),
        (
            "https://github.com/Y15BeTa/zerotrust-reprolab",
            "https://api.github.com/repos/Y15BeTa/zerotrust-reprolab/zipball",
        ),
    ],
)
def test_resolve_public_research_url_accepts_allowlisted(url: str, expected_download: str) -> None:
    download_url, filename, mime = resolve_public_research_url(url)
    assert download_url == expected_download
    assert filename
    assert mime in {"application/pdf", "application/zip"}


@pytest.mark.parametrize(
    "url",
    [
        "http://arxiv.org/abs/2310.06825",
        "https://evil.example.com/../../etc/passwd",
        "https://arxiv.org.evil.com/abs/2310.06825",
        "https://user:pass@arxiv.org/abs/2310.06825",
        "https://arxiv.org:8443/abs/2310.06825",
        "https://arxiv.org/abs/not-an-id",
        "https://github.com/only-owner",
        "ftp://github.com/a/b",
    ],
)
def test_resolve_public_research_url_rejects_unsafe(url: str) -> None:
    with pytest.raises(PublicFetchError) as exc:
        resolve_public_research_url(url)
    assert exc.value.status_code == 400


def test_validate_public_host_handles_relative_redirect() -> None:
    assert validate_public_host("/pdf/2310.06825.pdf", base="https://arxiv.org/abs/2310.06825") == (
        "https://arxiv.org/pdf/2310.06825.pdf"
    )


def test_redirect_to_disallowed_host_is_rejected() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://evil.example.com/steal"})

    with pytest.raises(PublicFetchError) as exc:
        asyncio.run(
            fetch_public_bytes(
                "https://api.github.com/repos/a/b/zipball",
                max_bytes=1024,
                transport=httpx.MockTransport(handler),
            )
        )
    assert exc.value.status_code == 400
    assert "allow-list" in exc.value.detail


def test_allowed_redirect_chain_is_followed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            return httpx.Response(
                302, headers={"location": "https://codeload.github.com/legacy/zip"}
            )
        return httpx.Response(200, content=b"zip-bytes")

    body, final_url, status = asyncio.run(
        fetch_public_bytes(
            "https://api.github.com/repos/a/b/zipball",
            max_bytes=1024,
            transport=httpx.MockTransport(handler),
        )
    )
    assert body == b"zip-bytes"
    assert final_url == "https://codeload.github.com/legacy/zip"
    assert status == 200


def test_size_cap_aborts_oversized_download() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * 2048)

    with pytest.raises(PublicFetchError) as exc:
        asyncio.run(
            fetch_public_bytes(
                "https://arxiv.org/pdf/2310.06825.pdf",
                max_bytes=512,
                transport=httpx.MockTransport(handler),
            )
        )
    assert exc.value.status_code == 413


def test_http_error_maps_to_502() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, content=b"missing")

    with pytest.raises(PublicFetchError) as exc:
        asyncio.run(
            fetch_public_bytes(
                "https://arxiv.org/pdf/2310.06825.pdf",
                max_bytes=512,
                transport=httpx.MockTransport(handler),
            )
        )
    assert exc.value.status_code == 502
