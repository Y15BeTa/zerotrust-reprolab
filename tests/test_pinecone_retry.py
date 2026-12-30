from __future__ import annotations

import asyncio

import app.connectors as connectors
from app.connectors import GatewayAuditLog, PineconeGatewayClient


class _FakeRegistry:
    async def get(self, provider: str):
        return {"gateway_base_url": "http://sprite.internal/v1/gateway/pinecone/demo"}


class _FakeResponse:
    def __init__(self, status_code: int):
        self.status_code = status_code
        self.headers = {"x-sprites-request-id": "req-test"}


class _FakeAsyncClient:
    responses: list[_FakeResponse] = []
    calls: list[str] = []

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def request(self, method: str, url: str, **kwargs):
        _FakeAsyncClient.calls.append(method)
        return _FakeAsyncClient.responses.pop(0)


def _run_with(monkeypatch, responses: list[_FakeResponse]):
    _FakeAsyncClient.responses = list(responses)
    _FakeAsyncClient.calls = []
    monkeypatch.setattr(connectors.httpx, "AsyncClient", _FakeAsyncClient)
    audit = GatewayAuditLog()
    client = PineconeGatewayClient(_FakeRegistry(), audit)
    result = asyncio.run(client._request("POST", "/indexes/x/query", note="test"))
    return result, audit


def test_pinecone_retries_once_on_5xx_then_succeeds(monkeypatch) -> None:
    result, audit = _run_with(monkeypatch, [_FakeResponse(502), _FakeResponse(200)])
    assert result.status_code == 200
    assert len(_FakeAsyncClient.calls) == 2
    assert audit.total_calls == 1
    assert audit.recent(1)[0]["status"] == 200
    assert audit.recent(1)[0]["provider"] == "pinecone"


def test_pinecone_does_not_retry_4xx(monkeypatch) -> None:
    result, _ = _run_with(monkeypatch, [_FakeResponse(403)])
    assert result.status_code == 403
    assert len(_FakeAsyncClient.calls) == 1


def test_pinecone_returns_last_5xx_after_two_attempts(monkeypatch) -> None:
    result, audit = _run_with(monkeypatch, [_FakeResponse(503), _FakeResponse(504)])
    assert result.status_code == 504
    assert len(_FakeAsyncClient.calls) == 2
    assert audit.recent(1)[0]["status"] == 504
