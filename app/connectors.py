"""Zero-secret Sprites Connector Gateway clients (Box, Pinecone, auto-detected LLM).

Every external call routes through http://sprite.internal/v1/gateway/<provider>/<id>/...
so no OAuth token or API key ever enters the Sprite's environment or filesystem.
"""

from __future__ import annotations

import json
import os
import time
import urllib.parse
from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

import httpx

GATEWAY_LIST_URL = os.environ.get(
    "SPRITE_GATEWAY_LIST_URL", "http://sprite.internal/v1/gateway/list"
)
PINECONE_API_VERSION = "2025-10"
PINECONE_INDEX_NAME = os.environ.get("PINECONE_INDEX_NAME", "zerotrust-inbox")
PINECONE_NAMESPACE = os.environ.get("PINECONE_NAMESPACE", "inbox-docs")


@dataclass
class GatewayTrace:
    timestamp: str
    provider: str
    method: str
    path: str
    status: int
    latency_ms: int
    sprites_request_id: str
    credentials_in_sprite: bool = False
    note: str = ""


class GatewayAuditLog:
    """Thread/async-safe bounded audit log of all connector gateway calls."""

    def __init__(self, maxlen: int = 80) -> None:
        self._entries: deque[GatewayTrace] = deque(maxlen=maxlen)
        self.total_calls: int = 0

    def record(
        self,
        provider: str,
        method: str,
        path: str,
        status: int,
        latency_ms: int,
        sprites_request_id: str = "",
        note: str = "",
    ) -> GatewayTrace:
        self.total_calls += 1
        entry = GatewayTrace(
            timestamp=datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
            provider=provider,
            method=method,
            path=path,
            status=status,
            latency_ms=latency_ms,
            sprites_request_id=sprites_request_id or "-",
            credentials_in_sprite=False,
            note=note,
        )
        self._entries.appendleft(entry)
        return entry

    def recent(self, limit: int = 30) -> list[dict[str, Any]]:
        return [asdict(e) for e in list(self._entries)[:limit]]


class ConnectorRegistry:
    """Dynamically discovers active Sprites Connectors from the local gateway."""

    def __init__(self, audit: GatewayAuditLog) -> None:
        self.audit = audit
        self._cache: dict[str, dict[str, Any]] = {}
        self._last_refresh: float = 0.0
        self._ttl: float = 15.0

    async def refresh(self, force: bool = False) -> dict[str, dict[str, Any]]:
        now = time.monotonic()
        if not force and self._cache and (now - self._last_refresh) < self._ttl:
            return self._cache

        t0 = time.monotonic()
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(GATEWAY_LIST_URL)
            resp.raise_for_status()
            data = resp.json()

        conns: dict[str, dict[str, Any]] = {}
        for c in data.get("connections", []):
            provider = c.get("provider")
            if provider and provider not in conns:
                conns[provider] = {
                    "id": c.get("id", ""),
                    "provider": provider,
                    "display_name": c.get("display_name", provider),
                    "connection_type": c.get("connection_type", ""),
                    "gateway_base_url": c.get("gateway_base_url", "").rstrip("/"),
                    "upstream_host": c.get("upstream_host", ""),
                    "scopes": c.get("scopes"),
                }

        self._cache = conns
        self._last_refresh = now
        self.audit.record(
            provider="sprite-gateway",
            method="GET",
            path="/v1/gateway/list",
            status=resp.status_code,
            latency_ms=int((time.monotonic() - t0) * 1000),
            sprites_request_id=resp.headers.get("x-sprites-request-id", ""),
            note=f"Discovered {len(conns)} active connector(s): {', '.join(conns.keys()) or 'none'}",
        )
        return conns

    async def get(self, provider: str) -> dict[str, Any] | None:
        conns = await self.refresh()
        return conns.get(provider)

    async def get_llm_connector(self) -> dict[str, Any] | None:
        conns = await self.refresh()
        for candidate in ("gemini", "openai", "anthropic", "zai", "together_ai", "custom_api"):
            if candidate in conns:
                return conns[candidate]
        return None


class BoxGatewayClient:
    """Box REST API client routing exclusively through the Sprites Box Connector."""

    def __init__(self, registry: ConnectorRegistry, audit: GatewayAuditLog) -> None:
        self.registry = registry
        self.audit = audit

    async def _base(self) -> str:
        conn = await self.registry.get("box")
        if not conn or not conn.get("gateway_base_url"):
            raise RuntimeError("Box Sprites Connector is not connected.")
        return conn["gateway_base_url"]

    async def _request(
        self,
        method: str,
        path: str,
        note: str = "",
        **kwargs: Any,
    ) -> httpx.Response:
        base = await self._base()
        url = f"{base}{path}"
        t0 = time.monotonic()
        async with httpx.AsyncClient(timeout=45.0, follow_redirects=True) as client:
            resp = await client.request(method, url, **kwargs)
        self.audit.record(
            provider="box",
            method=method,
            path=path.split("?")[0],
            status=resp.status_code,
            latency_ms=int((time.monotonic() - t0) * 1000),
            sprites_request_id=resp.headers.get("x-sprites-request-id", ""),
            note=note,
        )
        return resp

    async def list_folder(self, folder_id: str = "0") -> list[dict[str, Any]]:
        resp = await self._request(
            "GET",
            f"/2.0/folders/{folder_id}/items?fields=id,name,type,size,modified_at,parent&limit=100",
            note=f"List Box folder {folder_id}",
        )
        resp.raise_for_status()
        return resp.json().get("entries", [])

    async def ensure_folder(self, name: str, parent_id: str = "0") -> dict[str, Any]:
        items = await self.list_folder(parent_id)
        for item in items:
            if item.get("type") == "folder" and item.get("name", "").lower() == name.lower():
                return item

        resp = await self._request(
            "POST",
            "/2.0/folders",
            note=f"Create Box folder '{name}'",
            json={"name": name, "parent": {"id": parent_id}},
        )
        if resp.status_code == 409:
            conflicts = resp.json().get("context_info", {}).get("conflicts", [])
            if conflicts:
                return conflicts[0]
        resp.raise_for_status()
        return resp.json()

    async def download_file(self, file_id: str, filename: str = "") -> bytes:
        resp = await self._request(
            "GET",
            f"/2.0/files/{file_id}/content",
            note=f"Download {filename or file_id} into Sprite sandbox",
        )
        resp.raise_for_status()
        return resp.content

    async def upload_file(
        self,
        parent_id: str,
        filename: str,
        content: bytes,
        content_type: str = "application/octet-stream",
    ) -> dict[str, Any]:
        attrs = json.dumps({"name": filename, "parent": {"id": parent_id}})
        # Box requires attributes part BEFORE file part.
        files = [
            ("attributes", (None, attrs, "application/json")),
            ("file", (filename, content, content_type)),
        ]
        resp = await self._request(
            "POST",
            "/upload/files/content",
            note=f"Upload '{filename}' to Box folder {parent_id}",
            files=files,
        )
        if resp.status_code == 409:
            stem, dot, ext = filename.rpartition(".")
            ts = datetime.now(timezone.utc).strftime("%H%M%S")
            alt_name = f"{stem}_{ts}.{ext}" if dot else f"{filename}_{ts}"
            attrs = json.dumps({"name": alt_name, "parent": {"id": parent_id}})
            files = [
                ("attributes", (None, attrs, "application/json")),
                ("file", (alt_name, content, content_type)),
            ]
            resp = await self._request(
                "POST",
                "/upload/files/content",
                note=f"Upload '{alt_name}' (deduped) to Box folder {parent_id}",
                files=files,
            )
        resp.raise_for_status()
        entries = resp.json().get("entries", [])
        return entries[0] if entries else resp.json()

    async def move_and_rename(
        self,
        file_id: str,
        new_name: str,
        target_folder_id: str,
    ) -> dict[str, Any]:
        resp = await self._request(
            "PUT",
            f"/2.0/files/{file_id}",
            note=f"Move & rename file {file_id} -> '{new_name}'",
            json={"name": new_name, "parent": {"id": target_folder_id}},
        )
        if resp.status_code == 409:
            stem, dot, ext = new_name.rpartition(".")
            ts = datetime.now(timezone.utc).strftime("%H%M%S")
            alt_name = f"{stem}_{ts}.{ext}" if dot else f"{new_name}_{ts}"
            resp = await self._request(
                "PUT",
                f"/2.0/files/{file_id}",
                note=f"Move & rename (deduped) -> '{alt_name}'",
                json={"name": alt_name, "parent": {"id": target_folder_id}},
            )
        resp.raise_for_status()
        return resp.json()


class PineconeGatewayClient:
    """Pinecone REST API client routing exclusively through the Sprites Pinecone Connector."""

    def __init__(self, registry: ConnectorRegistry, audit: GatewayAuditLog) -> None:
        self.registry = registry
        self.audit = audit
        self.index_name = PINECONE_INDEX_NAME
        self.namespace = PINECONE_NAMESPACE

    async def _base(self) -> str:
        conn = await self.registry.get("pinecone")
        if not conn or not conn.get("gateway_base_url"):
            raise RuntimeError("Pinecone Sprites Connector is not connected.")
        return conn["gateway_base_url"]

    async def _request(
        self,
        method: str,
        path: str,
        note: str = "",
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        base = await self._base()
        url = f"{base}{path}"
        headers = {
            "Content-Type": "application/json",
            "X-Pinecone-Api-Version": PINECONE_API_VERSION,
        }
        t0 = time.monotonic()
        resp: httpx.Response | None = None
        async with httpx.AsyncClient(timeout=30.0) as client:
            for attempt in range(2):
                resp = await client.request(method, url, headers=headers, json=json_body)
                if resp.status_code not in (502, 503, 504) or attempt == 1:
                    break
        assert resp is not None
        self.audit.record(
            provider="pinecone",
            method=method,
            path=path,
            status=resp.status_code,
            latency_ms=int((time.monotonic() - t0) * 1000),
            sprites_request_id=resp.headers.get("x-sprites-request-id", ""),
            note=note,
        )
        return resp

    async def ensure_index(self) -> dict[str, Any]:
        resp = await self._request("GET", "/indexes", note="List Pinecone indexes")
        resp.raise_for_status()
        for idx in resp.json().get("indexes", []):
            if idx.get("name") == self.index_name:
                return idx
        create_resp = await self._request(
            "POST",
            "/indexes",
            note=f"Create serverless index '{self.index_name}'",
            json_body={
                "name": self.index_name,
                "dimension": 1024,
                "metric": "cosine",
                "spec": {"serverless": {"cloud": "aws", "region": "us-east-1"}},
            },
        )
        create_resp.raise_for_status()
        return create_resp.json()

    async def embed(self, text: str, input_type: str = "passage") -> list[float]:
        resp = await self._request(
            "POST",
            "/embed",
            note=f"Embed {input_type} via llama-text-embed-v2",
            json_body={
                "model": "llama-text-embed-v2",
                "parameters": {"input_type": input_type, "truncate": "END"},
                "inputs": [{"text": text[:6000]}],
            },
        )
        resp.raise_for_status()
        return resp.json()["data"][0]["values"]

    async def upsert_document(
        self,
        doc_id: str,
        text_for_embedding: str,
        metadata: dict[str, Any],
    ) -> dict[str, Any]:
        vec = await self.embed(text_for_embedding, input_type="passage")
        # Pinecone metadata values must be str, int, float, bool, or list[str]
        clean_meta: dict[str, Any] = {}
        for k, v in metadata.items():
            if isinstance(v, (str, int, float, bool)):
                clean_meta[k] = v[:1000] if isinstance(v, str) else v
            elif isinstance(v, list):
                clean_meta[k] = [str(x)[:100] for x in v[:10]]
        resp = await self._request(
            "POST",
            f"/indexes/{self.index_name}/vectors/upsert",
            note=f"Upsert semantic memory '{doc_id}'",
            json_body={
                "namespace": self.namespace,
                "vectors": [{"id": doc_id, "values": vec, "metadata": clean_meta}],
            },
        )
        resp.raise_for_status()
        return resp.json()

    async def search(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        vec = await self.embed(query, input_type="query")
        resp = await self._request(
            "POST",
            f"/indexes/{self.index_name}/query",
            note=f"Semantic search top_k={top_k}",
            json_body={
                "namespace": self.namespace,
                "vector": vec,
                "topK": top_k,
                "includeMetadata": True,
            },
        )
        resp.raise_for_status()
        return resp.json().get("matches", [])

    async def stats(self) -> dict[str, Any]:
        resp = await self._request(
            "POST",
            f"/indexes/{self.index_name}/describe_index_stats",
            note="Read index vector stats",
            json_body={},
        )
        if resp.status_code != 200:
            return {"totalVectorCount": 0, "namespaces": {}}
        return resp.json()


class LLMGatewayClient:
    """Auto-detecting LLM client via Sprites Connectors (Gemini/OpenAI/Anthropic/Z.ai)."""

    def __init__(self, registry: ConnectorRegistry, audit: GatewayAuditLog) -> None:
        self.registry = registry
        self.audit = audit

    async def active_provider(self) -> dict[str, Any] | None:
        return await self.registry.get_llm_connector()

    async def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any] | None:
        conn = await self.active_provider()
        if not conn:
            return None

        text = await self.complete_text(
            system_prompt + "\nReturn ONLY valid JSON with no markdown fences.",
            user_prompt,
        )
        if not text:
            return None

        cleaned = text.strip()
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            cleaned = "\n".join(lines).strip()
        try:
            return json.loads(cleaned)
        except json.JSONDecodeError:
            start = cleaned.find("{")
            end = cleaned.rfind("}")
            if start != -1 and end > start:
                try:
                    return json.loads(cleaned[start : end + 1])
                except json.JSONDecodeError:
                    return None
            return None

    async def complete_text(self, system_prompt: str, user_prompt: str) -> str | None:
        conn = await self.active_provider()
        if not conn:
            return None

        provider = conn["provider"]
        base = conn["gateway_base_url"]
        t0 = time.monotonic()

        try:
            async with httpx.AsyncClient(timeout=40.0) as client:
                if provider == "gemini":
                    path = "/v1beta/models/gemini-2.5-flash:generateContent"
                    resp = await client.post(
                        f"{base}{path}",
                        json={
                            "systemInstruction": {"parts": [{"text": system_prompt}]},
                            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 900},
                        },
                    )
                    self.audit.record(
                        provider="gemini",
                        method="POST",
                        path=path,
                        status=resp.status_code,
                        latency_ms=int((time.monotonic() - t0) * 1000),
                        sprites_request_id=resp.headers.get("x-sprites-request-id", ""),
                        note="Zero-secret LLM inference (gemini-2.5-flash)",
                    )
                    resp.raise_for_status()
                    cands = resp.json().get("candidates", [])
                    if cands:
                        parts = cands[0].get("content", {}).get("parts", [])
                        return "".join(p.get("text", "") for p in parts).strip()

                elif provider in ("openai", "together_ai", "custom_api"):
                    path = "/v1/chat/completions"
                    if provider == "openai":
                        model = "gpt-4o-mini"
                    elif provider == "together_ai":
                        model = "meta-llama/Llama-3.3-70B-Instruct-Turbo"
                    else:
                        upstream = (conn.get("upstream_host") or "").lower()
                        model = "deepseek-chat" if "deepseek" in upstream or not upstream else "deepseek-chat"
                    resp = await client.post(
                        f"{base}{path}",
                        json={
                            "model": model,
                            "temperature": 0.2,
                            "max_tokens": 900,
                            "messages": [
                                {"role": "system", "content": system_prompt},
                                {"role": "user", "content": user_prompt},
                            ],
                        },
                    )
                    if resp.status_code == 404 and provider == "custom_api":
                        path = "/chat/completions"
                        resp = await client.post(
                            f"{base}{path}",
                            json={
                                "model": model,
                                "temperature": 0.2,
                                "max_tokens": 900,
                                "messages": [
                                    {"role": "system", "content": system_prompt},
                                    {"role": "user", "content": user_prompt},
                                ],
                            },
                        )
                    self.audit.record(
                        provider=provider,
                        method="POST",
                        path=path,
                        status=resp.status_code,
                        latency_ms=int((time.monotonic() - t0) * 1000),
                        sprites_request_id=resp.headers.get("x-sprites-request-id", ""),
                        note=f"Zero-secret LLM inference ({model})",
                    )
                    resp.raise_for_status()
                    return resp.json()["choices"][0]["message"]["content"].strip()

                elif provider == "anthropic":
                    path = "/v1/messages"
                    resp = await client.post(
                        f"{base}{path}",
                        headers={"anthropic-version": "2023-06-01"},
                        json={
                            "model": "claude-3-5-haiku-latest",
                            "max_tokens": 900,
                            "system": system_prompt,
                            "messages": [{"role": "user", "content": user_prompt}],
                        },
                    )
                    self.audit.record(
                        provider="anthropic",
                        method="POST",
                        path=path,
                        status=resp.status_code,
                        latency_ms=int((time.monotonic() - t0) * 1000),
                        sprites_request_id=resp.headers.get("x-sprites-request-id", ""),
                        note="Zero-secret LLM inference (claude-3-5-haiku)",
                    )
                    resp.raise_for_status()
                    blocks = resp.json().get("content", [])
                    return "".join(b.get("text", "") for b in blocks if b.get("type") == "text").strip()

                elif provider == "zai":
                    path = "/api/paas/v4/chat/completions"
                    resp = await client.post(
                        f"{base}{path}",
                        json={
                            "model": "glm-4-flash",
                            "temperature": 0.2,
                            "max_tokens": 900,
                            "messages": [
                                {"role": "system", "content": system_prompt},
                                {"role": "user", "content": user_prompt},
                            ],
                        },
                    )
                    self.audit.record(
                        provider="zai",
                        method="POST",
                        path=path,
                        status=resp.status_code,
                        latency_ms=int((time.monotonic() - t0) * 1000),
                        sprites_request_id=resp.headers.get("x-sprites-request-id", ""),
                        note="Zero-secret LLM inference (glm-4-flash)",
                    )
                    resp.raise_for_status()
                    return resp.json()["choices"][0]["message"]["content"].strip()
        except Exception as exc:
            self.audit.record(
                provider=provider,
                method="POST",
                path="/llm-inference",
                status=500,
                latency_ms=int((time.monotonic() - t0) * 1000),
                note=f"LLM fallback triggered: {type(exc).__name__}",
            )
            return None

        return None
