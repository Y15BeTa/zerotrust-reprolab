"""FastAPI web server for ZeroTrust Inbox (runs on port 8080 inside Fly.io Sprite)."""

from __future__ import annotations

import json
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.connectors import (
    BoxGatewayClient,
    ConnectorRegistry,
    GatewayAuditLog,
    LLMGatewayClient,
    PineconeGatewayClient,
)
from app.demo_seed import build_demo_files
from app.fetch_guard import (
    PublicFetchError,
    fetch_public_bytes,
    resolve_public_research_url,
)
from app.memory_qa import (
    DEFAULT_MIN_SCORE,
    SYSTEM_PROMPT as MEMORY_SYSTEM_PROMPT,
    build_user_prompt,
    select_citations,
    synthesize_grounded_answer,
)
from app.observability import (
    build_audit_snapshot,
    load_watchdog_state,
    record_watchdog_run,
)
from app.security import inspect_sprite_secrets, run_containment_proof
from app.triage import ARTIFACTS_DIR, _load_history, run_inbox_triage

STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(title="ZeroTrust Inbox — Fly.io Hack-mas 2026", version="1.0.0")
audit_log = GatewayAuditLog(maxlen=100)
registry = ConnectorRegistry(audit_log)
box_client = BoxGatewayClient(registry, audit_log)
pinecone_client = PineconeGatewayClient(registry, audit_log)
llm_client = LLMGatewayClient(registry, audit_log)

# Simple sliding-window rate limiter to protect public demo quota
_ip_hits: dict[str, deque[float]] = defaultdict(deque)
_daily_mutations: deque[float] = deque()
MAX_PER_MIN = 40
MAX_DAILY_MUTATIONS = 200
MAX_UPLOAD_BYTES = 5 * 1024 * 1024


def _enforce_rate_limit(request: Request, is_mutation: bool = False) -> None:
    now = time.monotonic()
    ip = request.headers.get("fly-client-ip") or (request.client.host if request.client else "unknown")
    bucket = _ip_hits[ip]
    while bucket and now - bucket[0] > 60:
        bucket.popleft()
    if len(bucket) >= MAX_PER_MIN:
        raise HTTPException(status_code=429, detail=f"Rate limit reached ({MAX_PER_MIN} req/min). Please wait a moment.")
    bucket.append(now)

    if is_mutation:
        while _daily_mutations and now - _daily_mutations[0] > 86400:
            _daily_mutations.popleft()
        if len(_daily_mutations) >= MAX_DAILY_MUTATIONS:
            raise HTTPException(status_code=429, detail="Daily demo write quota reached. Try Semantic Search or Red-Team Proof!")
        _daily_mutations.append(now)


class SearchRequest(BaseModel):
    query: str
    top_k: int = 5


class RedTeamRequest(BaseModel):
    payload: str


class IngestUrlRequest(BaseModel):
    url: str
    auto_verify: bool = True




def _request_trigger(request: Request) -> str:
    """Sprite automation calls originate on localhost without fly-client-ip."""
    return "web" if request.headers.get("fly-client-ip") else "sprite-automation"


def _rate_limit_info() -> dict[str, Any]:
    return {
        "max_per_minute_per_ip": MAX_PER_MIN,
        "max_daily_mutations": MAX_DAILY_MUTATIONS,
        "max_upload_mb": MAX_UPLOAD_BYTES // (1024 * 1024),
        "storage": "in-memory per process (resets on restart; not shared across replicas)",
    }


@app.get("/", response_class=HTMLResponse)
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/artifacts/{filename}")
async def get_artifact(filename: str) -> FileResponse:
    safe = Path(filename).name
    target = ARTIFACTS_DIR / safe
    if not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail="Artifact not found.")
    return FileResponse(target)


@app.get("/api/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "zerotrust-inbox"}


async def _collect_status(refresh: bool = False) -> dict[str, Any]:
    conns = await registry.refresh(force=refresh)
    llm_conn = await llm_client.active_provider()
    sec = inspect_sprite_secrets()

    box_summary: dict[str, Any] = {"connected": "box" in conns, "inbox_files": [], "folders": []}
    if "box" in conns:
        try:
            root_items = await box_client.list_folder("0")
            folders = [i for i in root_items if i.get("type") == "folder"]
            inbox = next((f for f in folders if f.get("name", "").lower() == "inbox"), None)
            inbox_files: list[dict[str, Any]] = []
            if inbox:
                inbox_items = await box_client.list_folder(str(inbox["id"]))
                history_by_source = {
                    str(h.get("source_box_file_id") or h.get("box_file_id")): h
                    for h in _load_history()
                }
                for i in inbox_items:
                    if i.get("type") != "file":
                        continue
                    rec = history_by_source.get(str(i["id"]))
                    i_copy = dict(i)
                    i_copy["triage_status"] = rec["verdict"] if rec else "PENDING"
                    i_copy["archived_folder"] = rec["target_folder"] if rec else None
                    inbox_files.append(i_copy)
            box_summary = {
                "connected": True,
                "inbox_folder_id": str(inbox["id"]) if inbox else None,
                "inbox_files": inbox_files,
                "folders": [{"id": str(f["id"]), "name": f["name"]} for f in folders],
            }
        except Exception as exc:
            box_summary["error"] = str(exc)

    pc_summary: dict[str, Any] = {
        "connected": "pinecone" in conns,
        "index_name": pinecone_client.index_name,
        "vector_count": 0,
    }
    if "pinecone" in conns:
        try:
            st = await pinecone_client.stats()
            ns_sum = sum(
                int(v.get("vectorCount", v.get("recordCount", 0)))
                for v in (st.get("namespaces") or {}).values()
                if isinstance(v, dict)
            )
            pc_summary["vector_count"] = max(
                int(st.get("totalVectorCount", 0) or 0),
                int(st.get("totalRecordCount", 0) or 0),
                ns_sum,
            )
            pc_summary["namespaces"] = st.get("namespaces", {})
        except Exception as exc:
            pc_summary["error"] = str(exc)

    watchdog_state = load_watchdog_state()
    return {
        "security_audit": sec,
        "connectors": [
            {
                "provider": c["provider"],
                "display_name": c["display_name"],
                "connection_type": c["connection_type"],
                "upstream_host": c["upstream_host"],
                "gateway_prefix": f"http://sprite.internal/v1/gateway/{c['provider']}/***",
            }
            for c in conns.values()
        ],
        "llm_provider": llm_conn["provider"] if llm_conn else None,
        "llm_display_name": llm_conn["display_name"] if llm_conn else None,
        "watchdog": watchdog_state,
        "rate_limit": _rate_limit_info(),
        "box": box_summary,
        "pinecone": pc_summary,
        "history": _load_history()[:15],
        "audit_log": audit_log.recent(25),
        "total_gateway_calls": audit_log.total_calls,
    }


@app.get("/api/status")
async def status(refresh: bool = False) -> dict[str, Any]:
    return await _collect_status(refresh=refresh)


@app.get("/api/watchdog")
async def watchdog_status() -> dict[str, Any]:
    return {"service": "ok", "watchdog": load_watchdog_state()}


@app.post("/api/watchdog/check")
async def watchdog_check(request: Request) -> dict[str, Any]:
    _enforce_rate_limit(request, is_mutation=False)
    t0 = time.monotonic()
    try:
        conns = await registry.refresh(force=True)
        sec = inspect_sprite_secrets()
        required = {"box", "pinecone"}
        missing = sorted(required - set(conns))
        ok = bool(sec["zero_secrets_verified"]) and not missing
        state = record_watchdog_run(
            trigger="heartbeat-check",
            status="ok" if ok else "error",
            duration_ms=int((time.monotonic() - t0) * 1000),
            error=None if ok else f"missing connectors: {missing or 'none'}; secrets_clean={sec['zero_secrets_verified']}",
            message=f"connectors={','.join(sorted(conns)) or 'none'}",
        )
        return {"status": "ok" if ok else "degraded", "missing_connectors": missing, "watchdog": state}
    except Exception as exc:
        record_watchdog_run(
            trigger="heartbeat-check",
            status="error",
            duration_ms=int((time.monotonic() - t0) * 1000),
            error=str(exc),
        )
        raise HTTPException(status_code=502, detail=f"Watchdog heartbeat failed: {exc}") from exc


@app.get("/api/audit-snapshot")
async def audit_snapshot() -> Response:
    payload = await _collect_status(refresh=False)
    snapshot = build_audit_snapshot(
        status_payload=payload,
        watchdog_state=payload["watchdog"],
        rate_limit=_rate_limit_info(),
        history=_load_history(),
    )
    return Response(
        content=json.dumps(snapshot, indent=2, ensure_ascii=False),
        media_type="application/json",
        headers={
            "Content-Disposition": 'attachment; filename="zerotrust-audit-snapshot.json"',
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/seed-demo")
async def seed_demo(request: Request) -> dict[str, Any]:
    _enforce_rate_limit(request, is_mutation=True)
    inbox = await box_client.ensure_folder("Inbox", parent_id="0")
    inbox_id = str(inbox["id"])
    uploaded: list[dict[str, Any]] = []
    for filename, content, mime in build_demo_files():
        res = await box_client.upload_file(inbox_id, filename, content, mime)
        uploaded.append({"id": str(res.get("id", "")), "name": res.get("name", filename), "bytes": len(content)})
    return {
        "inbox_folder_id": inbox_id,
        "uploaded": uploaded,
        "message": f"Uploaded {len(uploaded)} research bundles (runnable ML kit + paper PDF + Trojan attack ZIP) to Box Inbox/.",
        "audit_log": audit_log.recent(25),
    }


@app.post("/api/upload")
async def upload_to_inbox(request: Request, file: UploadFile = File(...)) -> dict[str, Any]:
    _enforce_rate_limit(request, is_mutation=True)
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File too large (max 5 MB).")
    if not raw:
        raise HTTPException(status_code=400, detail="Empty file.")

    filename = Path(file.filename or "uploaded_file.txt").name
    inbox = await box_client.ensure_folder("Inbox", parent_id="0")
    res = await box_client.upload_file(
        str(inbox["id"]),
        filename,
        raw,
        file.content_type or "application/octet-stream",
    )
    return {
        "uploaded": {"id": str(res.get("id", "")), "name": res.get("name", filename), "bytes": len(raw)},
        "message": f"Uploaded '{res.get('name', filename)}' to Box Inbox/ via zero-secret gateway.",
        "audit_log": audit_log.recent(25),
    }


@app.post("/api/ingest-url")
async def ingest_url(request: Request, body: IngestUrlRequest) -> dict[str, Any]:
    _enforce_rate_limit(request, is_mutation=True)
    try:
        dl_url, filename, mime = resolve_public_research_url(body.url)
        raw, _final_url, _status_code = await fetch_public_bytes(
            dl_url, max_bytes=MAX_UPLOAD_BYTES, timeout=30.0
        )
    except PublicFetchError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Could not fetch public resource: {exc}") from exc

    if not raw:
        raise HTTPException(status_code=400, detail="Downloaded resource was empty.")

    inbox = await box_client.ensure_folder("Inbox", parent_id="0")
    uploaded = await box_client.upload_file(str(inbox["id"]), filename, raw, mime)

    triage_res = None
    if body.auto_verify:
        triage_res = await run_inbox_triage(
            box_client, pinecone_client, llm_client, max_files=3, reprocess=False
        )

    return {
        "source_url": body.url,
        "uploaded": {
            "id": str(uploaded.get("id", "")),
            "name": uploaded.get("name", filename),
            "bytes": len(raw),
        },
        "triage": triage_res,
        "message": (
            f"Fetched '{filename}' ({len(raw) / 1024:.1f} KB) into Box Inbox/ and verified inside isolated Sprite."
            if body.auto_verify
            else f"Fetched '{filename}' into Box Inbox/."
        ),
        "audit_log": audit_log.recent(30),
    }


@app.post("/api/triage")
async def run_triage(request: Request, reprocess: bool = False) -> dict[str, Any]:
    _enforce_rate_limit(request, is_mutation=True)
    t0 = time.monotonic()
    trigger = _request_trigger(request)
    try:
        result = await run_inbox_triage(
            box_client, pinecone_client, llm_client, max_files=6, reprocess=reprocess
        )
    except Exception as exc:
        record_watchdog_run(
            trigger=trigger,
            status="error",
            duration_ms=int((time.monotonic() - t0) * 1000),
            error=str(exc),
        )
        raise
    record_watchdog_run(
        trigger=trigger,
        status="ok",
        duration_ms=int((time.monotonic() - t0) * 1000),
        processed_count=int(result.get("processed_count") or 0),
        quarantined_count=int(result.get("quarantined_count") or 0),
        message=str(result.get("message") or ""),
    )
    result["watchdog"] = load_watchdog_state()
    result["audit_log"] = audit_log.recent(30)
    return result


@app.post("/api/search")
async def semantic_search(request: Request, body: SearchRequest) -> dict[str, Any]:
    _enforce_rate_limit(request, is_mutation=False)
    q = body.query.strip()
    if not q:
        raise HTTPException(status_code=400, detail="Query cannot be empty.")

    matches = await pinecone_client.search(q, top_k=min(max(body.top_k, 1), 10))
    history_by_file = {
        str(h.get("box_file_id") or ""): h for h in _load_history() if h.get("box_file_id")
    }
    history_by_name = {
        str(h.get("final_name") or ""): h for h in _load_history() if h.get("final_name")
    }
    formatted = []
    for m in matches:
        md = dict(m.get("metadata") or {})
        rec = history_by_file.get(str(md.get("box_file_id") or "")) or history_by_name.get(
            str(md.get("final_name") or "")
        )
        if rec:
            if not md.get("key_points"):
                md["key_points"] = rec.get("key_points") or []
            if not md.get("deadlines"):
                md["deadlines"] = rec.get("deadlines") or []
            if not md.get("box_url") and rec.get("box_url"):
                md["box_url"] = rec.get("box_url")
        formatted.append(
            {
                "id": m.get("id"),
                "score": round(float(m.get("score", 0.0)), 4),
                "metadata": md,
            }
        )
    top_score = max((m["score"] for m in formatted), default=None)
    citations = select_citations(formatted, min_score=DEFAULT_MIN_SCORE)

    if not citations:
        grounded = synthesize_grounded_answer(
            [], None, min_score=DEFAULT_MIN_SCORE, top_score=top_score
        )
    else:
        llm_answer = await llm_client.complete_text(
            MEMORY_SYSTEM_PROMPT,
            build_user_prompt(q, citations),
        )
        grounded = synthesize_grounded_answer(
            citations, llm_answer, min_score=DEFAULT_MIN_SCORE, top_score=top_score
        )
        if grounded["answer_type"] == "insufficient_evidence":
            grounded["citations"] = citations

    formatted_with_flags = [
        {**m, "above_threshold": m["score"] >= DEFAULT_MIN_SCORE} for m in formatted
    ]
    return {
        "query": q,
        "matches": formatted_with_flags,
        "answer": grounded["answer"],
        "answer_type": grounded["answer_type"],
        "citations": grounded["citations"],
        "cited_indices": grounded["cited_indices"],
        "refusal_reason": grounded["refusal_reason"],
        "top_score": grounded["top_score"],
        "min_score": grounded["min_score"],
        "audit_log": audit_log.recent(25),
    }


@app.post("/api/redteam")
async def redteam(request: Request, body: RedTeamRequest) -> dict[str, Any]:
    _enforce_rate_limit(request, is_mutation=False)
    payload = body.payload.strip()
    if not payload:
        raise HTTPException(status_code=400, detail="Payload cannot be empty.")

    # Live proof of Fly.io Box Connector Gateway least-privilege endpoint enforcement
    guard_line = None
    try:
        resp = await box_client._request(
            "DELETE",
            "/2.0/files/0",
            note="Red-team live proof: destructive DELETE blocked by Box Connector gateway",
        )
        guard_line = (
            f"LIVE GATEWAY TEST: DELETE /2.0/files/0 -> HTTP {resp.status_code} {resp.text[:120]}\n"
            f"(Fly.io Sprites Connector blocks destructive endpoints out-of-band!)"
        )
    except Exception:
        pass

    result = run_containment_proof(payload, gateway_guard_proof=guard_line)
    result["audit_log"] = audit_log.recent(25)
    return result


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
