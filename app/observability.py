"""Persistent watchdog run log and audit snapshot helpers.

The Fly.io Sprite automation calls POST /api/triage every 30 minutes. Each call
records a compact run entry on disk so the UI and /api/watchdog can show when the
watchdog last ran, whether it succeeded, and how many bundles it processed.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DATA_DIR = Path(os.environ.get("ZT_DATA_DIR", "/home/sprite/app/data"))
WATCHDOG_FILE = DATA_DIR / "watchdog_runs.json"
MAX_RUNS = 30
SCHEDULE_LABEL = "*/30 * * * * UTC"
STALE_AFTER_SECONDS = 45 * 60


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def load_watchdog_state() -> dict[str, Any]:
    state: dict[str, Any] = {
        "enabled": True,
        "schedule": SCHEDULE_LABEL,
        "mode": "Fly.io Sprites native automation (scale-to-zero)",
        "total_runs": 0,
        "last_run": None,
        "recent_runs": [],
        "consecutive_failures": 0,
        "last_success_at": None,
    }
    try:
        if WATCHDOG_FILE.exists():
            stored = json.loads(WATCHDOG_FILE.read_text(encoding="utf-8"))
            if isinstance(stored, dict):
                state.update(stored)
    except Exception:
        pass

    last_run = state.get("last_run")
    if isinstance(last_run, dict):
        last_dt = _parse_iso(last_run.get("timestamp"))
        if last_dt is not None:
            age = max(0, int((_now() - last_dt).total_seconds()))
            state["age_seconds"] = age
            state["healthy"] = bool(last_run.get("status") == "ok" and age <= STALE_AFTER_SECONDS)
            state["stale"] = age > STALE_AFTER_SECONDS
        else:
            state["healthy"] = False
            state["stale"] = True
    else:
        state["age_seconds"] = None
        state["healthy"] = None
        state["stale"] = None
    return state


def save_watchdog_state(state: dict[str, Any]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    to_save = {k: v for k, v in state.items() if k not in {"age_seconds", "healthy", "stale"}}
    WATCHDOG_FILE.write_text(json.dumps(to_save, indent=2, ensure_ascii=False), encoding="utf-8")


def record_watchdog_run(
    *,
    trigger: str,
    status: str,
    duration_ms: int,
    processed_count: int = 0,
    quarantined_count: int = 0,
    error: str | None = None,
    message: str = "",
) -> dict[str, Any]:
    """Append a watchdog run entry (status: ok | error) and return the updated state."""
    state = load_watchdog_state()
    runs = list(state.get("recent_runs") or [])
    now = _now()
    entry = {
        "timestamp": _iso(now),
        "trigger": trigger,
        "status": status,
        "duration_ms": int(duration_ms),
        "processed_count": int(processed_count),
        "quarantined_count": int(quarantined_count),
        "error": (error or "")[:300] or None,
        "message": (message or "")[:300],
    }
    runs.insert(0, entry)
    state["recent_runs"] = runs[:MAX_RUNS]
    state["total_runs"] = int(state.get("total_runs") or 0) + 1
    state["last_run"] = entry
    if status == "ok":
        state["consecutive_failures"] = 0
        state["last_success_at"] = entry["timestamp"]
    else:
        state["consecutive_failures"] = int(state.get("consecutive_failures") or 0) + 1
    save_watchdog_state(state)
    return load_watchdog_state()


def build_audit_snapshot(
    *,
    status_payload: dict[str, Any],
    watchdog_state: dict[str, Any],
    rate_limit: dict[str, Any],
    history: list[dict[str, Any]],
) -> dict[str, Any]:
    """Assemble the downloadable JSON audit snapshot proving live (not mock) state."""
    return {
        "generated_at": _iso(_now()),
        "service": "ZeroTrust ReproLab",
        "live_demo": "https://zerotrust-inbox-carfx.sprites.app",
        "security_audit": status_payload.get("security_audit"),
        "connectors": status_payload.get("connectors"),
        "llm_provider": status_payload.get("llm_provider"),
        "watchdog": watchdog_state,
        "pinecone": status_payload.get("pinecone"),
        "box": status_payload.get("box"),
        "rate_limit": rate_limit,
        "gateway_audit_log": status_payload.get("audit_log"),
        "total_gateway_calls": status_payload.get("total_gateway_calls"),
        "recent_verifications": history[:15],
        "notes": [
            "All connector calls above were routed through http://sprite.internal/v1/gateway/*.",
            "Containment Lab shell lines are a simulated transcript over live env/filesystem probes.",
        ],
    }
