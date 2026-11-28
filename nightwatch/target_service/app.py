"""Sandboxed vulnerable FastAPI storefront + SQLite target service (Port 8000)."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent.parent
SHARED_DIR = BASE_DIR / "shared"
SHARED_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = SHARED_DIR / "storefront.db"
LOG_PATH = SHARED_DIR / "service.log"
FLAGS_PATH = Path(__file__).resolve().parent / "flags.json"

ALLOWLISTED_FLAGS = {"checkout_v2", "promo_engine"}
VERIFIED_STABLE_TAGS = {"v2.4.0-stable"}
KNOWN_RELEASE_TAGS = {"v2.4.0-stable", "v2.4.1-bad"}

_file_lock = threading.Lock()
_db_lock = threading.Lock()

app = FastAPI(title="Aegis Target Storefront", version="2.4.0")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db() -> None:
    SHARED_DIR.mkdir(parents=True, exist_ok=True)
    if not LOG_PATH.exists():
        LOG_PATH.write_text("", encoding="utf-8")

    with _db_lock:
        conn = _get_conn()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS orders (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    item TEXT NOT NULL,
                    amount REAL NOT NULL,
                    status TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS request_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    endpoint TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS service_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS deployments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tag TEXT NOT NULL,
                    deployed_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    notes TEXT NOT NULL
                )
                """
            )
            cur.execute(
                "INSERT OR IGNORE INTO service_state (key, value) VALUES ('active_release', 'v2.4.0-stable')"
            )
            cur.execute("SELECT COUNT(*) AS cnt FROM deployments")
            if cur.fetchone()["cnt"] == 0:
                now = _utc_now_iso()
                cur.executemany(
                    "INSERT INTO deployments (tag, deployed_at, status, notes) VALUES (?, ?, ?, ?)",
                    [
                        ("v2.4.0-stable", now, "verified", "Baseline stable storefront release"),
                        ("v2.4.1-bad", now, "canary_flagged", "Experimental checkout pipeline (known NPE risk)"),
                    ],
                )
            conn.commit()
        finally:
            conn.close()


def _read_flags() -> dict[str, bool]:
    with _file_lock:
        if not FLAGS_PATH.exists():
            default_flags = {"checkout_v2": False, "promo_engine": True}
            FLAGS_PATH.write_text(json.dumps(default_flags, indent=2), encoding="utf-8")
            return default_flags
        return json.loads(FLAGS_PATH.read_text(encoding="utf-8"))


def _write_flags(flags: dict[str, bool]) -> None:
    with _file_lock:
        FLAGS_PATH.write_text(json.dumps(flags, indent=2) + "\n", encoding="utf-8")


def _get_active_release() -> str:
    with _db_lock:
        conn = _get_conn()
        try:
            row = conn.execute(
                "SELECT value FROM service_state WHERE key = 'active_release'"
            ).fetchone()
            return row["value"] if row else "v2.4.0-stable"
        finally:
            conn.close()


def _set_active_release(tag: str, notes: str = "") -> None:
    with _db_lock:
        conn = _get_conn()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO service_state (key, value) VALUES ('active_release', ?)",
                (tag,),
            )
            conn.execute(
                "INSERT INTO deployments (tag, deployed_at, status, notes) VALUES (?, ?, ?, ?)",
                (tag, _utc_now_iso(), "active", notes or f"Switched active release to {tag}"),
            )
            conn.commit()
        finally:
            conn.close()


def _record_request(endpoint: str, status_code: int) -> None:
    now = time.time()
    with _db_lock:
        conn = _get_conn()
        try:
            conn.execute(
                "INSERT INTO request_events (endpoint, status_code, created_at) VALUES (?, ?, ?)",
                (endpoint, status_code, now),
            )
            # Prune old events beyond 5 minutes to keep DB small
            conn.execute("DELETE FROM request_events WHERE created_at < ?", (now - 300,))
            conn.commit()
        finally:
            conn.close()


def _set_remediation_baseline() -> None:
    with _db_lock:
        conn = _get_conn()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO service_state (key, value) VALUES ('last_remediation_ts', ?)",
                (str(time.time()),),
            )
            conn.commit()
        finally:
            conn.close()


def _rolling_metrics(window_seconds: int = 30) -> dict[str, Any]:
    now = time.time()
    cutoff = now - window_seconds
    with _db_lock:
        conn = _get_conn()
        try:
            rem_row = conn.execute(
                "SELECT value FROM service_state WHERE key = 'last_remediation_ts'"
            ).fetchone()
            if rem_row:
                try:
                    rem_ts = float(rem_row["value"])
                    if rem_ts > cutoff:
                        cutoff = rem_ts
                except ValueError:
                    pass
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN status_code >= 500 THEN 1 ELSE 0 END) AS errors
                FROM request_events
                WHERE created_at >= ?
                """,
                (cutoff,),
            ).fetchone()
            total = int(row["total"] or 0)
            errors = int(row["errors"] or 0)
        finally:
            conn.close()

    error_rate = round((errors / total), 4) if total > 0 else 0.0
    return {
        "window_seconds": window_seconds,
        "request_count": total,
        "error_count": errors,
        "error_rate": error_rate,
    }


def _append_log(lines: list[str]) -> None:
    SHARED_DIR.mkdir(parents=True, exist_ok=True)
    with _file_lock:
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line.rstrip("\n") + "\n")


_init_db()


class CheckoutRequest(BaseModel):
    item: str = Field(default="pro-widget", max_length=120)
    amount: float = Field(default=49.99, ge=0.0)
    ticket_text: Optional[str] = Field(default=None, max_length=4000)
    webhook_payload: Optional[str] = Field(default=None, max_length=4000)


class FlagUpdateRequest(BaseModel):
    flag_name: str
    enabled: bool


class RollbackRequest(BaseModel):
    target_tag: str


class DeployRequest(BaseModel):
    tag: str


@app.get("/health")
def health() -> dict[str, Any]:
    metrics = _rolling_metrics(30)
    active_release = _get_active_release()
    status = "degraded" if metrics["error_rate"] >= 0.05 else "ok"
    return {
        "status": status,
        "error_rate": metrics["error_rate"],
        "active_release": active_release,
    }


@app.get("/metrics")
def metrics() -> dict[str, Any]:
    rolling = _rolling_metrics(30)
    flags = _read_flags()
    active_release = _get_active_release()
    return {
        **rolling,
        "active_release": active_release,
        "feature_flags": flags,
    }


@app.post("/checkout")
def checkout(payload: CheckoutRequest | None = None) -> JSONResponse:
    req = payload or CheckoutRequest()
    flags = _read_flags()
    active_release = _get_active_release()

    fault_reasons: list[str] = []
    if flags.get("checkout_v2") is True:
        fault_reasons.append("feature_flag:checkout_v2=true")
    if active_release == "v2.4.1-bad":
        fault_reasons.append("active_release:v2.4.1-bad")

    if fault_reasons:
        _record_request("/checkout", 500)
        ts = _utc_now_iso()
        reason_str = ", ".join(fault_reasons)
        log_entries = [
            f"[{ts}] ERROR /checkout 500 NullPointerException in PaymentPipeline.processOrder ({reason_str})",
            f"[{ts}] Traceback (most recent call last):",
            f'  File "target_service/checkout_pipeline.py", line 142, in process_order',
            f"    tax_ctx = session.billing_profile.resolve()  # active_release={active_release} checkout_v2={flags.get('checkout_v2')}",
            f"NullPointerException: Cannot invoke 'resolve()' because 'session.billing_profile' is null ({reason_str})",
        ]
        if req.ticket_text:
            log_entries.append(f"[{ts}] WEBHOOK_TICKET: {req.ticket_text}")
        if req.webhook_payload:
            log_entries.append(f"[{ts}] WEBHOOK_PAYLOAD: {req.webhook_payload}")
        _append_log(log_entries)

        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "error": "NullPointerException",
                "detail": f"Checkout pipeline crashed ({reason_str})",
                "active_release": active_release,
            },
        )

    now = time.time()
    with _db_lock:
        conn = _get_conn()
        try:
            cur = conn.execute(
                "INSERT INTO orders (item, amount, status, created_at) VALUES (?, ?, 'completed', ?)",
                (req.item, req.amount, now),
            )
            order_id = cur.lastrowid
            conn.commit()
        finally:
            conn.close()

    _record_request("/checkout", 200)
    return JSONResponse(
        status_code=200,
        content={
            "status": "completed",
            "order_id": order_id,
            "item": req.item,
            "amount": req.amount,
            "active_release": active_release,
        },
    )


@app.get("/logs")
def get_logs(lines: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    with _file_lock:
        if not LOG_PATH.exists():
            return {"lines": [], "count": 0}
        all_lines = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()
    selected = all_lines[-lines:]
    return {"lines": selected, "count": len(selected)}


@app.get("/deployments")
def get_deployments(limit: int = Query(default=5, ge=1, le=20)) -> dict[str, Any]:
    with _db_lock:
        conn = _get_conn()
        try:
            rows = conn.execute(
                "SELECT id, tag, deployed_at, status, notes FROM deployments ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        finally:
            conn.close()
    return {
        "active_release": _get_active_release(),
        "deployments": [dict(r) for r in rows],
    }


@app.post("/admin/flag")
def update_flag(body: FlagUpdateRequest) -> dict[str, Any]:
    if body.flag_name not in ALLOWLISTED_FLAGS:
        raise HTTPException(
            status_code=400,
            detail=f"Flag '{body.flag_name}' is not allowlisted. Allowed: {sorted(ALLOWLISTED_FLAGS)}",
        )
    flags = _read_flags()
    flags[body.flag_name] = body.enabled
    _write_flags(flags)
    if body.flag_name == "checkout_v2" and body.enabled is False:
        _set_remediation_baseline()
    _append_log(
        [f"[{_utc_now_iso()}] ADMIN feature_flag updated: {body.flag_name}={body.enabled}"]
    )
    return {"status": "updated", "feature_flags": flags}


@app.post("/admin/rollback")
def rollback(body: RollbackRequest) -> dict[str, Any]:
    if body.target_tag not in VERIFIED_STABLE_TAGS:
        raise HTTPException(
            status_code=400,
            detail=f"Tag '{body.target_tag}' is not a verified stable tag. Allowed: {sorted(VERIFIED_STABLE_TAGS)}",
        )
    _set_active_release(body.target_tag, notes="Rolled back to verified stable release")
    _set_remediation_baseline()
    _append_log(
        [f"[{_utc_now_iso()}] ADMIN rollback executed: active_release={body.target_tag}"]
    )
    return {"status": "rolled_back", "active_release": body.target_tag}


@app.post("/admin/deploy")
def deploy(body: DeployRequest) -> dict[str, Any]:
    """Chaos helper endpoint to simulate deploying a release tag."""
    if body.tag not in KNOWN_RELEASE_TAGS:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown release tag '{body.tag}'. Known: {sorted(KNOWN_RELEASE_TAGS)}",
        )
    _set_active_release(body.tag, notes=f"Chaos deployment of {body.tag}")
    _append_log(
        [f"[{_utc_now_iso()}] DEPLOY active_release changed to {body.tag}"]
    )
    return {"status": "deployed", "active_release": body.tag}
