"""
backend/main.py
================
AEGIS-GUARD FastAPI Application Entry Point (Phase 2).

Startup sequence:
  1. Instantiate module-level asyncio.Queue slow-path handoff.
  2. Start VelocityGuard background pruner.
  3. Mount API routers (ingest, SSE telemetry stream, metrics).
  4. Health check endpoint.

Fast-path SLA: <15ms for /api/v1/transaction/evaluate.
SSE stream:    GET /api/v1/guard/stream pushes telemetry every 500ms.
Slow path:     FLAG verdicts pushed to asyncio.Queue via BackgroundTask
               AFTER HTTP response is sent -- zero latency impact.
"""

from __future__ import annotations

import asyncio
import json
import time
from contextlib import asynccontextmanager
from typing import AsyncGenerator, Optional

from fastapi import BackgroundTasks, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from backend.app.core.velocity_guard import velocity_guard, VerdictCode


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown lifecycle manager."""
    print("[AEGIS-GUARD] Starting VelocityGuard background pruner...")
    await velocity_guard.start_background_pruner()
    print("[AEGIS-GUARD] System ready. Fast-path SLA: <15ms.")
    yield
    print("[AEGIS-GUARD] Shutting down...")
    await velocity_guard.stop_background_pruner()


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="AEGIS-GUARD",
    description=(
        "High-throughput Abuse-Ring and Carding Sentinel.\n\n"
        "**Fast-path:** in-memory sliding windows (<15ms).\n\n"
        "**SSE stream:** GET /api/v1/guard/stream pushes metrics every 500ms.\n\n"
        "**Slow-path:** FLAG verdicts queued via asyncio.Queue for Phase-3 "
        "agentic verifier."
    ),
    version="0.2.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS: allow Vite dev server (5173) and any other local frontend port
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    # Must explicitly include Cache-Control for SSE to work through some proxies
    allow_headers=["*", "Cache-Control", "X-Accel-Buffering"],
)


# ---------------------------------------------------------------------------
# Request / Response schemas
# ---------------------------------------------------------------------------

class TransactionEvaluateRequest(BaseModel):
    """Incoming transaction payload for fast-path velocity evaluation."""
    card_bin_hash: str = Field(
        ...,
        description="SHA-256 prefix (first 16 hex chars) of the card BIN.",
        examples=["3ad5e0aaab0b2f3a"],
    )
    device_fp: str = Field(
        ...,
        description="Device fingerprint token.",
        examples=["dev_l00042"],
    )
    ip_address: str = Field(
        ...,
        description="Raw IPv4 address of the requestor.",
        examples=["10.12.34.56"],
    )
    amount_inr: float = Field(
        ..., gt=0,
        description="Transaction amount in Indian Rupees.",
        examples=[499.0],
    )
    txn_id: Optional[str] = Field(
        default=None,
        description="Optional caller-supplied transaction ID for correlation.",
        examples=["txn_abc123"],
    )


class TransactionEvaluateResponse(BaseModel):
    """Fast-path verdict returned to the caller within <15ms."""
    txn_id:           Optional[str]
    verdict:          str                # ALLOW | FLAG | BLOCK
    triggered_rules:  list[str]
    window_counts:    dict[str, int]
    latency_us:       int                # Microseconds inside velocity_guard.evaluate()
    total_wall_us:    int                # Total endpoint wall-clock time
    flagged_for_llm:  bool               # True when pushed to slow-path queue


# ---------------------------------------------------------------------------
# Slow-path background task
# ---------------------------------------------------------------------------

async def _enqueue_slow_path(payload: dict) -> None:
    """
    Background task: enqueues a flagged payload into the slow-path queue.

    This is scheduled as a FastAPI BackgroundTask, meaning it runs AFTER
    the HTTP response has already been sent to the client.
    Therefore it adds ZERO latency to the fast-path SLA.

    Uses velocity_guard.enqueue_flagged_payload() which internally calls
    asyncio.Queue.put_nowait() -- non-blocking even within the async context.
    """
    enqueued = await velocity_guard.enqueue_flagged_payload(payload)
    if not enqueued:
        # Queue full -- log for alerting; Phase-3 consumer needs scaling
        print(
            f"[AEGIS-GUARD] SLOW_PATH_QUEUE_FULL: dropped payload for "
            f"txn_id={payload.get('txn_id')} -- Phase-3 consumer lagging"
        )


# ---------------------------------------------------------------------------
# SSE telemetry generator
# ---------------------------------------------------------------------------

async def _sse_metrics_generator() -> AsyncGenerator[str, None]:
    """
    Infinite async generator that yields an SSE event every 500ms.

    Payload: JSON-encoded snapshot of velocity_guard.get_metrics() plus a
    server timestamp. Reads ONLY from in-process RAM counters -- zero DB,
    zero network.

    SSE format:
        data: <json>\n\n

    The double newline is the SSE spec boundary between events.
    The frontend EventSource API parses this natively.
    """
    while True:
        metrics = velocity_guard.get_metrics()
        metrics["server_ts"] = time.time()           # Unix epoch for client clock sync
        payload = json.dumps(metrics, separators=(",", ":"))
        yield f"data: {payload}\n\n"
        await asyncio.sleep(0.5)                     # 500ms cadence


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/health", tags=["ops"])
async def health() -> dict:
    """Health check -- returns current VelocityGuard metrics snapshot."""
    return {
        "status":         "ok",
        "service":        "aegis-guard",
        "version":        "0.2.0",
        "velocity_guard": velocity_guard.get_metrics(),
    }


@app.get(
    "/api/v1/guard/stream",
    tags=["telemetry"],
    summary="Real-time SSE telemetry stream (500ms cadence)",
    description=(
        "Server-Sent Events stream that pushes a JSON metrics snapshot every "
        "500ms directly from VelocityGuard RAM counters.\n\n"
        "**No polling needed.** Connect with `EventSource('/api/v1/guard/stream')` "
        "in the React frontend. The stream runs indefinitely; the browser "
        "auto-reconnects on disconnect.\n\n"
        "Payload fields: `total_evaluated`, `total_flagged`, `total_blocked`, "
        "`flag_rate`, `block_rate`, `active_keys`, `slow_path_queue_depth`, "
        "`rule_hit_counts`, `server_ts`."
    ),
)
async def guard_stream():
    """
    SSE endpoint: replaces the 1-second polling loop in the React dashboard.

    Response headers:
      Content-Type: text/event-stream
      Cache-Control: no-cache
      X-Accel-Buffering: no   (disables Nginx buffering for streaming)

    CORS: already configured at app level to allow localhost:5173.
    The browser EventSource connects with GET and the server holds the
    connection open, pushing newline-delimited SSE events.
    """
    return StreamingResponse(
        _sse_metrics_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control":    "no-cache",
            "X-Accel-Buffering": "no",    # critical: disables Nginx response buffering
            "Connection":       "keep-alive",
        },
    )


@app.post(
    "/api/v1/transaction/evaluate",
    response_model=TransactionEvaluateResponse,
    tags=["fast-path"],
    summary="Evaluate a transaction against velocity guard rules",
    description=(
        "**Fast path -- <15ms SLA.**\n\n"
        "Passes the transaction through all in-memory sliding window velocity "
        "rules. Returns a verdict of `ALLOW`, `FLAG`, or `BLOCK`.\n\n"
        "If verdict is `FLAG`, the payload is enqueued into the async slow-path "
        "queue via a FastAPI `BackgroundTask` AFTER the response is sent -- "
        "adding zero latency to this endpoint."
    ),
)
async def evaluate_transaction(
    request: TransactionEvaluateRequest,
    background_tasks: BackgroundTasks,
) -> TransactionEvaluateResponse:
    """
    Core evaluation endpoint.

    INVARIANT: No LLM calls, no DB I/O, no network calls happen here.
    Everything is in-memory. Must return in <15ms p99.

    Slow-path handoff:
      If verdict == FLAG, we schedule _enqueue_slow_path() as a BackgroundTask.
      FastAPI runs BackgroundTasks AFTER the response is sent -- the client
      receives its 200 OK before the queue put() even executes. This is the
      canonical FastAPI fire-and-forget pattern.
    """
    wall_start_us = time.monotonic_ns() // 1_000

    verdict = velocity_guard.evaluate(
        card_bin_hash=request.card_bin_hash,
        device_fp=request.device_fp,
        ip_address=request.ip_address,
        amount_inr=request.amount_inr,
    )

    flagged_for_llm = (verdict.verdict == VerdictCode.FLAG)

    # Slow-path handoff: fire-and-forget AFTER response is returned
    if flagged_for_llm:
        slow_path_payload = {
            "txn_id":          request.txn_id,
            "card_bin_hash":   request.card_bin_hash,
            "device_fp":       request.device_fp,
            "ip_address":      request.ip_address,
            "amount_inr":      request.amount_inr,
            "triggered_rules": verdict.triggered_rules,
            "window_counts":   verdict.window_counts,
            "composite_key":   verdict.composite_key,
            "enqueued_at":     time.time(),
        }
        # schedule() registers the coroutine; FastAPI runs it post-response
        background_tasks.add_task(_enqueue_slow_path, slow_path_payload)

    wall_us = (time.monotonic_ns() // 1_000) - wall_start_us

    return TransactionEvaluateResponse(
        txn_id=request.txn_id,
        verdict=verdict.verdict.value,
        triggered_rules=verdict.triggered_rules,
        window_counts=verdict.window_counts,
        latency_us=verdict.latency_us,
        total_wall_us=wall_us,
        flagged_for_llm=flagged_for_llm,
    )


@app.get(
    "/api/v1/guard/metrics",
    tags=["ops"],
    summary="One-shot VelocityGuard metrics snapshot",
    description=(
        "Single JSON snapshot of current guard counters. "
        "Use the SSE stream endpoint `/api/v1/guard/stream` for real-time push."
    ),
)
async def guard_metrics() -> dict:
    """Return current velocity guard counters and active keyspace size."""
    return velocity_guard.get_metrics()


@app.get(
    "/api/v1/guard/slow-path/drain",
    tags=["slow-path"],
    summary="Drain the slow-path FLAG queue (Phase-3 consumer endpoint)",
    description=(
        "Returns all currently buffered FLAG payloads from the async queue "
        "and clears them. Used by the Phase-3 agentic verifier to batch-process "
        "suspicious clusters. Non-blocking -- returns immediately with whatever "
        "is in the queue at the moment of the call."
    ),
)
async def drain_slow_path() -> dict:
    """Drain slow-path queue. Called by Phase-3 consumer."""
    payloads = await velocity_guard.drain_slow_path_queue()
    return {
        "drained":        len(payloads),
        "queue_depth_now": velocity_guard.slow_path_queue_depth,
        "payloads":        payloads,
    }
