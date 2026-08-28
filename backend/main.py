"""
backend/main.py
================
AEGIS-GUARD FastAPI Application Entry Point.

Startup sequence:
  1. Start VelocityGuard background pruner (fast path)
  2. Initialize MySQL connection pool (slow path)
  3. Mount API routers (ingestion, SSE telemetry)
  4. Health check endpoint

Fast-path SLA: <15ms for /ingest endpoint evaluation.
"""

from __future__ import annotations

import time
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.app.core.velocity_guard import velocity_guard, VerdictCode


# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown lifecycle manager."""
    # --- Startup ---
    print("[AEGIS-GUARD] Starting VelocityGuard background pruner...")
    await velocity_guard.start_background_pruner()
    print("[AEGIS-GUARD] System ready. Fast-path SLA: <15ms.")
    yield
    # --- Shutdown ---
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
        "**Slow-path:** async LLM verifier on flagged clusters."
    ),
    version="0.1.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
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
        ...,
        gt=0,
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
    txn_id: Optional[str]
    verdict: str                    # ALLOW | FLAG | BLOCK
    triggered_rules: list[str]
    window_counts: dict[str, int]
    latency_us: int                 # Microseconds taken inside velocity_guard.evaluate()
    total_wall_us: int              # Total endpoint wall-clock time in microseconds
    flagged_for_llm: bool           # True when pushed to async LLM verification queue


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/health", tags=["ops"])
async def health() -> dict:
    """Health check — returns current VelocityGuard metrics snapshot."""
    return {
        "status": "ok",
        "service": "aegis-guard",
        "velocity_guard": velocity_guard.get_metrics(),
    }


@app.post(
    "/api/v1/transaction/evaluate",
    response_model=TransactionEvaluateResponse,
    tags=["fast-path"],
    summary="Evaluate a transaction against velocity guard rules",
    description=(
        "**Fast path — <15ms SLA.**\n\n"
        "Passes the transaction through all in-memory sliding window velocity rules. "
        "Returns a verdict of `ALLOW`, `FLAG`, or `BLOCK`. "
        "Flagged transactions are queued for out-of-band LLM verification (not blocking)."
    ),
)
async def evaluate_transaction(request: TransactionEvaluateRequest) -> TransactionEvaluateResponse:
    """
    Core evaluation endpoint.

    INVARIANT: No LLM calls, no DB I/O, no network calls happen here.
    Everything is in-memory. This must return in <15ms p99.
    """
    wall_start_us = time.monotonic_ns() // 1_000

    verdict = velocity_guard.evaluate(
        card_bin_hash=request.card_bin_hash,
        device_fp=request.device_fp,
        ip_address=request.ip_address,
        amount_inr=request.amount_inr,
    )

    flagged_for_llm = verdict.verdict in (VerdictCode.FLAG, VerdictCode.BLOCK)

    # TODO: push flagged clusters to async LLM queue (Step 3)
    # if flagged_for_llm:
    #     await llm_queue.put(request.dict())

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
    summary="Real-time VelocityGuard metrics snapshot",
)
async def guard_metrics() -> dict:
    """Return current velocity guard counters and active keyspace size."""
    return velocity_guard.get_metrics()
