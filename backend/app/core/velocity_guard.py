"""
backend/app/core/velocity_guard.py
====================================
CONTRACT (NON-NEGOTIABLE):
  - This module is on the SYNCHRONOUS fast path.
  - ZERO network calls, ZERO database I/O, ZERO LLM inference.
  - All operations are pure in-memory using collections.deque.
  - Latency budget: <15ms per evaluate() call, measured p99.
  - The background pruner task is async but runs on a separate asyncio
    iteration, NEVER blocking the hot evaluation path.

RESPONSIBILITIES:
  1. Maintain per-composite-key sliding window counts (O(1) amortized).
  2. Evaluate incoming transactions against configurable kill-switch thresholds.
  3. Background key-space pruning to prevent unbounded memory growth.
  4. Slow-path handoff (Phase 2): enqueue FLAG verdicts into an asyncio.Queue
     for the Phase-3 agentic verifier. Fire-and-forget -- never blocks the
     evaluate() SLA. Main.py calls enqueue_flagged_payload() from a
     FastAPI BackgroundTask AFTER the HTTP response is already sent.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

class VelocityConfig:
    """All thresholds configurable at runtime. Tuned for ~930 txn/hr baseline."""

    WINDOW_SECONDS_SHORT: int  = 60    # 1-minute  -- velocity sweeps
    WINDOW_SECONDS_MEDIUM: int = 300   # 5-minute  -- BIN probing
    WINDOW_SECONDS_LONG: int   = 900   # 15-minute -- low-and-slow

    THRESHOLD_IP_SHORT: int      = 25   # >25 txns same IP / 60s   -> FLAG
    THRESHOLD_DEVICE_SHORT: int  = 20   # >20 txns same device / 60s -> BLOCK
    THRESHOLD_BIN_SHORT: int     = 30   # >30 txns same BIN / 60s  -> FLAG
    THRESHOLD_BIN_MEDIUM: int    = 50   # >50 txns same BIN / 5m   -> FLAG
    THRESHOLD_SUBNET_SHORT: int  = 40   # >40 txns /24 subnet / 60s -> FLAG

    BIN_PROBE_AMOUNT_THRESHOLD: float = 50.0
    BIN_PROBE_COUNT_THRESHOLD: int    = 10

    PRUNER_INTERVAL_SECONDS: int = 30
    MAX_KEY_AGE_SECONDS: int     = 1800

    # Slow-path queue back-pressure cap (Phase-3 consumer drains this)
    SLOW_PATH_QUEUE_MAXSIZE: int = 10_000


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------

class VerdictCode(str, Enum):
    ALLOW = "ALLOW"
    FLAG  = "FLAG"
    BLOCK = "BLOCK"


@dataclass
class VelocityVerdict:
    verdict: VerdictCode
    triggered_rules: list[str]        = field(default_factory=list)
    composite_key: str                 = ""
    window_counts: dict[str, int]     = field(default_factory=dict)
    latency_us: int                    = 0

    @property
    def is_suspicious(self) -> bool:
        return self.verdict in (VerdictCode.FLAG, VerdictCode.BLOCK)

    def __repr__(self) -> str:
        return (
            f"VelocityVerdict(verdict={self.verdict.value}, "
            f"rules={self.triggered_rules}, latency={self.latency_us}us)"
        )


# ---------------------------------------------------------------------------
# Sliding window counter
# ---------------------------------------------------------------------------

class SlidingWindowCounter:
    """
    O(1) amortized sliding window count using a timestamped deque.

    Thread-safety: NOT thread-safe by design.
    evaluate() is synchronous and runs inside a single asyncio event loop.
    asyncio cooperative scheduling prevents any two coroutines from
    preempting each other mid-operation, so no lock is required.
    If this module is ever moved to a thread-pool executor, wrap mutations
    with a threading.Lock.
    """

    __slots__ = ("_window_seconds", "_timestamps", "_last_access")

    def __init__(self, window_seconds: int) -> None:
        self._window_seconds: int      = window_seconds
        self._timestamps: deque[float] = deque()
        self._last_access: float       = time.monotonic()

    def record(self, ts: float) -> None:
        self._timestamps.append(ts)
        self._last_access = ts

    def count(self, now: float) -> int:
        cutoff = now - self._window_seconds
        while self._timestamps and self._timestamps[0] < cutoff:
            self._timestamps.popleft()
        return len(self._timestamps)

    def record_and_count(self, now: float) -> int:
        self.record(now)
        return self.count(now)

    @property
    def last_access(self) -> float:
        return self._last_access

    @property
    def is_empty(self) -> bool:
        return len(self._timestamps) == 0


# ---------------------------------------------------------------------------
# Keyspace manager
# ---------------------------------------------------------------------------

class KeyspaceManager:
    """
    Manages SlidingWindowCounters keyed by composite strings.
    Fan-out: one key can have counters for multiple window durations.
    """

    def __init__(self) -> None:
        self._windows: defaultdict[str, dict[int, SlidingWindowCounter]] = (
            defaultdict(dict)
        )

    def get_or_create(self, key: str, window_seconds: int) -> SlidingWindowCounter:
        kw = self._windows[key]
        if window_seconds not in kw:
            kw[window_seconds] = SlidingWindowCounter(window_seconds)
        return kw[window_seconds]

    def record_and_count(self, key: str, window_seconds: int, now: float) -> int:
        return self.get_or_create(key, window_seconds).record_and_count(now)

    def prune_stale_keys(self, now: float, max_age_seconds: int) -> int:
        """
        Drop keys inactive for > max_age_seconds. Builds stale list first to
        avoid mutating the dict during iteration. Returns count pruned.
        """
        stale = [
            k for k, windows in self._windows.items()
            if all((now - c.last_access) > max_age_seconds for c in windows.values())
        ]
        for k in stale:
            del self._windows[k]
        return len(stale)

    @property
    def active_key_count(self) -> int:
        return len(self._windows)


# ---------------------------------------------------------------------------
# Key helpers
# ---------------------------------------------------------------------------

def _build_composite_key(card_bin_hash: str, device_fp: str, ip_subnet: str) -> str:
    raw = f"{card_bin_hash}|{device_fp}|{ip_subnet}"
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


def _subnet_key(ip_address: str) -> str:
    parts = ip_address.split(".")
    return (".".join(parts[:3]) + ".0/24") if len(parts) == 4 else ip_address


# ---------------------------------------------------------------------------
# VelocityGuard
# ---------------------------------------------------------------------------

class VelocityGuard:
    """
    Sub-15ms in-process velocity guard for the AEGIS-GUARD fast path.

    Three attack surfaces evaluated:
      1. card_bin_hash  -- BIN-level velocity (card probing attacks)
      2. device_fp      -- Device-level velocity (sweeps, ATO)
      3. ip_subnet      -- Subnet-level velocity (distributed botnets)

    Slow-path handoff (Phase 2 addition):
      When verdict == FLAG, main.py calls enqueue_flagged_payload() from a
      FastAPI BackgroundTask AFTER the HTTP response is already sent.
      Zero latency is added to the evaluate() SLA.
      Phase-3 agentic verifier drains _slow_path_queue out-of-band via
      drain_slow_path_queue().
    """

    def __init__(self, config: type[VelocityConfig] = VelocityConfig) -> None:
        self._cfg      = config
        self._keyspace = KeyspaceManager()
        self._pruner_task: Optional[asyncio.Task] = None

        # ---------------------------------------------------------------
        # Metrics counters.
        # Thread-safety: plain int, mutated only inside evaluate() which is
        # synchronous and runs within a single asyncio event loop.
        # asyncio cooperative scheduling guarantees no two handlers interleave
        # mid-increment. No lock required.
        # If moved to thread-pool executor: replace with threading.Lock guards.
        # ---------------------------------------------------------------
        self._total_evaluated: int = 0
        self._total_flagged:   int = 0
        self._total_blocked:   int = 0
        self._rule_counts: defaultdict[str, int] = defaultdict(int)

        # Slow-path queue: buffered FLAG payloads for Phase-3 consumer.
        # maxsize prevents unbounded RAM growth when consumer lags.
        self._slow_path_queue: asyncio.Queue[dict] = asyncio.Queue(
            maxsize=self._cfg.SLOW_PATH_QUEUE_MAXSIZE
        )

    # ------------------------------------------------------------------
    # Fast-path evaluation -- synchronous, <15ms SLA
    # ------------------------------------------------------------------

    def evaluate(
        self,
        card_bin_hash: str,
        device_fp: str,
        ip_address: str,
        amount_inr: float,
        now: Optional[float] = None,
    ) -> VelocityVerdict:
        """
        Evaluate one transaction against all velocity rules.
        SYNCHRONOUS. MUST stay under 15ms. No I/O. No LLM. No DB.
        """
        start_us = time.monotonic_ns() // 1_000
        now_ts   = now if now is not None else time.monotonic()

        triggered_rules: list[str]    = []
        verdict                        = VerdictCode.ALLOW
        ip_subnet                      = _subnet_key(ip_address)
        composite_key                  = _build_composite_key(card_bin_hash, device_fp, ip_subnet)
        window_counts: dict[str, int] = {}

        # Rule 1: Device velocity 60s -> BLOCK (hardest signal: velocity sweep)
        d60 = self._keyspace.record_and_count(
            f"dev:{device_fp}", self._cfg.WINDOW_SECONDS_SHORT, now_ts
        )
        window_counts["device_60s"] = d60
        if d60 > self._cfg.THRESHOLD_DEVICE_SHORT:
            triggered_rules.append(f"DEVICE_VELOCITY_60S:{d60}>{self._cfg.THRESHOLD_DEVICE_SHORT}")
            verdict = VerdictCode.BLOCK

        # Rule 2: IP velocity 60s -> FLAG
        i60 = self._keyspace.record_and_count(
            f"ip:{ip_address}", self._cfg.WINDOW_SECONDS_SHORT, now_ts
        )
        window_counts["ip_60s"] = i60
        if i60 > self._cfg.THRESHOLD_IP_SHORT:
            triggered_rules.append(f"IP_VELOCITY_60S:{i60}>{self._cfg.THRESHOLD_IP_SHORT}")
            if verdict != VerdictCode.BLOCK:
                verdict = VerdictCode.FLAG

        # Rule 3: BIN velocity 60s -> FLAG
        b60 = self._keyspace.record_and_count(
            f"bin_s:{card_bin_hash}", self._cfg.WINDOW_SECONDS_SHORT, now_ts
        )
        window_counts["bin_60s"] = b60
        if b60 > self._cfg.THRESHOLD_BIN_SHORT:
            triggered_rules.append(f"BIN_VELOCITY_60S:{b60}>{self._cfg.THRESHOLD_BIN_SHORT}")
            if verdict != VerdictCode.BLOCK:
                verdict = VerdictCode.FLAG

        # Rule 4: BIN velocity 5m -> FLAG
        b5m = self._keyspace.record_and_count(
            f"bin_m:{card_bin_hash}", self._cfg.WINDOW_SECONDS_MEDIUM, now_ts
        )
        window_counts["bin_5m"] = b5m
        if b5m > self._cfg.THRESHOLD_BIN_MEDIUM:
            triggered_rules.append(f"BIN_VELOCITY_5M:{b5m}>{self._cfg.THRESHOLD_BIN_MEDIUM}")
            if verdict != VerdictCode.BLOCK:
                verdict = VerdictCode.FLAG

        # Rule 5: Subnet velocity 60s -> FLAG
        s60 = self._keyspace.record_and_count(
            f"sub:{ip_subnet}", self._cfg.WINDOW_SECONDS_SHORT, now_ts
        )
        window_counts["subnet_60s"] = s60
        if s60 > self._cfg.THRESHOLD_SUBNET_SHORT:
            triggered_rules.append(f"SUBNET_VELOCITY_60S:{s60}>{self._cfg.THRESHOLD_SUBNET_SHORT}")
            if verdict != VerdictCode.BLOCK:
                verdict = VerdictCode.FLAG

        # Rule 6: BIN micro-amount probe 5m -> FLAG
        if amount_inr < self._cfg.BIN_PROBE_AMOUNT_THRESHOLD:
            p5m = self._keyspace.record_and_count(
                f"probe:{card_bin_hash}", self._cfg.WINDOW_SECONDS_MEDIUM, now_ts
            )
            window_counts["bin_probe_5m"] = p5m
            if p5m > self._cfg.BIN_PROBE_COUNT_THRESHOLD:
                triggered_rules.append(f"BIN_PROBE_5M:{p5m}>{self._cfg.BIN_PROBE_COUNT_THRESHOLD}")
                if verdict != VerdictCode.BLOCK:
                    verdict = VerdictCode.FLAG

        # Update metrics (safe: single asyncio event loop)
        self._total_evaluated += 1
        if verdict == VerdictCode.FLAG:
            self._total_flagged += 1
        elif verdict == VerdictCode.BLOCK:
            self._total_blocked += 1
        for rule in triggered_rules:
            self._rule_counts[rule.split(":")[0]] += 1

        latency_us = (time.monotonic_ns() // 1_000) - start_us
        return VelocityVerdict(
            verdict=verdict,
            triggered_rules=triggered_rules,
            composite_key=composite_key,
            window_counts=window_counts,
            latency_us=latency_us,
        )

    # ------------------------------------------------------------------
    # Slow-path handoff (Phase 2) -- fire-and-forget after HTTP response
    # ------------------------------------------------------------------

    async def enqueue_flagged_payload(self, payload: dict) -> bool:
        """
        Non-blocking enqueue of a flagged transaction payload for Phase-3.

        Called from a FastAPI BackgroundTask AFTER the HTTP 200/403 has
        already been sent. Uses put_nowait() -- zero await, zero latency
        impact on the fast path.

        Returns True if enqueued. False if queue is at SLOW_PATH_QUEUE_MAXSIZE
        (back-pressure: drops payload, increments SLOW_PATH_QUEUE_FULL counter
        -- operators should alert on this metric and scale Phase-3 consumer).
        """
        try:
            self._slow_path_queue.put_nowait(payload)
            return True
        except asyncio.QueueFull:
            self._rule_counts["SLOW_PATH_QUEUE_FULL"] += 1
            return False

    async def drain_slow_path_queue(self) -> list[dict]:
        """
        Non-blocking drain of all currently buffered payloads.
        Called by Phase-3 agentic verifier for batch processing.
        """
        items: list[dict] = []
        while not self._slow_path_queue.empty():
            try:
                items.append(self._slow_path_queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        return items

    @property
    def slow_path_queue_depth(self) -> int:
        """Live count of payloads buffered in the slow-path queue."""
        return self._slow_path_queue.qsize()

    # ------------------------------------------------------------------
    # Background pruner
    # ------------------------------------------------------------------

    async def _pruner_loop(self) -> None:
        """
        Background coroutine: prunes stale keyspace entries every
        PRUNER_INTERVAL_SECONDS. Runs between coroutine yield points,
        never blocking an in-progress evaluate() call.
        """
        while True:
            await asyncio.sleep(self._cfg.PRUNER_INTERVAL_SECONDS)
            now    = time.monotonic()
            pruned = self._keyspace.prune_stale_keys(now, self._cfg.MAX_KEY_AGE_SECONDS)
            if pruned > 0:
                print(
                    f"[VelocityGuard] Pruner: removed {pruned} stale keys. "
                    f"Active: {self._keyspace.active_key_count}"
                )

    async def start_background_pruner(self) -> None:
        """Start pruner task. Call once from FastAPI lifespan startup."""
        if self._pruner_task is None or self._pruner_task.done():
            self._pruner_task = asyncio.create_task(self._pruner_loop())
            print("[VelocityGuard] Background key pruner started.")

    async def stop_background_pruner(self) -> None:
        """Cancel pruner task. Call from FastAPI lifespan shutdown."""
        if self._pruner_task and not self._pruner_task.done():
            self._pruner_task.cancel()
            try:
                await self._pruner_task
            except asyncio.CancelledError:
                pass
            print("[VelocityGuard] Background key pruner stopped.")

    # ------------------------------------------------------------------
    # Observability
    # ------------------------------------------------------------------

    def get_metrics(self) -> dict:
        """
        Non-blocking RAM-only snapshot of all guard counters.
        Includes slow_path_queue_depth for Phase-3 backpressure monitoring.
        The SSE stream reads this every 500ms -- zero DB, zero network.
        """
        total = self._total_evaluated
        return {
            "total_evaluated":       total,
            "total_flagged":         self._total_flagged,
            "total_blocked":         self._total_blocked,
            "flag_rate":             round(self._total_flagged / max(total, 1), 4),
            "block_rate":            round(self._total_blocked / max(total, 1), 4),
            "active_keys":           self._keyspace.active_key_count,
            "slow_path_queue_depth": self.slow_path_queue_depth,
            "rule_hit_counts":       dict(self._rule_counts),
        }

    def reset_metrics(self) -> None:
        """Reset counters (useful between benchmark runs)."""
        self._total_evaluated = 0
        self._total_flagged   = 0
        self._total_blocked   = 0
        self._rule_counts.clear()


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

velocity_guard = VelocityGuard()


# ---------------------------------------------------------------------------
# Latency self-test
# ---------------------------------------------------------------------------

async def _run_latency_benchmark(n_samples: int = 10_000) -> None:
    """Self-contained benchmark verifying <15ms p99 guarantee."""
    import statistics

    guard = VelocityGuard()
    await guard.start_background_pruner()
    latencies: list[int] = []
    base = time.monotonic()

    for i in range(n_samples):
        v = guard.evaluate(
            card_bin_hash=f"bin{i % 100:03d}",
            device_fp=f"dev_{i % 500:04d}",
            ip_address=f"10.{(i // 255) % 255}.{i % 255}.{(i * 7) % 254 + 1}",
            amount_inr=49.0 if (i % 50 == 0) else 500.0,
            now=base + i * 0.001,
        )
        latencies.append(v.latency_us)

    await guard.stop_background_pruner()

    p50  = statistics.median(latencies)
    p99  = sorted(latencies)[int(0.99  * len(latencies))]
    p999 = sorted(latencies)[int(0.999 * len(latencies))]
    mx   = max(latencies)

    print("\n" + "=" * 55)
    print("VELOCITY GUARD LATENCY BENCHMARK")
    print("=" * 55)
    print(f"Samples       : {n_samples:,}")
    print(f"p50 latency   : {p50:>8.1f} us  ({p50 / 1000:.3f} ms)")
    print(f"p99 latency   : {p99:>8.1f} us  ({p99 / 1000:.3f} ms)")
    print(f"p99.9 latency : {p999:>8.1f} us  ({p999 / 1000:.3f} ms)")
    print(f"Max latency   : {mx:>8.1f} us  ({mx / 1000:.3f} ms)")
    print("=" * 55)
    if p99 < 15_000:
        print(f"SLA PASSED: p99 {p99 / 1000:.2f}ms < 15ms budget")
    else:
        print(f"SLA VIOLATED: p99 {p99 / 1000:.2f}ms EXCEEDS 15ms budget")
    print("=" * 55)
    print(f"\nMetrics: {guard.get_metrics()}")


if __name__ == "__main__":
    asyncio.run(_run_latency_benchmark())
