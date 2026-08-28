"""
backend/app/core/velocity_guard.py
====================================
CONTRACT (NON-NEGOTIABLE):
  - This module is on the SYNCHRONOUS fast path.
  - ZERO network calls, ZERO database I/O, ZERO LLM inference.
  - All operations are pure in-memory using collections.deque.
  - Latency budget: <15ms per evaluate() call, measured p99.
  - The background pruner task is async but runs on a separate asyncio iteration,
    NEVER blocking the hot evaluation path.

RESPONSIBILITIES:
  1. Maintain per-composite-key sliding window counts.
  2. Evaluate incoming transactions against configurable kill-switch thresholds.
  3. Background key-space pruning to prevent unbounded memory growth.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional

# ---------------------------------------------------------------------------
# Configuration — imported from config.py in production; defined inline here
# for zero-dependency fast-path testing
# ---------------------------------------------------------------------------

class VelocityConfig:
    """
    All thresholds configurable at runtime via environment variables
    or a config object. These defaults are tuned for ~930 txn/hr baseline.
    """

    # Sliding window duration (seconds)
    WINDOW_SECONDS_SHORT: int = 60     # 1-minute window for velocity sweeps
    WINDOW_SECONDS_MEDIUM: int = 300   # 5-minute window for BIN probing
    WINDOW_SECONDS_LONG: int = 900     # 15-minute window for low-and-slow

    # Kill-switch thresholds per composite key within each window
    THRESHOLD_IP_SHORT: int = 25        # >25 txns from same IP in 60s → FLAG
    THRESHOLD_DEVICE_SHORT: int = 20    # >20 txns from same device in 60s → FLAG
    THRESHOLD_BIN_SHORT: int = 30       # >30 txns on same BIN in 60s → FLAG
    THRESHOLD_BIN_MEDIUM: int = 50      # >50 txns on same BIN in 5min → FLAG
    THRESHOLD_SUBNET_SHORT: int = 40    # >40 txns from /24 subnet in 60s → FLAG

    # Micro-amount probe detection (BIN sequential probing)
    BIN_PROBE_AMOUNT_THRESHOLD: float = 50.0  # INR
    BIN_PROBE_COUNT_THRESHOLD: int = 10       # >10 micro-txns on same BIN in 5min

    # Background pruner interval
    PRUNER_INTERVAL_SECONDS: int = 30

    # Maximum stale key age before pruning (seconds)
    MAX_KEY_AGE_SECONDS: int = 1800  # 30 minutes


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------

class VerdictCode(str, Enum):
    ALLOW   = "ALLOW"    # Transaction passes all velocity checks
    FLAG    = "FLAG"     # Soft flag — send to async LLM queue
    BLOCK   = "BLOCK"    # Hard block — kill-switch triggered


@dataclass
class VelocityVerdict:
    verdict: VerdictCode
    triggered_rules: list[str] = field(default_factory=list)
    composite_key: str = ""
    window_counts: dict[str, int] = field(default_factory=dict)
    latency_us: int = 0  # Microseconds taken for evaluation

    @property
    def is_suspicious(self) -> bool:
        return self.verdict in (VerdictCode.FLAG, VerdictCode.BLOCK)

    def __repr__(self) -> str:
        return (
            f"VelocityVerdict(verdict={self.verdict.value}, "
            f"rules={self.triggered_rules}, latency={self.latency_us}µs)"
        )


# ---------------------------------------------------------------------------
# Core sliding window implementation
# ---------------------------------------------------------------------------

class SlidingWindowCounter:
    """
    O(1) amortized sliding window count using a time-stamped deque.

    Thread-safety note: NOT thread-safe by design.
    This is intended for use within a single asyncio event loop where
    coroutines are cooperative and don't preempt each other mid-operation.
    If multi-threaded access is required, add a threading.Lock.
    """

    __slots__ = ("_window_seconds", "_timestamps", "_last_access")

    def __init__(self, window_seconds: int) -> None:
        self._window_seconds: int = window_seconds
        self._timestamps: deque[float] = deque()
        self._last_access: float = time.monotonic()

    def record(self, ts: float) -> None:
        """Record an event at monotonic timestamp `ts`."""
        self._timestamps.append(ts)
        self._last_access = ts

    def count(self, now: float) -> int:
        """Return count of events within [now - window_seconds, now]."""
        cutoff = now - self._window_seconds
        # Prune expired entries from left (oldest first)
        while self._timestamps and self._timestamps[0] < cutoff:
            self._timestamps.popleft()
        return len(self._timestamps)

    def record_and_count(self, now: float) -> int:
        """Record event at `now` and return the updated window count."""
        self.record(now)
        return self.count(now)

    @property
    def last_access(self) -> float:
        return self._last_access

    @property
    def is_empty(self) -> bool:
        return len(self._timestamps) == 0


# ---------------------------------------------------------------------------
# Composite key manager
# ---------------------------------------------------------------------------

class KeyspaceManager:
    """
    Manages multiple SlidingWindowCounters keyed by composite tuples.
    Handles the fan-out across different window durations.

    Key design:
      - dict[str → dict[int → SlidingWindowCounter]]
      - Outer key: composite key string (hashed)
      - Inner key: window duration in seconds
    """

    def __init__(self) -> None:
        # {composite_key: {window_seconds: SlidingWindowCounter}}
        self._windows: defaultdict[str, dict[int, SlidingWindowCounter]] = defaultdict(dict)

    def get_or_create(self, key: str, window_seconds: int) -> SlidingWindowCounter:
        """Return existing counter or create a new one."""
        key_windows = self._windows[key]
        if window_seconds not in key_windows:
            key_windows[window_seconds] = SlidingWindowCounter(window_seconds)
        return key_windows[window_seconds]

    def record_and_count(self, key: str, window_seconds: int, now: float) -> int:
        """Convenience: record event and return count."""
        counter = self.get_or_create(key, window_seconds)
        return counter.record_and_count(now)

    def prune_stale_keys(self, now: float, max_age_seconds: int) -> int:
        """
        Remove keys that have not had activity within `max_age_seconds`.
        Returns the number of keys pruned.
        """
        stale_keys = [
            key for key, windows in self._windows.items()
            if all(
                (now - counter.last_access) > max_age_seconds
                for counter in windows.values()
            )
        ]
        for key in stale_keys:
            del self._windows[key]
        return len(stale_keys)

    @property
    def active_key_count(self) -> int:
        return len(self._windows)


# ---------------------------------------------------------------------------
# Composite key construction
# ---------------------------------------------------------------------------

def _build_composite_key(card_bin_hash: str, device_fp: str, ip_subnet: str) -> str:
    """
    Construct a stable composite key from the three core attack surfaces.
    Returns a truncated SHA-256 hash to bound key string length.
    """
    raw = f"{card_bin_hash}|{device_fp}|{ip_subnet}"
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


def _subnet_key(ip_address: str) -> str:
    """Extract /24 subnet string from an IPv4 address."""
    parts = ip_address.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3]) + ".0/24"
    return ip_address  # Fallback: use raw IP


# ---------------------------------------------------------------------------
# The main VelocityGuard class
# ---------------------------------------------------------------------------

class VelocityGuard:
    """
    Sub-15ms in-process velocity guard for the AEGIS-GUARD fast path.

    Evaluates incoming transactions against sliding window thresholds on
    three independent attack surfaces:
      1. card_bin_hash  — BIN-level velocity (card probing attacks)
      2. device_fp      — Device-level velocity (account takeover, sweeps)
      3. ip_subnet      — Subnet-level velocity (distributed attacks)

    Usage:
        guard = VelocityGuard()
        await guard.start_background_pruner()

        verdict = guard.evaluate(
            card_bin_hash="abc123",
            device_fp="dev_xyz",
            ip_address="10.1.2.3",
            amount_inr=49.0,
        )
        if verdict.is_suspicious:
            await queue.put(transaction)
    """

    def __init__(self, config: type[VelocityConfig] = VelocityConfig) -> None:
        self._cfg = config
        self._keyspace = KeyspaceManager()
        self._pruner_task: Optional[asyncio.Task] = None

        # Metrics (non-blocking counters — no lock needed in single event loop)
        self._total_evaluated: int = 0
        self._total_flagged: int = 0
        self._total_blocked: int = 0

        # Rule violation counts for observability
        self._rule_counts: defaultdict[str, int] = defaultdict(int)

    # ------------------------------------------------------------------
    # Fast-path evaluation (synchronous, <15ms guaranteed)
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
        Evaluate a single transaction against all velocity rules.

        This method is SYNCHRONOUS and MUST remain under 15ms.
        All I/O, LLM calls, and DB queries are FORBIDDEN here.

        Args:
            card_bin_hash:  SHA-256 prefix of the card BIN.
            device_fp:      Device fingerprint token.
            ip_address:     Raw IPv4 address of the requestor.
            amount_inr:     Transaction amount in Indian Rupees.
            now:            Optional monotonic timestamp override (for testing).

        Returns:
            VelocityVerdict with verdict code, triggered rules, and latency.
        """
        start_us = time.monotonic_ns() // 1_000
        now_ts = now if now is not None else time.monotonic()

        triggered_rules: list[str] = []
        verdict = VerdictCode.ALLOW
        ip_subnet = _subnet_key(ip_address)
        composite_key = _build_composite_key(card_bin_hash, device_fp, ip_subnet)
        window_counts: dict[str, int] = {}

        # ---- Rule 1: Device velocity (60-second window) ----
        device_count_60s = self._keyspace.record_and_count(
            f"dev:{device_fp}", self._cfg.WINDOW_SECONDS_SHORT, now_ts
        )
        window_counts["device_60s"] = device_count_60s
        if device_count_60s > self._cfg.THRESHOLD_DEVICE_SHORT:
            triggered_rules.append(
                f"DEVICE_VELOCITY_60S:{device_count_60s}>{self._cfg.THRESHOLD_DEVICE_SHORT}"
            )
            verdict = VerdictCode.BLOCK  # Hard block — unmistakable velocity sweep

        # ---- Rule 2: IP velocity (60-second window) ----
        ip_count_60s = self._keyspace.record_and_count(
            f"ip:{ip_address}", self._cfg.WINDOW_SECONDS_SHORT, now_ts
        )
        window_counts["ip_60s"] = ip_count_60s
        if ip_count_60s > self._cfg.THRESHOLD_IP_SHORT:
            triggered_rules.append(
                f"IP_VELOCITY_60S:{ip_count_60s}>{self._cfg.THRESHOLD_IP_SHORT}"
            )
            if verdict != VerdictCode.BLOCK:
                verdict = VerdictCode.FLAG

        # ---- Rule 3: BIN velocity (60-second window) ----
        bin_count_60s = self._keyspace.record_and_count(
            f"bin_s:{card_bin_hash}", self._cfg.WINDOW_SECONDS_SHORT, now_ts
        )
        window_counts["bin_60s"] = bin_count_60s
        if bin_count_60s > self._cfg.THRESHOLD_BIN_SHORT:
            triggered_rules.append(
                f"BIN_VELOCITY_60S:{bin_count_60s}>{self._cfg.THRESHOLD_BIN_SHORT}"
            )
            if verdict != VerdictCode.BLOCK:
                verdict = VerdictCode.FLAG

        # ---- Rule 4: BIN velocity (5-minute window) ----
        bin_count_5m = self._keyspace.record_and_count(
            f"bin_m:{card_bin_hash}", self._cfg.WINDOW_SECONDS_MEDIUM, now_ts
        )
        window_counts["bin_5m"] = bin_count_5m
        if bin_count_5m > self._cfg.THRESHOLD_BIN_MEDIUM:
            triggered_rules.append(
                f"BIN_VELOCITY_5M:{bin_count_5m}>{self._cfg.THRESHOLD_BIN_MEDIUM}"
            )
            if verdict != VerdictCode.BLOCK:
                verdict = VerdictCode.FLAG

        # ---- Rule 5: Subnet velocity (60-second window) ----
        subnet_count_60s = self._keyspace.record_and_count(
            f"sub:{ip_subnet}", self._cfg.WINDOW_SECONDS_SHORT, now_ts
        )
        window_counts["subnet_60s"] = subnet_count_60s
        if subnet_count_60s > self._cfg.THRESHOLD_SUBNET_SHORT:
            triggered_rules.append(
                f"SUBNET_VELOCITY_60S:{subnet_count_60s}>{self._cfg.THRESHOLD_SUBNET_SHORT}"
            )
            if verdict != VerdictCode.BLOCK:
                verdict = VerdictCode.FLAG

        # ---- Rule 6: BIN micro-amount probe detection (5-minute window) ----
        if amount_inr < self._cfg.BIN_PROBE_AMOUNT_THRESHOLD:
            probe_count = self._keyspace.record_and_count(
                f"probe:{card_bin_hash}", self._cfg.WINDOW_SECONDS_MEDIUM, now_ts
            )
            window_counts["bin_probe_5m"] = probe_count
            if probe_count > self._cfg.BIN_PROBE_COUNT_THRESHOLD:
                triggered_rules.append(
                    f"BIN_PROBE_5M:{probe_count}>{self._cfg.BIN_PROBE_COUNT_THRESHOLD}"
                )
                if verdict != VerdictCode.BLOCK:
                    verdict = VerdictCode.FLAG

        # ---- Update metrics (non-blocking) ----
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
    # Background key-space pruner (async, runs out-of-band)
    # ------------------------------------------------------------------

    async def _pruner_loop(self) -> None:
        """
        Background coroutine that periodically prunes stale key-space entries.
        Runs every PRUNER_INTERVAL_SECONDS. Does NOT block the event loop for
        more than a single cooperative yield cycle.
        """
        while True:
            await asyncio.sleep(self._cfg.PRUNER_INTERVAL_SECONDS)
            now = time.monotonic()
            pruned = self._keyspace.prune_stale_keys(now, self._cfg.MAX_KEY_AGE_SECONDS)
            if pruned > 0:
                print(
                    f"[VelocityGuard] Pruner: removed {pruned} stale keys. "
                    f"Active keys: {self._keyspace.active_key_count}"
                )

    async def start_background_pruner(self) -> None:
        """
        Start the background pruner asyncio task.
        Call this once during application startup (e.g., FastAPI lifespan event).
        """
        if self._pruner_task is None or self._pruner_task.done():
            self._pruner_task = asyncio.create_task(self._pruner_loop())
            print("[VelocityGuard] Background key pruner started.")

    async def stop_background_pruner(self) -> None:
        """Cancel the background pruner task. Call during application shutdown."""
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
        """Return a snapshot of current guard metrics (non-blocking)."""
        total = self._total_evaluated
        return {
            "total_evaluated": total,
            "total_flagged":   self._total_flagged,
            "total_blocked":   self._total_blocked,
            "flag_rate":       round(self._total_flagged / max(total, 1), 4),
            "block_rate":      round(self._total_blocked / max(total, 1), 4),
            "active_keys":     self._keyspace.active_key_count,
            "rule_hit_counts": dict(self._rule_counts),
        }

    def reset_metrics(self) -> None:
        """Reset evaluation counters (useful between benchmark runs)."""
        self._total_evaluated = 0
        self._total_flagged = 0
        self._total_blocked = 0
        self._rule_counts.clear()


# ---------------------------------------------------------------------------
# Module-level singleton — import this in FastAPI routes
# ---------------------------------------------------------------------------

# Single shared instance. FastAPI's async event loop ensures no concurrent
# coroutine preemption mid-evaluate(), making this safe without locks.
velocity_guard = VelocityGuard()


# ---------------------------------------------------------------------------
# Latency self-test (run with: python -m backend.app.core.velocity_guard)
# ---------------------------------------------------------------------------

async def _run_latency_benchmark(n_samples: int = 10_000) -> None:
    """
    Self-contained latency benchmark verifying <15ms p99 guarantee.
    Uses synthetic workload — no external dependencies required.
    """
    import statistics

    guard = VelocityGuard()
    await guard.start_background_pruner()

    latencies_us: list[int] = []

    # Simulate a velocity sweep: same device hitting 30 times per second
    base_time = time.monotonic()

    for i in range(n_samples):
        # Rotate IPs and devices to create realistic keyspace
        ip = f"10.{(i // 255) % 255}.{i % 255}.{(i * 7) % 254 + 1}"
        device = f"dev_{i % 500:04d}"
        bin_hash = f"bin{i % 100:03d}"
        amount = 49.0 if (i % 50 == 0) else 500.0  # Occasional probes

        now = base_time + i * 0.001  # 1ms between transactions

        verdict = guard.evaluate(
            card_bin_hash=bin_hash,
            device_fp=device,
            ip_address=ip,
            amount_inr=amount,
            now=now,
        )
        latencies_us.append(verdict.latency_us)

    await guard.stop_background_pruner()

    p50 = statistics.median(latencies_us)
    p99 = sorted(latencies_us)[int(0.99 * len(latencies_us))]
    p999 = sorted(latencies_us)[int(0.999 * len(latencies_us))]
    max_us = max(latencies_us)

    print("\n" + "="*55)
    print("VELOCITY GUARD LATENCY BENCHMARK")
    print("="*55)
    print(f"Samples       : {n_samples:,}")
    print(f"p50 latency   : {p50:>8.1f} µs  ({p50/1000:.3f} ms)")
    print(f"p99 latency   : {p99:>8.1f} µs  ({p99/1000:.3f} ms)")
    print(f"p99.9 latency : {p999:>8.1f} µs  ({p999/1000:.3f} ms)")
    print(f"Max latency   : {max_us:>8.1f} µs  ({max_us/1000:.3f} ms)")
    print("="*55)

    SLA_LIMIT_US = 15_000  # 15ms in microseconds
    if p99 < SLA_LIMIT_US:
        print(f"✅ SLA PASSED: p99 {p99/1000:.2f}ms < 15ms budget")
    else:
        print(f"❌ SLA VIOLATED: p99 {p99/1000:.2f}ms EXCEEDS 15ms budget")
    print("="*55)

    metrics = guard.get_metrics()
    print(f"\nMetrics: {metrics}")


if __name__ == "__main__":
    asyncio.run(_run_latency_benchmark())
