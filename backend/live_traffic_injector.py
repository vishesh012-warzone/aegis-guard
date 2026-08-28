"""
backend/live_traffic_injector.py
==================================
AEGIS-GUARD Live Traffic Injector
Simulates concurrent Razorpay gateway traffic with embedded attack patterns.

DEPENDENCY: httpx[asyncio]  (already in requirements.txt)
  pip install httpx

USAGE:
  python backend/live_traffic_injector.py
  python backend/live_traffic_injector.py --rps 25 --attack-interval 7 --duration 120

WHAT IT DOES:
  - Organic loop  : 20-30 randomised legitimate txns/sec via async HTTP
  - Attack loop   : Every 5-10s, fires a Velocity Sweep (20 rapid-fire
                    identical BIN+device hits) to trigger BLOCK verdicts
  - Metrics loop  : Prints a rolling stats table every 3 seconds
  - All loops run concurrently via asyncio.gather — no request blocks another
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import random
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional

try:
    import httpx
except ImportError:
    print("[ERROR] httpx not installed. Run: pip install httpx")
    raise

# ─── Config defaults ─────────────────────────────────────────────────────────

TARGET_URL   = "http://127.0.0.1:8000/api/v1/transaction/evaluate"
ORGANIC_RPS  = (20, 30)        # random range of legit txns per second
ATTACK_EVERY = (5, 10)         # seconds between velocity sweep injections
SWEEP_SIZE   = 20              # concurrent requests per sweep burst
SWEEP_AMOUNT = 9.99            # ₹ amount for probe transactions
TIMEOUT_S    = 5.0             # per-request timeout

# ─── Asset pools ────────────────────────────────────────────────────────────

def _h(val: str) -> str:
    return hashlib.sha256(val.encode()).hexdigest()[:16]

# Pre-generate pools so selection is O(1)
LEGIT_BINS    = [_h(f"legit_bin_{i}") for i in range(800)]
ATTACK_BINS   = [_h(f"attack_bin_{i}") for i in range(40)]
LEGIT_DEVS    = [f"dev_l{i:05d}" for i in range(5_000)]
ATTACK_DEVS   = [f"dev_a{i:03d}" for i in range(50)]
LEGIT_IPS     = [f"10.{random.randint(1,254)}.{random.randint(0,255)}.{random.randint(1,254)}" for _ in range(3_000)]
ATTACK_IPS    = [f"192.168.{random.randint(0,5)}.{i}" for i in range(1, 21)]
MERCHANTS     = [f"mer_{i:04d}" for i in range(500)]

# ─── Stats tracker ───────────────────────────────────────────────────────────

@dataclass
class Stats:
    sent:       int = 0
    ok:         int = 0
    allowed:    int = 0
    flagged:    int = 0
    blocked:    int = 0
    errors:     int = 0
    latencies:  list = field(default_factory=list)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    async def record(self, verdict: Optional[str], latency_us: int, ok: bool) -> None:
        async with self._lock:
            self.sent += 1
            if ok:
                self.ok += 1
                self.latencies.append(latency_us)
                if verdict == "ALLOW":  self.allowed += 1
                elif verdict == "FLAG": self.flagged += 1
                elif verdict == "BLOCK":self.blocked  += 1
            else:
                self.errors += 1
            # Keep latency list bounded
            if len(self.latencies) > 10_000:
                self.latencies = self.latencies[-5_000:]

    def snapshot(self) -> dict:
        lats = sorted(self.latencies) if self.latencies else [0]
        p50  = lats[len(lats) // 2]
        p99  = lats[min(int(len(lats) * 0.99), len(lats) - 1)]
        return {
            "sent": self.sent, "ok": self.ok, "errors": self.errors,
            "allowed": self.allowed, "flagged": self.flagged, "blocked": self.blocked,
            "p50_us": p50, "p99_us": p99,
        }

# ─── Request payload builders ────────────────────────────────────────────────

def legit_payload() -> dict:
    """Randomised legitimate transaction."""
    return {
        "txn_id":       str(uuid.uuid4()),
        "card_bin_hash": random.choice(LEGIT_BINS),
        "device_fp":     random.choice(LEGIT_DEVS),
        "ip_address":    random.choice(LEGIT_IPS),
        "amount_inr":    round(random.lognormvariate(6.5, 1.2), 2),
    }

def sweep_payload(bin_hash: str, device_fp: str, ip: str) -> dict:
    """Single velocity-sweep probe — fixed BIN + device, micro-amount."""
    return {
        "txn_id":        str(uuid.uuid4()),
        "card_bin_hash": bin_hash,
        "device_fp":     device_fp,
        "ip_address":    ip,
        "amount_inr":    round(random.uniform(1.0, SWEEP_AMOUNT), 2),
    }

# ─── Core request fire-and-track ─────────────────────────────────────────────

async def fire(client: httpx.AsyncClient, payload: dict, stats: Stats, url: str) -> None:
    """Send one request and record outcome in stats."""
    t0 = time.monotonic()
    try:
        resp = await client.post(url, json=payload, timeout=TIMEOUT_S)
        wall_us = int((time.monotonic() - t0) * 1_000_000)
        if resp.status_code == 200:
            data    = resp.json()
            verdict = data.get("verdict")
            lat_us  = data.get("latency_us", wall_us)
            await stats.record(verdict, lat_us, ok=True)
        else:
            await stats.record(None, 0, ok=False)
    except Exception:
        await stats.record(None, 0, ok=False)

# ─── Traffic loops ────────────────────────────────────────────────────────────

async def organic_loop(client: httpx.AsyncClient, stats: Stats, rps_range: tuple, stop: asyncio.Event, url: str) -> None:
    """
    Continuously fires randomised legitimate traffic.
    Sends a random burst each second, then waits for the remainder
    of that second — accurately achieving the target RPS.
    """
    print(f"[Organic] Starting: {rps_range[0]}–{rps_range[1]} RPS legitimate traffic")
    while not stop.is_set():
        tick_start = time.monotonic()
        rps = random.randint(*rps_range)
        # Fire all rps requests concurrently — don't await individually
        tasks = [asyncio.create_task(fire(client, legit_payload(), stats, url)) for _ in range(rps)]
        await asyncio.gather(*tasks, return_exceptions=True)
        # Sleep for the remainder of the 1-second tick
        elapsed = time.monotonic() - tick_start
        await asyncio.sleep(max(0.0, 1.0 - elapsed))


async def attack_loop(client: httpx.AsyncClient, stats: Stats, interval: tuple, burst: int, stop: asyncio.Event, url: str) -> None:
    """
    Every `interval` seconds, fires a Velocity Sweep burst:
    `burst` requests with identical BIN + device_fp in rapid succession.
    """
    print(f"[Attack ] Starting: Velocity Sweep every {interval[0]}–{interval[1]}s, {burst} probes/sweep")
    await asyncio.sleep(random.uniform(*interval))  # initial stagger

    sweep_num = 0
    while not stop.is_set():
        sweep_num += 1
        # Pick a single attacker identity for this sweep
        bin_hash  = random.choice(ATTACK_BINS)
        device_fp = random.choice(ATTACK_DEVS)
        ip        = random.choice(ATTACK_IPS)

        print(
            f"\n[Attack ] ⚡ SWEEP #{sweep_num:03d} — "
            f"bin={bin_hash[:8]}… dev={device_fp} ip={ip} × {burst} probes"
        )

        tasks = [
            asyncio.create_task(fire(client, sweep_payload(bin_hash, device_fp, ip), stats, url))
            for _ in range(burst)
        ]
        await asyncio.gather(*tasks, return_exceptions=True)

        # Wait for next attack window
        gap = random.uniform(*interval)
        await asyncio.sleep(gap)


async def metrics_loop(stats: Stats, stop: asyncio.Event, interval: float = 3.0) -> None:
    """Prints a rolling stats table every `interval` seconds."""
    print(f"[Metrics] Stats refresh every {interval}s\n")
    t_start = time.monotonic()

    while not stop.is_set():
        await asyncio.sleep(interval)
        s   = stats.snapshot()
        dur = time.monotonic() - t_start
        rps = s["ok"] / max(dur, 1)

        flag_pct  = s["flagged"]  / max(s["ok"], 1) * 100
        block_pct = s["blocked"]  / max(s["ok"], 1) * 100
        err_pct   = s["errors"]   / max(s["sent"], 1) * 100

        # ANSI colour helpers
        G = "\033[92m"; R = "\033[91m"; Y = "\033[93m"; C = "\033[96m"; W = "\033[97m"; X = "\033[0m"

        print(
            f"\n{C}{'─'*62}{X}\n"
            f"  {W}AEGIS-GUARD Live Injector — {dur:>6.0f}s elapsed{X}\n"
            f"{'─'*62}\n"
            f"  Sent      : {W}{s['sent']:>8,}{X}   "
            f"OK: {G}{s['ok']:>7,}{X}   "
            f"Errors: {R}{s['errors']:>5,}{X} ({err_pct:.1f}%)\n"
            f"  Throughput: {G}{rps:>7.1f}{X} txn/s\n"
            f"{'─'*62}\n"
            f"  Verdicts  → "
            f"ALLOW: {G}{s['allowed']:>6,}{X}   "
            f"FLAG:  {Y}{s['flagged']:>6,}{X} ({flag_pct:.1f}%)   "
            f"BLOCK: {R}{s['blocked']:>6,}{X} ({block_pct:.1f}%)\n"
            f"{'─'*62}\n"
            f"  Latency (guard internal) → "
            f"p50: {G}{s['p50_us']:>5,}µs{X}   "
            f"p99: {Y}{s['p99_us']:>5,}µs{X}\n"
            f"{C}{'─'*62}{X}"
        )

# ─── Entry point ─────────────────────────────────────────────────────────────

async def main(rps: tuple, attack_interval: tuple, burst: int, duration: Optional[int], target_url: str = TARGET_URL) -> None:
    stop = asyncio.Event()

    limits = httpx.Limits(max_connections=200, max_keepalive_connections=50)
    async with httpx.AsyncClient(limits=limits) as client:
        # Warm-up check
        health_url = target_url.split("/api/")[0] + "/health"
        try:
            r = await client.get(health_url, timeout=3.0)
            print(f"[Init   ] ✓ Backend reachable — {r.json()['status']}")
        except Exception as e:
            print(f"[Init   ] ✗ Cannot reach backend: {e}")
            print("          Start the server: uvicorn backend.main:app --reload")
            return

        stats = Stats()

        loops = [
            organic_loop(client, stats, rps,             stop, target_url),
            attack_loop (client, stats, attack_interval, burst, stop, target_url),
            metrics_loop(stats,  stop),
        ]

        if duration:
            print(f"[Init   ] Running for {duration}s then stopping.\n")
            try:
                await asyncio.wait_for(asyncio.gather(*loops), timeout=float(duration))
            except asyncio.TimeoutError:
                stop.set()
        else:
            print("[Init   ] Running indefinitely. Press Ctrl+C to stop.\n")
            try:
                await asyncio.gather(*loops)
            except asyncio.CancelledError:
                stop.set()

    # Final summary
    s   = stats.snapshot()
    dur = time.monotonic()
    print(f"\n[Done   ] Final: {s['sent']:,} sent | {s['ok']:,} ok | "
          f"{s['flagged']:,} flagged | {s['blocked']:,} blocked | "
          f"{s['errors']:,} errors")


def cli() -> None:
    parser = argparse.ArgumentParser(
        description="AEGIS-GUARD Live Traffic Injector",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--rps",             type=int,   nargs=2, default=[20, 30], metavar=("MIN","MAX"),
                        help="Organic traffic: min and max transactions per second")
    parser.add_argument("--attack-interval", type=float, nargs=2, default=[5, 10],  metavar=("MIN","MAX"),
                        help="Seconds between velocity sweep attacks")
    parser.add_argument("--burst",           type=int,   default=20,
                        help="Number of probes per velocity sweep burst")
    parser.add_argument("--duration",        type=int,   default=None,
                        help="Stop after N seconds (omit for indefinite)")
    parser.add_argument("--target",          type=str,   default=TARGET_URL,
                        help="Override the evaluate endpoint URL")
    args = parser.parse_args()

    print("=" * 62)
    print("  AEGIS-GUARD — Live Traffic Injector")
    print("=" * 62)
    print(f"  Target    : {args.target}")
    print(f"  Organic   : {args.rps[0]}–{args.rps[1]} txn/s")
    print(f"  Sweeps    : every {args.attack_interval[0]}–{args.attack_interval[1]}s, {args.burst} probes/burst")
    print(f"  Duration  : {'∞ (Ctrl+C to stop)' if not args.duration else f'{args.duration}s'}")
    print("=" * 62 + "\n")

    try:
        asyncio.run(main(
            rps=tuple(args.rps),
            attack_interval=tuple(args.attack_interval),
            burst=args.burst,
            duration=args.duration,
            target_url=args.target,
        ))
    except KeyboardInterrupt:
        print("\n[Stopped] Keyboard interrupt — injector shut down.")


if __name__ == "__main__":
    cli()
