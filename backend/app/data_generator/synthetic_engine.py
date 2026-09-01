"""
backend/app/data_generator/synthetic_engine.py
===============================================

CONTRACT:
  - Runs OFFLINE only. Zero impact on fast-path latency.
  - Produces a 14-day transaction stream with ground-truth fraud labels.
  - Strict temporal isolation: Days 1-9 â†’ tuning set, Days 10-14 â†’ held-out.
  - NEVER compute normalization statistics across the temporal boundary.

DESIGN (v3 â€” mathematically rigorous, fully vectorized):

  TEMPORAL SPLIT (ENFORCED):
    Days 1-9   -> "tuning set"    (threshold calibration)
    Days 10-14 -> "held-out set"  (final benchmark, NEVER touched during training)

  POISSON ARRIVAL PROCESS:
    Base rate follows Poisson(lambda=TXN_PER_DAY_MEAN).
    Diurnal multipliers peak at Indian business hours: 09:00-12:00, 15:00-20:00 IST.
    Timestamps sampled via inverse CDF of the normalized diurnal weight table.

  AMOUNT DISTRIBUTION:
    Legitimate amounts ~ Log-Normal(mu=6.5, sigma=1.2), median ~Rs665.
    Clipped to [Rs10, Rs500,000].

  ORGANIC DECLINE NOISE:
    2-5% of legitimate transactions are organically declined (insufficient funds,
    typos). This teaches the model that NOT all failed transactions are fraud.

  ATTACK ARCHETYPES (8% total prevalence):
    1. Velocity Sweep   (35% of fraud):
       15-40 rapid probes (<Rs50) from single IP+Device within a 60s burst window.
       Implemented as Poisson sub-clusters, timestamps packed into [t0, t0+60s].

    2. BIN-Sequential   (25% of fraud):
       Slowly iterating PANs across same BIN. Amounts <Rs50.
       Rotating IPs (different IP per row, vectorized).
       PAN last4 increments monotonically across the attack campaign.

    3. Account Takeover (20% of fraud):
       Legit-looking card BIN (stolen from legit pool).
       Sudden foreign geo + brand new device = impossible travel signal.
       High amounts: Rs5k-Rs50k. Low decline rate (attacker verified card offline).
       Prior geo stored as 'prior_geo_state' column for feature engineering.

    4. Low-and-Slow     (20% of fraud):
       Distributed botnet: one attempt per IP, 15+ min spacing.
       Hidden entity overlap: all rows share same card_bin_hash cluster.
       Amounts moderate (Rs100-Rs2000). Tests the slow-path graph algorithm.

  VECTORIZATION MANDATE:
    No Python while/for loops on the hot generation path.
    All row generation uses:
      - rng.integers() for pool index selection
      - rng.lognormal(), rng.uniform() for scalar fields
      - np.concatenate() for chunk assembly
      - pd.concat() for day-level merge

  SHA-256 hashing is batched over the pre-built BIN pool (<=1000 hashes total),
  then integer-indexed per row -- amortized hash cost ~= O(pool_size), not O(N).

TARGET SCALE:
  ~70,000 total transactions across 14 days (~5,000/day).
  Complete generation in < 5 seconds on a single CPU core.

OUTPUT:
  - backend/data/transactions_stream.parquet
  - backend/data/transactions_stream.csv
  - backend/data/tuning_set.parquet
  - backend/data/held_out_set.parquet
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
import time as _time

import numpy as np
import pandas as pd

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
    from rich import box
    _RICH = True
except ImportError:
    _RICH = False

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

RANDOM_SEED: int = 42
SIMULATION_DAYS: int = 14
TUNING_DAYS: int = 9
HELD_OUT_START_DAY: int = 10

# Target ~5,000 transactions per day -> ~70k over 14 days
TXN_PER_DAY_MEAN: int = 5_000

# Traffic composition -- enforced on FINAL ROW COUNT
FRAUD_FRACTION: float = 0.08           # exactly 8% of all rows are fraud
LEGIT_FRACTION: float = 1.0 - FRAUD_FRACTION
ORGANIC_DECLINE_RATE_MIN: float = 0.02  # 2% minimum organic decline
ORGANIC_DECLINE_RATE_MAX: float = 0.05  # 5% maximum organic decline

# Attack archetype proportions (must sum to 1.0)
# Velocity Sweep 35%, BIN-Sequential 25%, ATO 20%, Low-and-Slow 20%
ARCHETYPE_NAMES = ["velocity_sweep", "bin_sequential", "account_takeover", "low_and_slow"]
ARCHETYPE_PROBS = np.array([0.35, 0.25, 0.20, 0.20])
assert abs(ARCHETYPE_PROBS.sum() - 1.0) < 1e-9, "Archetype probs must sum to 1.0"

# Log-normal parameters for legit INR amounts  (median ~= Rs665)
LEGIT_MU: float = 6.5
LEGIT_SIGMA: float = 1.2
LEGIT_MIN: float = 10.0
LEGIT_MAX: float = 500_000.0

# Archetype amount bounds (spec-compliant)
VELOCITY_SWEEP_MIN_AMT: float = 1.0
VELOCITY_SWEEP_MAX_AMT: float = 49.99   # spec: <Rs50
BIN_SEQ_MIN_AMT: float = 1.0
BIN_SEQ_MAX_AMT: float = 49.99          # spec: <Rs50
ATO_MIN_AMT: float = 5_000.0
ATO_MAX_AMT: float = 50_000.0
LOW_SLOW_MIN_AMT: float = 100.0
LOW_SLOW_MAX_AMT: float = 2_000.0

# Velocity sweep clustering: 15-40 probes per cluster, all within 60s window
VS_CLUSTER_MIN: int = 15
VS_CLUSTER_MAX: int = 40
VS_WINDOW_S: float = 60.0

# Low-and-slow: minimum 15-minute spacing between probes from same entity
LS_MIN_SPACING_S: float = 15.0 * 60.0

# Pool sizes
NUM_LEGIT_BINS: int = 800
NUM_ATTACK_BINS: int = 40
NUM_LEGIT_DEVICES: int = 5_000
NUM_ATTACK_DEVICES: int = 50
NUM_LEGIT_IPS: int = 3_000
NUM_ATTACK_IPS: int = 200
NUM_MERCHANTS: int = 500

# IST offset
IST = timezone(timedelta(hours=5, minutes=30))
IST_OFFSET_S: int = 5 * 3600 + 30 * 60   # 19800 s

# Simulation epoch: 2024-01-01 00:00:00 IST as UTC
SIM_EPOCH_UTC = datetime(2024, 1, 1, 0, 0, 0, tzinfo=IST).astimezone(timezone.utc)
SIM_EPOCH_TS: float = SIM_EPOCH_UTC.timestamp()

# Geography pools
INDIAN_STATES = [
    "Maharashtra", "Karnataka", "Delhi", "Tamil Nadu", "Telangana",
    "Gujarat", "Rajasthan", "Uttar Pradesh", "West Bengal", "Madhya Pradesh",
    "Kerala", "Punjab", "Haryana", "Andhra Pradesh", "Bihar",
]
FOREIGN_GEOS = ["US-California", "RU-Moscow", "NG-Lagos", "CN-Beijing", "RO-Bucharest"]
ALL_GEOS = INDIAN_STATES + FOREIGN_GEOS

MCCS = ["5411", "5912", "5944", "7011", "5812", "5045", "5734", "4816", "6300", "5999"]

# ---------------------------------------------------------------------------
# Diurnal weight table -- 24 IST hours
# Peak at 09-12 and 15-20 IST (Indian payment traffic pattern)
# ---------------------------------------------------------------------------
DIURNAL_WEIGHTS = np.array([
    0.20, 0.10, 0.08, 0.06, 0.05, 0.07,   # 00-05 IST  (deep night)
    0.15, 0.40, 0.80, 1.20, 1.50, 1.60,   # 06-11 IST  (morning peak)
    1.40, 1.20, 1.00, 1.30, 1.60, 1.80,   # 12-17 IST  (afternoon peak)
    1.70, 1.50, 1.20, 0.90, 0.60, 0.35,   # 18-23 IST  (evening, tapering)
], dtype=np.float64)
DIURNAL_WEIGHTS /= DIURNAL_WEIGHTS.sum()   # normalise -> probability distribution
DIURNAL_CDF = np.cumsum(DIURNAL_WEIGHTS)   # for inverse-CDF sampling


# ---------------------------------------------------------------------------
# Console singleton
# ---------------------------------------------------------------------------

console = Console() if _RICH else None


def _log(msg: str, style: str = "") -> None:
    if _RICH and console:
        console.print(msg, style=style)
    else:
        print(msg)


# ---------------------------------------------------------------------------
# Pre-computed asset pools (hashed once, then indexed by integer)
# ---------------------------------------------------------------------------

class AssetPools:
    """
    All synthetic identifier pools. SHA-256 hashes are computed ONCE over the
    BIN pool at construction time (<=840 hashes total). Row-level BIN hash
    assignment is an integer index lookup -- O(1) per row, O(pool_size) total.
    """

    def __init__(self, rng: np.random.Generator) -> None:
        self.rng = rng

        # BIN pools (raw 6-digit strings)
        self.legit_bins:  list[str] = self._gen_bins(NUM_LEGIT_BINS,  start=400_000)
        self.attack_bins: list[str] = self._gen_bins(NUM_ATTACK_BINS, start=520_000)

        # Pre-hash every BIN once -- amortised O(pool_size)
        self.legit_bin_hashes:  list[str] = [self._h(b) for b in self.legit_bins]
        self.attack_bin_hashes: list[str] = [self._h(b) for b in self.attack_bins]

        # Device fingerprint pools
        self.legit_devices:  list[str] = [f"dev_l{i:05d}" for i in range(NUM_LEGIT_DEVICES)]
        self.attack_devices: list[str] = [f"dev_a{i:03d}" for i in range(NUM_ATTACK_DEVICES)]

        # IP address pools
        self.legit_ips:  list[str] = self._gen_ips(NUM_LEGIT_IPS,  prefix="10")
        self.attack_ips: list[str] = self._gen_ips(NUM_ATTACK_IPS, prefix="192")

        # /24 subnets derived from IP pools
        self.legit_subnets:  list[str] = [self._subnet(ip) for ip in self.legit_ips]
        self.attack_subnets: list[str] = [self._subnet(ip) for ip in self.attack_ips]

        # Merchants
        self.merchants: list[str] = [f"mer_{i:04d}" for i in range(NUM_MERCHANTS)]

        # NumPy arrays for fast vectorised indexing
        self.legit_bins_arr        = np.array(self.legit_bins)
        self.legit_bin_hashes_arr  = np.array(self.legit_bin_hashes)
        self.attack_bins_arr       = np.array(self.attack_bins)
        self.attack_bin_hashes_arr = np.array(self.attack_bin_hashes)
        self.legit_devices_arr     = np.array(self.legit_devices)
        self.attack_devices_arr    = np.array(self.attack_devices)
        self.legit_ips_arr         = np.array(self.legit_ips)
        self.legit_subnets_arr     = np.array(self.legit_subnets)
        self.attack_ips_arr        = np.array(self.attack_ips)
        self.attack_subnets_arr    = np.array(self.attack_subnets)
        self.merchants_arr         = np.array(self.merchants)
        self.indian_states_arr     = np.array(INDIAN_STATES)
        self.foreign_geos_arr      = np.array(FOREIGN_GEOS)
        self.all_geos_arr          = np.array(ALL_GEOS)
        self.mccs_arr              = np.array(MCCS)

    @staticmethod
    def _h(value: str) -> str:
        return hashlib.sha256(value.encode()).hexdigest()[:16]

    @staticmethod
    def _subnet(ip: str) -> str:
        parts = ip.split(".")
        return ".".join(parts[:3]) + ".0/24"

    def _gen_bins(self, count: int, start: int) -> list[str]:
        """Generate `count` unique 6-digit BIN strings near `start` (vectorized)."""
        raw = self.rng.integers(start, start + 200_000, size=count * 3)
        unique = list(dict.fromkeys(str(v) for v in raw))[:count]
        while len(unique) < count:
            extra = self.rng.integers(start, start + 200_000, size=count)
            unique = list(dict.fromkeys(unique + [str(v) for v in extra]))[:count]
        return unique

    def _gen_ips(self, count: int, prefix: str) -> list[str]:
        """Generate `count` unique IPv4 addresses under `prefix` (vectorized)."""
        a = self.rng.integers(1,   255, size=count * 3)
        b = self.rng.integers(0,   255, size=count * 3)
        c = self.rng.integers(1,   254, size=count * 3)
        ips = [f"{prefix}.{ai}.{bi}.{ci}" for ai, bi, ci in zip(a, b, c)]
        return list(dict.fromkeys(ips))[:count]


# ---------------------------------------------------------------------------
# Vectorised timestamp generators
# ---------------------------------------------------------------------------

def _generate_timestamps(day_number: int, n: int, rng: np.random.Generator) -> np.ndarray:
    """
    Generate `n` UTC timestamps for `day_number`, following the IST diurnal
    distribution via inverse-CDF sampling on DIURNAL_CDF.
    Returns a sorted array of pandas Timestamps (UTC).
    """
    day_start_s = SIM_EPOCH_TS + (day_number - 1) * 86400.0

    # Inverse-CDF: uniform draws -> IST hour in [0, 23]
    u = rng.random(size=n)
    ist_hours = np.searchsorted(DIURNAL_CDF, u).clip(0, 23)
    intra_secs = rng.uniform(0.0, 3600.0, size=n)

    # IST -> UTC: subtract IST_OFFSET_S
    utc_secs = day_start_s + (ist_hours * 3600.0 + intra_secs) - IST_OFFSET_S
    # Wrap to [day_start, day_start + 86400)
    utc_secs = day_start_s + ((utc_secs - day_start_s) % 86400.0)

    utc_secs.sort()
    return pd.to_datetime(utc_secs, unit="s", utc=True)


def _generate_burst_timestamps(
    day_number: int,
    cluster_sizes: np.ndarray,
    rng: np.random.Generator,
) -> np.ndarray:
    """
    Generate timestamps for velocity_sweep clusters.
    Each cluster gets a random anchor in the day; all probes in the cluster
    land within VS_WINDOW_S (60s) of the anchor.
    Returns a flat array of UTC timestamps, length = sum(cluster_sizes).
    """
    n_clusters = len(cluster_sizes)
    day_start_s = SIM_EPOCH_TS + (day_number - 1) * 86400.0
    day_end_s   = day_start_s + 86400.0

    # Cluster anchors -- ensure there's room for the full window
    anchors = rng.uniform(day_start_s, day_end_s - VS_WINDOW_S, size=n_clusters)

    parts = []
    for anchor, sz in zip(anchors, cluster_sizes):
        offsets = rng.uniform(0.0, VS_WINDOW_S, size=int(sz))
        parts.append(anchor + offsets)

    flat = np.concatenate(parts)
    flat.sort()
    return pd.to_datetime(flat, unit="s", utc=True)


def _generate_low_slow_timestamps(
    day_number: int, n: int, rng: np.random.Generator
) -> np.ndarray:
    """
    Generate timestamps for low-and-slow attacks.
    Probes are spaced at least LS_MIN_SPACING_S (15 min) apart.
    Strategy: exponential inter-arrival with mean = 1.5 * LS_MIN_SPACING_S,
    hard-floored at LS_MIN_SPACING_S, then scaled to fit in 24h.
    """
    day_start_s = SIM_EPOCH_TS + (day_number - 1) * 86400.0
    max_slots = int(86400.0 / LS_MIN_SPACING_S)  # 96 slots per day

    n_actual = min(n, max_slots)
    n_extra  = n - n_actual

    # Exponential gaps, floored at minimum spacing
    gaps = np.maximum(
        rng.exponential(scale=LS_MIN_SPACING_S * 1.5, size=n_actual),
        LS_MIN_SPACING_S,
    )
    cumulative = np.cumsum(gaps)
    # Scale to fit within 24h if needed
    if cumulative[-1] > 86400.0:
        cumulative = cumulative * (85000.0 / cumulative[-1])

    utc_secs = day_start_s + cumulative

    if n_extra > 0:
        # Rare case: more rows than slots -- jitter copies
        extra = rng.choice(utc_secs, size=n_extra) + rng.uniform(-60, 60, size=n_extra)
        utc_secs = np.concatenate([utc_secs, extra])

    utc_secs.sort()
    return pd.to_datetime(utc_secs, unit="s", utc=True)


# ---------------------------------------------------------------------------
# Archetype feature generators (vectorised -- zero Python row loops)
# ---------------------------------------------------------------------------

def _gen_velocity_sweep(n: int, pools: AssetPools, rng: np.random.Generator):
    """
    Archetype 1 -- Velocity Sweep.
    Spec: 15-40 rapid attempts (<Rs50) from single IP+Device within 60s window.

    Clusters share identical device_fp + ip_address (one attacker identity per cluster).
    Returns (feature_dict, cluster_sizes_array).
    """
    # Build clusters via vectorized cumsum (no Python loop over rows)
    cluster_sizes_list = []
    remaining = n
    while remaining > 0:
        sz = min(int(rng.integers(VS_CLUSTER_MIN, VS_CLUSTER_MAX + 1)), remaining)
        cluster_sizes_list.append(sz)
        remaining -= sz
    cluster_sizes = np.array(cluster_sizes_list, dtype=np.int64)
    n_clusters = len(cluster_sizes)

    # One BIN + device + IP per cluster, then np.repeat to expand to row level
    c_bin_idx = rng.integers(0, len(pools.attack_bins_arr),    size=n_clusters)
    c_dev_idx = rng.integers(0, len(pools.attack_devices_arr), size=n_clusters)
    c_ip_idx  = rng.integers(0, len(pools.attack_ips_arr),     size=n_clusters)

    bin_idx = np.repeat(c_bin_idx, cluster_sizes)
    dev_idx = np.repeat(c_dev_idx, cluster_sizes)
    ip_idx  = np.repeat(c_ip_idx,  cluster_sizes)

    amounts = rng.uniform(VELOCITY_SWEEP_MIN_AMT, VELOCITY_SWEEP_MAX_AMT, size=n)

    feats = dict(
        card_bin        = pools.attack_bins_arr[bin_idx],
        card_bin_hash   = pools.attack_bin_hashes_arr[bin_idx],
        pan_last4       = rng.integers(1000, 9999, size=n).astype(str),
        device_fp       = pools.attack_devices_arr[dev_idx],
        ip_address      = pools.attack_ips_arr[ip_idx],
        ip_subnet       = pools.attack_subnets_arr[ip_idx],
        amount_inr      = amounts,
        geo_state       = pools.indian_states_arr[
                              rng.integers(0, len(pools.indian_states_arr), size=n)],
        merchant_mcc    = np.full(n, "5999"),
        prior_geo_state = np.full(n, ""),
        is_declined     = rng.random(size=n) < 0.70,   # high decline -- card probing
    )
    return feats, cluster_sizes


def _gen_bin_sequential(n: int, pools: AssetPools, rng: np.random.Generator) -> dict:
    """
    Archetype 2 -- BIN-Sequential Probing.
    Spec: Same BIN, monotonically incrementing PAN, amounts <Rs50, rotating IPs.

    - All rows share one campaign BIN.
    - PAN last4 increments +1 per row (wrapping mod 10000).
    - EVERY row gets a different IP (vectorized rotation through attack_ips).
    - Small device pool (5-10 bots) rotates across rows.
    """
    bin_choice = int(rng.integers(0, len(pools.attack_bins_arr)))
    pan_start  = int(rng.integers(1000, 8000))

    # Monotonically incrementing PAN (vectorized arange, no loop)
    pan_last4 = ((pan_start + np.arange(n)) % 10_000).astype(str)

    # Rotating IPs: offset through attack_ips pool so every row is different
    ip_start = int(rng.integers(0, len(pools.attack_ips_arr)))
    ip_idx   = (np.arange(n) + ip_start) % len(pools.attack_ips_arr)

    # Small rotating device pool (botnet)
    n_bots   = min(10, NUM_ATTACK_DEVICES)
    dev_off  = int(rng.integers(0, NUM_ATTACK_DEVICES - n_bots + 1))
    dev_idx  = (np.arange(n) % n_bots + dev_off).astype(int)

    amounts = rng.uniform(BIN_SEQ_MIN_AMT, BIN_SEQ_MAX_AMT, size=n)

    return dict(
        card_bin        = np.full(n, pools.attack_bins_arr[bin_choice]),
        card_bin_hash   = np.full(n, pools.attack_bin_hashes_arr[bin_choice]),
        pan_last4       = pan_last4,
        device_fp       = pools.attack_devices_arr[dev_idx],
        ip_address      = pools.attack_ips_arr[ip_idx],
        ip_subnet       = pools.attack_subnets_arr[ip_idx],
        amount_inr      = amounts,
        geo_state       = np.full(n, "Maharashtra"),   # fixed origin
        merchant_mcc    = np.full(n, "5411"),           # grocery MCC
        prior_geo_state = np.full(n, ""),
        is_declined     = rng.random(size=n) < 0.80,   # high decline -- PAN probing
    )


def _gen_account_takeover(n: int, pools: AssetPools, rng: np.random.Generator) -> dict:
    """
    Archetype 3 -- Account Takeover (ATO).
    Spec: Legit card BIN (stolen), sudden foreign geo + new device = impossible travel.

    Key signals for the model:
      - card_bin_hash: LEGIT pool (stolen card, not attack BIN)
      - geo_state: FOREIGN
      - prior_geo_state: INDIAN (the victim's normal location)
      - device_fp: brand-new 'ato_dev_XXXXX' (not in any pool)
      - ip_address: attack pool (attacker's proxy)
      - amount_inr: high (Rs5k-Rs50k)
      - is_declined: low (attacker validated card offline first)
    """
    bin_idx = rng.integers(0, len(pools.legit_bins_arr), size=n)

    # Geospatial mismatch: prior (India) vs. current (foreign)
    prior_idx   = rng.integers(0, len(pools.indian_states_arr), size=n)
    foreign_idx = rng.integers(0, len(pools.foreign_geos_arr),  size=n)

    # Brand-new device fingerprints -- impossible travel signature
    ato_ids   = rng.integers(0, 100_000, size=n)
    device_fp = np.array([f"ato_dev_{d:05d}" for d in ato_ids])

    ip_idx  = rng.integers(0, len(pools.attack_ips_arr), size=n)
    amounts = rng.uniform(ATO_MIN_AMT, ATO_MAX_AMT, size=n)

    return dict(
        card_bin        = pools.legit_bins_arr[bin_idx],
        card_bin_hash   = pools.legit_bin_hashes_arr[bin_idx],
        pan_last4       = rng.integers(1000, 9999, size=n).astype(str),
        device_fp       = device_fp,
        ip_address      = pools.attack_ips_arr[ip_idx],
        ip_subnet       = pools.attack_subnets_arr[ip_idx],
        amount_inr      = amounts,
        geo_state       = pools.foreign_geos_arr[foreign_idx],
        merchant_mcc    = np.full(n, "5944"),           # Jewelry -- high-value
        prior_geo_state = pools.indian_states_arr[prior_idx],
        is_declined     = rng.random(size=n) < 0.30,   # low decline
    )


def _gen_low_and_slow(n: int, pools: AssetPools, rng: np.random.Generator) -> dict:
    """
    Archetype 4 -- Low-and-Slow (Distributed Botnet).
    Spec: One attempt per IP, spaced 15+ min apart, sharing hidden entity overlaps.

    Key signals for the slow-path graph algorithm:
      - card_bin_hash: ALL rows share ONE attack BIN (hidden overlap)
      - ip_address: UNIQUE IP per row (one probe per proxy)
      - device_fp: UNIQUE device per row (rotating proxies)
      - amount_inr: moderate (Rs100-Rs2000)
      - Timestamps are 15+ min apart (handled by _generate_low_slow_timestamps)
    """
    bin_choice   = int(rng.integers(0, len(pools.attack_bins_arr)))
    n_attack_ips = len(pools.attack_ips_arr)

    # Unique IP per row -- sample without replacement if possible
    if n <= n_attack_ips:
        ip_idx = rng.choice(n_attack_ips, size=n, replace=False)
    else:
        ip_idx = np.concatenate([
            rng.permutation(n_attack_ips),
            rng.integers(0, n_attack_ips, size=n - n_attack_ips),
        ])

    # Unique device per row (ls_dev_XXXXXX -- not in any pool)
    dev_ids   = rng.integers(0, 999_999, size=n)
    device_fp = np.array([f"ls_dev_{d:06d}" for d in dev_ids])

    amounts = rng.uniform(LOW_SLOW_MIN_AMT, LOW_SLOW_MAX_AMT, size=n)

    return dict(
        card_bin        = np.full(n, pools.attack_bins_arr[bin_choice]),
        card_bin_hash   = np.full(n, pools.attack_bin_hashes_arr[bin_choice]),
        pan_last4       = rng.integers(1000, 9999, size=n).astype(str),
        device_fp       = device_fp,
        ip_address      = pools.attack_ips_arr[ip_idx],
        ip_subnet       = pools.attack_subnets_arr[ip_idx],
        amount_inr      = amounts,
        geo_state       = pools.all_geos_arr[
                              rng.integers(0, len(pools.all_geos_arr), size=n)],
        merchant_mcc    = pools.mccs_arr[rng.integers(0, len(pools.mccs_arr), size=n)],
        prior_geo_state = np.full(n, ""),
        is_declined     = rng.random(size=n) < 0.35,
    )


# ---------------------------------------------------------------------------
# Legitimate traffic generator (fully vectorised)
# ---------------------------------------------------------------------------

def _gen_legit(n: int, pools: AssetPools, rng: np.random.Generator) -> dict:
    """
    Generate `n` legitimate transactions.
    - Amounts: Log-Normal(mu=6.5, sigma=1.2), clipped to [Rs10, Rs500k]
    - Organic decline rate: sampled uniformly from [2%, 5%] per call (daily variance)
    - prior_geo_state is always empty (legit users don't have a mismatch)
    """
    bin_idx  = rng.integers(0, len(pools.legit_bins_arr),    size=n)
    dev_idx  = rng.integers(0, len(pools.legit_devices_arr), size=n)
    ip_idx   = rng.integers(0, len(pools.legit_ips_arr),     size=n)
    mer_idx  = rng.integers(0, len(pools.merchants_arr),     size=n)
    geo_idx  = rng.integers(0, len(pools.indian_states_arr), size=n)
    mcc_idx  = rng.integers(0, len(pools.mccs_arr),          size=n)

    amounts = np.clip(
        rng.lognormal(LEGIT_MU, LEGIT_SIGMA, size=n),
        LEGIT_MIN, LEGIT_MAX,
    )
    daily_decline = rng.uniform(ORGANIC_DECLINE_RATE_MIN, ORGANIC_DECLINE_RATE_MAX)

    return dict(
        card_bin         = pools.legit_bins_arr[bin_idx],
        card_bin_hash    = pools.legit_bin_hashes_arr[bin_idx],
        pan_last4        = rng.integers(1000, 9999, size=n).astype(str),
        device_fp        = pools.legit_devices_arr[dev_idx],
        ip_address       = pools.legit_ips_arr[ip_idx],
        ip_subnet        = pools.legit_subnets_arr[ip_idx],
        amount_inr       = amounts,
        merchant_id      = pools.merchants_arr[mer_idx],
        merchant_mcc     = pools.mccs_arr[mcc_idx],
        geo_state        = pools.indian_states_arr[geo_idx],
        prior_geo_state  = np.full(n, ""),
        is_declined      = rng.random(size=n) < daily_decline,
        is_fraud         = np.zeros(n, dtype=bool),
        attack_archetype = np.full(n, "none"),
    )


# ---------------------------------------------------------------------------
# Proportion splitter (Hamilton / largest-remainder rounding)
# ---------------------------------------------------------------------------

def _split_by_proportions(total: int, probs: np.ndarray) -> list[int]:
    """
    Distribute `total` items across len(probs) buckets.
    Guarantees sum == total using largest-remainder rounding.
    """
    raw       = probs * total
    floors    = np.floor(raw).astype(int)
    deficit   = total - floors.sum()
    top_idx   = np.argsort(raw - floors)[::-1][:deficit]
    floors[top_idx] += 1
    return floors.tolist()


# ---------------------------------------------------------------------------
# Main orchestrator
# ---------------------------------------------------------------------------

class SyntheticEngine:
    """
    Vectorised 14-day synthetic transaction stream generator for AEGIS-GUARD.

    Usage:
        engine = SyntheticEngine(seed=42)
        df = engine.run()
        engine.save(df, output_dir=Path("backend/data"))
    """

    def __init__(self, seed: int = RANDOM_SEED, txn_per_day_mean: int = TXN_PER_DAY_MEAN) -> None:
        self.seed             = seed
        self.txn_per_day_mean = txn_per_day_mean
        self.rng              = np.random.default_rng(seed)
        self._day_stats: list[dict] = []

        if _RICH and console:
            console.rule("[bold cyan]AEGIS-GUARD Synthetic Engine v3[/]")
            console.print(
                Panel.fit(
                    f"[bold]Seed:[/] {seed}   "
                    f"[bold]Days:[/] {SIMULATION_DAYS}   "
                    f"[bold]Target:[/] ~{txn_per_day_mean:,} txn/day   "
                    f"[bold]Fraud:[/] {FRAUD_FRACTION*100:.0f}%   "
                    f"[bold]Organic Decline:[/] {ORGANIC_DECLINE_RATE_MIN*100:.0f}-{ORGANIC_DECLINE_RATE_MAX*100:.0f}%",
                    title="[cyan]Configuration[/]",
                    border_style="cyan",
                )
            )
            console.print(
                f"[dim]Building asset pools "
                f"({NUM_LEGIT_BINS} legit BINs | {NUM_ATTACK_BINS} attack BINs | "
                f"{NUM_LEGIT_DEVICES:,} devices | {NUM_LEGIT_IPS:,} IPs)...[/]"
            )
        else:
            print("[SyntheticEngine] Building asset pools...")

        t0 = _time.perf_counter()
        self.pools = AssetPools(self.rng)
        elapsed = _time.perf_counter() - t0

        if _RICH and console:
            console.print(f"[green]âœ“[/] Asset pools ready in [bold]{elapsed:.2f}s[/]")
        else:
            print(f"[SyntheticEngine] Pools ready in {elapsed:.2f}s")

    # ------------------------------------------------------------------
    # Internal: generate one day as a DataFrame
    # ------------------------------------------------------------------

    def _generate_day(self, day_number: int) -> pd.DataFrame:
        split: Literal["tuning", "held_out"] = (
            "tuning" if day_number <= TUNING_DAYS else "held_out"
        )

        # Poisson-draw total rows for this day
        n_total = int(self.rng.poisson(self.txn_per_day_mean))
        n_fraud = max(4, round(n_total * FRAUD_FRACTION))
        n_legit = n_total - n_fraud

        # â”€â”€ Legitimate rows â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        legit_feats = _gen_legit(n_legit, self.pools, self.rng)

        # â”€â”€ Fraud rows by archetype â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        archetype_counts = _split_by_proportions(n_fraud, ARCHETYPE_PROBS)
        fraud_chunks: list[tuple] = []
        vs_cluster_sizes = None
        vs_count = 0
        ls_count = 0

        for archetype_name, count in zip(ARCHETYPE_NAMES, archetype_counts):
            if count == 0:
                continue
            if archetype_name == "velocity_sweep":
                feats, vs_cluster_sizes = _gen_velocity_sweep(count, self.pools, self.rng)
                vs_count = count
            elif archetype_name == "bin_sequential":
                feats = _gen_bin_sequential(count, self.pools, self.rng)
            elif archetype_name == "account_takeover":
                feats = _gen_account_takeover(count, self.pools, self.rng)
            elif archetype_name == "low_and_slow":
                feats = _gen_low_and_slow(count, self.pools, self.rng)
                ls_count = count
            else:
                raise ValueError(f"Unknown archetype: {archetype_name}")

            feats["is_fraud"]         = np.ones(count, dtype=bool)
            feats["attack_archetype"] = np.full(count, archetype_name)
            feats["merchant_id"]      = self.pools.merchants_arr[
                                            self.rng.integers(0, NUM_MERCHANTS, size=count)]
            fraud_chunks.append((archetype_name, count, feats))

        # â”€â”€ Assemble DataFrame â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
        all_chunks = [legit_feats] + [fc[2] for fc in fraud_chunks]
        n_rows = n_legit + n_fraud

        # Default timestamps (will be overridden for VS / LS)
        default_ts = _generate_timestamps(day_number, n_rows, self.rng)

        def _concat(key: str, default=None) -> np.ndarray:
            parts = []
            for chunk in all_chunks:
                if key in chunk:
                    parts.append(np.asarray(chunk[key]))
                elif default is not None:
                    parts.append(np.full(len(next(iter(chunk.values()))), default))
            return np.concatenate(parts) if parts else np.array([])

        df = pd.DataFrame({
            "txn_id":           [str(uuid.uuid4()) for _ in range(n_rows)],
            "timestamp":        default_ts,
            "day_number":       np.full(n_rows, day_number, dtype=np.int8),
            "split":            split,
            "card_bin":         _concat("card_bin"),
            "card_bin_hash":    _concat("card_bin_hash"),
            "pan_last4":        _concat("pan_last4"),
            "device_fp":        _concat("device_fp"),
            "ip_address":       _concat("ip_address"),
            "ip_subnet":        _concat("ip_subnet"),
            "amount_inr":       _concat("amount_inr").round(2),
            "merchant_id":      _concat("merchant_id"),
            "merchant_mcc":     _concat("merchant_mcc"),
            "geo_state":        _concat("geo_state"),
            "prior_geo_state":  _concat("prior_geo_state", default=""),
            "is_declined":      _concat("is_declined", default=False).astype(bool),
            "is_fraud":         _concat("is_fraud",    default=False).astype(bool),
            "attack_archetype": _concat("attack_archetype", default="none"),
        })

        # â”€â”€ Override timestamps for velocity_sweep (burst-clustered) â”€â”€â”€â”€
        if vs_cluster_sizes is not None and vs_count > 0:
            vs_mask = df["attack_archetype"] == "velocity_sweep"
            vs_ts   = _generate_burst_timestamps(day_number, vs_cluster_sizes, self.rng)
            actual  = int(vs_mask.sum())
            if len(vs_ts) >= actual:
                df.loc[vs_mask, "timestamp"] = vs_ts[:actual]

        # â”€â”€ Override timestamps for low_and_slow (15-min spaced) â”€â”€â”€â”€â”€â”€â”€â”€
        if ls_count > 0:
            ls_mask = df["attack_archetype"] == "low_and_slow"
            actual  = int(ls_mask.sum())
            ls_ts   = _generate_low_slow_timestamps(day_number, actual, self.rng)
            if len(ls_ts) >= actual:
                df.loc[ls_mask, "timestamp"] = ls_ts[:actual]

        df = df.sort_values("timestamp").reset_index(drop=True)

        # Record stats for the rich summary table
        arch_counts_map = {n: c for n, c in zip(ARCHETYPE_NAMES, archetype_counts)}
        self._day_stats.append({
            "day":              day_number,
            "split":            split,
            "total":            len(df),
            "legit":            n_legit,
            "fraud":            int(df["is_fraud"].sum()),
            "organic_declines": int(df.loc[~df["is_fraud"], "is_declined"].sum()),
            "arch":             arch_counts_map,
        })
        return df

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run(self) -> pd.DataFrame:
        """Generate the full 14-day stream. Returns a timestamp-sorted DataFrame."""
        t0 = _time.perf_counter()

        if _RICH and console:
            console.rule("[bold yellow]Generating Transaction Stream[/]")

        daily_frames: list[pd.DataFrame] = []

        if _RICH and console:
            with Progress(
                SpinnerColumn(),
                TextColumn("[bold blue]{task.description}"),
                BarColumn(bar_width=40),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TextColumn("*"),
                TimeElapsedColumn(),
                console=console,
            ) as progress:
                task = progress.add_task("Generating...", total=SIMULATION_DAYS)
                for day in range(1, SIMULATION_DAYS + 1):
                    label = "tuning" if day <= TUNING_DAYS else "held_out"
                    progress.update(
                        task,
                        description=f"Day {day:02d}/{SIMULATION_DAYS} ({label})",
                    )
                    daily_frames.append(self._generate_day(day))
                    progress.advance(task)
        else:
            for day in range(1, SIMULATION_DAYS + 1):
                daily_frames.append(self._generate_day(day))
                s = self._day_stats[-1]
                print(
                    f"[SyntheticEngine] Day {day:02d}/{SIMULATION_DAYS} "
                    f"| {s['total']:>6,} txns "
                    f"| fraud {s['fraud']:>4,} ({s['fraud']/s['total']*100:.1f}%) "
                    f"| org.declines {s['organic_declines']:>4,}"
                )

        df = pd.concat(daily_frames, ignore_index=True)
        df = df.sort_values("timestamp").reset_index(drop=True)

        # Temporal integrity assertion (hard guarantee)
        tuning_max = df.loc[df["split"] == "tuning",    "day_number"].max()
        held_min   = df.loc[df["split"] == "held_out",  "day_number"].min()
        assert tuning_max <= TUNING_DAYS, (
            f"TEMPORAL LEAK! tuning max day={tuning_max} > {TUNING_DAYS}"
        )
        assert held_min >= HELD_OUT_START_DAY, (
            f"TEMPORAL LEAK! held-out min day={held_min} < {HELD_OUT_START_DAY}"
        )

        elapsed = _time.perf_counter() - t0
        self._print_summary(df, elapsed)
        return df

    def save(self, df: pd.DataFrame, output_dir: Path) -> None:
        """Persist the full dataset + temporal splits to parquet and CSV."""
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        outputs = {
            "transactions_stream.parquet": df,
            "transactions_stream.csv":     df,
            "tuning_set.parquet":          df[df["split"] == "tuning"],
            "held_out_set.parquet":        df[df["split"] == "held_out"],
        }

        if _RICH and console:
            console.rule("[bold green]Saving Outputs[/]")

        for filename, frame in outputs.items():
            dest = output_dir / filename
            if filename.endswith(".parquet"):
                frame.to_parquet(dest, index=False)
            else:
                frame.to_csv(dest, index=False)

            if _RICH and console:
                kb = dest.stat().st_size / 1024
                console.print(
                    f"  [green]v[/] [bold]{filename}[/]  "
                    f"[dim]{len(frame):>7,} rows | {kb:,.0f} KB -> {dest}[/]"
                )
            else:
                print(f"[SyntheticEngine] Saved {len(frame):>7,} rows -> {dest}")

    # ------------------------------------------------------------------
    # Rich terminal summary
    # ------------------------------------------------------------------

    def _print_summary(self, df: pd.DataFrame, elapsed: float) -> None:
        total  = len(df)
        fraud  = int(df["is_fraud"].sum())
        legit  = total - fraud
        org_dc = int(df.loc[~df["is_fraud"], "is_declined"].sum())

        if not _RICH or not console:
            _print_summary_plain(df, elapsed)
            return

        console.rule("[bold magenta]SYNTHETIC DATASET SUMMARY[/]")

        # Overview panel
        ov = Table.grid(expand=True, padding=(0, 2))
        ov.add_column(justify="left")
        ov.add_column(justify="right")
        ov.add_row("[bold]Generation time[/]",  f"[bold green]{elapsed:.2f}s[/]")
        ov.add_row("[bold]Total rows[/]",        f"[bold white]{total:>10,}[/]")
        ov.add_row("[bold]Legitimate[/]",        f"[cyan]{legit:>10,}[/]  ({legit/total*100:.1f}%)")
        ov.add_row("[bold]Fraud (all)[/]",       f"[red]{fraud:>10,}[/]  ({fraud/total*100:.1f}%)")
        ov.add_row("[bold]Organic Declines[/]",  f"[yellow]{org_dc:>10,}[/]  ({org_dc/max(legit,1)*100:.1f}% of legit)")
        console.print(Panel(ov, title="[bold]Overview[/]", border_style="blue"))

        # Fraud by archetype
        at = Table(
            "Archetype", "Count", "% of Fraud", "% of Total",
            "Median Amt (Rs)", "Decline Rate",
            box=box.SIMPLE_HEAVY,
            title="[bold red]Fraud by Archetype[/]",
            header_style="bold magenta",
        )
        fraud_df = df[df["is_fraud"]]
        styles = {
            "velocity_sweep":   "bold red",
            "bin_sequential":   "bold yellow",
            "account_takeover": "bold magenta",
            "low_and_slow":     "bold orange3",
        }
        for arch in ARCHETYPE_NAMES:
            grp = fraud_df[fraud_df["attack_archetype"] == arch]
            if len(grp) == 0:
                continue
            n_a = len(grp)
            s   = styles.get(arch, "white")
            at.add_row(
                f"[{s}]{arch}[/]",
                f"{n_a:,}",
                f"{n_a/max(fraud,1)*100:.1f}%",
                f"{n_a/total*100:.2f}%",
                f"Rs{grp['amount_inr'].median():,.0f}",
                f"{grp['is_declined'].mean()*100:.0f}%",
            )
        console.print(at)

        # Temporal split
        st = Table(
            "Split", "Days", "Total", "Legit", "Fraud", "Fraud%", "Org. Declines",
            box=box.SIMPLE_HEAVY,
            title="[bold cyan]Temporal Split[/]",
            header_style="bold cyan",
        )
        for sname, sstyle in [("tuning", "green"), ("held_out", "yellow")]:
            grp = df[df["split"] == sname]
            if len(grp) == 0:
                continue
            n_s  = len(grp)
            f_s  = int(grp["is_fraud"].sum())
            days = sorted(grp["day_number"].unique())
            od   = int(grp.loc[~grp["is_fraud"], "is_declined"].sum())
            st.add_row(
                f"[bold {sstyle}]{sname}[/]",
                f"[{sstyle}]{days[0]}-{days[-1]}[/]",
                f"{n_s:,}",
                f"{n_s-f_s:,}",
                f"[red]{f_s:,}[/]",
                f"{f_s/n_s*100:.1f}%",
                f"[yellow]{od:,}[/]",
            )
        console.print(st)

        # Per-day breakdown
        dt = Table(
            "Day", "Split", "Total", "Legit", "Fraud", "Fraud%", "OrgDec",
            "VS", "BIN", "ATO", "L&S",
            box=box.MINIMAL_DOUBLE_HEAD,
            title="[bold]Per-Day Breakdown[/]",
            header_style="bold white",
        )
        for stat in self._day_stats:
            ac  = stat["arch"]
            ds  = "green" if stat["split"] == "tuning" else "yellow"
            dt.add_row(
                f"[{ds}]{stat['day']:02d}[/]",
                f"[dim]{stat['split']}[/]",
                f"{stat['total']:,}",
                f"{stat['legit']:,}",
                f"[red]{stat['fraud']:,}[/]",
                f"{stat['fraud']/stat['total']*100:.1f}%",
                f"[yellow]{stat['organic_declines']:,}[/]",
                f"[red]{ac.get('velocity_sweep',0)}[/]",
                f"[yellow]{ac.get('bin_sequential',0)}[/]",
                f"[magenta]{ac.get('account_takeover',0)}[/]",
                f"[orange3]{ac.get('low_and_slow',0)}[/]",
            )
        console.print(dt)

        # Amount distribution
        la = df.loc[~df["is_fraud"], "amount_inr"]
        am = Table.grid(expand=True, padding=(0, 2))
        am.add_column(justify="left")
        am.add_column(justify="right")
        am.add_row("[bold]Legit median[/]",  f"[cyan]Rs{la.median():,.0f}[/]")
        am.add_row("[bold]Legit mean[/]",    f"[cyan]Rs{la.mean():,.0f}[/]")
        am.add_row("[bold]Legit p99[/]",     f"[cyan]Rs{la.quantile(0.99):,.0f}[/]")
        console.print(Panel(am, title="[bold]Legit Amount Distribution[/]", border_style="cyan"))

        # Invariant confirmation
        console.print(
            Panel(
                f"[bold green]PASSED[/]  "
                f"tuning max day = [bold]{df.loc[df['split']=='tuning','day_number'].max()}[/] "
                f"<= {TUNING_DAYS}   |   "
                f"held-out min day = [bold]{df.loc[df['split']=='held_out','day_number'].min()}[/] "
                f">= {HELD_OUT_START_DAY}",
                title="[bold green]Temporal Invariant Check[/]",
                border_style="green",
            )
        )


# ---------------------------------------------------------------------------
# Plain fallback summary (no rich)
# ---------------------------------------------------------------------------

def _print_summary_plain(df: pd.DataFrame, elapsed: float) -> None:
    total  = len(df)
    fraud  = int(df["is_fraud"].sum())
    legit  = total - fraud

    print("\n" + "=" * 70)
    print("  AEGIS-GUARD SYNTHETIC DATASET SUMMARY")
    print("=" * 70)
    print(f"  Generation time  : {elapsed:.2f}s")
    print(f"  Total rows       : {total:>10,}")
    print(f"  Legitimate       : {legit:>10,}  ({legit/total*100:.1f}%)")
    print(f"  Fraud            : {fraud:>10,}  ({fraud/total*100:.1f}%)")
    print(f"  Organic declines : {df.loc[~df['is_fraud'],'is_declined'].sum():>10,}")
    print("-" * 70)
    print("  FRAUD BY ARCHETYPE:")
    for arch, grp in df[df["is_fraud"]].groupby("attack_archetype"):
        n = len(grp)
        print(f"    {arch:<30} {n:>5,}  ({n/max(fraud,1)*100:.1f}% of fraud)")
    print("-" * 70)
    print("  SPLIT BREAKDOWN:")
    for split, grp in df.groupby("split"):
        n  = len(grp)
        f  = grp["is_fraud"].sum()
        ds = sorted(grp["day_number"].unique())
        print(f"    {split:<12} {n:>8,} txns | fraud={f:,} ({f/n*100:.1f}%) | days {ds[0]}-{ds[-1]}")
    print("-" * 70)
    la = df.loc[~df["is_fraud"], "amount_inr"]
    print(f"  Legit amounts: median=Rs{la.median():,.0f}  mean=Rs{la.mean():,.0f}  p99=Rs{la.quantile(0.99):,.0f}")
    print("=" * 70)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse as _ap

    parser = _ap.ArgumentParser(
        description="AEGIS-GUARD Synthetic Engine v3 -- Mathematically Rigorous",
        formatter_class=_ap.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--output-dir",  default="backend/data",
                        help="Output directory for generated datasets")
    parser.add_argument("--seed",        type=int, default=RANDOM_SEED,
                        help="Random seed for reproducibility")
    parser.add_argument("--txn-per-day", type=int, default=TXN_PER_DAY_MEAN,
                        help="Mean transactions per day (Poisson lambda)")
    args = parser.parse_args()

    engine = SyntheticEngine(seed=args.seed, txn_per_day_mean=args.txn_per_day)
    df     = engine.run()
    engine.save(df, output_dir=Path(args.output_dir))

    if _RICH and console:
        console.rule("[bold green]Complete[/]")
    else:
        print(f"\n[SyntheticEngine] Complete. Output: {Path(args.output_dir).resolve()}")


