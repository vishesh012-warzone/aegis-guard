"""
backend/app/data_generator/synthetic_engine.py
===============================================
CONTRACT:
  - Runs OFFLINE only. Zero impact on fast-path latency.
  - Produces a 14-day transaction stream with ground-truth fraud labels.
  - Strict temporal isolation: Days 1-9 → tuning set, Days 10-14 → held-out.
  - NEVER compute normalization statistics across the temporal boundary.

DESIGN (v2 — vectorized):
  - Fraud ratio is enforced on the FINAL row count (not on Poisson arrival events).
  - All feature generation is NumPy-vectorized: timestamps, amounts, BIN/device/IP
    selection. No row-by-row Python loops on the hot generation path.
  - SHA-256 hashing is batched over the pre-built BIN pool (≤1000 hashes total),
    then integer-indexed per row — amortized hash cost ≈ O(pool_size), not O(N).
  - UUIDs are generated via uuid.uuid4() in a vectorised list-comp; faster than
    any Python loop with I/O.

TARGET SCALE:
  ~70,000 total transactions across 14 days (~5,000 / day).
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
import sys

import numpy as np
import pandas as pd

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

RANDOM_SEED: int = 42
SIMULATION_DAYS: int = 14
TUNING_DAYS: int = 9
HELD_OUT_START_DAY: int = 10

# Target ~5,000 transactions per day → ~70k over 14 days
TXN_PER_DAY_MEAN: int = 5_000

# Traffic composition — enforced on FINAL ROW COUNT
FRAUD_FRACTION: float = 0.08          # 8% of all rows are fraud
LEGIT_FRACTION: float = 1.0 - FRAUD_FRACTION  # 92%
ORGANIC_DECLINE_RATE: float = 0.03

# Attack archetype proportions (sum to 1.0)
ARCHETYPE_NAMES = ["velocity_sweep", "bin_sequential", "low_and_slow", "account_takeover"]
ARCHETYPE_PROBS = np.array([0.35, 0.25, 0.25, 0.15])

# Log-normal parameters for legit INR amounts  (median ≈ ₹665)
LEGIT_MU: float = 6.5
LEGIT_SIGMA: float = 1.2
LEGIT_MIN: float = 10.0
LEGIT_MAX: float = 500_000.0

# Pool sizes
NUM_LEGIT_BINS: int = 800
NUM_ATTACK_BINS: int = 40
NUM_LEGIT_DEVICES: int = 5_000   # smaller pool = faster indexing
NUM_ATTACK_DEVICES: int = 50
NUM_LEGIT_IPS: int = 3_000
NUM_ATTACK_IPS: int = 20
NUM_MERCHANTS: int = 500

# IST offset
IST = timezone(timedelta(hours=5, minutes=30))

# Simulation epoch: 2024-01-01 00:00:00 IST expressed as UTC
SIM_EPOCH_UTC = datetime(2024, 1, 1, 0, 0, 0, tzinfo=IST).astimezone(timezone.utc)

# Indian states and foreign geos
INDIAN_STATES = [
    "Maharashtra", "Karnataka", "Delhi", "Tamil Nadu", "Telangana",
    "Gujarat", "Rajasthan", "Uttar Pradesh", "West Bengal", "Madhya Pradesh",
    "Kerala", "Punjab", "Haryana", "Andhra Pradesh", "Bihar",
]
FOREIGN_GEOS = ["US-California", "RU-Moscow", "NG-Lagos", "CN-Beijing", "RO-Bucharest"]
ALL_GEOS = INDIAN_STATES + FOREIGN_GEOS

MCCS = ["5411", "5912", "5944", "7011", "5812", "5045", "5734", "4816", "6300", "5999"]

# ---------------------------------------------------------------------------
# Diurnal weight table (24 IST hours → sampling weight for timestamp generation)
# ---------------------------------------------------------------------------
DIURNAL_WEIGHTS = np.array([
    0.20, 0.10, 0.08, 0.06, 0.05, 0.07,   # 00-05 IST
    0.15, 0.40, 0.80, 1.20, 1.50, 1.60,   # 06-11 IST
    1.40, 1.20, 1.00, 1.30, 1.60, 1.80,   # 12-17 IST
    1.70, 1.50, 1.20, 0.90, 0.60, 0.35,   # 18-23 IST
], dtype=np.float64)
DIURNAL_WEIGHTS /= DIURNAL_WEIGHTS.sum()   # normalise to probability distribution


# ---------------------------------------------------------------------------
# Pre-computed asset pools (hashed once, then indexed by integer)
# ---------------------------------------------------------------------------

class AssetPools:
    """
    All synthetic identifier pools.  SHA-256 hashes are computed ONCE over the
    BIN pool at construction time (≤1000 hashes).  Row-level BIN hash assignment
    is then a simple integer index lookup — O(1) per row.
    """

    def __init__(self, rng: np.random.Generator) -> None:
        self.rng = rng

        # BIN pools (raw 6-digit strings)
        self.legit_bins: list[str]  = self._gen_bins(NUM_LEGIT_BINS,  start=400_000)
        self.attack_bins: list[str] = self._gen_bins(NUM_ATTACK_BINS, start=520_000)

        # Pre-hash every BIN once — amortised cost O(pool_size)
        self.legit_bin_hashes:  list[str] = [self._h(b) for b in self.legit_bins]
        self.attack_bin_hashes: list[str] = [self._h(b) for b in self.attack_bins]

        # Device fingerprint pools
        self.legit_devices:  list[str] = [f"dev_l{i:05d}" for i in range(NUM_LEGIT_DEVICES)]
        self.attack_devices: list[str] = [f"dev_a{i:03d}" for i in range(NUM_ATTACK_DEVICES)]

        # IP address pools
        self.legit_ips:  list[str] = self._gen_ips(NUM_LEGIT_IPS,  prefix="10")
        self.attack_ips: list[str] = self._gen_ips(NUM_ATTACK_IPS, prefix="192")

        # Subnets — derived directly from IP pools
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
        vals = set()
        while len(vals) < count:
            vals.add(str(int(self.rng.integers(start, start + 200_000))))
        return list(vals)

    def _gen_ips(self, count: int, prefix: str) -> list[str]:
        ips: set[str] = set()
        while len(ips) < count:
            a = int(self.rng.integers(1, 255))
            b = int(self.rng.integers(0, 255))
            c = int(self.rng.integers(1, 254))
            ips.add(f"{prefix}.{a}.{b}.{c}")
        return list(ips)


# ---------------------------------------------------------------------------
# Vectorised timestamp generator
# ---------------------------------------------------------------------------

def _generate_timestamps(day_number: int, n: int, rng: np.random.Generator) -> np.ndarray:
    """
    Generate `n` timezone-aware UTC timestamps for the given simulation day,
    distributed according to the IST diurnal weight table.

    Returns a sorted numpy array of pandas Timestamps (UTC).
    """
    # Day start in UTC
    day_start_utc = SIM_EPOCH_UTC + timedelta(days=day_number - 1)
    day_start_s   = day_start_utc.timestamp()

    # Sample IST hour from diurnal distribution, then add intra-hour offset
    ist_hours  = rng.choice(24, size=n, p=DIURNAL_WEIGHTS)              # [0,23]
    intra_secs = rng.uniform(0, 3600, size=n)                            # seconds within hour

    # Convert IST hour → UTC offset: IST = UTC + 5:30 → UTC_hour = IST_hour - 5.5h
    ist_offset_secs = 5 * 3600 + 30 * 60  # 19800 s
    utc_secs = day_start_s + ist_hours * 3600 + intra_secs - ist_offset_secs

    # Wrap around to stay within [day_start, day_start + 24h)
    day_len = 86400.0
    utc_secs = day_start_s + ((utc_secs - day_start_s) % day_len)

    utc_secs.sort()
    return pd.to_datetime(utc_secs, unit="s", utc=True)


# ---------------------------------------------------------------------------
# Per-archetype feature generators (vectorised)
# ---------------------------------------------------------------------------

def _gen_velocity_sweep(n: int, pools: AssetPools, rng: np.random.Generator) -> dict:
    """
    Archetype 1: Same device + IP hammering in short bursts.
    Feature signature: low amount (<₹10), high device velocity.
    """
    bin_idx    = rng.integers(0, len(pools.attack_bins_arr),  size=n)
    dev_idx    = rng.integers(0, len(pools.attack_devices_arr), size=n)  # few devices → high velocity
    ip_idx     = rng.integers(0, len(pools.attack_ips_arr),   size=n)
    amounts    = rng.uniform(1.0, 9.99, size=n)
    return dict(
        card_bin      = pools.attack_bins_arr[bin_idx],
        card_bin_hash = pools.attack_bin_hashes_arr[bin_idx],
        pan_last4     = rng.integers(1000, 9999, size=n).astype(str),
        device_fp     = pools.attack_devices_arr[dev_idx],
        ip_address    = pools.attack_ips_arr[ip_idx],
        ip_subnet     = pools.attack_subnets_arr[ip_idx],
        amount_inr    = amounts,
        geo_state     = pools.indian_states_arr[
                            rng.integers(0, len(pools.indian_states_arr), size=n)],
        merchant_mcc  = np.full(n, "5999"),
        is_declined   = rng.random(size=n) < 0.70,
    )


def _gen_bin_sequential(n: int, pools: AssetPools, rng: np.random.Generator) -> dict:
    """
    Archetype 2: Sequential PAN probing on same BIN with micro-amounts.
    Feature signature: incremental pan_last4, amount < ₹50.
    """
    # All rows share one of a small set of attack BINs
    bin_choice = int(rng.integers(0, len(pools.attack_bins_arr)))
    amounts    = rng.uniform(1.0, 49.0, size=n)
    pan_starts = rng.integers(1000, 8000, size=n)
    offsets    = np.arange(n)
    pan_last4  = ((pan_starts + offsets) % 10_000).astype(str)
    # Rotate through a small device set (simulates distributed but sequential PANs)
    dev_idx    = (np.arange(n) % min(5, NUM_ATTACK_DEVICES)).astype(int)
    ip_idx     = rng.integers(0, len(pools.attack_ips_arr), size=n)
    return dict(
        card_bin      = np.full(n, pools.attack_bins_arr[bin_choice]),
        card_bin_hash = np.full(n, pools.attack_bin_hashes_arr[bin_choice]),
        pan_last4     = pan_last4,
        device_fp     = pools.attack_devices_arr[dev_idx],
        ip_address    = pools.attack_ips_arr[ip_idx],
        ip_subnet     = pools.attack_subnets_arr[ip_idx],
        amount_inr    = amounts,
        geo_state     = np.full(n, "Maharashtra"),
        merchant_mcc  = np.full(n, "5411"),
        is_declined   = rng.random(size=n) < 0.80,
    )


def _gen_low_and_slow(n: int, pools: AssetPools, rng: np.random.Generator) -> dict:
    """
    Archetype 3: Low-and-slow across rotating subnets.
    Feature signature: same BIN cluster, different IPs, moderate amounts.
    """
    bin_choice = int(rng.integers(0, len(pools.attack_bins_arr)))
    amounts    = rng.uniform(100.0, 2_000.0, size=n)
    ip_idx     = rng.integers(0, len(pools.attack_ips_arr), size=n)
    # Each row has a unique device derived from its IP (simulates proxy rotation)
    dev_tags   = np.array([f"dev_ls_{i % 20:02d}" for i in range(n)])
    return dict(
        card_bin      = np.full(n, pools.attack_bins_arr[bin_choice]),
        card_bin_hash = np.full(n, pools.attack_bin_hashes_arr[bin_choice]),
        pan_last4     = rng.integers(1000, 9999, size=n).astype(str),
        device_fp     = dev_tags,
        ip_address    = pools.attack_ips_arr[ip_idx],
        ip_subnet     = pools.attack_subnets_arr[ip_idx],
        amount_inr    = amounts,
        geo_state     = pools.all_geos_arr[
                            rng.integers(0, len(pools.all_geos_arr), size=n)],
        merchant_mcc  = pools.mccs_arr[rng.integers(0, len(pools.mccs_arr), size=n)],
        is_declined   = rng.random(size=n) < 0.40,
    )


def _gen_account_takeover(n: int, pools: AssetPools, rng: np.random.Generator) -> dict:
    """
    Archetype 4: ATO — known (legit) BIN, foreign geo, new device, high value.
    Feature signature: legit card_bin_hash + foreign geo + novel device_fp.
    """
    bin_idx    = rng.integers(0, len(pools.legit_bins_arr), size=n)  # stolen legit cards
    amounts    = rng.uniform(5_000.0, 50_000.0, size=n)
    ip_idx     = rng.integers(0, len(pools.attack_ips_arr), size=n)
    # Novel attack devices (hashed from index — not in legit pool)
    dev_tags   = np.array([f"ato_dev_{i:04d}" for i in rng.integers(0, 10_000, size=n)])
    return dict(
        card_bin      = pools.legit_bins_arr[bin_idx],
        card_bin_hash = pools.legit_bin_hashes_arr[bin_idx],
        pan_last4     = rng.integers(1000, 9999, size=n).astype(str),
        device_fp     = dev_tags,
        ip_address    = pools.attack_ips_arr[ip_idx],
        ip_subnet     = pools.attack_subnets_arr[ip_idx],
        amount_inr    = amounts,
        geo_state     = pools.foreign_geos_arr[
                            rng.integers(0, len(pools.foreign_geos_arr), size=n)],
        merchant_mcc  = np.full(n, "5944"),   # Jewelry — high-value liquidation
        is_declined   = rng.random(size=n) < 0.30,
    )


# ---------------------------------------------------------------------------
# Legitimate traffic generator (fully vectorised)
# ---------------------------------------------------------------------------

def _gen_legit(n: int, pools: AssetPools, rng: np.random.Generator) -> dict:
    bin_idx  = rng.integers(0, len(pools.legit_bins_arr),    size=n)
    dev_idx  = rng.integers(0, len(pools.legit_devices_arr), size=n)
    ip_idx   = rng.integers(0, len(pools.legit_ips_arr),     size=n)
    mer_idx  = rng.integers(0, len(pools.merchants_arr),     size=n)
    geo_idx  = rng.integers(0, len(pools.indian_states_arr), size=n)
    mcc_idx  = rng.integers(0, len(pools.mccs_arr),          size=n)

    amounts  = np.clip(
        rng.lognormal(LEGIT_MU, LEGIT_SIGMA, size=n),
        LEGIT_MIN, LEGIT_MAX
    )
    return dict(
        card_bin      = pools.legit_bins_arr[bin_idx],
        card_bin_hash = pools.legit_bin_hashes_arr[bin_idx],
        pan_last4     = rng.integers(1000, 9999, size=n).astype(str),
        device_fp     = pools.legit_devices_arr[dev_idx],
        ip_address    = pools.legit_ips_arr[ip_idx],
        ip_subnet     = pools.legit_subnets_arr[ip_idx],
        amount_inr    = amounts,
        geo_state     = pools.indian_states_arr[geo_idx],
        merchant_id   = pools.merchants_arr[mer_idx],
        merchant_mcc  = pools.mccs_arr[mcc_idx],
        is_declined   = rng.random(size=n) < ORGANIC_DECLINE_RATE,
        is_fraud      = np.zeros(n, dtype=bool),
        attack_archetype = np.full(n, "none"),
    )


# ---------------------------------------------------------------------------
# Main orchestrator
# ---------------------------------------------------------------------------

class SyntheticEngine:
    """
    Vectorised 14-day synthetic transaction stream generator.

    Usage:
        engine = SyntheticEngine(seed=42)
        df = engine.run()
        engine.save(df, output_dir=Path("backend/data"))
    """

    def __init__(self, seed: int = RANDOM_SEED, txn_per_day_mean: int = TXN_PER_DAY_MEAN) -> None:
        self.seed = seed
        self.txn_per_day_mean = txn_per_day_mean
        self.rng = np.random.default_rng(seed)

        print("[SyntheticEngine] Building asset pools...")
        self.pools = AssetPools(self.rng)
        print(f"[SyntheticEngine] Pools ready: "
              f"{NUM_LEGIT_BINS} legit BINs, {NUM_ATTACK_BINS} attack BINs, "
              f"{NUM_LEGIT_DEVICES} legit devices, {NUM_LEGIT_IPS} legit IPs.")

    # ------------------------------------------------------------------
    # Internal: generate one day as a DataFrame
    # ------------------------------------------------------------------

    def _generate_day(self, day_number: int) -> pd.DataFrame:
        split: Literal["tuning", "held_out"] = (
            "tuning" if day_number <= TUNING_DAYS else "held_out"
        )

        # Total rows for this day (Poisson around daily mean)
        n_total = int(self.rng.poisson(self.txn_per_day_mean))
        n_fraud = max(1, round(n_total * FRAUD_FRACTION))
        n_legit = n_total - n_fraud

        # ── Legitimate rows ──────────────────────────────────────────
        legit_feats = _gen_legit(n_legit, self.pools, self.rng)
        legit_feats["merchant_id"] = legit_feats.pop("merchant_id")  # already included

        # ── Fraud rows: assign archetypes by proportion ───────────────
        archetype_counts = _split_by_proportions(n_fraud, ARCHETYPE_PROBS)

        fraud_chunks: list[dict] = []
        for archetype_name, count in zip(ARCHETYPE_NAMES, archetype_counts):
            if count == 0:
                continue
            if archetype_name == "velocity_sweep":
                feats = _gen_velocity_sweep(count, self.pools, self.rng)
            elif archetype_name == "bin_sequential":
                feats = _gen_bin_sequential(count, self.pools, self.rng)
            elif archetype_name == "low_and_slow":
                feats = _gen_low_and_slow(count, self.pools, self.rng)
            else:  # account_takeover
                feats = _gen_account_takeover(count, self.pools, self.rng)

            feats["is_fraud"]          = np.ones(count, dtype=bool)
            feats["attack_archetype"]  = np.full(count, archetype_name)
            feats["merchant_id"]       = self.pools.merchants_arr[
                                             self.rng.integers(0, NUM_MERCHANTS, size=count)]
            fraud_chunks.append(feats)

        # ── Assemble day DataFrame ─────────────────────────────────────
        all_chunks: list[dict] = [legit_feats] + fraud_chunks
        n_rows = n_legit + n_fraud

        # Vectorised timestamps for the entire day
        timestamps = _generate_timestamps(day_number, n_rows, self.rng)

        # Combine all feature dicts into arrays
        def _concat(key: str, default=None) -> np.ndarray:
            parts = []
            for chunk in all_chunks:
                if key in chunk:
                    parts.append(np.asarray(chunk[key]))
                elif default is not None:
                    parts.append(np.full(len(next(iter(chunk.values()))), default))
            return np.concatenate(parts)

        df = pd.DataFrame({
            "txn_id":          [str(uuid.uuid4()) for _ in range(n_rows)],
            "timestamp":       timestamps,
            "day_number":      day_number,
            "split":           split,
            "card_bin":        _concat("card_bin"),
            "card_bin_hash":   _concat("card_bin_hash"),
            "pan_last4":       _concat("pan_last4"),
            "device_fp":       _concat("device_fp"),
            "ip_address":      _concat("ip_address"),
            "ip_subnet":       _concat("ip_subnet"),
            "amount_inr":      _concat("amount_inr").round(2),
            "merchant_id":     _concat("merchant_id"),
            "merchant_mcc":    _concat("merchant_mcc"),
            "geo_state":       _concat("geo_state"),
            "is_declined":     _concat("is_declined"),
            "is_fraud":        _concat("is_fraud", default=False),
            "attack_archetype":_concat("attack_archetype", default="none"),
        })

        # Sort by timestamp within the day
        df = df.sort_values("timestamp").reset_index(drop=True)
        return df

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run(self) -> pd.DataFrame:
        """Generate the full 14-day stream. Returns a sorted DataFrame."""
        import time as _time
        t0 = _time.perf_counter()
        daily_frames: list[pd.DataFrame] = []

        for day in range(1, SIMULATION_DAYS + 1):
            df_day = self._generate_day(day)
            fraud_n = df_day["is_fraud"].sum()
            total_n = len(df_day)
            print(
                f"[SyntheticEngine] Day {day:02d}/{SIMULATION_DAYS} "
                f"| {total_n:>6,} txns "
                f"| fraud {fraud_n:>4,} ({fraud_n/total_n*100:.1f}%)"
            )
            daily_frames.append(df_day)

        df = pd.concat(daily_frames, ignore_index=True)
        df = df.sort_values("timestamp").reset_index(drop=True)

        # ── Temporal integrity assertion ──────────────────────────────
        tuning_max = df.loc[df["split"] == "tuning",   "day_number"].max()
        held_min   = df.loc[df["split"] == "held_out", "day_number"].min()
        assert tuning_max <= TUNING_DAYS,        f"Temporal leak! tuning max day={tuning_max}"
        assert held_min   >= HELD_OUT_START_DAY, f"Temporal leak! held-out min day={held_min}"

        elapsed = _time.perf_counter() - t0
        _print_summary(df, elapsed)
        return df

    def save(self, df: pd.DataFrame, output_dir: Path) -> None:
        """Persist dataset to parquet and CSV."""
        output_dir.mkdir(parents=True, exist_ok=True)

        paths = {
            "transactions_stream.parquet": df,
            "transactions_stream.csv":     df,
            "tuning_set.parquet":          df[df["split"] == "tuning"],
            "held_out_set.parquet":        df[df["split"] == "held_out"],
        }
        for filename, frame in paths.items():
            dest = output_dir / filename
            if filename.endswith(".parquet"):
                frame.to_parquet(dest, index=False)
            else:
                frame.to_csv(dest, index=False)
            print(f"[SyntheticEngine] Saved {len(frame):>7,} rows → {dest}")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _split_by_proportions(total: int, probs: np.ndarray) -> list[int]:
    """
    Distribute `total` items across buckets according to `probs`.
    Guarantees sum == total using largest-remainder rounding.
    """
    raw    = probs * total
    floors = np.floor(raw).astype(int)
    remainders = raw - floors
    deficit = total - floors.sum()
    top_indices = np.argsort(remainders)[::-1][:deficit]
    floors[top_indices] += 1
    return floors.tolist()


def _print_summary(df: pd.DataFrame, elapsed: float) -> None:
    total = len(df)
    fraud = df["is_fraud"].sum()
    legit = total - fraud

    print("\n" + "="*62)
    print("  SYNTHETIC DATASET SUMMARY")
    print("="*62)
    print(f"  Generation time : {elapsed:.2f}s")
    print(f"  Total rows      : {total:>10,}")
    print(f"  Legitimate      : {legit:>10,}  ({legit/total*100:.1f}%)")
    print(f"  Fraud           : {fraud:>10,}  ({fraud/total*100:.1f}%)")
    print("-"*62)
    print("  FRAUD BY ARCHETYPE:")
    fraud_df = df[df["is_fraud"]]
    for arch, grp in fraud_df.groupby("attack_archetype"):
        n = len(grp)
        print(f"    {arch:<30} {n:>5,}  ({n/max(fraud,1)*100:.1f}% of fraud)")
    print("-"*62)
    print("  SPLIT BREAKDOWN:")
    for split, grp in df.groupby("split"):
        n = len(grp)
        f = grp["is_fraud"].sum()
        days = sorted(grp["day_number"].unique())
        print(f"    {split:<12} {n:>8,} txns | fraud={f:,} ({f/n*100:.1f}%) "
              f"| days {days[0]}–{days[-1]}")
    print("-"*62)
    legit_amounts = df.loc[~df["is_fraud"], "amount_inr"]
    print(f"  Legit amounts (INR):  median=₹{legit_amounts.median():,.0f}  "
          f"mean=₹{legit_amounts.mean():,.0f}  "
          f"p99=₹{legit_amounts.quantile(0.99):,.0f}")
    print("="*62)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse as _ap

    parser = _ap.ArgumentParser(description="AEGIS-GUARD Synthetic Engine")
    parser.add_argument("--output-dir", default="backend/data")
    parser.add_argument("--seed",       type=int, default=RANDOM_SEED)
    parser.add_argument("--txn-per-day",type=int, default=TXN_PER_DAY_MEAN)
    args = parser.parse_args()

    engine = SyntheticEngine(seed=args.seed, txn_per_day_mean=args.txn_per_day)
    df     = engine.run()
    engine.save(df, output_dir=Path(args.output_dir))
    print("\n[SyntheticEngine] ✓ Complete.")
