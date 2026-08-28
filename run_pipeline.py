"""
run_pipeline.py
================
Single-command end-to-end benchmark runner for AEGIS-GUARD.

Usage:
    python run_pipeline.py [--skip-generate] [--days 14] [--output-dir backend/data]

Steps:
  1. Generate synthetic 14-day transaction dataset (synthetic_engine.py)
  2. Run velocity guard benchmark (velocity_guard self-test)
  3. Print summary report

This script is intended for local development and CI validation only.
It does NOT start the FastAPI server.
"""

from __future__ import annotations

import argparse
import asyncio
import time
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="AEGIS-GUARD End-to-End Pipeline Benchmark"
    )
    parser.add_argument(
        "--skip-generate", action="store_true",
        help="Skip dataset generation (use existing parquet files)"
    )
    parser.add_argument(
        "--output-dir", type=str, default="backend/data",
        help="Output directory for generated datasets"
    )
    parser.add_argument(
        "--seed", type=int, default=42,
        help="Random seed for reproducibility"
    )
    return parser.parse_args()


def step1_generate(output_dir: Path, seed: int, skip: bool) -> None:
    """Step 1: Generate synthetic transaction dataset."""
    if skip:
        parquet_path = output_dir / "transactions_stream.parquet"
        if parquet_path.exists():
            print(f"[Step 1] Skipping generation. Using existing: {parquet_path}")
            return
        else:
            print(f"[Step 1] --skip-generate set but {parquet_path} not found. Running generator...")

    print("\n" + "="*60)
    print("STEP 1: SYNTHETIC DATA GENERATION")
    print("="*60)

    from backend.app.data_generator.synthetic_engine import SyntheticEngine

    t0 = time.perf_counter()
    engine = SyntheticEngine(seed=seed)
    df = engine.run()
    engine.save(df, output_dir=output_dir)
    elapsed = time.perf_counter() - t0

    print(f"\n[Step 1] ✓ Completed in {elapsed:.1f}s")


async def step2_velocity_benchmark() -> None:
    """Step 2: Velocity guard latency self-test."""
    print("\n" + "="*60)
    print("STEP 2: VELOCITY GUARD LATENCY BENCHMARK")
    print("="*60)

    from backend.app.core.velocity_guard import _run_latency_benchmark
    await _run_latency_benchmark(n_samples=10_000)


def main() -> None:
    args = parse_args()
    output_dir = Path(args.output_dir)

    print("="*60)
    print("AEGIS-GUARD: END-TO-END PIPELINE BENCHMARK")
    print("="*60)

    # Step 1
    step1_generate(output_dir, seed=args.seed, skip=args.skip_generate)

    # Step 2
    asyncio.run(step2_velocity_benchmark())

    print("\n" + "="*60)
    print("✅  PIPELINE COMPLETE")
    print("="*60)
    print(f"Dataset location : {output_dir.resolve()}")
    print("Next steps       : python -m uvicorn backend.main:app --reload")
    print("="*60)


if __name__ == "__main__":
    main()
