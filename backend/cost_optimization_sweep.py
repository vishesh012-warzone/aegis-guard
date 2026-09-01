"""
backend/cost_optimization_sweep.py
====================================
AEGIS-GUARD Fast-Path Quantitative Cost Optimization & Temporal Evaluation Engine.

RESPONSIBILITIES:
  1. Temporal Split Discipline: Calibrates kill-switch thresholds on Days 1-9 (tuning set),
     then evaluates final performance strictly on Days 10-14 (held-out test set).
  2. Cost Optimization Sweep: Sweeps sliding-window threshold theta over [2, 50] to find
     theta* that minimizes business cost: Net_Cost = (FP * 500) + (FN * 1500).
  3. Granular Archetype Evaluation: Evaluates Precision, Recall, F1, and Layer Routing
     breakdown for all 4 attack archetypes (velocity_sweep, bin_sequential, account_takeover, low_and_slow).
  4. Rich Terminal Output & Artifacts: Renders executive tables and saves summary JSON / CSV artifacts.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Ensure repo root is on sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import json
import os
import time
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from backend.app.core.velocity_guard import VelocityConfig, VelocityGuard

console = Console()

# ---------------------------------------------------------------------------
# Configuration & Constants
# ---------------------------------------------------------------------------

DATA_PATH = Path("backend/data/transactions_stream.parquet")
OUTPUT_JSON_PATH = Path("backend/data/cost_optimization_summary.json")
OUTPUT_CSV_PATH = Path("backend/data/cost_curve_sweep.csv")

FP_COST_INR: float = 500.0   # False Positive cost: customer friction, support calls, lost LTV
FN_COST_INR: float = 1500.0  # False Negative cost: unrecovered fraud chargeback + network fees

DEFAULT_THETA: int = 20      # Baseline default device threshold
SWEEP_RANGE: List[int] = list(range(2, 51))


# ---------------------------------------------------------------------------
# Evaluator Engine
# ---------------------------------------------------------------------------

def simulate_velocity_guard(
    df: pd.DataFrame,
    theta: int,
) -> Tuple[List[str], Dict[str, float]]:
    """
    Simulates VelocityGuard over a dataset given a primary threshold theta.
    Scales all sliding window thresholds proportionally with theta.
    """
    cfg = VelocityConfig()
    cfg.THRESHOLD_DEVICE_SHORT        = theta
    cfg.THRESHOLD_IP_SHORT            = int(round(theta * 1.25))
    cfg.THRESHOLD_BIN_SHORT           = int(round(theta * 1.5))
    cfg.THRESHOLD_BIN_MEDIUM          = int(round(theta * 2.5))
    cfg.THRESHOLD_SUBNET_SHORT        = int(round(theta * 2.0))
    cfg.BIN_PROBE_COUNT_THRESHOLD     = max(2, int(round(theta * 0.5)))

    guard = VelocityGuard(cfg)

    bin_hashes = df["card_bin_hash"].tolist()
    devices    = df["device_fp"].tolist()
    ips        = df["ip_address"].tolist()
    amounts    = df["amount_inr"].tolist()
    timestamps = (df["timestamp"].astype("int64") // 10**9).tolist()

    t0 = time.time()
    verdicts = [
        guard.evaluate(b, d, i, a, now=float(ts)).verdict.value
        for b, d, i, a, ts in zip(bin_hashes, devices, ips, amounts, timestamps)
    ]
    dur = time.time() - t0

    return verdicts, {"duration_s": dur}


def calculate_metrics(
    verdicts: List[str],
    is_frauds: List[bool],
) -> Dict[str, float]:
    """Calculate confusion matrix counters and business cost."""
    fp = sum(1 for v, f in zip(verdicts, is_frauds) if v != "ALLOW" and not f)
    fn = sum(1 for v, f in zip(verdicts, is_frauds) if v == "ALLOW" and f)
    tp = sum(1 for v, f in zip(verdicts, is_frauds) if v != "ALLOW" and f)
    tn = sum(1 for v, f in zip(verdicts, is_frauds) if v == "ALLOW" and not f)

    net_cost = (fp * FP_COST_INR) + (fn * FN_COST_INR)
    precision = tp / max(1, (tp + fp))
    recall    = tp / max(1, (tp + fn))
    f1        = (2 * precision * recall) / max(1e-6, (precision + recall))

    return {
        "fp": fp,
        "fn": fn,
        "tp": tp,
        "tn": tn,
        "net_cost": net_cost,
        "fp_cost": fp * FP_COST_INR,
        "fn_cost": fn * FN_COST_INR,
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def evaluate_archetypes(
    verdicts: List[str],
    archetypes: List[str],
    is_frauds: List[bool],
) -> Dict[str, Dict[str, float]]:
    """Calculates granular performance per attack archetype."""
    archetype_list = ["velocity_sweep", "bin_sequential", "account_takeover", "low_and_slow"]
    results: Dict[str, Dict[str, float]] = {}

    for arch in archetype_list:
        total = sum(1 for a in archetypes if a == arch)
        if total == 0:
            continue

        detected = sum(1 for v, a in zip(verdicts, archetypes) if v != "ALLOW" and a == arch)
        flagged  = sum(1 for v, a in zip(verdicts, archetypes) if v == "FLAG" and a == arch)
        blocked  = sum(1 for v, a in zip(verdicts, archetypes) if v == "BLOCK" and a == arch)

        recall = detected / total

        # Routing determination
        if blocked > 0 and flagged > 0:
            routing = "Layer 1 Fast-Path (Block & Flag)"
        elif blocked > 0:
            routing = "Layer 1 Fast-Path (Hard Block)"
        elif flagged > 0:
            routing = "Layer 1 Fast-Path (Flagged to L2/L3)"
        else:
            routing = "Routed to Layer 2/3 Slow Path (Geospatial/LLM)"

        results[arch] = {
            "total": total,
            "detected": detected,
            "blocked": blocked,
            "flagged": flagged,
            "recall": recall,
            "routing": routing,
        }

    return results


# ---------------------------------------------------------------------------
# Main Optimization & Evaluation Execution
# ---------------------------------------------------------------------------

def main() -> None:
    if not DATA_PATH.exists():
        console.print(f"[bold red]Error: Parquet file not found at {DATA_PATH}[/bold red]")
        sys.exit(1)

    console.print(Panel(
        Text.from_markup(
            "[bold green]AEGIS-GUARD QUANTITATIVE EVALUATION[/bold green] | [bold white]FAST-PATH COST OPTIMIZATION SWEEP[/bold white]\n"
            "[dim]Temporal Split Discipline (Days 1-9 Tuning vs Days 10-14 Held-Out Test Set)[/dim]"
        ),
        border_style="green",
        expand=False,
    ))

    # Load data
    df = pd.read_parquet(DATA_PATH)
    tuning_df   = df[df["split"] == "tuning"].sort_values("timestamp").reset_index(drop=True)
    held_out_df = df[df["split"] == "held_out"].sort_values("timestamp").reset_index(drop=True)

    console.print(f"Loaded dataset: [bold white]{len(df):,}[/bold white] total rows.")
    console.print(f"  • Tuning set (Days 1–9):   [cyan]{len(tuning_df):,}[/cyan] rows")
    console.print(f"  • Held-out set (Days 10–14): [yellow]{len(held_out_df):,}[/yellow] rows\n")

    # ------------------------------------------------------------------
    # Step 1: Threshold Sweep on Tuning Set
    # ------------------------------------------------------------------
    console.print(Rule("[bold cyan]Step 1: Threshold Calibration Sweep on Tuning Set[/bold cyan]"))

    tuning_frauds = tuning_df["is_fraud"].tolist()
    sweep_data: List[Dict[str, float]] = []

    for theta in SWEEP_RANGE:
        verdicts, stats = simulate_velocity_guard(tuning_df, theta)
        metrics = calculate_metrics(verdicts, tuning_frauds)
        metrics["theta"] = theta
        sweep_data.append(metrics)

    sweep_df = pd.DataFrame(sweep_data)
    sweep_df.to_csv(OUTPUT_CSV_PATH, index=False)

    # Find optimal theta on tuning set
    opt_tuning = sweep_df.loc[sweep_df["net_cost"].idxmin()]
    opt_theta  = int(opt_tuning["theta"])

    # Display Tuning Sweep Table
    table_sweep = Table(title="Tuning Set Threshold Sweep (Sampled Steps)", show_header=True, header_style="bold magenta")
    table_sweep.add_column("Theta", justify="right", style="cyan")
    table_sweep.add_column("FP", justify="right", style="red")
    table_sweep.add_column("FN", justify="right", style="yellow")
    table_sweep.add_column("TP", justify="right", style="green")
    table_sweep.add_column("FP Cost (INR)", justify="right")
    table_sweep.add_column("FN Cost (INR)", justify="right")
    table_sweep.add_column("Net Cost (INR)", justify="right", style="bold white")
    table_sweep.add_column("Status", style="bold green")

    sample_thetas = [5, 10, 15, 20, 25, 30, 35, 40, 45, 50]
    if opt_theta not in sample_thetas:
        sample_thetas.append(opt_theta)
        sample_thetas.sort()

    for row in sweep_df[sweep_df["theta"].isin(sample_thetas)].itertuples():
        is_opt = (int(row.theta) == opt_theta)
        status = "OPTIMAL" if is_opt else ("BASELINE" if int(row.theta) == DEFAULT_THETA else "")
        style  = "bold green" if is_opt else ("dim" if not is_opt else "")

        table_sweep.add_row(
            str(int(row.theta)),
            str(int(row.fp)),
            str(int(row.fn)),
            str(int(row.tp)),
            f"INR {row.fp_cost:,.0f}",
            f"INR {row.fn_cost:,.0f}",
            f"INR {row.net_cost:,.0f}",
            status,
            style=style,
        )

    console.print(table_sweep)
    console.print(f"[bold green]Optimal threshold calibrated on tuning set: theta* = {opt_theta}[/bold green] (Net Cost: INR {opt_tuning['net_cost']:,.0f})\n")

    # ------------------------------------------------------------------
    # Step 2: Evaluation on Held-Out Test Set
    # ------------------------------------------------------------------
    console.print(Rule("[bold yellow]Step 2: Strict Evaluation on Held-Out Test Set (Days 10-14)[/bold yellow]"))

    held_frauds     = held_out_df["is_fraud"].tolist()
    held_archetypes = held_out_df["attack_archetype"].tolist()

    # Evaluate Baseline (Theta=20) vs Optimal (Theta=opt_theta)
    v_default, _ = simulate_velocity_guard(held_out_df, DEFAULT_THETA)
    m_default    = calculate_metrics(v_default, held_frauds)
    arch_default = evaluate_archetypes(v_default, held_archetypes, held_frauds)

    v_opt, _  = simulate_velocity_guard(held_out_df, opt_theta)
    m_opt     = calculate_metrics(v_opt, held_frauds)
    arch_opt  = evaluate_archetypes(v_opt, held_archetypes, held_frauds)

    # 1. Confusion Matrix & Cost Table
    table_eval = Table(title="Held-Out Test Set Performance Comparison", show_header=True, header_style="bold blue")
    table_eval.add_column("Metric", style="bold white")
    table_eval.add_column(f"Baseline (Theta={DEFAULT_THETA})", justify="right", style="yellow")
    table_eval.add_column(f"Calibrated Optimal (Theta*={opt_theta})", justify="right", style="bold green")
    table_eval.add_column("Delta / Impact", justify="right", style="bold cyan")

    table_eval.add_row("True Positives (TP)", f"{m_default['tp']:,}", f"{m_opt['tp']:,}", f"+{m_opt['tp'] - m_default['tp']:,}")
    table_eval.add_row("False Positives (FP)", f"{m_default['fp']:,}", f"{m_opt['fp']:,}", f"{m_opt['fp'] - m_default['fp']:,}")
    table_eval.add_row("False Negatives (FN)", f"{m_default['fn']:,}", f"{m_opt['fn']:,}", f"{m_opt['fn'] - m_default['fn']:,}")
    table_eval.add_row("True Negatives (TN)", f"{m_default['tn']:,}", f"{m_opt['tn']:,}", f"{m_opt['tn'] - m_default['tn']:,}")
    table_eval.add_row("Precision", f"{m_default['precision']*100:.1f}%", f"{m_opt['precision']*100:.1f}%", f"{(m_opt['precision'] - m_default['precision'])*100:+.1f}%")
    table_eval.add_row("Recall", f"{m_default['recall']*100:.1f}%", f"{m_opt['recall']*100:.1f}%", f"{(m_opt['recall'] - m_default['recall'])*100:+.1f}%")
    table_eval.add_row("F1-Score", f"{m_default['f1']:.3f}", f"{m_opt['f1']:.3f}", f"{m_opt['f1'] - m_default['f1']:+.3f}")
    table_eval.add_row("FP Cost (INR 500/fp)", f"INR {m_default['fp_cost']:,.0f}", f"INR {m_opt['fp_cost']:,.0f}", f"INR {m_opt['fp_cost'] - m_default['fp_cost']:,.0f}")
    table_eval.add_row("FN Cost (INR 1500/fn)", f"INR {m_default['fn_cost']:,.0f}", f"INR {m_opt['fn_cost']:,.0f}", f"INR {m_opt['fn_cost'] - m_default['fn_cost']:,.0f}")
    table_eval.add_row("Total Net Business Cost", f"INR {m_default['net_cost']:,.0f}", f"INR {m_opt['net_cost']:,.0f}", f"-INR {m_default['net_cost'] - m_opt['net_cost']:,.0f}", style="bold magenta")

    console.print(table_eval)

    # Savings summary panel
    savings_inr = m_default["net_cost"] - m_opt["net_cost"]
    savings_pct = (savings_inr / max(1, m_default["net_cost"])) * 100

    panel_savings = Panel(
        Text.from_markup(
            f"[bold green]NET COST REDUCTION ON HELD-OUT TEST SET:[/bold green]\n"
            f"[bold white]Baseline Net Cost:[/bold white] INR {m_default['net_cost']:,.0f}\n"
            f"[bold white]Optimal Net Cost:[/bold white]  INR {m_opt['net_cost']:,.0f}\n"
            f"[bold green]Total Net Savings:[/bold green]   [bold green]INR {savings_inr:,.0f} ({savings_pct:.1f}% Cost Savings)[/bold green]"
        ),
        border_style="green",
        title="[bold green]Executive Pitch Deck Summary[/bold green]",
    )
    console.print(panel_savings)
    console.print()

    # 2. Granular Archetype Breakdown Table
    table_arch = Table(title=f"Granular Attack Archetype Breakdown (Held-Out Test Set, Theta*={opt_theta})", show_header=True, header_style="bold cyan")
    table_arch.add_column("Attack Archetype", style="bold white")
    table_arch.add_column("Total Rows", justify="right")
    table_arch.add_column("Detected (L1)", justify="right", style="green")
    table_arch.add_column("Hard Blocked", justify="right", style="red")
    table_arch.add_column("Flagged to L2/L3", justify="right", style="yellow")
    table_arch.add_column("L1 Recall %", justify="right", style="bold green")
    table_arch.add_column("Layer Routing & System Behavior", style="dim white")

    for arch_name, info in arch_opt.items():
        table_arch.add_row(
            arch_name,
            f"{info['total']:,}",
            f"{info['detected']:,}",
            f"{info['blocked']:,}",
            f"{info['flagged']:,}",
            f"{info['recall']*100:.1f}%",
            info["routing"],
        )

    console.print(table_arch)

    # Export Artifact
    summary_artifact = {
        "evaluation_date": time.strftime("%Y-%m-%d %H:%M:%S IST"),
        "optimal_theta": opt_theta,
        "default_theta": DEFAULT_THETA,
        "tuning_set_rows": len(tuning_df),
        "held_out_set_rows": len(held_out_df),
        "held_out_baseline": {
            "theta": DEFAULT_THETA,
            "tp": m_default["tp"],
            "fp": m_default["fp"],
            "fn": m_default["fn"],
            "tn": m_default["tn"],
            "precision": round(m_default["precision"], 4),
            "recall": round(m_default["recall"], 4),
            "f1": round(m_default["f1"], 4),
            "net_cost_inr": m_default["net_cost"],
        },
        "held_out_optimal": {
            "theta": opt_theta,
            "tp": m_opt["tp"],
            "fp": m_opt["fp"],
            "fn": m_opt["fn"],
            "tn": m_opt["tn"],
            "precision": round(m_opt["precision"], 4),
            "recall": round(m_opt["recall"], 4),
            "f1": round(m_opt["f1"], 4),
            "net_cost_inr": m_opt["net_cost"],
        },
        "savings": {
            "savings_inr": savings_inr,
            "savings_percent": round(savings_pct, 2),
        },
        "archetype_breakdown_optimal": arch_opt,
    }

    OUTPUT_JSON_PATH.write_text(json.dumps(summary_artifact, indent=2), encoding="utf-8")
    console.print(f"\n[bold green]Saved artifacts:[/bold green]")
    console.print(f"  • JSON Summary: [white]{OUTPUT_JSON_PATH}[/white]")
    console.print(f"  • CSV Cost Curve: [white]{OUTPUT_CSV_PATH}[/white]")


if __name__ == "__main__":
    main()
