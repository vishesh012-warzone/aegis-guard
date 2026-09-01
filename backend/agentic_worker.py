"""
backend/agentic_worker.py
==========================
AEGIS-GUARD Phase 3: Ultra-Lean Agentic LLM Verifier Worker.

SPEED OPTIMIZATION ARCHITECTURE:
  1. Ultra-Minimal System Prompt: Razor-thin instruction ("Analyze fraud cluster. Output strict JSON matching schema. Cite exact aliases (e.g., T01).")
  2. Extreme Payload Compression: Zero-whitespace short-field CSV header (Alias,Amt,Dev,IP,Rules). Drops long column names and enqueued timestamps.
  3. Speed Inference Parameters: Greedy decoding (temperature=0.0) with bounded max_tokens=300 for maximum local llama3.1:8b / Ollama decoding throughput.
  4. Zero-Trust Anti-Hallucination Verification: Validates that all evidence aliases cited by the LLM exist in the original cluster. Rejects invalid verdicts immediately.
  5. Rich Operator Telemetry: High-impact terminal visualization using rich.
"""

from __future__ import annotations

import asyncio
import os
import sys
import time
from enum import Enum
from typing import Dict, List, Optional, Set, Tuple

import httpx
from pydantic import BaseModel, Field
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

# Initialize Rich Console
console = Console()

# ---------------------------------------------------------------------------
# Configuration & Constants
# ---------------------------------------------------------------------------

DRAIN_URL: str = os.getenv("AEGIS_DRAIN_URL", "http://localhost:8000/api/v1/guard/slow-path/drain")
POLL_INTERVAL_SECONDS: float = 3.0

# Force local Ollama by default if no cloud key is present
OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "ollama")
OPENAI_BASE_URL: str = os.getenv("OPENAI_BASE_URL", "http://localhost:11434/v1")
OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "llama3.1:8b")

# Disable mock mode unless explicitly forced
USE_MOCK_LLM: bool = os.getenv("USE_MOCK_LLM", "0") == "1"


# ---------------------------------------------------------------------------
# Pydantic Structural Guardrails
# ---------------------------------------------------------------------------

class RiskCategory(str, Enum):
    VELOCITY_SWEEP = "velocity_sweep"
    BIN_SEQUENTIAL = "bin_sequential"
    LOW_AND_SLOW   = "low_and_slow"
    ATO_PROBE      = "ato_probe"
    BENIGN_BURST   = "benign_burst"


class RecommendedAction(str, Enum):
    MONITOR    = "monitor"
    SOFT_BLOCK = "soft_block"
    HARD_BLOCK = "hard_block"
    ESCALATE   = "escalate"


class RiskVerdict(BaseModel):
    """
    Strict Pydantic schema enforced on LLM completions via response_format.
    """
    risk_score: int = Field(
        ...,
        ge=0,
        le=100,
        description="Risk score from 0 (harmless) to 100 (critical fraud).",
    )
    risk_category: RiskCategory = Field(
        ...,
        description="Primary attack pattern classification.",
    )
    evidence_txn_ids: List[str] = Field(
        ...,
        description="List of EXACT transaction aliases (e.g. ['T01', 'T02']) serving as evidence.",
    )
    recommended_action: RecommendedAction = Field(
        ...,
        description="Action recommendation for fraud operations team.",
    )
    rationale: str = Field(
        ...,
        max_length=400,
        description="Brief justification for the verdict (max 400 chars).",
    )


# ---------------------------------------------------------------------------
# Ultra-Lean Cluster & Alias Compressor
# ---------------------------------------------------------------------------

class TransactionCluster:
    """
    Groups raw transaction payloads sharing a composite_key and converts
    them into extreme token-compressed CSV blocks (Alias,Amt,Dev,IP,Rules).
    """

    def __init__(self, composite_key: str, payloads: List[dict]) -> None:
        self.composite_key = composite_key
        self.payloads = payloads
        self.alias_to_txnid: Dict[str, str] = {}
        self.txnid_to_alias: Dict[str, str] = {}
        self.dense_payload_text: str = ""
        self._build_aliases_and_payload()

    def _build_aliases_and_payload(self) -> None:
        # Ultra-short header, zero whitespace after commas
        lines: List[str] = ["Alias,Amt,Dev,IP,Rules"]
        for idx, item in enumerate(self.payloads, start=1):
            raw_id = item.get("txn_id") or f"txn_{idx:04d}"
            alias = f"T{idx:02d}"

            self.alias_to_txnid[alias] = raw_id
            self.txnid_to_alias[raw_id] = alias

            amount = item.get("amount_inr", 0.0)
            dev = item.get("device_fp", "unknown")
            ip = item.get("ip_address", "unknown")
            rules = "|".join(item.get("triggered_rules", [])) or "NONE"

            # Compact row: T01,3.46,dev_02,192.168.2.14,PROBE_5M
            lines.append(f"{alias},{amount:.2f},{dev},{ip},{rules}")

        self.dense_payload_text = "\n".join(lines)

    @property
    def valid_aliases(self) -> Set[str]:
        return set(self.alias_to_txnid.keys())


# ---------------------------------------------------------------------------
# Zero-Trust Anti-Hallucination Verifier
# ---------------------------------------------------------------------------

class VerificationResult:
    def __init__(
        self,
        verdict: RiskVerdict,
        cluster: TransactionCluster,
    ) -> None:
        self.verdict = verdict
        self.cluster = cluster
        self.cited_aliases: Set[str] = set(verdict.evidence_txn_ids)
        self.valid_aliases: Set[str] = cluster.valid_aliases

        # Zero-Trust Sub-set Check: ALL cited aliases must be in valid_aliases
        self.invalid_aliases: Set[str] = self.cited_aliases - self.valid_aliases
        self.is_valid: bool = len(self.invalid_aliases) == 0

        # Map back to real IDs if valid
        self.real_evidence_ids: List[str] = [
            cluster.alias_to_txnid[a]
            for a in verdict.evidence_txn_ids
            if a in cluster.alias_to_txnid
        ] if self.is_valid else []


# ---------------------------------------------------------------------------
# LLM Integration Engine (Speed-Optimized)
# ---------------------------------------------------------------------------

class AgenticVerifier:
    """
    Evaluates transaction clusters using speed-optimized LLM calls or mock engine.
    """

    def __init__(self) -> None:
        self.client = None
        if not USE_MOCK_LLM:
            try:
                from openai import AsyncOpenAI
                self.client = AsyncOpenAI(api_key=OPENAI_API_KEY, base_url=OPENAI_BASE_URL)
            except Exception as e:
                console.print(f"[bold red]Failed to initialize AsyncOpenAI client: {e}. Defaulting to mock engine.[/bold red]")
                self.client = None

    async def evaluate_cluster(self, cluster: TransactionCluster) -> RiskVerdict:
        if self.client is None:
            return await self._mock_evaluate(cluster)

        # Ultra-minimal system prompt
        system_prompt = "Analyze fraud cluster. Output strict JSON matching schema. Cite exact aliases (e.g., T01)."
        user_prompt = f"Cluster: {cluster.composite_key}\n{cluster.dense_payload_text}"

        try:
            # Inference speed parameters: greedy decoding (temperature=0.0), max_tokens=300
            completion = await self.client.beta.chat.completions.parse(
                model=OPENAI_MODEL,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                response_format=RiskVerdict,
                temperature=0.0,
                max_tokens=300,
            )
            return completion.choices[0].message.parsed
        except Exception as err:
            console.print(f"[yellow]LLM Call failed ({err}). Falling back to mock engine.[/yellow]")
            return await self._mock_evaluate(cluster)

    async def _mock_evaluate(self, cluster: TransactionCluster) -> RiskVerdict:
        """Deterministic mock evaluator for offline demonstration."""
        await asyncio.sleep(0.05)  # Fast simulated latency

        n = len(cluster.payloads)
        rules = [r for p in cluster.payloads for r in p.get("triggered_rules", [])]

        has_device = any("DEVICE" in r for r in rules)
        has_probe = any("PROBE" in r for r in rules)
        has_ip = any("IP" in r for r in rules)

        aliases = sorted(list(cluster.valid_aliases))
        evidence = aliases[:min(3, len(aliases))]

        # 5% chance of deliberate mock hallucination to demonstrate zero-trust rejection
        import random
        if random.random() < 0.05 and aliases:
            evidence.append("T99_HALLUCINATED")

        if has_device:
            return RiskVerdict(
                risk_score=92,
                risk_category=RiskCategory.VELOCITY_SWEEP,
                evidence_txn_ids=evidence,
                recommended_action=RecommendedAction.HARD_BLOCK,
                rationale=f"Velocity sweep detected across {n} requests on device.",
            )
        elif has_probe:
            return RiskVerdict(
                risk_score=85,
                risk_category=RiskCategory.BIN_SEQUENTIAL,
                evidence_txn_ids=evidence,
                recommended_action=RecommendedAction.SOFT_BLOCK,
                rationale=f"Micro-amount card probing detected on single BIN across {n} txns.",
            )
        elif has_ip:
            return RiskVerdict(
                risk_score=74,
                risk_category=RiskCategory.ATO_PROBE,
                evidence_txn_ids=evidence,
                recommended_action=RecommendedAction.ESCALATE,
                rationale=f"IP velocity threshold exceeded across {n} txns from subnet.",
            )
        else:
            return RiskVerdict(
                risk_score=35,
                risk_category=RiskCategory.BENIGN_BURST,
                evidence_txn_ids=evidence,
                recommended_action=RecommendedAction.MONITOR,
                rationale=f"Low-severity burst of {n} txns. No hard kill-switch triggered.",
            )


# ---------------------------------------------------------------------------
# Operator Dashboard Renderer (Rich)
# ---------------------------------------------------------------------------

def render_worker_header() -> None:
    header = Panel(
        Text.from_markup(
            "[bold green]AEGIS-GUARD PHASE 3[/bold green] | [bold white]ULTRA-LEAN AGENTIC WORKER[/bold white]\n"
            "[dim]Razor-Thin System Prompt · Compressed Payload (Alias,Amt,Dev,IP,Rules) · Greedy Decoding (temp=0.0, max_tokens=300)[/dim]"
        ),
        border_style="green",
        expand=False,
    )
    console.print(header)


def render_drain_summary(drained_count: int, queue_depth_now: int, num_clusters: int) -> None:
    table = Table(title="[bold cyan]Queue Drain Summary[/bold cyan]", show_header=True, header_style="bold magenta")
    table.add_column("Drained Items", justify="right", style="green")
    table.add_column("Remaining Queue Depth", justify="right", style="yellow")
    table.add_column("Active Clusters", justify="right", style="cyan")

    table.add_row(str(drained_count), str(queue_depth_now), str(num_clusters))
    console.print(table)


def render_cluster_evaluation(cluster: TransactionCluster, result: VerificationResult) -> None:
    v = result.verdict

    # 1. Alias Mapping Table
    alias_table = Table(title="[bold yellow]Ultra-Compressed Evidence Payload[/bold yellow]", show_header=True, header_style="bold blue", box=None)
    alias_table.add_column("Alias", style="bold cyan")
    alias_table.add_column("Real Txn ID", style="dim white")
    alias_table.add_column("Amount", justify="right", style="green")
    alias_table.add_column("Device / IP", style="white")

    for p in cluster.payloads:
        raw_id = p.get("txn_id", "N/A")
        alias = cluster.txnid_to_alias.get(raw_id, "??")
        amt = p.get("amount_inr", 0.0)
        dev_ip = f"{p.get('device_fp','?')[:12]} | {p.get('ip_address','?')}"
        alias_table.add_row(alias, raw_id, f"INR {amt:.2f}", dev_ip)

    # 2. Dense Payload Text
    payload_syntax = Syntax(cluster.dense_payload_text, "text", theme="monokai", line_numbers=False)

    # 3. Verification Check Panel
    if result.is_valid:
        status_text = (
            f"[bold green]PASSED ZERO-TRUST VERIFICATION[/bold green]\n"
            f"[dim]Cited Aliases:[/dim] {sorted(list(result.cited_aliases))}\n"
            f"[dim]Mapped Real TXNs:[/dim] {result.real_evidence_ids}"
        )
        status_panel = Panel(status_text, border_style="green", title="[bold green]Zero-Trust Anti-Hallucination Check[/bold green]")
    else:
        status_text = (
            f"[bold red]HALLUCINATION DETECTED — VERDICT REJECTED[/bold red]\n"
            f"[bold yellow]Invalid Aliases Cited:[/bold yellow] {sorted(list(result.invalid_aliases))}\n"
            f"[dim]Valid Cluster Aliases:[/dim] {sorted(list(result.valid_aliases))}"
        )
        status_panel = Panel(status_text, border_style="red", title="[bold red]Zero-Trust Anti-Hallucination Check[/bold red]")

    # 4. Decision Panel
    action_color = {
        RecommendedAction.HARD_BLOCK: "red",
        RecommendedAction.SOFT_BLOCK: "yellow",
        RecommendedAction.ESCALATE: "magenta",
        RecommendedAction.MONITOR: "green",
    }.get(v.recommended_action, "white")

    decision_text = (
        f"[bold]Risk Score:[/bold] [{action_color}]{v.risk_score}/100[/{action_color}]  |  "
        f"[bold]Category:[/bold] [cyan]{v.risk_category.value}[/cyan]  |  "
        f"[bold]Action:[/bold] [{action_color}]{v.recommended_action.value.upper()}[/{action_color}]\n"
        f"[bold]Rationale:[/bold] {v.rationale}"
    )
    decision_panel = Panel(
        decision_text,
        border_style=action_color,
        title=f"[bold {action_color}]LLM Risk Verdict (Cluster {cluster.composite_key[:12]})[/bold {action_color}]",
    )

    console.print(Rule(style="dim"))
    console.print(alias_table)
    console.print(Panel(payload_syntax, title="[dim]Ultra-Compressed Prompt Payload[/dim]", border_style="dim"))
    console.print(decision_panel)
    console.print(status_panel)


# ---------------------------------------------------------------------------
# Main Async Worker Loop
# ---------------------------------------------------------------------------

async def run_worker() -> None:
    render_worker_header()
    verifier = AgenticVerifier()

    console.print(f"[bold cyan]Connecting to Slow-Path Queue at:[bold cyan] {DRAIN_URL}")
    console.print(f"[dim]Poll Interval: {POLL_INTERVAL_SECONDS}s  |  LLM Mode: {'MOCK/FALLBACK' if USE_MOCK_LLM else f'OpenAI ({OPENAI_MODEL})'}[/dim]\n")

    async with httpx.AsyncClient(timeout=10.0) as http_client:
        while True:
            try:
                response = await http_client.get(DRAIN_URL)
                if response.status_code == 200:
                    data = response.json()
                    drained_count = data.get("drained", 0)
                    queue_depth = data.get("queue_depth_now", 0)
                    payloads = data.get("payloads", [])

                    if drained_count > 0:
                        # Group by composite_key
                        clusters_map: Dict[str, List[dict]] = {}
                        for p in payloads:
                            ckey = p.get("composite_key", "default_cluster")
                            clusters_map.setdefault(ckey, []).append(p)

                        render_drain_summary(drained_count, queue_depth, len(clusters_map))

                        # Process each cluster sequentially
                        for ckey, items in clusters_map.items():
                            cluster = TransactionCluster(ckey, items)
                            verdict = await verifier.evaluate_cluster(cluster)
                            result = VerificationResult(verdict, cluster)
                            render_cluster_evaluation(cluster, result)

                    else:
                        console.print(f"[dim]Worker polled queue at {time.strftime('%H:%M:%S')} -- Queue Empty (depth: {queue_depth}). Sleeping {POLL_INTERVAL_SECONDS}s...[/dim]")

                else:
                    console.print(f"[bold red]Drain endpoint returned HTTP {response.status_code}[/bold red]")

            except Exception as err:
                console.print(f"[bold red]Connection error during queue drain: {err}[/bold red]")

            await asyncio.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    try:
        asyncio.run(run_worker())
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Agentic Verifier Worker stopped by operator.[/bold yellow]")
        sys.exit(0)
