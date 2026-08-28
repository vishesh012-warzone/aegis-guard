# AEGIS-GUARD: ANTIGRAVITY IDE BEHAVIORAL RULES

## Mandatory Pre-Task Protocol
1. **Always read** `docs/SYSTEM_ARCHITECTURE.md` before touching any file.
2. **Always append** a structured ADR entry to `docs/SYSTEM_LEDGER.md` after completing any component.

## Hard Constraints (Never Violate)
- NO LLM calls, network I/O, or blocking DB queries on the synchronous fast path (`backend/app/core/`).
- Fast-path latency budget is **<15ms** end-to-end. Benchmark before and after every change.
- LLM outputs MUST be validated through Pydantic models. Hallucinated transaction IDs → immediate discard → fallback to heuristics.
- Temporal data integrity: Days 1–9 = tuning set, Days 10–14 = held-out evaluation. NEVER leak evaluation data into training.

## Code Style Rules
- All Python is async-first (FastAPI + asyncio). Use `asyncmy` for MySQL.
- Type-annotate every function signature.
- Module docstrings on every file explaining its invariant contract.
- No magic numbers — constants in `backend/app/core/config.py`.

## Ledger Entry Format (copy exactly)
```
### [TIMESTAMP IST] - [Component]
- **Component Modified:** [Data Engine | Fast Path | Slow Path | Database | UI]
- **What Was Changed:** ...
- **Why It Was Changed:** ...
- **System Invariant Check:** ...
- **Observed Metrics:** ...
```
