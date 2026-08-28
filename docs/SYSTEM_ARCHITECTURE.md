# AEGIS-GUARD: SYSTEM ARCHITECTURE SPECIFICATION

## 1. System Mission & Core Constraints
Aegis-Guard is a high-throughput, defense-only Abuse-Ring and Carding Sentinel built for high-volume payment processors (Razorpay). 

### Non-Negotiable Invariants
1. **Zero LLM on Fast Path:** Synchronous checkout path latency MUST remain strictly <15ms. In-memory sliding window heuristics handle real-time decisions synchronously.
2. **Decoupled Verification:** The LLM operates purely out-of-band on flagged transaction clusters via an asynchronous queue.
3. **Deterministic Schema Guardrails:** LLM outputs must be strict tool-calling JSON. Any cited transaction ID not present in the input cluster constitutes an immediate hallucination discard, triggering fallback to baseline heuristics.
4. **Honest Evaluation Protocol:** Temporal train/test split (Days 1–9 vs. Days 10–14). Optimization objective is net financial loss minimization, not arbitrary F1 vanity scores.

---

## 2. Technical Stack
- **Fast Path / Ingestion:** Python (FastAPI, Asyncio, collections.deque sliding windows)
- **Data Persistence:** MySQL (asyncmy driver with relational constraints on transaction hashes)
- **Telemetry Stream:** FastAPI Server-Sent Events (SSE) / WebSockets
- **Frontend Dashboard:** Vite + React + Tailwind CSS + Recharts (Terminal UI)
- **Agent Verification:** Structured Tool-Calling (Temperature = 0.0) with Pydantic output validation

---

## 3. Mathematical Optimization Metric
The kill-switch threshold θ is calibrated to minimize total monetary cost:

```
Net_Cost(θ) = (Count_FP × Cost_FP) + (Count_FN × Cost_FN)
```

Where:
- `Cost_FP = (Avg_Txn_Value × Abandonment_Rate) + Friction_Cost`
- `Cost_FN = Chargeback_Fee + Txn_Value + Network_Penalty_Weight`

---

## 4. Attack Archetypes (Synthetic Ground Truth)
1. **Velocity Sweeps:** Single IP/Device, 20–40 attempts in a 60s window.
2. **BIN-Sequential Probing:** Micro-transactions (<₹50) with systematically incrementing PAN structures.
3. **Low-and-Slow Distributed:** Coordinated card attacks across rotating proxy subnets spaced 5–15 minutes apart.
4. **Account Takeover (ATO):** Established identity from unrecognized geolocation and device footprint.

---

## 5. Data Pipeline Architecture

```
Transaction Stream
       │
       ▼
┌─────────────────┐    <15ms SLA
│  Fast Path Core │ ──────────────► ALLOW / FLAG
│  (Sliding Win.) │
└────────┬────────┘
         │ FLAG
         ▼
┌─────────────────┐
│  Async Queue    │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  LLM Verifier   │ ◄── Pydantic Schema Guardrails
│  (Out-of-Band)  │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  MySQL Storage  │
│  + SSE Stream   │ ──► Frontend Dashboard
└─────────────────┘
```

---

## 6. Temporal Dataset Split
| Period   | Days    | Purpose             | Size  |
|----------|---------|---------------------|-------|
| Tuning   | 1 – 9   | Threshold calibration| ~65%  |
| Held-Out | 10 – 14 | Final evaluation    | ~35%  |

**Rule:** No tuning-set statistics (mean, std, thresholds) may be computed using held-out data.

---

## 7. Component Contracts

| Component              | Path                           | Latency Budget | External I/O |
|------------------------|--------------------------------|----------------|--------------|
| `velocity_guard`       | `backend/app/core/`            | <15ms          | NONE         |
| `synthetic_engine`     | `backend/app/data_generator/`  | Offline batch  | File I/O     |
| `ingestion_api`        | `backend/app/api/`             | <50ms          | MySQL async  |
| `llm_verifier`         | `backend/app/agent/`           | Out-of-band    | LLM API      |
| `dashboard`            | `frontend/`                    | <100ms TTI     | SSE stream   |
