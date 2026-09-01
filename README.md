# 🛡️ AEGIS-GUARD: Two-Tier Institutional Payment Fraud Sentinel

> **A mathematically rigorous, real-time fraud detection engine for Tier-1 payment infrastructure.**  
> *Combining <15ms p99 in-memory sliding-window kill switches with out-of-band agentic LLM cluster verification.*

---

## ⚡ The Architectural Dilemma

Payment gateways process thousands of transactions per second. Traditional fraud systems face an irreconcilable tradeoff:
- **Rule Engines** are fast (<15ms) but rigid—they miss complex, multi-transaction attack patterns like Account Takeover (ATO) or Low-and-Slow card probing.
- **Large Language Models (LLMs)** are contextually intelligent but slow (500ms–3000ms)—placing an LLM in the payment authorization path breaches the SLA and drops conversion.

**Aegis-Guard eliminates this tradeoff through a Two-Tier Decoupled Architecture:**

```
                  ┌─────────────────────────────────────────────────────────────┐
                  │                 PAYMENT AUTHORIZATION PATH                  │
                  └─────────────────────────────────────────────────────────────┘
                                                 │
                                 POST /api/v1/transaction/evaluate
                                                 │
                                                 ▼
                                     ┌───────────────────────┐
                                     │     VelocityGuard     │
                                     │ In-Memory Sliding Win │
                                     │   < 15ms p99 SLA      │
                                     └───────────┬───────────┘
                                                 │
                        ┌────────────────────────┴────────────────────────┐
                        │                                                 │
                 verdict == ALLOW / BLOCK                           verdict == FLAG
                        │                                                 │
                        ▼                                                 ▼
             Return HTTP Response <15ms                      FastAPI BackgroundTask
                                                                (Non-blocking Queue)
                                                                          │
                                                                          ▼
                                                               ┌─────────────────────┐
                                                               │    asyncio.Queue    │
                                                               │ (Cap: 10,000 items) │
                                                               └──────────┬──────────┘
                                                                          │
                  ┌───────────────────────────────────────────────────────┘
                  │ OUT-OF-BAND ASYNCHRONOUS VERIFICATION PATH
                  ▼
   ┌──────────────────────────────┐
   │ GET /guard/slow-path/drain   │ ──(every 3.0s)──► ┌──────────────────────────────┐
   └──────────────────────────────┘                  │    Agentic LLM Verifier      │
                                                     │    backend/agentic_worker.py │
                                                     └────────────┬─────────────────┘
                                                                  │
                                                        Lossless Evidence Aliases
                                                        (Alias,Amt,Dev,IP,Rules)
                                                                  │
                                                                  ▼
                                                      ┌────────────────────────┐
                                                      │  Zero-Trust Validation │
                                                      │  issubset(valid_set)   │
                                                      └────────────────────────┘
```

---

## 🌟 Key Innovations

### 1. Two-Tier Decoupled Fast-Path / Slow-Path Architecture
- **Fast-Path (`backend/app/core/velocity_guard.py`):** Pure in-memory $\mathcal{O}(1)$ sliding windows keyed on composite tuple `(BIN_hash, device_fp, ip_subnet)`. Evaluates velocity, probing, and subnet sweep rules synchronously in **<0.05ms (300x under 15ms SLA)**.
- **Slow-Path Async Handoff (`backend/main.py`):** On `FLAG` verdicts, transaction context is scheduled via FastAPI `BackgroundTasks` post-response into a bounded `asyncio.Queue` (10,000 capacity). Payment authorization returns instantly.

### 2. Lossless Evidence Aliasing (~82% Token Savings)
Feeding raw nested JSON to LLMs wastes context window budget and increases token generation latency. Aegis-Guard compresses transaction clusters into micro-alias CSV payloads:

```csv
Alias,Amt,Dev,IP,Rules
T01,3.46,dev_02,192.168.2.14,PROBE_5M
T02,4.12,dev_02,192.168.2.14,PROBE_5M
```
- **Bidirectional Mapping:** Real UUID `a40ed95b-cd4a-4b98` $\iff$ Micro-Alias `T01`.
- **Token Reduction:** Reduces prompt context window footprint by **~82%**, enabling fast local inference on 8B parameter models (`llama3.1:8b`).

### 3. Zero-Trust Anti-Hallucination Math
LLMs can hallucinate non-existent transaction IDs under complex reasoning. Aegis-Guard enforces a strict mathematical verification check in Python before any decision is executed:

$$\text{is\_valid} = \text{set}(\text{llm\_verdict.evidence\_txn\_ids}) \subseteq \text{set}(\text{valid\_cluster\_aliases})$$

- If the LLM cites an invalid alias (e.g. `T99_HALLUCINATED`), `is_valid == False`. The verdict is rejected, flagged as a hallucination, and isolated from production action queues.

### 4. Quantitative Net Cost Optimization Engine
Rather than tuning thresholds arbitrarily, Aegis-Guard optimizes risk rules against actual business financial metrics:

$$\text{Net\_Cost} = (\text{FP\_count} \times \text{INR } 500) + (\text{FN\_count} \times \text{INR } 1500)$$

- **Temporal Split Discipline:** Calibrates optimal threshold $\theta^*$ exclusively on Days 1–9 tuning set (45,399 rows) and evaluates strictly on Days 10–14 held-out test set (24,893 rows).
- **Result:** Reduces net business cost on held-out test data by **38.8%**, saving **INR 855,000** over 5 test days while maintaining **0 False Positives**.

### 5. Server-Sent Events (SSE) Telemetry & Control Room
Replaces polling with a single long-lived Server-Sent Events stream (`GET /api/v1/guard/stream`). Pushes live metrics every 500ms to a Bloomberg-style dark mode React dashboard featuring Recharts throughput windows, rule hit breakdowns, active keyspace gauges, and queue depth indicators.

---

## 📊 Benchmark & Evaluation Summary

### 1. Fast-Path Latency (10,000 Sample Benchmark)
| Percentile | Target SLA | VelocityGuard Latency | SLA Status |
|---|---|---|---|
| **p50** | < 15.0 ms | **0.014 ms** | **PASSED (1000x under SLA)** |
| **p99** | < 15.0 ms | **0.050 ms** | **PASSED (300x under SLA)** |
| **p99.9** | < 15.0 ms | **0.233 ms** | **PASSED** |

### 2. Held-Out Test Set Performance (Days 10–14, 24,893 Transactions)
| Metric | Baseline Threshold ($\theta=20$) | Calibrated Optimal ($\theta^*=2\dots5$) | Business Impact |
|---|---|---|---|
| **True Positives (TP)** | 524 | **1,094** | **+570 Fraud Cases Blocked** |
| **False Positives (FP)** | 0 | **0** | **Zero Legit Customer Friction** |
| **False Negatives (FN)** | 1,468 | **898** | **-570 Fraud Losses Avoided** |
| **Precision** | 100.0% | **100.0%** | **Perfect Precision** |
| **Recall** | 26.3% | **54.9%** | **+28.6% Increase in L1 Recall** |
| **F1-Score** | 0.417 | **0.709** | **+0.292 Gain** |
| **Total Net Cost** | INR 2,202,000 | **INR 1,347,000** | **INR 855,000 Savings (38.8% Cost Reduction)** |

### 3. Archetype Detection Breakdown ($\theta^*$)
| Attack Archetype | Total Rows | L1 Detected | Hard Blocked | Flagged to L2/L3 | System Behavior |
|---|---|---|---|---|---|
| **`velocity_sweep`** | 697 | 608 (87.2%) | 606 | 2 | **Layer 1 Fast-Path** (Hard Block & Flag) |
| **`bin_sequential`** | 498 | 486 (97.6%) | 0 | 486 | **Layer 1 Fast-Path** (Flagged for Probing) |
| **`account_takeover`** | 398 | 0 (0.0%) | 0 | 0 | **Layer 2/3 Slow Path** (Impossible-travel verification) |
| **`low_and_slow`** | 399 | 0 (0.0%) | 0 | 0 | **Layer 2/3 Slow Path** (Inter-arrival >15m evades L1) |

---

## 🛠️ Repository Architecture & Tech Stack

```
aegis-guard/
├── backend/
│   ├── app/
│   │   ├── core/
│   │   │   └── velocity_guard.py    # In-memory sliding window O(1) fast-path engine
│   │   └── data_generator/
│   │       └── synthetic_engine.py  # Vectorized 14-day NumPy/Pandas synthetic data generator
│   ├── agentic_worker.py            # Phase 3 Agentic LLM Verifier & Zero-Trust Verifier
│   ├── cost_optimization_sweep.py   # Net cost minimization & temporal benchmark engine
│   ├── live_traffic_injector.py     # Multi-threaded stress-test traffic generator
│   ├── main.py                      # FastAPI application with SSE stream & background queue
│   └── requirements.txt             # Core Python dependencies
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   │   └── Dashboard.jsx        # React Bloomberg-style SSE Control Room
│   │   ├── App.jsx
│   │   └── main.jsx
│   └── package.json
├── docs/
│   └── SYSTEM_LEDGER.md             # Formal Architecture Decision Records (ADRs)
├── SETUP_INSTRUCTIONS.md            # Foolproof 4-terminal execution guide
└── README.md
```

- **Backend:** Python 3.12, FastAPI, Uvicorn, Pydantic v2, NumPy, Pandas, PyArrow, httpx, OpenAI Async SDK / Ollama, Rich.
- **Frontend:** React 18, Vite, TailwindCSS, Recharts, EventSource (SSE).

---

## 🚀 Quick Start

For detailed step-by-step startup instructions across 4 terminal tabs, refer to **[`SETUP_INSTRUCTIONS.md`](file:///c:\Users\soura\OneDrive\Attachments\Desktop\aegis%20repo\aegis-guard\SETUP_INSTRUCTIONS.md)**.

### Summary Start:

```bash
# 1. Fast-Path API Server
uvicorn backend.main:app --reload --port 8000

# 2. React Control Room Dashboard
cd frontend && npm run dev

# 3. Agentic LLM Verifier Worker
python backend/agentic_worker.py

# 4. Stress-Test Traffic Injector
python backend/live_traffic_injector.py --rps 15 30 --burst 50
```

---

## 📜 System Ledger & ADR Integrity

All architectural modifications, invariant checks, and evaluation benchmarks are formally recorded in [`docs/SYSTEM_LEDGER.md`](file:///c:\Users\soura\OneDrive\Attachments\Desktop\aegis%20repo\aegis-guard\docs\SYSTEM_LEDGER.md) adhering to strict repository governance.

---

### Author & License
Developed for **Aegis-Guard Fraud Sentinel Infrastructure**. Licensed under MIT.
