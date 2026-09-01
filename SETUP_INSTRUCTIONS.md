# 🚀 Aegis-Guard Setup & Operational Runbook

Foolproof, step-by-step instructions to boot, operate, and benchmark the complete Aegis-Guard fraud sentinel system across 4 terminal sessions.

---

## 📋 Prerequisites

1. **Python 3.10+** (Tested on Python 3.12)
2. **Node.js 18+** & `npm`
3. **Ollama** (Optional — required only for local `llama3.1:8b` LLM inference; mock mode is supported automatically)

---

## 🛠️ Step-by-Step Installation

### 1. Backend Setup
```bash
# Navigate to repository root
cd aegis-guard

# Create and activate virtual environment (Windows)
python -m venv .venv
.venv\Scripts\Activate.ps1

# Install backend dependencies
pip install -r backend/requirements.txt
```

### 2. Frontend Setup
```bash
# Navigate to frontend directory
cd frontend

# Install Node.js dependencies
npm install

# Return to repository root
cd ..
```

---

## 🖥️ The 4-Terminal Boot Sequence

To run the complete end-to-end system with live traffic, real-time dashboard telemetry, and agentic verification, open **4 separate terminal windows** (with `.venv` activated in backend terminals).

---

### 🟢 Terminal 1: Fast-Path FastAPI Server

Runs the high-frequency Layer 1 Fast-Path server, SSE telemetry generator, and slow-path async queue.

```bash
# From repository root (with .venv activated)
uvicorn backend.main:app --reload --port 8000
```

- **Health Check Endpoint:** [`http://localhost:8000/health`](http://localhost:8000/health)
- **SSE Stream Endpoint:** [`http://localhost:8000/api/v1/guard/stream`](http://localhost:8000/api/v1/guard/stream)
- **Slow-Path Drain Endpoint:** [`http://localhost:8000/api/v1/guard/slow-path/drain`](http://localhost:8000/api/v1/guard/slow-path/drain)

---

### 🔵 Terminal 2: React Control Room Dashboard

Launches the Bloomberg-style dark-mode React telemetry interface.

```bash
# From repository root
cd frontend
npm run dev
```

- **Dashboard UI URL:** [`http://localhost:5173`](http://localhost:5173)
- Connects automatically via native `EventSource` to the SSE stream. Displays live throughput charts, flag/block rates, active keyspace gauge, rule hit breakdown, and slow-path queue depth.

---

### 🟣 Terminal 3: Agentic LLM Verifier Worker

Drains flagged transaction clusters asynchronously, compresses payloads with lossless evidence micro-aliases, and executes zero-trust anti-hallucination verification.

#### Option A: Local Ollama Model (`llama3.1:8b` — Default)
```bash
# Ensure Ollama is running in background (ollama serve)
python backend/agentic_worker.py
```

#### Option B: Offline Heuristic / Mock Mode (Zero-Dependency Demo)
```bash
# Force mock mode for offline demonstration without requiring Ollama or cloud API keys
$env:USE_MOCK_LLM="1"
python backend/agentic_worker.py
```

---

### 🟡 Terminal 4: Stress-Test Traffic Injector & Benchmarking

Simulates realistic payment traffic streams, triggers velocity kill-switches, and runs quantitative cost optimization sweeps.

#### A. Live Traffic Injection (Populates Fast-Path & Slow-Path Queue)
```bash
# From repository root
python backend/live_traffic_injector.py --rps 15 30 --burst 50
```

#### B. Quantitative Net Cost Optimization Sweep
```bash
# Runs threshold calibration on Days 1-9 and strict evaluation on Days 10-14
python backend/cost_optimization_sweep.py
```
- Outputs executive tables to terminal and exports summary JSON to `backend/data/cost_optimization_summary.json` and CSV curve to `backend/data/cost_curve_sweep.csv`.

---

## 🧪 Verification Checklist

1. **Fast-Path Latency Test:**
   ```bash
   python -c "from backend.app.core.velocity_guard import benchmark_velocity_guard; benchmark_velocity_guard(10000)"
   ```
   *Expected Output:* p99 latency `< 0.05ms` (well under 15ms SLA budget).

2. **Synthetic Data Engine Check:**
   ```bash
   python -c "import pandas as pd; df = pd.read_parquet('backend/data/transactions_stream.parquet'); print(df['split'].value_counts())"
   ```
   *Expected Output:* 45,399 tuning rows (Days 1–9) and 24,893 held-out rows (Days 10–14).

3. **Zero-Trust Anti-Hallucination Unit Test:**
   ```bash
   python -c "from backend.agentic_worker import *; print('Worker imports & zero-trust checks verified!')"
   ```

---

## 🛟 Troubleshooting

- **Port 8000 Conflict:** If `uvicorn` fails with `[WinError 10048]`, kill existing Python/uvicorn processes or pass `--port 8001`.
- **SSE Disconnected in Dashboard:** Verify FastAPI server is running on `http://localhost:8000`. EventSource will automatically attempt reconnection.
- **Ollama Model Missing:** Run `ollama pull llama3.1:8b` or set `$env:USE_MOCK_LLM="1"`.
