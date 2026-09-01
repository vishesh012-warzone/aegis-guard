// frontend/src/components/Dashboard.jsx
// AEGIS-GUARD – Bloomberg Fraud Sentinel Control Room
// HIGH-CONTRAST Tailwind build — all text pushed to readable brightness levels
// Phase 2: polling replaced with native EventSource SSE stream

import React, { useState, useEffect, useRef, useCallback } from 'react'
import {
  AreaChart, Area, LineChart, Line,
  XAxis, YAxis, CartesianGrid, Tooltip,
  ResponsiveContainer, Legend,
} from 'recharts'

// ─── Constants ──────────────────────────────────────────────────────────────
const MAX_PTS    = 60
const SSE_URL    = 'http://127.0.0.1:8000/api/v1/guard/stream'

// ─── Formatters ─────────────────────────────────────────────────────────────
const fmt    = (n) => n == null ? '—' : n >= 1e6 ? `${(n/1e6).toFixed(2)}M` : n >= 1e3 ? `${(n/1e3).toFixed(1)}K` : String(n)
const fmtPct = (n) => n == null ? '—' : `${(n*100).toFixed(2)}%`
const nowTs  = ()  => new Date().toLocaleTimeString('en-IN', { hour12: false })

// ─── Custom Tooltip ──────────────────────────────────────────────────────────
function ChartTip({ active, payload, label }) {
  if (!active || !payload?.length) return null
  return (
    <div className="bg-slate-800 border border-slate-600 rounded-lg px-3 py-2.5 shadow-2xl">
      <p className="font-mono text-[11px] text-slate-300 mb-2 font-semibold">{label}</p>
      {payload.map((p) => (
        <div key={p.dataKey} className="flex items-center gap-2 font-mono text-[11px] mb-0.5">
          <span className="w-2 h-2 rounded-full flex-shrink-0" style={{ background: p.color }} />
          <span className="text-slate-300">{p.name}:</span>
          <span className="font-bold tabular-nums" style={{ color: p.color }}>{fmt(p.value)}</span>
        </div>
      ))}
    </div>
  )
}

// ─── Animated Ping Dot ───────────────────────────────────────────────────────
function PulseDot({ live }) {
  return (
    <span className="relative flex h-2.5 w-2.5">
      {live && <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-60" />}
      <span className={`relative inline-flex rounded-full h-2.5 w-2.5 ${live ? 'bg-emerald-400' : 'bg-red-500'}`} />
    </span>
  )
}

// ─── Status Bar ──────────────────────────────────────────────────────────────
// Phase 2: replaced "polls: N" counter with a green blinking SSE badge
function StatusBar({ connected, lastUpdate }) {
  return (
    <div className="flex items-center justify-between px-5 py-2 bg-slate-900 border-b border-slate-700 font-mono text-[11px] select-none">
      <div className="flex items-center gap-3">
        <span className="text-emerald-400 tracking-[0.2em] font-bold text-xs">AEGIS-GUARD</span>
        <span className="text-slate-600">│</span>
        <span className="text-slate-400">VelocityGuard Telemetry v0.2</span>
        <span className="text-slate-600">│</span>
        {/* SSE badge — replaces the old "polls: N" counter */}
        <span className="flex items-center gap-1.5">
          <PulseDot live={connected} />
          <span className={`font-bold tracking-widest text-[10px] ${connected ? 'text-emerald-400 animate-pulse' : 'text-red-400'}`}>
            {connected ? 'LIVE: SSE STREAM' : 'SSE: DISCONNECTED'}
          </span>
        </span>
      </div>
      <div className="flex items-center gap-5">
        <span className="text-slate-400">
          last push: <span className="text-slate-200 font-semibold">{lastUpdate || '—'}</span>
        </span>
        <div className="flex items-center gap-2">
          <PulseDot live={connected} />
          <span className={`font-bold text-xs tracking-widest ${connected ? 'text-emerald-400' : 'text-red-400'}`}>
            {connected ? 'LIVE' : 'DISCONNECTED'}
          </span>
        </div>
      </div>
    </div>
  )
}

// ─── KPI Card ────────────────────────────────────────────────────────────────
function KpiCard({ label, value, sub, valueClass, topColor, pulse }) {
  return (
    <div className="relative bg-slate-900 border border-slate-700 rounded-xl p-5 flex flex-col gap-2.5 overflow-hidden hover:border-slate-500 transition-all duration-300">
      {/* Top accent line */}
      <div
        className="absolute top-0 inset-x-0 h-0.5 rounded-t-xl"
        style={{ background: `linear-gradient(90deg, transparent, ${topColor}, transparent)` }}
      />
      {/* Label */}
      <span className="font-mono text-[10px] tracking-[0.18em] uppercase text-slate-400 font-semibold">
        {label}
      </span>
      {/* Big value */}
      <span className={`font-mono text-3xl font-bold tabular-nums leading-none ${valueClass} ${pulse ? 'animate-pulse' : ''}`}>
        {value}
      </span>
      {/* Sub-label */}
      {sub && (
        <span className="font-mono text-[10px] text-slate-400">{sub}</span>
      )}
    </div>
  )
}

// ─── Section Header ───────────────────────────────────────────────────────────
function SectionHeader({ dotColor, title, right }) {
  return (
    <div className="flex items-center justify-between mb-4">
      <div className="flex items-center gap-2">
        <span className="w-2 h-2 rounded-full" style={{ background: dotColor, boxShadow: `0 0 6px ${dotColor}` }} />
        <span className="font-mono text-[11px] tracking-[0.14em] uppercase text-slate-300 font-semibold">
          {title}
        </span>
      </div>
      {right && <span className="font-mono text-[10px] text-slate-500">{right}</span>}
    </div>
  )
}

// ─── Throughput Area Chart ────────────────────────────────────────────────────
function ThroughputChart({ history }) {
  return (
    <div className="bg-slate-900 border border-slate-700 rounded-xl p-5">
      <SectionHeader dotColor="#10b981" title="Transaction Throughput — 60s Rolling Window" right="500ms resolution" />
      <ResponsiveContainer width="100%" height={210}>
        <AreaChart data={history} margin={{ top: 4, right: 4, left: 0, bottom: 0 }}>
          <defs>
            <linearGradient id="gEval" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%"  stopColor="#10b981" stopOpacity={0.35} />
              <stop offset="95%" stopColor="#10b981" stopOpacity={0}    />
            </linearGradient>
            <linearGradient id="gFlag" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%"  stopColor="#f87171" stopOpacity={0.4} />
              <stop offset="95%" stopColor="#f87171" stopOpacity={0}   />
            </linearGradient>
            <linearGradient id="gBlk" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%"  stopColor="#fbbf24" stopOpacity={0.35} />
              <stop offset="95%" stopColor="#fbbf24" stopOpacity={0}    />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="2 6" stroke="#334155" />
          <XAxis
            dataKey="time"
            tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
            tickLine={false}
            axisLine={{ stroke: '#334155' }}
          />
          <YAxis
            tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
            tickLine={false}
            axisLine={false}
            width={46}
            tickFormatter={fmt}
          />
          <Tooltip content={<ChartTip />} />
          <Legend wrapperStyle={{ fontSize: 11, fontFamily: 'monospace', color: '#94a3b8', paddingTop: 10 }} />
          <Area type="monotone" dataKey="total_evaluated" name="Evaluated" stroke="#10b981" strokeWidth={2.5} fill="url(#gEval)" dot={false} activeDot={{ r: 4, fill: '#10b981', stroke: '#0f172a', strokeWidth: 2 }} />
          <Area type="monotone" dataKey="total_flagged"   name="Flagged"   stroke="#f87171" strokeWidth={2.5} fill="url(#gFlag)" dot={false} activeDot={{ r: 4, fill: '#f87171', stroke: '#0f172a', strokeWidth: 2 }} />
          <Area type="monotone" dataKey="total_blocked"   name="Blocked"   stroke="#fbbf24" strokeWidth={2.5} fill="url(#gBlk)"  dot={false} activeDot={{ r: 4, fill: '#fbbf24', stroke: '#0f172a', strokeWidth: 2 }} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

// ─── Rate Line Chart ──────────────────────────────────────────────────────────
function RateChart({ history }) {
  return (
    <div className="bg-slate-900 border border-slate-700 rounded-xl p-5">
      <SectionHeader dotColor="#fbbf24" title="Flag & Block Rate — % of All Evaluations" />
      <ResponsiveContainer width="100%" height={140}>
        <LineChart data={history} margin={{ top: 4, right: 4, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="2 6" stroke="#334155" />
          <XAxis
            dataKey="time"
            tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
            tickLine={false}
            axisLine={{ stroke: '#334155' }}
          />
          <YAxis
            tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
            tickLine={false}
            axisLine={false}
            width={46}
            tickFormatter={(v) => `${(v * 100).toFixed(1)}%`}
            domain={[0, 'auto']}
          />
          <Tooltip content={<ChartTip />} />
          <Legend wrapperStyle={{ fontSize: 11, fontFamily: 'monospace', color: '#94a3b8', paddingTop: 8 }} />
          <Line type="monotone" dataKey="flag_rate"  name="Flag Rate"  stroke="#f87171" strokeWidth={2.5} dot={false} activeDot={{ r: 4 }} />
          <Line type="monotone" dataKey="block_rate" name="Block Rate" stroke="#fbbf24" strokeWidth={2.5} dot={false} activeDot={{ r: 4 }} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  )
}

// ─── Keyspace Arc Gauge ───────────────────────────────────────────────────────
const R_G = 52, CIRC_G = 2 * Math.PI * R_G

function KeyspaceGauge({ activeKeys, evalTotal }) {
  const ratio    = evalTotal > 0 ? Math.min(activeKeys / Math.max(evalTotal * 0.1, 1), 1) : 0
  const arcLen   = ratio * CIRC_G * 0.75
  const arcOff   = CIRC_G * 0.125
  const arcColor = ratio > 0.7 ? '#f87171' : ratio > 0.4 ? '#fbbf24' : '#10b981'

  return (
    <div className="bg-slate-900 border border-slate-700 rounded-xl p-5 flex flex-col items-center gap-3">
      <SectionHeader dotColor="#38bdf8" title="Keyspace Utilisation" />
      <div className="relative" style={{ width: 130, height: 130, flexShrink: 0 }}>
        <svg width={130} height={130} viewBox="0 0 130 130" style={{ display: 'block' }}>
          {/* Track */}
          <circle cx={65} cy={65} r={R_G} fill="none" stroke="#1e293b" strokeWidth={10}
            strokeDasharray={`${CIRC_G * 0.75} ${CIRC_G * 0.25}`}
            strokeDashoffset={arcOff} strokeLinecap="round"
            transform="rotate(-225 65 65)" />
          {/* Arc */}
          <circle cx={65} cy={65} r={R_G} fill="none" stroke={arcColor} strokeWidth={10}
            strokeDasharray={`${arcLen} ${CIRC_G - arcLen}`}
            strokeDashoffset={arcOff} strokeLinecap="round"
            transform="rotate(-225 65 65)"
            style={{
              filter: `drop-shadow(0 0 10px ${arcColor}99)`,
              transition: 'stroke-dasharray 0.7s ease, stroke 0.4s',
            }} />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center gap-0.5">
          <span className="font-mono text-2xl font-bold tabular-nums" style={{ color: arcColor }}>{fmt(activeKeys)}</span>
          <span className="font-mono text-[10px] text-slate-400">active keys</span>
        </div>
      </div>
      <span className="font-mono text-[10px] text-slate-400">{(ratio * 100).toFixed(1)}% of cardinality</span>
    </div>
  )
}

// ─── Slow-Path Queue Gauge ────────────────────────────────────────────────────
// Phase 2 addition: shows live queue depth for Phase-3 consumer monitoring
function QueueDepthBadge({ depth }) {
  const color = depth > 5000 ? '#f87171' : depth > 1000 ? '#fbbf24' : '#10b981'
  const pct   = Math.min((depth / 10000) * 100, 100)
  return (
    <div className="bg-slate-900 border border-slate-700 rounded-xl p-5 flex flex-col gap-3">
      <SectionHeader dotColor="#a78bfa" title="Slow-Path Queue Depth" right="Phase-3 buffer" />
      <div className="flex items-end gap-3">
        <span className="font-mono text-3xl font-bold tabular-nums" style={{ color }}>{fmt(depth)}</span>
        <span className="font-mono text-[10px] text-slate-400 pb-1">/ 10K cap</span>
      </div>
      <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
        <div
          className="h-full rounded-full transition-all duration-500"
          style={{ width: `${pct}%`, background: color, boxShadow: `0 0 8px ${color}60` }}
        />
      </div>
      <span className="font-mono text-[10px] text-slate-500">
        {depth === 0 ? 'Phase-3 consumer keeping up' : `${pct.toFixed(1)}% capacity`}
      </span>
    </div>
  )
}

// ─── Rule Hit Panel ───────────────────────────────────────────────────────────
function RuleHitPanel({ ruleHitCounts }) {
  const entries = Object.entries(ruleHitCounts || {}).sort((a, b) => b[1] - a[1])
  const total   = entries.reduce((s, [, v]) => s + v, 0) || 1

  const ruleColor = (r) =>
    r.includes('DEVICE') ? '#f87171' :
    r.includes('PROBE')  ? '#fbbf24' :
    r.includes('SUBNET') ? '#c084fc' :
    r.includes('BIN')    ? '#38bdf8' : '#34d399'

  return (
    <div className="bg-slate-900 border border-slate-700 rounded-xl p-5 flex flex-col gap-3">
      <SectionHeader dotColor="#c084fc" title="Rule Hit Breakdown — Cumulative" />
      {entries.length === 0 ? (
        <div className="py-10 text-center font-mono text-[11px] text-slate-500">
          no rule violations yet — guard is idle
        </div>
      ) : entries.map(([rule, count]) => {
        const pct   = (count / total) * 100
        const color = ruleColor(rule)
        return (
          <div key={rule} className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-[11px] font-semibold truncate" style={{ color }}>
                {rule}
              </span>
              <span className="font-mono text-[11px] text-slate-300 whitespace-nowrap tabular-nums">
                {fmt(count)}&nbsp;
                <span className="text-slate-500">({pct.toFixed(1)}%)</span>
              </span>
            </div>
            <div className="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
              <div
                className="h-full rounded-full transition-all duration-500"
                style={{ width: `${pct}%`, background: color, boxShadow: `0 0 8px ${color}80` }}
              />
            </div>
          </div>
        )
      })}
    </div>
  )
}

// ─── Live Event Feed ──────────────────────────────────────────────────────────
function EventFeed({ events }) {
  const ref = useRef(null)
  useEffect(() => {
    if (ref.current) ref.current.scrollTop = ref.current.scrollHeight
  }, [events])

  return (
    <div className="bg-slate-900 border border-slate-700 rounded-xl p-5 flex flex-col gap-3">
      <SectionHeader dotColor="#34d399" title="Live Event Feed" right={`${events.length} snapshots`} />
      <div ref={ref} className="overflow-y-auto flex flex-col gap-0.5 max-h-52 pr-1 scrollbar-thin">
        {events.length === 0 ? (
          <span className="font-mono text-[11px] text-slate-500">waiting for SSE data…</span>
        ) : [...events].reverse().map((ev, i) => {
          const alert = ev.total_flagged > 0 || ev.total_blocked > 0
          return (
            <div
              key={i}
              className={`flex items-center gap-2 font-mono text-[11px] px-2 py-1 rounded-md ${
                i === 0 ? 'bg-slate-800 border border-slate-700' : 'hover:bg-slate-800/50'
              }`}
            >
              <span className="text-slate-500 w-16 shrink-0 tabular-nums">{ev._ts}</span>
              <span
                className="w-1.5 h-1.5 rounded-full shrink-0"
                style={{
                  background: alert ? '#f87171' : '#059669',
                  boxShadow: alert ? '0 0 5px #f87171' : 'none',
                }}
              />
              <span className="text-slate-400">
                eval=<span className="text-emerald-400 tabular-nums font-semibold">{fmt(ev.total_evaluated)}</span>
              </span>
              <span className="text-slate-700">│</span>
              <span className="text-slate-400">
                flag=<span className={`tabular-nums font-semibold ${ev.total_flagged > 0 ? 'text-red-400' : 'text-slate-600'}`}>
                  {fmt(ev.total_flagged)}
                </span>
              </span>
              <span className="text-slate-700">│</span>
              <span className="text-slate-400">
                blk=<span className={`tabular-nums font-semibold ${ev.total_blocked > 0 ? 'text-amber-400' : 'text-slate-600'}`}>
                  {fmt(ev.total_blocked)}
                </span>
              </span>
              <span className="text-slate-700">│</span>
              <span className="text-slate-400">
                keys=<span className="text-sky-400 tabular-nums font-semibold">{fmt(ev.active_keys)}</span>
              </span>
              <span className="text-slate-700">│</span>
              <span className="text-slate-400">
                q=<span className="text-violet-400 tabular-nums font-semibold">{fmt(ev.slow_path_queue_depth ?? 0)}</span>
              </span>
            </div>
          )
        })}
      </div>
    </div>
  )
}

// ─── Info Banner (system info bar) ────────────────────────────────────────────
function InfoBar({ connected }) {
  const fields = [
    { label: 'System Status',   value: connected ? '● OPERATIONAL' : '● DEGRADED', valueClass: connected ? 'text-emerald-400' : 'text-red-400' },
    { label: 'Architecture',    value: 'In-Memory Sliding Window',   valueClass: 'text-slate-200' },
    { label: 'LLM Path',        value: 'Out-of-Band Async Queue',    valueClass: 'text-slate-200' },
    { label: 'Composite Key',   value: 'BIN hash · device_fp · /24', valueClass: 'text-slate-200' },
    { label: 'Fast-Path SLA',   value: '< 15 ms',                   valueClass: 'text-emerald-400' },
  ]
  return (
    <div className="bg-slate-900 border border-slate-700 rounded-xl px-5 py-4 flex items-center gap-0">
      {fields.map((f, i) => (
        <React.Fragment key={f.label}>
          <div className="flex flex-col gap-1 px-5 first:pl-0">
            <span className="font-mono text-[9px] tracking-[0.16em] uppercase text-slate-500 font-semibold">
              {f.label}
            </span>
            <span className={`font-mono text-[12px] font-bold ${f.valueClass}`}>
              {f.value}
            </span>
          </div>
          {i < fields.length - 1 && <div className="h-8 w-px bg-slate-700 shrink-0" />}
        </React.Fragment>
      ))}
    </div>
  )
}

// ─── Main Dashboard ───────────────────────────────────────────────────────────
export default function Dashboard() {
  const [metrics,   setMetrics]   = useState(null)
  const [history,   setHistory]   = useState([])
  const [events,    setEvents]    = useState([])
  const [connected, setConnected] = useState(false)
  const [error,     setError]     = useState(null)
  const [lastUpd,   setLastUpd]   = useState(null)

  // ── SSE wiring (Phase 2) ─────────────────────────────────────────────────
  // Replaces the old setInterval polling loop entirely.
  // EventSource opens a single long-lived TCP connection; the server pushes
  // a JSON event every 500ms. No repeated DNS lookups, no reconnect overhead.
  //
  // Lifecycle:
  //   - Created on component mount.
  //   - Closed in the cleanup function (fires on unmount AND on hot-reload).
  //   - On error: EventSource auto-reconnects after 3s (browser default);
  //     we flip `connected` to false so the UI shows DISCONNECTED until
  //     the next successful `onmessage`.
  useEffect(() => {
    const es = new EventSource(SSE_URL)

    es.onopen = () => {
      setConnected(true)
      setError(null)
    }

    es.onmessage = (e) => {
      try {
        const data = JSON.parse(e.data)
        const now  = nowTs()

        setMetrics(data)
        setConnected(true)
        setError(null)
        setLastUpd(now)

        setHistory((prev) => {
          const pt = {
            time:            now,
            total_evaluated: data.total_evaluated ?? 0,
            total_flagged:   data.total_flagged   ?? 0,
            total_blocked:   data.total_blocked   ?? 0,
            flag_rate:       data.flag_rate       ?? 0,
            block_rate:      data.block_rate      ?? 0,
          }
          const next = [...prev, pt]
          return next.length > MAX_PTS ? next.slice(-MAX_PTS) : next
        })

        setEvents((prev) => {
          const next = [...prev, { ...data, _ts: now }]
          return next.length > 200 ? next.slice(-200) : next
        })
      } catch (parseErr) {
        // Malformed SSE payload — log and continue; don't disconnect
        console.warn('[SSE] JSON parse error:', parseErr, 'raw:', e.data)
      }
    }

    es.onerror = () => {
      // Browser will auto-retry; we just update connection state for the UI
      setConnected(false)
      setError('SSE connection lost — browser will retry…')
    }

    // ── CRITICAL: close the connection on unmount / hot-reload ──────────
    // Without this, each hot-reload would spawn a new EventSource, leaking
    // TCP connections until the browser hard-closes the tab.
    return () => {
      es.close()
    }
  }, []) // empty dep array: create once, clean up once

  // Derived
  const ev    = metrics?.total_evaluated      ?? 0
  const fl    = metrics?.total_flagged        ?? 0
  const bl    = metrics?.total_blocked        ?? 0
  const fr    = metrics?.flag_rate            ?? 0
  const br    = metrics?.block_rate           ?? 0
  const keys  = metrics?.active_keys          ?? 0
  const hits  = metrics?.rule_hit_counts      ?? {}
  const qDepth = metrics?.slow_path_queue_depth ?? 0

  return (
    <div
      className="min-h-screen bg-slate-950 text-slate-200 flex flex-col"
      style={{ fontFamily: "'Inter', system-ui, sans-serif" }}
    >
      {/* Status bar — Phase 2: shows SSE badge instead of poll counter */}
      <StatusBar connected={connected} lastUpdate={lastUpd} />

      {/* Header */}
      <header className="px-6 py-4 border-b border-slate-700 bg-slate-900 flex items-center justify-between">
        <div className="flex items-center gap-4">
          <div className="w-11 h-11 rounded-xl bg-emerald-900/50 border border-emerald-700/60 flex items-center justify-center text-2xl shadow-lg shadow-emerald-900/30">
            🛡️
          </div>
          <div>
            <h1 className="font-mono text-xl font-bold text-white tracking-widest">AEGIS-GUARD</h1>
            <p className="font-mono text-[11px] text-slate-400 mt-0.5">
              Abuse-Ring &amp; Carding Sentinel — VelocityGuard Control Room
            </p>
          </div>
        </div>

        <div className="flex items-center gap-4">
          {error && (
            <div className="flex items-center gap-2 px-3 py-1.5 bg-red-950/60 border border-red-700 rounded-lg font-mono text-[11px] text-red-300">
              ⚠&nbsp;{error}
            </div>
          )}
          {/* SSE badge in header */}
          <div className="flex items-center gap-2 px-3 py-1.5 bg-slate-800 border border-slate-700 rounded-lg font-mono text-[10px]">
            <PulseDot live={connected} />
            <span className={connected ? 'text-emerald-400 font-bold tracking-widest animate-pulse' : 'text-red-400 font-bold'}>
              {connected ? 'LIVE: SSE STREAM' : 'SSE OFFLINE'}
            </span>
          </div>
          <div className="font-mono text-[11px] text-slate-300 bg-slate-800 border border-slate-700 rounded-lg px-3 py-1.5">
            {new Date().toLocaleDateString('en-IN', { day: '2-digit', month: 'short', year: 'numeric' })}
          </div>
        </div>
      </header>

      {/* Main */}
      <main className="flex-1 p-5 flex flex-col gap-4 overflow-y-auto bg-slate-950">

        {/* Row 1 — 4 primary KPIs */}
        <div className="grid grid-cols-4 gap-4">
          <KpiCard label="Total Evaluated" value={fmt(ev)}
            sub="cumulative txns on fast path"
            valueClass="text-emerald-400" topColor="#10b981" />
          <KpiCard label="Active Keyspace" value={fmt(keys)}
            sub="live sliding-window entries"
            valueClass="text-sky-400" topColor="#38bdf8" />
          <KpiCard label="Total Flagged" value={fmt(fl)}
            sub="queued for LLM verification"
            valueClass={fl > 0 ? 'text-red-400' : 'text-slate-500'}
            topColor={fl > 0 ? '#f87171' : '#334155'}
            pulse={fl > 0} />
          <KpiCard label="Total Blocked" value={fmt(bl)}
            sub="hard kill-switch triggers"
            valueClass={bl > 0 ? 'text-amber-400' : 'text-slate-500'}
            topColor={bl > 0 ? '#fbbf24' : '#334155'}
            pulse={bl > 0} />
        </div>

        {/* Row 2 — 2 rate KPIs + queue depth + info bar */}
        <div className="grid grid-cols-4 gap-4">
          <KpiCard label="Flag Rate" value={fmtPct(fr)}
            sub="flagged / evaluated"
            valueClass={fr > 0.15 ? 'text-red-400 animate-pulse' : fr > 0.05 ? 'text-amber-400' : 'text-red-400'}
            topColor="#f87171" />
          <KpiCard label="Block Rate" value={fmtPct(br)}
            sub="blocked / evaluated"
            valueClass={br > 0.05 ? 'text-red-400 animate-pulse' : 'text-amber-400'}
            topColor="#fbbf24" />
          <div className="col-span-2">
            <InfoBar connected={connected} />
          </div>
        </div>

        {/* Row 3 — Chart + gauge */}
        <div className="grid grid-cols-4 gap-4">
          <div className="col-span-3">
            <ThroughputChart history={history} />
          </div>
          <KeyspaceGauge activeKeys={keys} evalTotal={ev} />
        </div>

        {/* Row 4 — Rate chart */}
        <RateChart history={history} />

        {/* Row 5 — Rule hits + feed */}
        <div className="grid grid-cols-2 gap-4">
          <RuleHitPanel ruleHitCounts={hits} />
          <EventFeed events={events} />
        </div>

        {/* Row 6 — Slow-path queue depth (Phase 2 addition) */}
        <div className="grid grid-cols-4 gap-4">
          <div className="col-span-1">
            <QueueDepthBadge depth={qDepth} />
          </div>
          <div className="col-span-3 bg-slate-900 border border-slate-700 rounded-xl p-5 flex flex-col justify-center gap-2">
            <SectionHeader dotColor="#a78bfa" title="Phase 2 — Architecture Notes" />
            <div className="grid grid-cols-3 gap-4 font-mono text-[11px]">
              <div className="flex flex-col gap-1">
                <span className="text-slate-500 text-[9px] tracking-widest uppercase">Transport</span>
                <span className="text-emerald-400 font-bold">EventSource SSE</span>
                <span className="text-slate-400">Single long-lived TCP conn, 500ms push cadence</span>
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-slate-500 text-[9px] tracking-widest uppercase">Slow-Path Handoff</span>
                <span className="text-violet-400 font-bold">asyncio.Queue (10K cap)</span>
                <span className="text-slate-400">FLAG payloads enqueued post-response via BackgroundTask</span>
              </div>
              <div className="flex flex-col gap-1">
                <span className="text-slate-500 text-[9px] tracking-widest uppercase">Fast-Path SLA</span>
                <span className="text-emerald-400 font-bold">&lt; 15ms p99</span>
                <span className="text-slate-400">evaluate() synchronous, benchmark p99 = 0.05ms</span>
              </div>
            </div>
          </div>
        </div>

      </main>

      {/* Footer */}
      <footer className="px-5 py-2.5 border-t border-slate-800 bg-slate-900 flex justify-between items-center font-mono text-[10px] text-slate-500 select-none">
        <span>AEGIS-GUARD v0.2.0 — Razorpay Fraud Sentinel</span>
        <span className="text-slate-600">NO LLM ON FAST PATH · IN-MEMORY O(1) · SSE PUSH · DECOUPLED ASYNC VERIFICATION</span>
        <span>© 2026</span>
      </footer>
    </div>
  )
}
