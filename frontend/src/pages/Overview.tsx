import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, CartesianGrid,
} from 'recharts'
import {
  Crosshair, Users, Bug, Swords, X, ArrowUpRight, ArrowDownRight,
} from 'lucide-react'
import { api, type Overview as OverviewData, type Vulnerability } from '../lib/api'
import { PageHeader, Spinner, ErrorBox, Badge } from '../components/ui/ui'
import Gauge from '../components/ui/Gauge'
import { fmtNum, fmtDate, fmtPct, SEVERITY_COLORS } from '../lib/format'

interface TrendPoint { date: string; count: number }

export default function Overview() {
  const [stats, setStats] = useState<OverviewData | null>(null)
  const [trend, setTrend] = useState<TrendPoint[]>([])
  const [kev, setKev] = useState<Vulnerability[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(true)
  const [bannerDismissed, setBannerDismissed] = useState<number | null>(() => {
    const v = localStorage.getItem('tip.kevBannerCount')
    return v === null ? null : Number(v)
  })

  useEffect(() => {
    Promise.all([
      api.get<OverviewData>('/stats/overview'),
      api.get<{ points: TrendPoint[] }>('/stats/indicator-trend?days=30'),
      api.get<{ items: Vulnerability[] }>('/vulnerabilities?kev=true&sort=kev_date&limit=6'),
    ])
      .then(([s, t, k]) => { setStats(s); setTrend(t.points); setKev(k.items) })
      .catch((e) => setErr(String(e)))
      .finally(() => setLoading(false))
  }, [])

  const derived = useMemo(() => {
    if (!stats) return null
    const sev = Object.fromEntries(stats.vulns_by_severity.map((v) => [v.label.toUpperCase(), v.count]))
    const total = stats.vulns_by_severity.reduce((a, v) => a + v.count, 0)
    const highRisk = ((sev.CRITICAL ?? 0) + (sev.HIGH ?? 0)) / Math.max(1, total) * 100

    const feedOk = stats.last_syncs.filter((s) => s.status === 'success').length
    const feedHealth = stats.last_syncs.length === 0 ? 0 : (feedOk / stats.last_syncs.length) * 100

    const trendDelta = trend.length >= 8
      ? ((trend.at(-1)!.count - trend.at(-8)!.count) / Math.max(1, trend.at(-8)!.count)) * 100
      : 0

    return { highRisk, feedHealth, trendDelta, total }
  }, [stats, trend])

  if (loading) return <Spinner />
  if (err) return <ErrorBox message={err} />
  if (!stats || !derived) return null

  const showBanner = bannerDismissed === null || bannerDismissed < stats.kev_count
  const dismissBanner = () => {
    localStorage.setItem('tip.kevBannerCount', String(stats.kev_count))
    setBannerDismissed(stats.kev_count)
  }

  return (
    <div className="flex gap-5 items-start">
      <div className="flex-1 min-w-0">
        {/* ===== KEV operational notice ===== */}
        {showBanner && (
          <div className="card p-4 mb-4 flex items-center gap-4 border-l-2 border-l-blue-500">
            <div className="flex-1 min-w-0">
              <h3 className="text-sm font-medium text-zinc-100">
                {fmtNum(stats.kev_count)} vulnerabilities are known to be actively exploited
              </h3>
              <p className="text-xs text-zinc-400 mt-0.5">
                These CVEs are on the CISA KEV catalog — prioritize patching and threat hunting on this set first.
              </p>
            </div>
            <Link to="/vulnerabilities?kev=true" className="btn-primary shrink-0">View KEV list</Link>
            <button className="text-zinc-500 hover:text-zinc-300 shrink-0" onClick={dismissBanner} aria-label="Dismiss notice">
              <X size={16} />
            </button>
          </div>
        )}

        <PageHeader title="Dashboard" subtitle="Platform-wide threat intelligence posture" />

        {/* ===== stat cards with icon tiles + delta pills ===== */}
        <div className="grid md:grid-cols-2 gap-4 mb-4">
          <StatCard
            label="Indicators of Compromise" value={fmtNum(stats.indicators)}
            sub={`${fmtNum(stats.indicators_24h)} last 24h`}
            delta={derived.trendDelta}
            icon={<Crosshair size={16} className="text-blue-400" />}
            to="/indicators"
          />
          <StatCard
            label="Threat Actors" value={fmtNum(stats.threat_actors)}
            sub="ATT&CK groups + OTX adversaries"
            icon={<Users size={16} className="text-violet-400" />}
            to="/actors"
          />
          <StatCard
            label="Malware Families" value={fmtNum(stats.malware)}
            sub="families and tools tracked"
            icon={<Bug size={16} className="text-amber-400" />}
            to="/malware"
          />
          <StatCard
            label="Campaigns" value={fmtNum(stats.campaigns)}
            sub="tracked operations"
            icon={<Swords size={16} className="text-emerald-400" />}
            to="/campaigns"
          />
        </div>

        {/* ===== trend chart ===== */}
        <div className="card p-4 mb-4">
          <div className="flex items-center justify-between mb-1">
            <h2 className="text-sm font-medium text-zinc-200">Indicator volume</h2>
            <span className="text-xs text-zinc-500">last 30 days</span>
          </div>
          <div className="flex items-center gap-4 mb-2 text-xs">
            <span className="flex items-center gap-1.5 text-zinc-400">
              <span className="w-2 h-2 rounded-full bg-cyan-400" /> new indicators / day
            </span>
            <span className={`inline-flex items-center gap-1 font-medium ${derived.trendDelta >= 0 ? 'text-emerald-400' : 'text-red-400'}`}>
              {derived.trendDelta >= 0 ? <ArrowUpRight size={13} /> : <ArrowDownRight size={13} />}
              {Math.abs(Math.round(derived.trendDelta))}%
            </span>
          </div>
          <ResponsiveContainer width="100%" height={230}>
            <AreaChart data={trend}>
              <defs>
                <linearGradient id="iocGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#22d3ee" stopOpacity={0.4} />
                  <stop offset="100%" stopColor="#22d3ee" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="#1b1b1f" vertical={false} />
              <XAxis
                dataKey="date" tick={{ fill: '#52525b', fontSize: 10 }} tickLine={false} axisLine={false}
                tickFormatter={(d: string) => new Date(d + 'T00:00:00').toLocaleDateString(undefined, { month: 'short' })}
                interval={4}
              />
              <YAxis tick={{ fill: '#52525b', fontSize: 10 }} tickLine={false} axisLine={false} width={38} />
              <Tooltip contentStyle={{ background: '#17171a', border: '1px solid #26262b', borderRadius: 12, fontSize: 12 }} />
              <Area type="monotone" dataKey="count" stroke="#22d3ee" strokeWidth={2} fill="url(#iocGrad)" />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* ===== gauges row ===== */}
        <div className="grid md:grid-cols-2 gap-4 mb-4">
          <div className="card p-4 flex flex-col items-center">
            <div className="w-full flex items-center justify-between">
              <h2 className="text-sm font-medium text-zinc-200">High-risk share</h2>
              <span className="text-xs text-zinc-500">CVSS-based</span>
            </div>
            <div className="py-3">
              <Gauge
                value={derived.highRisk}
                color="#22d3ee"
                sub="of tracked CVEs are critical or high"
                pill={{ text: 'CVSS', tone: 'blue' }}
              />
            </div>
            <Link to="/vulnerabilities?sort=cvss" className="text-xs text-blue-400 hover:text-blue-300">
              Review highest-severity CVEs →
            </Link>
          </div>

          <div className="card p-4 flex flex-col items-center">
            <div className="w-full flex items-center justify-between">
              <h2 className="text-sm font-medium text-zinc-200">Feed health</h2>
              <span className="text-xs text-zinc-500">last sync outcome</span>
            </div>
            <div className="py-3">
              <Gauge
                value={derived.feedHealth}
                color="#34d399"
                sub="of feeds completed their last sync"
                pill={{ text: `${stats.last_syncs.length} feeds`, tone: 'green' }}
              />
            </div>
            <Link to="/feeds" className="text-xs text-blue-400 hover:text-blue-300">
              Manage feeds and sync schedules →
            </Link>
          </div>
        </div>
      </div>

      {/* ===== right rail ===== */}
      <div className="hidden xl:flex w-[320px] shrink-0 flex-col gap-4">
        {/* recent syncs — "schedule" style */}
        <div className="card overflow-hidden">
          <div className="px-4 py-3 border-b border-ink-700 flex items-center justify-between">
            <h2 className="text-sm font-medium text-zinc-200">Recent syncs</h2>
            <Link to="/feeds" className="text-xs text-blue-400 hover:text-blue-300">Manage</Link>
          </div>
          <div className="divide-y divide-ink-800">
            {stats.last_syncs.map((sync) => (
              <div key={sync.feed_id} className="px-4 py-3 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-[13px] text-zinc-200 capitalize">{sync.feed_id}</div>
                  <div className="text-[11px] text-zinc-600">{fmtDate(sync.started_at)}</div>
                </div>
                <Badge className={
                  sync.status === 'success'
                    ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400'
                    : sync.status === 'running'
                      ? 'border-blue-500/30 bg-blue-500/10 text-blue-400'
                      : 'border-red-500/30 bg-red-500/10 text-red-400'
                }>
                  {sync.status}
                </Badge>
              </div>
            ))}
            {stats.last_syncs.length === 0 && (
              <div className="px-4 py-6 text-center text-xs text-zinc-600">No syncs yet.</div>
            )}
          </div>
        </div>

        {/* latest KEV additions — "holidays" table style */}
        <div className="card overflow-hidden">
          <div className="px-4 py-3 border-b border-ink-700 flex items-center justify-between">
            <h2 className="text-sm font-medium text-zinc-200">Latest KEV additions</h2>
            <Link to="/vulnerabilities?kev=true" className="text-xs text-blue-400 hover:text-blue-300">View all</Link>
          </div>
          <table className="w-full">
            <thead>
              <tr>
                <th className="th">Added</th>
                <th className="th">CVE</th>
                <th className="th">Severity</th>
              </tr>
            </thead>
            <tbody>
              {kev.map((v) => (
                <tr key={v.cve_id} className="hover:bg-ink-850/60">
                  <td className="td text-[11px] text-zinc-500 whitespace-nowrap">
                    {v.kev_date_added ? fmtDate(v.kev_date_added).split(',')[0] : '—'}
                  </td>
                  <td className="td">
                    <Link to={`/vulnerabilities/${v.cve_id}`} className="mono text-[12px] text-blue-400 hover:text-blue-300">
                      {v.cve_id}
                    </Link>
                  </td>
                  <td className="td">
                    {v.severity
                      ? <Badge className={SEVERITY_COLORS[v.severity] ?? ''}>{v.severity}</Badge>
                      : <span className="text-xs text-zinc-600">—</span>}
                  </td>
                </tr>
              ))}
              {kev.length === 0 && (
                <tr><td colSpan={3} className="td text-center text-xs text-zinc-600 py-4">No KEV data yet.</td></tr>
              )}
            </tbody>
          </table>
        </div>

        {/* EPSS spotlight */}
        <div className="card p-4">
          <h2 className="text-sm font-medium text-zinc-200 mb-3">Most likely to be exploited</h2>
          <EpssSpotlight />
        </div>
      </div>
    </div>
  )
}

function EpssSpotlight() {
  const [items, setItems] = useState<Vulnerability[]>([])
  useEffect(() => {
    api.get<{ items: Vulnerability[] }>('/vulnerabilities?sort=epss&limit=5')
      .then((r) => setItems(r.items))
      .catch(() => {})
  }, [])
  return (
    <div className="space-y-2">
      {items.map((v) => (
        <div key={v.cve_id} className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-ink-850 border border-ink-700">
          <Link to={`/vulnerabilities/${v.cve_id}`} className="mono text-[12px] text-zinc-300 hover:text-blue-300 truncate">
            {v.cve_id}
          </Link>
          <div className="flex items-center gap-2 shrink-0">
            {v.kev && <span className="w-1.5 h-1.5 rounded-full bg-red-400" title="In KEV" />}
            <span className="text-xs text-cyan-300 mono">{fmtPct(v.epss_score, 1)}</span>
          </div>
        </div>
      ))}
      {items.length === 0 && <div className="text-xs text-zinc-600 py-2 text-center">Loading…</div>}
    </div>
  )
}

function StatCard({ label, value, sub, delta, icon, to }: {
  label: string; value: string; sub?: string; delta?: number; icon: React.ReactNode; to: string
}) {
  return (
    <Link to={to} className="card card-hover p-4 block group">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-medium text-zinc-200">{label}</h3>
        <span className="text-[11px] text-zinc-600 opacity-0 group-hover:opacity-100 transition-opacity">view →</span>
      </div>
      <div className="flex items-center gap-3 mt-3">
        <div className="w-9 h-9 rounded-xl bg-ink-800 border border-ink-600 flex items-center justify-center shrink-0">
          {icon}
        </div>
        <span className="text-[26px] font-semibold text-zinc-50 tracking-tight">{value}</span>
        {delta !== undefined && delta !== 0 && (
          <span className={`ml-auto inline-flex items-center gap-0.5 text-[11px] font-semibold px-2 py-0.5 rounded-full ${
            delta >= 0 ? 'bg-emerald-500/15 text-emerald-400' : 'bg-red-500/15 text-red-400'
          }`}>
            {delta >= 0 ? '+' : ''}{Math.round(delta)}%
          </span>
        )}
      </div>
      {sub && <div className="text-[11px] text-zinc-500 mt-2">{sub}</div>}
    </Link>
  )
}
