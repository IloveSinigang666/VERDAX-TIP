import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Globe2, Radio } from 'lucide-react'
import { api, type GeoCountry, type GeoEvent } from '../lib/api'
import { PageHeader, Spinner, ErrorBox, Badge } from '../components/ui/ui'
import WorldMap from '../components/map/WorldMap'
import { fmtNum } from '../lib/format'
import { usePlatformEvents } from '../lib/events'

interface GeoStats {
  countries: GeoCountry[]
  generated_at: string
}

interface StreamItem {
  key: string
  event: GeoEvent
  kind: 'replay' | 'live'
  at: number // wall-clock ms when streamed
}

export default function GeoActivity() {
  const [stats, setStats] = useState<GeoStats | null>(null)
  const [metric, setMetric] = useState<'origins' | 'targeted'>('origins')
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [live, setLive] = useState(true)
  const [stream, setStream] = useState<StreamItem[]>([])
  const [arcs, setArcs] = useState<StreamItem[]>([])
  const seenRef = useRef<Set<string>>(new Set())
  const queueRef = useRef<GeoEvent[]>([])
  const uidRef = useRef(0)
  const navigate = useNavigate()
  const sse = usePlatformEvents()

  useEffect(() => {
    api.get<GeoStats>('/stats/geo')
      .then(setStats)
      .catch((e) => setErr(String(e)))
      .finally(() => setLoading(false))
  }, [])

  const pushArc = useCallback((item: StreamItem) => {
    setArcs((prev) => [item, ...prev].slice(0, 40))
    setTimeout(() => {
      setArcs((prev) => prev.filter((a) => a.key !== item.key))
    }, 4200)
  }, [])

  // stream one event (replay or live) onto the feed + map
  const streamEvent = useCallback((event: GeoEvent, kind: 'replay' | 'live') => {
    uidRef.current += 1
    const item: StreamItem = { key: `${kind}-${uidRef.current}`, event, kind, at: Date.now() }
    setStream((prev) => [item, ...prev].slice(0, 120))
    pushArc(item)
  }, [pushArc])

  const pollEvents = useCallback(async () => {
    try {
      const res = await api.geoEvents()
      const fresh = res.events.filter((e) => !seenRef.current.has(e.stix_id))
      if (fresh.length === 0) return
      for (const e of fresh) seenRef.current.add(e.stix_id)
      // genuinely new intel jumps the queue and animates immediately
      for (const e of fresh.slice(0, 25)) streamEvent(e, 'live')
      // the rest feed the replay queue (newest first)
      queueRef.current = [...fresh.slice(25), ...queueRef.current]
    } catch { /* transient */ }
  }, [streamEvent])

  // initial load: pull the last 24h of geo-attributed intel into the replay queue
  useEffect(() => {
    api.geoEvents()
      .then((res) => {
        for (const e of res.events) {
          if (!seenRef.current.has(e.stix_id)) {
            seenRef.current.add(e.stix_id)
            queueRef.current.push(e)
          }
        }
        // queue is newest-first; replay chronological order for realism
        queueRef.current.reverse()
      })
      .catch(() => { /* transient */ })
  }, [])

  // paced replay ticker: one real event every ~1.8s, looped
  useEffect(() => {
    if (!live) return
    const t = setInterval(() => {
      if (queueRef.current.length === 0) {
        api.geoEvents()
          .then((res) => {
            const unseen = res.events.filter((e) => !seenRef.current.has(e.stix_id))
            for (const e of unseen) seenRef.current.add(e.stix_id)
            queueRef.current.push(...unseen) // newest first → chronological after reverse? keep simple
          })
          .catch(() => {})
        if (queueRef.current.length === 0) return
      }
      const ev = queueRef.current.shift()!
      streamEvent(ev, 'replay')
    }, 1800)
    return () => clearInterval(t)
  }, [live, streamEvent])

  // real syncs trigger an immediate poll
  useEffect(() => {
    if (sse) pollEvents()
  }, [sse, pollEvents])

  const sorted = useMemo(
    () => [...(stats?.countries ?? [])].sort((a, b) => (b[metric] ?? 0) - (a[metric] ?? 0)),
    [stats, metric],
  )
  const top = sorted.filter((c) => (metric === 'origins' ? c.origins : c.targeted) > 0).slice(0, 10)
  const maxTop = top.length > 0 ? (metric === 'origins' ? top[0].origins : top[0].targeted) : 0

  if (loading) return <Spinner />
  if (err) return <ErrorBox message={err} />

  const totalOrigins = stats?.countries.reduce((a, c) => a + c.origins, 0) ?? 0
  const totalTargeted = stats?.countries.reduce((a, c) => a + c.targeted, 0) ?? 0

  return (
    <div>
      <PageHeader
        title="Geo Activity"
        subtitle="Attack origins from IP intelligence and targeted countries from OTX pulse metadata"
        actions={
          <div className="flex items-center gap-3">
            <button
              className={`btn ${live ? 'bg-rose-500/15 text-rose-300 border border-rose-500/40' : 'btn-ghost'}`}
              onClick={() => setLive((v) => !v)}
              aria-pressed={live}
            >
              <Radio size={14} className={live ? 'text-rose-400 animate-pulse' : 'text-zinc-500'} />
              {live ? 'Streaming' : 'Paused'}
            </button>
            <div className="flex rounded-xl border border-ink-600 overflow-hidden">
              <button
                className={`px-4 py-2 text-sm transition-colors ${metric === 'origins' ? 'bg-blue-600 text-white' : 'text-zinc-400 hover:bg-ink-800'}`}
                onClick={() => setMetric('origins')}
              >
                Attack origins
              </button>
              <button
                className={`px-4 py-2 text-sm transition-colors ${metric === 'targeted' ? 'bg-blue-600 text-white' : 'text-zinc-400 hover:bg-ink-800'}`}
                onClick={() => setMetric('targeted')}
              >
                Targeted countries
              </button>
            </div>
          </div>
        }
      />

      <div className="card p-4 mb-4">
        <WorldMap
          data={stats?.countries ?? []}
          metric={metric}
          liveEvents={live ? arcs.map((a) => ({ key: a.key, event: a.event })) : []}
          onSelect={(code) => {
            if (metric === 'origins') navigate(`/indicators?country=${code}`)
          }}
        />
        <div className="flex items-center gap-5 mt-3 text-xs text-zinc-500 px-1">
          <span className="flex items-center gap-1.5">
            <Globe2 size={13} className="text-cyan-400" />
            {metric === 'origins'
              ? `${fmtNum(totalOrigins)} indicators attributed to a country`
              : `${fmtNum(totalTargeted)} pulses with targeting metadata`}
          </span>
          {metric === 'origins' && <span>click a country to view its indicators</span>}
          <span className="ml-auto">DB-IP Country Lite · CC BY 4.0</span>
        </div>
      </div>

      <div className="grid lg:grid-cols-2 gap-4">
        <div className="card overflow-hidden">
          <div className="px-4 py-3 border-b border-ink-700 text-sm font-medium text-zinc-200">
            Top countries — {metric === 'origins' ? 'attack origins' : 'targeted'}
          </div>
          <div className="p-4 space-y-2.5">
            {top.length === 0 && <div className="text-sm text-zinc-500 py-4 text-center">No geo data yet — it fills in as OTX syncs run.</div>}
            {top.map((c) => {
              const value = metric === 'origins' ? c.origins : c.targeted
              return (
                <button
                  key={c.code}
                  className="w-full flex items-center gap-3 text-left"
                  onClick={() => metric === 'origins' && navigate(`/indicators?country=${c.code}`)}
                >
                  <Badge className="border-ink-600 text-zinc-400 mono w-9 justify-center">{c.code}</Badge>
                  <span className="text-sm text-zinc-300 w-40 truncate">{c.name}</span>
                  <div className="flex-1 h-2 rounded-full bg-ink-800 overflow-hidden">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-[#134e4a] to-[#22d3ee]"
                      style={{ width: `${maxTop > 0 ? (value / maxTop) * 100 : 0}%` }}
                    />
                  </div>
                  <span className="text-xs text-zinc-400 mono w-20 text-right">{fmtNum(value)}</span>
                </button>
              )
            })}
          </div>
        </div>

        <div className="card p-4">
          <h2 className="text-sm font-medium text-zinc-200 mb-3">Attack stream</h2>
          <div className="flex items-center justify-between mb-2 text-xs">
            <span className="text-zinc-500">
              real intel · 24h replay + live ingest
            </span>
            <Badge className={stream.length > 0
              ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
              : 'border-ink-600 text-zinc-500'}>
              {stream.length} events
            </Badge>
          </div>
          <div className="space-y-1.5 max-h-96 overflow-y-auto">
            {stream.length === 0 && (
              <div className="text-xs text-zinc-600 py-6 text-center">
                Starting stream…
              </div>
            )}
            {stream.map((item) => (
              <div key={item.key} className="flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-ink-850 border border-ink-700">
                <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${item.kind === 'live' ? 'bg-cyan-400' : 'bg-rose-400/70'}`} />
                <span className="mono text-[11px] text-zinc-300 truncate flex-1">{item.event.value}</span>
                <span className="text-[10px] text-zinc-500 shrink-0">
                  {item.event.origin_code}
                  {item.event.target_code ? <> → <span className="text-cyan-300">{item.event.target_code}</span></> : null}
                </span>
                <Badge className={item.kind === 'live'
                  ? 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300 shrink-0'
                  : 'border-ink-600 text-zinc-600 shrink-0'}>
                  {item.kind === 'live' ? 'live' : '24h'}
                </Badge>
              </div>
            ))}
          </div>
        </div>

        <div className="card p-4">
          <h2 className="text-sm font-medium text-zinc-200 mb-3">How attribution works</h2>
          <dl className="space-y-3 text-sm text-zinc-400">
            <div>
              <dt className="text-zinc-300 font-medium">Attack origins</dt>
              <dd className="mt-1">
                IPv4/IPv6 indicators from OTX are resolved to their registering country with the
                DB-IP Country Lite database (updated monthly). Indicators from private or reserved
                ranges are excluded.
              </dd>
            </div>
            <div>
              <dt className="text-zinc-300 font-medium">Targeted countries</dt>
              <dd className="mt-1">
                OTX pulse authors tag the countries a campaign targets. Counts are per pulse,
                normalized to ISO-3166 codes.
              </dd>
            </div>
            <div>
              <dt className="text-zinc-300 font-medium">Caveats</dt>
              <dd className="mt-1">
                Origin geo-IP reflects infrastructure registration, not the true location of an
                operator — hosted VPNs and bulletproof hosts skew attribution. Treat as one signal
                among several.
              </dd>
            </div>
          </dl>
        </div>
      </div>
    </div>
  )
}
