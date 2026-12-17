import { useCallback, useEffect, useState } from 'react'
import { RefreshCw, History, Loader2 } from 'lucide-react'
import { api, type Feed, type FeedRun } from '../lib/api'
import { PageHeader, Spinner, ErrorBox, Badge } from '../components/ui/ui'
import { fmtAgo, fmtDate, fmtNum } from '../lib/format'
import { usePlatformEvents } from '../lib/events'

export default function Feeds() {
  const [feeds, setFeeds] = useState<Feed[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [syncing, setSyncing] = useState<Record<string, boolean>>({})
  const [runsFor, setRunsFor] = useState<string | null>(null)
  const [runs, setRuns] = useState<FeedRun[]>([])
  const event = usePlatformEvents()

  const load = useCallback(async () => {
    try {
      const res = await api.get<{ items: Feed[] }>('/feeds')
      setFeeds(res.items)
    } catch (e) {
      setErr(String(e))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  // live refresh on sync events
  useEffect(() => {
    if (event?.type === 'sync.finished' || event?.type === 'sync.started' || event?.type === 'sync.failed') {
      load()
    }
  }, [event, load])

  const toggle = async (feed: Feed) => {
    await api.patch(`/feeds/${feed.id}`, { enabled: !feed.enabled })
    load()
  }

  const sync = async (id: string) => {
    setSyncing((s) => ({ ...s, [id]: true }))
    try {
      await api.post(`/feeds/${id}/sync`)
    } catch { /* queue conflict — ignore */ }
    setTimeout(() => setSyncing((s) => ({ ...s, [id]: false })), 3000)
  }

  const showRuns = async (id: string) => {
    if (runsFor === id) { setRunsFor(null); return }
    const res = await api.get<{ runs: FeedRun[] }>(`/feeds/${id}`)
    setRuns(res.runs)
    setRunsFor(id)
  }

  if (loading) return <Spinner />
  if (err) return <ErrorBox message={err} />

  return (
    <div>
      <PageHeader title="Threat Feeds" subtitle="Data sources, sync schedules and run history" />
      <div className="space-y-4">
        {feeds.map((feed) => {
          const running = feed.last_run?.status === 'running' || syncing[feed.id]
          return (
            <div key={feed.id} className="card p-4">
              <div className="flex items-start justify-between gap-4 flex-wrap">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-sm font-medium text-slate-200">{feed.name}</span>
                    <Badge className={feed.enabled
                      ? 'border-emerald-400/40 text-emerald-300 bg-emerald-400/10'
                      : 'border-slate-500/40 text-slate-400 bg-slate-500/10'}>
                      {feed.enabled ? 'enabled' : 'disabled'}
                    </Badge>
                    <span className="text-xs text-slate-500">every {feed.interval_minutes} min</span>
                  </div>
                  <p className="text-xs text-slate-500 mt-1">{feed.description}</p>
                  {feed.last_run && (
                    <div className="flex items-center gap-2 mt-2 text-xs">
                      <span className={
                        feed.last_run.status === 'success' ? 'text-emerald-400'
                          : feed.last_run.status === 'running' ? 'text-blue-400' : 'text-red-400'
                      }>
                        ● {feed.last_run.status}
                      </span>
                      <span className="text-slate-500">
                        {feed.last_run.trigger} · {fmtAgo(feed.last_run.started_at)}
                      </span>
                      {feed.last_run.error && (
                        <span className="text-red-400/80 truncate max-w-lg" title={feed.last_run.error}>
                          {feed.last_run.error}
                        </span>
                      )}
                    </div>
                  )}
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button className="btn-ghost" onClick={() => toggle(feed)}>
                    {feed.enabled ? 'Disable' : 'Enable'}
                  </button>
                  <button className="btn-ghost" onClick={() => showRuns(feed.id)} title="Run history">
                    <History size={14} /> Runs
                  </button>
                  <button className="btn-primary" disabled={running} onClick={() => sync(feed.id)}>
                    {running ? <Loader2 size={14} className="animate-spin" /> : <RefreshCw size={14} />}
                    Sync now
                  </button>
                </div>
              </div>

              {runsFor === feed.id && (
                <div className="mt-3 border-t border-ink-700 pt-3">
                  <table className="w-full">
                    <thead>
                      <tr>
                        <th className="th">Started</th>
                        <th className="th">Trigger</th>
                        <th className="th">Status</th>
                        <th className="th">Stats</th>
                      </tr>
                    </thead>
                    <tbody>
                      {runs.map((run) => (
                        <tr key={run.id}>
                          <td className="td text-slate-400 text-xs">{fmtDate(run.started_at)}</td>
                          <td className="td text-slate-500 text-xs">{run.trigger}</td>
                          <td className="td">
                            <span className={`text-xs ${run.status === 'success' ? 'text-emerald-400' : run.status === 'running' ? 'text-blue-400' : 'text-red-400'}`}>
                              {run.status}
                            </span>
                          </td>
                          <td className="td text-xs text-slate-500 mono max-w-lg truncate">
                            {fmtNum(Object.values(run.stats ?? {}).length)} fields ·{' '}
                            {JSON.stringify(run.stats ?? {}).slice(0, 120)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}
