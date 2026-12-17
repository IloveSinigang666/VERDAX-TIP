import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Rss, Server, Radio, CircleCheck, CircleX } from 'lucide-react'
import { PageHeader, Spinner, ErrorBox, Badge } from '../components/ui/ui'
import { fmtAgo } from '../lib/format'

interface Integration {
  id: string
  name: string
  type: string
  enabled: boolean
  key_present?: boolean
  status: string
  url?: string
  detail?: string
  last_run?: { started_at: string; status: string }
}

export default function Integrations() {
  const [items, setItems] = useState<Integration[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')

  useEffect(() => {
    fetch('/api/v1/integrations')
      .then((r) => r.json())
      .then((b) => setItems(b.items ?? []))
      .catch((e) => setErr(String(e)))
      .finally(() => setLoading(false))
  }, [])

  if (loading) return <Spinner />
  if (err) return <ErrorBox message={err} />

  const feeds = items.filter((i) => i.type === 'feed')
  const servers = items.filter((i) => i.type === 'server')

  return (
    <div>
      <PageHeader
        title="Integrations"
        subtitle="Data sources and server surfaces the platform exposes"
      />

      <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-2">Data feeds</h2>
      <div className="space-y-3 mb-6">
        {feeds.map((f) => (
          <div key={f.id} className="card p-4 flex items-center justify-between gap-4">
            <div className="flex items-center gap-3 min-w-0">
              <Rss size={18} className="text-blue-400 shrink-0" />
              <div className="min-w-0">
                <div className="text-sm text-slate-200">{f.name}</div>
                <div className="text-xs text-slate-500">
                  {f.last_run ? `last sync ${fmtAgo(f.last_run.started_at)}` : 'never synced'}
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {f.key_present ? (
                <Badge className="border-emerald-400/40 text-emerald-300 bg-emerald-400/10">
                  <CircleCheck size={11} className="mr-1" /> credentials ok
                </Badge>
              ) : (
                <Badge className="border-amber-400/40 text-amber-300 bg-amber-400/10">
                  <CircleX size={11} className="mr-1" /> API key missing
                </Badge>
              )}
              <Link to="/feeds" className="btn-ghost text-xs">Manage</Link>
            </div>
          </div>
        ))}
      </div>

      <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-2">Server surfaces</h2>
      <div className="space-y-3">
        {servers.map((s) => (
          <div key={s.id} className="card p-4 flex items-center justify-between gap-4">
            <div className="flex items-center gap-3 min-w-0">
              {s.id === 'taxii' ? <Server size={18} className="text-violet-400" /> : <Radio size={18} className="text-emerald-400" />}
              <div className="min-w-0">
                <div className="text-sm text-slate-200">{s.name}</div>
                <div className="text-xs text-slate-500">{s.detail}</div>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <Badge className="border-emerald-400/40 text-emerald-300 bg-emerald-400/10">{s.status}</Badge>
              {s.url && <code className="mono text-xs text-slate-400">{s.url}</code>}
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
