import { useCallback, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { ChevronLeft, ChevronRight, X } from 'lucide-react'
import { api, type Indicator, type Paged } from '../lib/api'
import { PageHeader, Spinner, ErrorBox, Empty, Badge } from '../components/ui/ui'
import { fmtAgo, TLP_COLORS } from '../lib/format'

const IOC_TYPES = ['', 'ipv4', 'ipv6', 'domain', 'hostname', 'url', 'sha256', 'sha1', 'md5', 'email', 'filename', 'filepath']

export default function Indicators() {
  const [searchParams, setSearchParams] = useSearchParams()
  const country = searchParams.get('country') ?? ''
  const [data, setData] = useState<Paged<Indicator> | null>(null)
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [q, setQ] = useState('')
  const [type, setType] = useState('')
  const [source, setSource] = useState('')
  const [page, setPage] = useState(0)
  const limit = 50

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const params = new URLSearchParams({ limit: String(limit), offset: String(page * limit) })
      if (q) params.set('q', q)
      if (type) params.set('type', type)
      if (source) params.set('source', source)
      if (country) params.set('country', country)
      setData(await api.get<Paged<Indicator>>(`/indicators?${params}`))
    } catch (e) {
      setErr(String(e))
    } finally {
      setLoading(false)
    }
  }, [q, type, source, country, page])

  useEffect(() => { load() }, [load])

  const total = data?.total ?? 0
  const pages = Math.ceil(total / limit)

  return (
    <div>
      <PageHeader
        title="Indicators of Compromise"
        subtitle={`${total.toLocaleString()} indicators indexed`}
        actions={country ? (
          <button
            className="btn-ghost"
            onClick={() => { const next = new URLSearchParams(searchParams); next.delete('country'); setSearchParams(next) }}
          >
            Origin: {country} <X size={13} />
          </button>
        ) : undefined}
      />

      <div className="card p-4 mb-4 flex flex-wrap gap-2 items-center">
        <input
          className="input flex-1 min-w-56"
          placeholder="Filter by value or name…"
          value={q}
          onChange={(e) => { setQ(e.target.value); setPage(0) }}
        />
        <select className="input w-40" value={type} onChange={(e) => { setType(e.target.value); setPage(0) }}>
          {IOC_TYPES.map((t) => <option key={t} value={t}>{t === '' ? 'All types' : t}</option>)}
        </select>
        <select className="input w-40" value={source} onChange={(e) => { setSource(e.target.value); setPage(0) }}>
          <option value="">All sources</option>
          <option value="otx">AlienVault OTX</option>
        </select>
      </div>

      {loading && <Spinner />}
      {err && <ErrorBox message={err} />}
      {data && !loading && data.items.length === 0 && (
        <Empty message="No indicators match the current filters." />
      )}

      {data && data.items.length > 0 && (
        <div className="card overflow-hidden">
          <table className="w-full">
            <thead>
              <tr>
                <th className="th">Value</th>
                <th className="th">Type</th>
                <th className="th">Name</th>
                <th className="th">TLP</th>
                <th className="th">Source</th>
                <th className="th">Seen</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((ind) => (
                <tr key={ind.stix_id} className="hover:bg-ink-850/60">
                  <td className="td">
                    <Link to={`/indicators/${ind.stix_id}`} className="mono text-blue-300 hover:underline">
                      {ind.value}
                    </Link>
                  </td>
                  <td className="td text-slate-400">{ind.ioc_type}</td>
                  <td className="td text-slate-400 max-w-64 truncate">{ind.name || '—'}</td>
                  <td className="td">
                    <Badge className={TLP_COLORS[ind.tlp] ?? ''}>{ind.tlp}</Badge>
                  </td>
                  <td className="td text-slate-500">{ind.source_feed}</td>
                  <td className="td text-slate-500">{fmtAgo(ind.modified)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="flex items-center justify-between px-4 py-3 border-t border-ink-700">
            <span className="text-xs text-slate-500">
              {total === 0 ? 0 : page * limit + 1}–{Math.min((page + 1) * limit, total)} of {total.toLocaleString()}
            </span>
            <div className="flex gap-2">
              <button className="btn-ghost" disabled={page === 0} onClick={() => setPage(page - 1)}>
                <ChevronLeft size={14} /> Prev
              </button>
              <span className="btn-ghost pointer-events-none">Page {page + 1} / {Math.max(1, pages)}</span>
              <button className="btn-ghost" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>
                Next <ChevronRight size={14} />
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
