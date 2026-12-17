import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ChevronLeft, ChevronRight } from 'lucide-react'
import { api, type Vulnerability, type Paged } from '../lib/api'
import { PageHeader, Spinner, ErrorBox, Empty, Badge } from '../components/ui/ui'
import { fmtPct, SEVERITY_COLORS } from '../lib/format'

const SEVERITIES = ['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']

export default function Vulnerabilities() {
  const [data, setData] = useState<Paged<Vulnerability> | null>(null)
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [q, setQ] = useState('')
  const [query, setQuery] = useState('')
  const [kev, setKev] = useState(false)
  const [severity, setSeverity] = useState('')
  const [sort, setSort] = useState('epss')
  const [page, setPage] = useState(0)
  const limit = 50

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const params = new URLSearchParams({ limit: String(limit), offset: String(page * limit), sort })
      if (query) params.set('q', query)
      if (kev) params.set('kev', 'true')
      if (severity) params.set('severity', severity)
      setData(await api.get<Paged<Vulnerability>>(`/vulnerabilities?${params}`))
    } catch (e) {
      setErr(String(e))
    } finally {
      setLoading(false)
    }
  }, [query, kev, severity, sort, page])

  useEffect(() => { load() }, [load])

  const total = data?.total ?? 0
  const pages = Math.ceil(total / limit)

  return (
    <div>
      <PageHeader title="Vulnerabilities" subtitle={`${total.toLocaleString()} CVEs enriched with CVSS, EPSS and CISA KEV`} />

      <div className="card p-4 mb-4 flex flex-wrap gap-2 items-center">
        <form className="flex-1 flex gap-2 min-w-72" onSubmit={(e) => { e.preventDefault(); setQuery(q); setPage(0) }}>
          <input
            className="input"
            placeholder="CVE ID or keyword in description…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <button className="btn-primary" type="submit">Search</button>
        </form>
        <label className="flex items-center gap-2 text-sm text-slate-400 cursor-pointer select-none">
          <input
            type="checkbox"
            className="accent-blue-500 w-4 h-4"
            checked={kev}
            onChange={(e) => { setKev(e.target.checked); setPage(0) }}
          />
          KEV only
        </label>
        <select className="input w-36" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(0) }}>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s === '' ? 'All severities' : s}</option>)}
        </select>
        <select className="input w-40" value={sort} onChange={(e) => { setSort(e.target.value); setPage(0) }}>
          <option value="epss">Sort: EPSS</option>
          <option value="cvss">Sort: CVSS</option>
          <option value="published">Sort: Published</option>
          <option value="modified">Sort: Modified</option>
        </select>
      </div>

      {loading && <Spinner />}
      {err && <ErrorBox message={err} />}
      {data && !loading && data.items.length === 0 && <Empty message="No vulnerabilities match the filters." />}

      {data && data.items.length > 0 && (
        <div className="card overflow-hidden">
          <table className="w-full">
            <thead>
              <tr>
                <th className="th">CVE</th>
                <th className="th">Severity</th>
                <th className="th">CVSS</th>
                <th className="th">EPSS</th>
                <th className="th">Flags</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((v) => (
                <tr key={v.cve_id} className="hover:bg-ink-850/60">
                  <td className="td">
                    <Link to={`/vulnerabilities/${v.cve_id}`} className="mono text-blue-300 hover:underline">
                      {v.cve_id}
                    </Link>
                  </td>
                  <td className="td">
                    {v.severity
                      ? <Badge className={SEVERITY_COLORS[v.severity] ?? ''}>{v.severity}</Badge>
                      : <span className="text-slate-600 text-xs">—</span>}
                  </td>
                  <td className="td text-slate-300 mono">{v.cvss_score ?? '—'}</td>
                  <td className="td mono text-slate-300">{fmtPct(v.epss_score)}</td>
                  <td className="td">
                    <div className="flex gap-1.5">
                      {v.kev && <Badge className="border-red-400/40 text-red-300 bg-red-400/10">KEV</Badge>}
                      {v.kev_ransomware && <Badge className="border-orange-400/40 text-orange-300 bg-orange-400/10">ransomware</Badge>}
                    </div>
                  </td>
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
