import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Search as SearchIcon } from 'lucide-react'
import { api } from '../lib/api'
import { PageHeader, Spinner, ErrorBox, Empty } from '../components/ui/ui'
import type { SearchHit } from '../lib/api'

const TYPE_LABELS: Record<string, string> = {
  indicator: 'Indicators',
  'threat-actor': 'Threat Actors',
  malware: 'Malware',
  campaign: 'Campaigns',
  'attack-pattern': 'ATT&CK Techniques',
  vulnerability: 'Vulnerabilities',
}

export default function Search() {
  const [q, setQ] = useState('')
  const [results, setResults] = useState<Record<string, SearchHit[]> | null>(null)
  const [loading, setLoading] = useState(false)
  const [err, setErr] = useState('')
  const navigate = useNavigate()

  const run = async (term: string) => {
    if (term.trim().length < 2) return
    setLoading(true)
    setErr('')
    try {
      const res = await api.get<{ results: Record<string, SearchHit[]> }>(
        `/search?q=${encodeURIComponent(term.trim())}&limit=10`)
      setResults(res.results)
    } catch (e) {
      setErr(String(e))
    } finally {
      setLoading(false)
    }
  }

  const open = (hit: SearchHit) => {
    if (hit.type === 'vulnerability') navigate(`/vulnerabilities/${hit.id}`)
    else if (hit.type === 'indicator') navigate(`/indicators/${hit.id}`)
    else navigate(`/entities/${hit.id}`)
  }

  return (
    <div>
      <PageHeader
        title="Intelligence Search"
        subtitle="One query across every entity type in the platform"
      />

      <div className="card p-4 mb-5">
        <form
          className="flex gap-2"
          onSubmit={(e) => { e.preventDefault(); run(q) }}
        >
          <div className="relative flex-1">
            <SearchIcon size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
            <input
              className="input pl-9"
              placeholder="e.g. APT28, Emotet, 185.220.101.5, CVE-2021-44228, T1566…"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              autoFocus
            />
          </div>
          <button className="btn-primary" type="submit">Search</button>
        </form>
      </div>

      {loading && <Spinner label="Searching intelligence…" />}
      {err && <ErrorBox message={err} />}

      {results && !loading && (
        <div className="space-y-5">
          {Object.entries(results).filter(([, hits]) => hits.length > 0).length === 0 && (
            <Empty message={`No results for "${q}". Try an IP, hash, actor name, malware family or CVE.`} />
          )}
          {Object.entries(results).map(([type, hits]) =>
            hits.length === 0 ? null : (
              <div key={type} className="card overflow-hidden">
                <div className="px-4 py-2.5 border-b border-ink-700 bg-ink-850/60 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  {TYPE_LABELS[type] ?? type} · {hits.length}
                </div>
                <div>
                  {hits.map((hit) => (
                    <button
                      key={hit.id}
                      onClick={() => open(hit)}
                      className="w-full text-left px-4 py-3 hover:bg-ink-800 border-b border-ink-800 last:border-0 flex items-center justify-between gap-4"
                    >
                      <div className="min-w-0">
                        <div className="text-sm text-slate-200 mono">{hit.title}</div>
                        {hit.subtitle && <div className="text-xs text-slate-500 mt-0.5">{hit.subtitle}</div>}
                      </div>
                      <span className="text-xs text-slate-600 shrink-0">{hit.type}</span>
                    </button>
                  ))}
                </div>
              </div>
            ),
          )}
        </div>
      )}
    </div>
  )
}
