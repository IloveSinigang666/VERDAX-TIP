// Shared list-page pattern for actors / malware / campaigns.

import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ChevronLeft, ChevronRight } from 'lucide-react'
import { PageHeader, Spinner, ErrorBox, Empty } from '../components/ui/ui'
import { truncate } from '../lib/format'

interface ListProps<T> {
  title: string
  subtitle: (total: number) => string
  columns: { key: string; label: string; render: (item: T) => React.ReactNode }[]
  fetchPage: (q: string, limit: number, offset: number) => Promise<{ items: T[]; total: number }>
}

export function EntityList<T extends object>({ title, subtitle, columns, fetchPage }: ListProps<T>) {
  const [items, setItems] = useState<T[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [q, setQ] = useState('')
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(0)
  const limit = 50

  const load = useCallback(async () => {
    setLoading(true)
    setErr('')
    try {
      const res = await fetchPage(query, limit, page * limit)
      setItems(res.items)
      setTotal(res.total)
    } catch (e) {
      setErr(String(e))
    } finally {
      setLoading(false)
    }
  }, [fetchPage, query, page])

  useEffect(() => { load() }, [load])

  const pages = Math.ceil(total / limit)

  return (
    <div>
      <PageHeader title={title} subtitle={subtitle(total)} />
      <div className="card p-4 mb-4">
        <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); setQuery(q); setPage(0) }}>
          <input
            className="input flex-1"
            placeholder="Search by name, alias or description…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <button className="btn-primary" type="submit">Search</button>
        </form>
      </div>

      {loading && <Spinner />}
      {err && <ErrorBox message={err} />}
      {!loading && !err && items.length === 0 && <Empty message="Nothing found." />}

      {items.length > 0 && (
        <div className="card overflow-hidden">
          <table className="w-full">
            <thead>
              <tr>{columns.map((c) => <th key={c.key} className="th">{c.label}</th>)}</tr>
            </thead>
            <tbody>
              {items.map((item, idx) => (
                <tr key={String((item as Record<string, unknown>)['stix_id'] ?? idx)} className="hover:bg-ink-850/60">
                  {columns.map((c) => (
                    <td key={c.key} className="td">{c.render(item)}</td>
                  ))}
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

export function NameCell({ id, name, to }: { id: string; name: string; to: string }) {
  return <Link to={`${to}/${id}`} className="text-blue-300 hover:underline">{name || truncate(id, 24)}</Link>
}
