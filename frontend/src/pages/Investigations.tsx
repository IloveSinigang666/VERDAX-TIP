import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Plus, FolderSearch, Trash2 } from 'lucide-react'
import { api, type Investigation } from '../lib/api'
import { PageHeader, Spinner, ErrorBox, Empty, Badge } from '../components/ui/ui'
import { fmtAgo } from '../lib/format'

const STATUS_STYLES: Record<string, string> = {
  open: 'border-blue-400/40 text-blue-300 bg-blue-400/10',
  'in-progress': 'border-amber-400/40 text-amber-300 bg-amber-400/10',
  closed: 'border-slate-500/40 text-slate-400 bg-slate-500/10',
}

export default function Investigations() {
  const [items, setItems] = useState<Investigation[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [creating, setCreating] = useState(false)

  const load = useCallback(async () => {
    try {
      const res = await api.get<{ items: Investigation[] }>('/investigations')
      setItems(res.items)
    } catch (e) {
      setErr(String(e))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  const create = async () => {
    if (!title.trim()) return
    setCreating(true)
    try {
      await api.post('/investigations', { title: title.trim(), description })
      setTitle('')
      setDescription('')
      load()
    } catch (e) {
      setErr(String(e))
    } finally {
      setCreating(false)
    }
  }

  const remove = async (id: number) => {
    await api.del(`/investigations/${id}`)
    load()
  }

  if (loading) return <Spinner />
  if (err) return <ErrorBox message={err} />

  return (
    <div>
      <PageHeader title="Investigations" subtitle="Analyst cases: pin entities, add notes, generate reports" />

      <div className="card p-4 mb-5 space-y-2">
        <input
          className="input"
          placeholder="New case title — e.g. Suspicious C2 activity week 49"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
        />
        <textarea
          className="input min-h-16 resize-y"
          placeholder="Objective / hypothesis (optional)"
          value={description}
          onChange={(e) => setDescription(e.target.value)}
        />
        <button className="btn-primary" disabled={creating || !title.trim()} onClick={create}>
          <Plus size={14} /> Create investigation
        </button>
      </div>

      {items.length === 0 && <Empty message="No investigations yet. Create one above." />}

      <div className="space-y-3">
        {items.map((inv) => (
          <div key={inv.id} className="card card-hover p-4 flex items-center justify-between gap-4">
            <Link to={`/investigations/${inv.id}`} className="flex items-center gap-3 min-w-0 flex-1">
              <FolderSearch size={18} className="text-blue-400 shrink-0" />
              <div className="min-w-0">
                <div className="text-sm font-medium text-slate-200 truncate">{inv.title}</div>
                <div className="text-xs text-slate-500 truncate">{inv.description || '—'}</div>
              </div>
            </Link>
            <div className="flex items-center gap-3 shrink-0">
              <Badge className={STATUS_STYLES[inv.status] ?? ''}>{inv.status}</Badge>
              <span className="text-xs text-slate-500">{inv.item_count} items · {fmtAgo(inv.updated_at)}</span>
              <button className="btn-ghost text-red-400/70 hover:text-red-300" onClick={() => remove(inv.id)} title="Delete">
                <Trash2 size={14} />
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
