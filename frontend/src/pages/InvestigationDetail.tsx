import { useCallback, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { ArrowLeft, Plus, FileText, Trash2, Network, Loader2 } from 'lucide-react'
import { api, type Investigation, type InvestigationItem } from '../lib/api'
import { PageHeader, Spinner, ErrorBox, Badge } from '../components/ui/ui'
import { fmtDate, fmtAgo, typeColor } from '../lib/format'

export default function InvestigationDetail() {
  const { id } = useParams()
  const [inv, setInv] = useState<Investigation | null>(null)
  const [items, setItems] = useState<InvestigationItem[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [stixId, setStixId] = useState('')
  const [note, setNote] = useState('')
  const [adding, setAdding] = useState(false)
  const [generating, setGenerating] = useState(false)
  const [reportMsg, setReportMsg] = useState('')

  const load = useCallback(async () => {
    if (!id) return
    try {
      const res = await api.get<{ investigation: Investigation; items: InvestigationItem[] }>(`/investigations/${id}`)
      setInv(res.investigation)
      setItems(res.items)
    } catch (e) {
      setErr(String(e))
    } finally {
      setLoading(false)
    }
  }, [id])

  useEffect(() => { load() }, [load])

  const addItem = async () => {
    if (!stixId.trim()) return
    setAdding(true)
    try {
      await api.post(`/investigations/${id}/items`, { stix_id: stixId.trim(), note })
      setStixId('')
      setNote('')
      load()
    } catch (e) {
      setErr(String(e))
    } finally {
      setAdding(false)
    }
  }

  const removeItem = async (itemId: number) => {
    await api.del(`/investigations/${id}/items/${itemId}`)
    load()
  }

  const setStatus = async (status: string) => {
    await api.patch(`/investigations/${id}`, { status })
    load()
  }

  const generateReport = async () => {
    setGenerating(true)
    setReportMsg('')
    try {
      const rep = await api.post<{ id: number }>(`/reports/generate/${id}`)
      setReportMsg(`Report #${rep.id} created — see the Reports page.`)
    } catch (e) {
      setReportMsg(String(e))
    } finally {
      setGenerating(false)
    }
  }

  if (loading) return <Spinner />
  if (err) return <ErrorBox message={err} />
  if (!inv) return null

  return (
    <div>
      <div className="flex items-center gap-3 mb-4">
        <Link to="/investigations" className="btn-ghost"><ArrowLeft size={14} /> Back</Link>
        <button className="btn-ghost" onClick={generateReport} disabled={generating}>
          {generating ? <Loader2 size={14} className="animate-spin" /> : <FileText size={14} />}
          Generate report
        </button>
      </div>

      <PageHeader
        title={inv.title}
        subtitle={`${inv.item_count} pinned items · created ${fmtDate(inv.created_at)}`}
        actions={
          <select
            className="input w-40"
            value={inv.status}
            onChange={(e) => setStatus(e.target.value)}
          >
            <option value="open">open</option>
            <option value="in-progress">in-progress</option>
            <option value="closed">closed</option>
          </select>
        }
      />

      {reportMsg && <div className="card p-3 mb-4 text-sm text-emerald-300 border-emerald-500/30">{reportMsg}</div>}
      {inv.description && <p className="text-sm text-slate-400 mb-4">{inv.description}</p>}

      <div className="card p-4 mb-5 space-y-2">
        <div className="flex gap-2">
          <input
            className="input mono flex-1"
            placeholder="Paste a STIX ID or CVE id — e.g. indicator--… or CVE-2021-44228"
            value={stixId}
            onChange={(e) => setStixId(e.target.value)}
          />
          <button className="btn-primary" disabled={adding || !stixId.trim()} onClick={addItem}>
            <Plus size={14} /> Pin
          </button>
        </div>
        <input
          className="input"
          placeholder="Analyst note (optional)"
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />
      </div>

      {items.length === 0 && <div className="card p-6 text-center text-sm text-slate-500">No pinned items yet.</div>}

      <div className="space-y-2">
        {items.map((item) => (
          <div key={item.id} className="card p-3.5 flex items-start justify-between gap-4">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-full shrink-0" style={{ background: typeColor(item.object_type) }} />
                <span className="text-sm text-slate-200 truncate">{item.object_name || item.stix_id}</span>
                <Badge className="border-ink-600 text-slate-500">{item.object_type || 'object'}</Badge>
              </div>
              <div className="mono text-[11px] text-slate-600 mt-1 truncate">{item.stix_id}</div>
              {item.note && <div className="text-xs text-slate-400 mt-1">{item.note}</div>}
              <div className="text-[10px] text-slate-600 mt-1">pinned {fmtAgo(item.added_at)}</div>
            </div>
            <div className="flex gap-2 shrink-0">
              <Link className="btn-ghost" to={`/graph?root=${item.stix_id}`}><Network size={14} /></Link>
              <button className="btn-ghost text-red-400/70 hover:text-red-300" onClick={() => removeItem(item.id)}>
                <Trash2 size={14} />
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
