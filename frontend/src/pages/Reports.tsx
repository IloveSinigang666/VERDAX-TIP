import { useCallback, useEffect, useState } from 'react'
import { FileText, Trash2, Download } from 'lucide-react'
import { api, type Report } from '../lib/api'
import { PageHeader, Spinner, ErrorBox, Empty } from '../components/ui/ui'
import { fmtDate } from '../lib/format'

export default function Reports() {
  const [reports, setReports] = useState<Report[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [viewing, setViewing] = useState<Report | null>(null)

  const load = useCallback(async () => {
    try {
      const res = await api.get<{ items: Report[] }>('/reports')
      setReports(res.items)
    } catch (e) {
      setErr(String(e))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  const open = async (id: number) => {
    const rep = await api.get<Report>(`/reports/${id}`)
    setViewing(rep)
  }

  const remove = async (id: number) => {
    await api.del(`/reports/${id}`)
    if (viewing?.id === id) setViewing(null)
    load()
  }

  const download = (rep: Report) => {
    const blob = new Blob([rep.content], { type: 'text/markdown' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${rep.title.replace(/[^\w-]+/g, '_')}.md`
    a.click()
    URL.revokeObjectURL(url)
  }

  if (loading) return <Spinner />
  if (err) return <ErrorBox message={err} />

  return (
    <div>
      <PageHeader
        title="Reports"
        subtitle="Generated intelligence documents — create from an investigation"
      />

      <div className="grid lg:grid-cols-2 gap-4">
        <div className="space-y-3">
          {reports.length === 0 && <Empty message="No reports yet. Open an investigation and click “Generate report”." />}
          {reports.map((rep) => (
            <div key={rep.id} className="card p-4 flex items-center justify-between gap-3">
              <button className="flex items-center gap-3 min-w-0 text-left" onClick={() => open(rep.id)}>
                <FileText size={18} className="text-blue-400 shrink-0" />
                <div className="min-w-0">
                  <div className="text-sm text-slate-200 truncate">{rep.title}</div>
                  <div className="text-xs text-slate-500">{fmtDate(rep.created_at)} · {rep.format}</div>
                </div>
              </button>
              <div className="flex gap-2 shrink-0">
                <button className="btn-ghost" onClick={() => open(rep.id)} title="View">View</button>
                <button className="btn-ghost" onClick={() => remove(rep.id)} title="Delete">
                  <Trash2 size={14} className="text-red-400/70" />
                </button>
              </div>
            </div>
          ))}
        </div>

        <div className="card p-4 lg:sticky lg:top-4 self-start">
          {viewing ? (
            <>
              <div className="flex items-center justify-between gap-3 mb-3">
                <h2 className="text-sm font-medium text-slate-200">{viewing.title}</h2>
                <button className="btn-ghost" onClick={() => download(viewing)}>
                  <Download size={14} /> .md
                </button>
              </div>
              <pre className="text-xs text-slate-400 whitespace-pre-wrap font-mono max-h-[70vh] overflow-y-auto">
                {viewing.content}
              </pre>
            </>
          ) : (
            <div className="text-sm text-slate-500 text-center py-16">Select a report to preview it.</div>
          )}
        </div>
      </div>
    </div>
  )
}
