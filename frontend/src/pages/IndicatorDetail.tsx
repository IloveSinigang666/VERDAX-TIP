import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { ArrowLeft, Network } from 'lucide-react'
import { api, type Indicator } from '../lib/api'
import { PageHeader, Spinner, ErrorBox, Badge } from '../components/ui/ui'
import { fmtDate, TLP_COLORS } from '../lib/format'

interface Resp { indicator: Indicator; stix: Record<string, unknown> }

export default function IndicatorDetail() {
  const { stixId } = useParams()
  const [data, setData] = useState<Resp | null>(null)
  const [err, setErr] = useState('')

  useEffect(() => {
    if (!stixId) return
    api.get<Resp>(`/indicators/${stixId}`).then(setData).catch((e) => setErr(String(e)))
  }, [stixId])

  if (err) return <ErrorBox message={err} />
  if (!data) return <Spinner />

  const ind = data.indicator

  return (
    <div>
      <div className="flex items-center gap-3 mb-4">
        <Link to="/indicators" className="btn-ghost"><ArrowLeft size={14} /> Back</Link>
        <Link to={`/graph?root=${ind.stix_id}`} className="btn-ghost"><Network size={14} /> View in graph</Link>
      </div>

      <PageHeader title={ind.value} subtitle={`${ind.ioc_type} · source: ${ind.source_feed}`} />

      <div className="grid lg:grid-cols-2 gap-4">
        <div className="card p-4">
          <h2 className="text-sm font-medium text-slate-300 mb-3">Properties</h2>
          <dl className="space-y-2.5 text-sm">
            <Row label="STIX ID"><span className="mono text-slate-400">{ind.stix_id}</span></Row>
            <Row label="Type"><span className="text-slate-300">{ind.ioc_type}</span></Row>
            <Row label="Pattern"><span className="mono text-slate-400">{ind.pattern || '—'}</span></Row>
            <Row label="TLP">
              <Badge className={TLP_COLORS[ind.tlp] ?? ''}>{ind.tlp}</Badge>
            </Row>
            <Row label="Confidence"><span className="text-slate-300">{ind.confidence || '—'}</span></Row>
            <Row label="Valid from"><span className="text-slate-300">{fmtDate(ind.valid_from)}</span></Row>
            <Row label="Last modified"><span className="text-slate-300">{fmtDate(ind.modified)}</span></Row>
            <Row label="Indicator types">
              <div className="flex flex-wrap gap-1">
                {ind.indicator_types.map((t) => <Badge key={t} className="border-ink-600 text-slate-400">{t}</Badge>)}
              </div>
            </Row>
            <Row label="Labels">
              <div className="flex flex-wrap gap-1">
                {ind.labels.map((t) => <Badge key={t} className="border-ink-600 text-slate-400">{t}</Badge>)}
              </div>
            </Row>
          </dl>
        </div>

        <div className="card p-4">
          <h2 className="text-sm font-medium text-slate-300 mb-3">Context</h2>
          <p className="text-sm text-slate-400 whitespace-pre-wrap">
            {ind.description || 'No description provided by the source feed.'}
          </p>
        </div>
      </div>
    </div>
  )
}

export function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4 border-b border-ink-800 pb-2.5 last:border-0">
      <dt className="text-slate-500 shrink-0">{label}</dt>
      <dd className="text-right min-w-0">{children}</dd>
    </div>
  )
}
