import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { ArrowLeft, Network } from 'lucide-react'
import { api, type EntityDetail as Detail } from '../lib/api'
import { PageHeader, Spinner, ErrorBox, Badge } from '../components/ui/ui'
import { fmtDate, typeColor } from '../lib/format'

const BACK_TO: Record<string, string> = {
  'threat-actor': '/actors',
  intrusion: '/actors',
  malware: '/malware',
  campaign: '/campaigns',
  'attack-pattern': '/attack',
}

export default function EntityDetail() {
  const { stixId } = useParams()
  const [detail, setDetail] = useState<Detail | null>(null)
  const [err, setErr] = useState('')

  useEffect(() => {
    if (!stixId) return
    api.get<Detail>(`/entities/${encodeURIComponent(stixId)}`).then(setDetail).catch((e) => setErr(String(e)))
  }, [stixId])

  if (err) return <ErrorBox message={err} />
  if (!detail) return <Spinner />

  const backPath =
    detail.type.startsWith('intrusion') ? '/actors' : (BACK_TO[detail.type] ?? '/search')

  // group relations by type
  const grouped = detail.relations.reduce<Record<string, typeof detail.relations>>((acc, rel) => {
    ;(acc[rel.relationship_type] ??= []).push(rel)
    return acc
  }, {})

  return (
    <div>
      <div className="flex items-center gap-3 mb-4">
        <Link to={backPath} className="btn-ghost"><ArrowLeft size={14} /> Back</Link>
        <Link to={`/graph?root=${detail.id}`} className="btn-ghost"><Network size={14} /> View in graph</Link>
      </div>

      <PageHeader
        title={detail.name}
        subtitle={`${detail.type} · ${detail.relations.length} relationships`}
        actions={
          <span
            className="w-4 h-4 rounded-full border border-ink-600"
            style={{ background: typeColor(detail.type) }}
          />
        }
      />

      <div className="grid lg:grid-cols-3 gap-4">
        <div className="card p-4 lg:col-span-1">
          <h2 className="text-sm font-medium text-slate-300 mb-3">Profile</h2>
          <dl className="space-y-2.5 text-sm">
            <div className="flex justify-between gap-3 border-b border-ink-800 pb-2.5">
              <dt className="text-slate-500">STIX ID</dt>
              <dd className="mono text-[11px] text-slate-400 text-right break-all">{detail.id}</dd>
            </div>
            {(['aliases', 'threat_actor_types', 'actor_types', 'malware_types', 'motivations', 'goals', 'platforms', 'labels'] as const).map((key) => {
              const val = detail.stix[key]
              if (!Array.isArray(val) || val.length === 0) return null
              return (
                <div key={key} className="flex justify-between gap-3 border-b border-ink-800 pb-2.5">
                  <dt className="text-slate-500 capitalize">{key.replace(/_/g, ' ')}</dt>
                  <dd className="flex flex-wrap gap-1 justify-end">
                    {val.map((v) => (
                      <Badge key={String(v)} className="border-ink-600 text-slate-400">{typeof v === 'string' ? v : JSON.stringify(v)}</Badge>
                    ))}
                  </dd>
                </div>
              )
            })}
            {typeof detail.stix.created === 'string' && (
              <div className="flex justify-between gap-3 border-b border-ink-800 pb-2.5">
                <dt className="text-slate-500">Created</dt>
                <dd className="text-slate-300">{fmtDate(detail.stix.created)}</dd>
              </div>
            )}
            {typeof detail.stix.modified === 'string' && (
              <div className="flex justify-between gap-3 border-b border-ink-800 pb-2.5">
                <dt className="text-slate-500">Modified</dt>
                <dd className="text-slate-300">{fmtDate(detail.stix.modified)}</dd>
              </div>
            )}
          </dl>
        </div>

        <div className="lg:col-span-2 space-y-4">
          <div className="card p-4">
            <h2 className="text-sm font-medium text-slate-300 mb-2">Description</h2>
            <p className="text-sm text-slate-400 whitespace-pre-wrap max-h-64 overflow-y-auto">
              {detail.description || 'No description available.'}
            </p>
          </div>

          <div className="card p-4">
            <h2 className="text-sm font-medium text-slate-300 mb-3">
              Relationships
              <span className="text-xs text-slate-500 font-normal ml-2">
                → outgoing · ← incoming
              </span>
            </h2>
            {detail.relations.length === 0 && <div className="text-sm text-slate-500">No relationships.</div>}
            <div className="space-y-4">
              {Object.entries(grouped).map(([relType, rels]) => (
                <div key={relType}>
                  <div className="text-[11px] uppercase tracking-wider text-slate-500 mb-1.5">
                    {relType} · {rels.length}
                  </div>
                  <div className="space-y-1">
                    {rels.map((rel) => (
                      <Link
                        key={rel.stix_id}
                        to={`/entities/${rel.other_id}`}
                        className="flex items-center gap-2 px-2.5 py-1.5 rounded-lg hover:bg-ink-800 group"
                      >
                        <span className={rel.direction === 'outgoing' ? 'text-blue-500 text-xs' : 'text-violet-500 text-xs'}>
                          {rel.direction === 'outgoing' ? '→' : '←'}
                        </span>
                        <span
                          className="w-2 h-2 rounded-full shrink-0"
                          style={{ background: typeColor(rel.other_type) }}
                        />
                        <span className="text-sm text-slate-300 group-hover:text-blue-300 truncate">
                          {rel.other_name || rel.other_type}
                        </span>
                        <span className="text-[10px] text-slate-600 ml-auto shrink-0">{rel.other_type}</span>
                      </Link>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
