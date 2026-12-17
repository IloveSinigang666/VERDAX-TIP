import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../lib/api'
import { PageHeader, Spinner, ErrorBox } from '../components/ui/ui'

interface MatrixTechnique {
  stix_id: string
  external_id: string
  name: string
  is_subtechnique: boolean
  parent_id?: string
}
interface MatrixTactic { tactic: string; techniques: MatrixTechnique[] }

const TACTIC_LABELS: Record<string, string> = {
  reconnaissance: 'Reconnaissance',
  'resource-development': 'Resource Development',
  'initial-access': 'Initial Access',
  execution: 'Execution',
  persistence: 'Persistence',
  'privilege-escalation': 'Privilege Escalation',
  'defense-evasion': 'Defense Evasion',
  'credential-access': 'Credential Access',
  discovery: 'Discovery',
  'lateral-movement': 'Lateral Movement',
  collection: 'Collection',
  'command-and-control': 'Command and Control',
  exfiltration: 'Exfiltration',
  impact: 'Impact',
}

export default function AttackMatrix() {
  const [tactics, setTactics] = useState<MatrixTactic[]>([])
  const [domain, setDomain] = useState('enterprise-attack')
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')

  useEffect(() => {
    setLoading(true)
    api.get<{ tactics: MatrixTactic[] }>(`/attack/matrix?domain=${domain}`)
      .then((r) => setTactics(r.tactics))
      .catch((e) => setErr(String(e)))
      .finally(() => setLoading(false))
  }, [domain])

  // group sub-techniques under parents
  const buildColumns = (tactics: MatrixTactic[]) =>
    tactics.map((t) => {
      const subs = t.techniques.filter((x) => x.is_subtechnique)
      const parents = t.techniques
        .filter((x) => !x.is_subtechnique)
        .map((p) => ({ parent: p, subs: subs.filter((s) => s.external_id.startsWith(p.external_id + '.')) }))
      return { tactic: t.tactic, groups: parents, orphans: t.techniques.filter((x) => x.is_subtechnique && !parents.some((p) => x.external_id.startsWith(p.parent.external_id + '.'))) }
    })

  const columns = buildColumns(tactics)

  return (
    <div>
      <PageHeader
        title="MITRE ATT&CK"
        subtitle="Technique matrix from the official ATT&CK STIX data"
        actions={
          <select className="input w-44" value={domain} onChange={(e) => setDomain(e.target.value)}>
            <option value="enterprise-attack">Enterprise</option>
            <option value="ics-attack">ICS</option>
            <option value="mobile-attack">Mobile</option>
          </select>
        }
      />

      {loading && <Spinner />}
      {err && <ErrorBox message={err} />}

      {!loading && !err && (
        <div className="overflow-x-auto pb-2">
          <div className="flex gap-3 min-w-max">
            {columns.map((col) => (
              <div key={col.tactic} className="w-56 shrink-0">
                <div className="text-center text-sm font-semibold text-slate-200 bg-ink-800 border border-ink-700 rounded-lg py-2 mb-2 sticky top-0">
                  {TACTIC_LABELS[col.tactic] ?? col.tactic}
                </div>
                <div className="space-y-1.5 max-h-[70vh] overflow-y-auto pr-1">
                  {col.groups.map((g) => (
                    <div key={g.parent.stix_id}>
                      <Link
                        to={`/attack/techniques/${g.parent.stix_id}`}
                        className="block card card-hover px-2.5 py-2 border-l-2 border-l-blue-500/60"
                      >
                        <div className="mono text-[10px] text-blue-300/80">{g.parent.external_id}</div>
                        <div className="text-xs text-slate-300 leading-tight mt-0.5">{g.parent.name}</div>
                      </Link>
                      {g.subs.length > 0 && (
                        <div className="ml-3 mt-1 space-y-1 border-l border-ink-600 pl-2">
                          {g.subs.map((s) => (
                            <Link
                              key={s.stix_id}
                              to={`/attack/techniques/${s.stix_id}`}
                              className="block card card-hover px-2 py-1.5"
                            >
                              <div className="mono text-[9px] text-blue-300/60">{s.external_id}</div>
                              <div className="text-[11px] text-slate-400 leading-tight">{s.name}</div>
                            </Link>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                  {col.orphans.map((s) => (
                    <Link key={s.stix_id} to={`/attack/techniques/${s.stix_id}`} className="block card card-hover px-2 py-1.5">
                      <div className="mono text-[9px] text-blue-300/60">{s.external_id}</div>
                      <div className="text-[11px] text-slate-400 leading-tight">{s.name}</div>
                    </Link>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
