import { useCallback } from 'react'
import { api, type Actor } from '../lib/api'
import { EntityList, NameCell } from './EntityList'
import { Badge } from '../components/ui/ui'
import { fmtAgo, truncate } from '../lib/format'

export default function Actors() {
  const fetchPage = useCallback(
    (q: string, limit: number, offset: number) =>
      api.get<{ items: Actor[]; total: number }>(`/actors?q=${encodeURIComponent(q)}&limit=${limit}&offset=${offset}`),
    [],
  )

  return (
    <EntityList<Actor>
      title="Threat Actors"
      subtitle={(total) => `${total.toLocaleString()} tracked groups — ATT&CK groups and OTX adversaries`}
      columns={[
        { key: 'name', label: 'Name', render: (a) => <NameCell id={a.stix_id} name={a.name} to="/entities" /> },
        {
          key: 'aliases', label: 'Aliases',
          render: (a) => (
            <div className="flex flex-wrap gap-1 max-w-72">
              {a.aliases.slice(0, 3).map((al) => (
                <Badge key={al} className="border-ink-600 text-slate-400">{truncate(al, 22)}</Badge>
              ))}
              {a.aliases.length > 3 && <Badge className="border-ink-600 text-slate-600">+{a.aliases.length - 3}</Badge>}
            </div>
          ),
        },
        {
          key: 'types', label: 'Type',
          render: (a) => (
            <span className="text-slate-400 text-xs">
              {a.stix_type === 'intrusion-set' ? 'ATT&CK group' : 'threat-actor'}
              {a.actor_types.length > 0 && ` · ${a.actor_types[0]}`}
            </span>
          ),
        },
        { key: 'source', label: 'Source', render: (a) => <span className="text-slate-500 text-xs">{a.source_feed}</span> },
        { key: 'modified', label: 'Updated', render: (a) => <span className="text-slate-500 text-xs">{fmtAgo(a.modified)}</span> },
      ]}
      fetchPage={fetchPage}
    />
  )
}
