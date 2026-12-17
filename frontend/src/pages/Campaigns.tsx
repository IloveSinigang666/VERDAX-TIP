import { useCallback } from 'react'
import { api, type Campaign } from '../lib/api'
import { EntityList, NameCell } from './EntityList'
import { fmtDate, fmtAgo } from '../lib/format'

export default function Campaigns() {
  const fetchPage = useCallback(
    (q: string, limit: number, offset: number) =>
      api.get<{ items: Campaign[]; total: number }>(`/campaigns?q=${encodeURIComponent(q)}&limit=${limit}&offset=${offset}`),
    [],
  )

  return (
    <EntityList<Campaign>
      title="Campaigns"
      subtitle={(total) => `${total.toLocaleString()} tracked campaigns`}
      columns={[
        { key: 'name', label: 'Name', render: (c) => <NameCell id={c.stix_id} name={c.name} to="/entities" /> },
        {
          key: 'window', label: 'Activity window',
          render: (c) => <span className="text-slate-400 text-xs">{fmtDate(c.first_seen)} — {fmtDate(c.last_seen)}</span>,
        },
        { key: 'source', label: 'Source', render: (c) => <span className="text-slate-500 text-xs">{c.source_feed}</span> },
        { key: 'modified', label: 'Updated', render: (c) => <span className="text-slate-500 text-xs">{fmtAgo(c.modified)}</span> },
      ]}
      fetchPage={fetchPage}
    />
  )
}
