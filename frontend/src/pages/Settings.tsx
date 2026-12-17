import { useEffect, useState } from 'react'
import { PageHeader, Spinner, ErrorBox } from '../components/ui/ui'

interface SettingsMap { [key: string]: unknown }

export default function Settings() {
  const [server, setServer] = useState<SettingsMap | null>(null)
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState('')
  const [saving, setSaving] = useState('')
  const [local, setLocal] = useState<Record<string, string>>({
    'tip.compactTables': localStorage.getItem('tip.compactTables') ?? 'false',
    'tip.defaultTlp': localStorage.getItem('tip.defaultTlp') ?? 'amber',
    'tip.trendDays': localStorage.getItem('tip.trendDays') ?? '30',
  })

  useEffect(() => {
    fetch('/api/v1/settings')
      .then((r) => r.json())
      .then((b) => setServer(b.settings ?? {}))
      .catch((e) => setErr(String(e)))
      .finally(() => setLoading(false))
  }, [])

  const saveLocal = (key: string, value: string) => {
    localStorage.setItem(key, value)
    setLocal((l) => ({ ...l, [key]: value }))
  }

  const saveServer = async (key: string, value: unknown) => {
    setSaving(key)
    try {
      await fetch(`/api/v1/settings/${key}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(value),
      })
      setServer((s) => ({ ...(s ?? {}), [key]: value }))
    } catch (e) {
      setErr(String(e))
    } finally {
      setSaving('')
    }
  }

  if (loading) return <Spinner />
  if (err) return <ErrorBox message={err} />

  return (
    <div>
      <PageHeader title="Settings" subtitle="Platform preferences — local UI settings and shared server settings" />

      <div className="grid lg:grid-cols-2 gap-4">
        <div className="card p-4">
          <h2 className="text-sm font-medium text-slate-300 mb-1">Interface (stored in this browser)</h2>
          <p className="text-xs text-slate-500 mb-4">Applies immediately; the UI uses a fixed dark SOC theme.</p>

          <label className="block text-xs text-slate-500 mb-1">Default TLP for locally created content</label>
          <select
            className="input mb-4 w-44"
            value={local['tip.defaultTlp']}
            onChange={(e) => saveLocal('tip.defaultTlp', e.target.value)}
          >
            <option value="clear">TLP:CLEAR</option>
            <option value="green">TLP:GREEN</option>
            <option value="amber">TLP:AMBER</option>
            <option value="red">TLP:RED</option>
          </select>

          <label className="block text-xs text-slate-500 mb-1">Overview trend window (days)</label>
          <select
            className="input mb-4 w-44"
            value={local['tip.trendDays']}
            onChange={(e) => saveLocal('tip.trendDays', e.target.value)}
          >
            <option value="7">7</option>
            <option value="30">30</option>
            <option value="90">90</option>
          </select>

          <label className="flex items-center gap-2 text-sm text-slate-400 cursor-pointer select-none">
            <input
              type="checkbox"
              className="accent-blue-500 w-4 h-4"
              checked={local['tip.compactTables'] === 'true'}
              onChange={(e) => saveLocal('tip.compactTables', String(e.target.checked))}
            />
            Compact tables
          </label>
        </div>

        <div className="card p-4">
          <h2 className="text-sm font-medium text-slate-300 mb-1">Shared settings (stored on the server)</h2>
          <p className="text-xs text-slate-500 mb-4">
            Visible to any tool that queries <code className="mono">/api/v1/settings</code>.
          </p>

          <label className="block text-xs text-slate-500 mb-1">Default indicator retention (days, 0 = forever)</label>
          <div className="flex gap-2 mb-4">
            <input id="retention" className="input w-32" placeholder={String(server?.retention_days ?? 0)} />
            <button
              className="btn-ghost"
              onClick={() => {
                const el = document.getElementById('retention') as HTMLInputElement | null
                saveServer('retention_days', Number(el?.value ?? 0))
              }}
            >
              {saving === 'retention_days' ? 'Saving…' : 'Save'}
            </button>
          </div>

          <label className="block text-xs text-slate-500 mb-1">Organization name (used in reports)</label>
          <div className="flex gap-2">
            <input id="orgname" className="input w-56" placeholder={String(server?.org_name ?? '')} />
            <button
              className="btn-ghost"
              onClick={() => {
                const el = document.getElementById('orgname') as HTMLInputElement | null
                saveServer('org_name', el?.value ?? '')
              }}
            >
              {saving === 'org_name' ? 'Saving…' : 'Save'}
            </button>
          </div>

          {server && Object.keys(server).length > 0 && (
            <>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 mt-6 mb-2">
                Current server values
              </h3>
              <pre className="text-xs text-slate-500 mono bg-ink-850 rounded-lg p-3 overflow-x-auto">
                {JSON.stringify(server, null, 2)}
              </pre>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
