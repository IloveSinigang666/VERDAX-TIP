// Small formatting helpers shared across pages.

export function fmtDate(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (isNaN(d.getTime())) return '—'
  return d.toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: '2-digit',
    hour: '2-digit', minute: '2-digit',
  })
}

export function fmtAgo(iso?: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso).getTime()
  if (isNaN(d)) return '—'
  const s = Math.max(0, (Date.now() - d) / 1000)
  if (s < 60) return `${Math.floor(s)}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}

export function fmtNum(n: number | undefined | null): string {
  if (n === undefined || n === null) return '—'
  return new Intl.NumberFormat().format(n)
}

export function fmtPct(n: number | undefined | null, digits = 2): string {
  if (n === undefined || n === null) return '—'
  return `${(n * 100).toFixed(digits)}%`
}

export function truncate(s: string | undefined, n: number): string {
  if (!s) return ''
  return s.length <= n ? s : s.slice(0, n - 1) + '…'
}

// stix type → color used by graph + badges
export const TYPE_COLORS: Record<string, string> = {
  'threat-actor': '#f87171',
  'intrusion-set': '#f87171',
  malware: '#fbbf24',
  campaign: '#a78bfa',
  'attack-pattern': '#38bdf8',
  indicator: '#34d399',
  vulnerability: '#fb923c',
  identity: '#94a3b8',
  tool: '#e879f9',
  'course-of-action': '#4ade80',
  marking: '#64748b',
  'marking-definition': '#64748b',
  relationship: '#475569',
}

export function typeColor(t: string): string {
  return TYPE_COLORS[t] ?? '#94a3b8'
}

export const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: 'text-red-400 bg-red-400/10 border-red-400/30',
  HIGH: 'text-orange-400 bg-orange-400/10 border-orange-400/30',
  MEDIUM: 'text-yellow-400 bg-yellow-400/10 border-yellow-400/30',
  LOW: 'text-green-400 bg-green-400/10 border-green-400/30',
  NONE: 'text-slate-400 bg-slate-400/10 border-slate-400/30',
}

export const TLP_COLORS: Record<string, string> = {
  clear: 'text-slate-300 bg-slate-500/10 border-slate-500/30',
  white: 'text-slate-300 bg-slate-500/10 border-slate-500/30',
  green: 'text-emerald-400 bg-emerald-400/10 border-emerald-400/30',
  amber: 'text-amber-400 bg-amber-400/10 border-amber-400/30',
  red: 'text-red-400 bg-red-400/10 border-red-400/30',
}
