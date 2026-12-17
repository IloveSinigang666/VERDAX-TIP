// Shared small UI primitives.

import type { ReactNode } from 'react'

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4 mb-6">
      <div>
        <h1 className="text-[26px] leading-tight font-semibold text-zinc-50 tracking-tight">{title}</h1>
        {subtitle && <p className="text-[13px] text-zinc-500 mt-1">{subtitle}</p>}
      </div>
      {actions && <div className="flex items-center gap-2 mt-1">{actions}</div>}
    </div>
  )
}

export function Badge({ children, className = '' }: { children: ReactNode; className?: string }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-medium ${className}`}>
      {children}
    </span>
  )
}

/** Small colored dot + label chip, like the reference's priority tags. */
export function DotChip({ color, label, className = '' }: { color: string; label: string; className?: string }) {
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-lg border px-2 py-0.5 text-[11px] font-medium ${className}`}>
      <span className="w-1.5 h-1.5 rounded-full" style={{ background: color }} />
      {label}
    </span>
  )
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center justify-center py-16 text-zinc-500 gap-2 text-sm">
      <span className="w-4 h-4 rounded-full border-2 border-zinc-700 border-t-blue-400 animate-spin" />
      {label ?? 'Loading…'}
    </div>
  )
}

export function ErrorBox({ message }: { message: string }) {
  return (
    <div className="card p-4 border-red-500/30 bg-red-500/5 text-sm text-red-300">
      {message}
    </div>
  )
}

export function Empty({ message }: { message: string }) {
  return <div className="card p-8 text-center text-sm text-zinc-500">{message}</div>
}

/** Stat tile in the reference style: muted label, big number, small sub note. */
export function KpiCard({ label, value, sub, accent = 'text-blue-300' }: {
  label: string; value: string | number; sub?: string; accent?: string
}) {
  return (
    <div className="card card-hover p-4">
      <div className="panel-label">{label}</div>
      <div className={`text-[26px] font-semibold mt-1 tracking-tight ${accent}`}>{value}</div>
      {sub && <div className="text-[11px] text-zinc-600 mt-0.5">{sub}</div>}
    </div>
  )
}
