import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Search, Bell, Plug } from 'lucide-react'
import { usePlatformEvents } from '../../lib/events'
import { fmtAgo } from '../../lib/format'

interface SearchHit {
  type: string
  id: string
  title: string
  subtitle?: string
}

function greeting(): string {
  const h = new Date().getHours()
  if (h < 12) return 'Good Morning,'
  if (h < 18) return 'Good Afternoon,'
  return 'Good Evening,'
}

export default function Topbar() {
  const [q, setQ] = useState('')
  const [hits, setHits] = useState<SearchHit[] | null>(null)
  const [open, setOpen] = useState(false)
  const [bellOpen, setBellOpen] = useState(false)
  const [events, setEvents] = useState<{ type: string; timestamp: string }[]>([])
  const boxRef = useRef<HTMLDivElement>(null)
  const bellRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const navigate = useNavigate()
  const event = usePlatformEvents()

  useEffect(() => {
    if (!event) return
    setEvents((prev) => [{ type: event.type, timestamp: event.timestamp }, ...prev].slice(0, 12))
  }, [event])

  // ⌘+F / Ctrl+F focuses the search pill
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'f') {
        e.preventDefault()
        inputRef.current?.focus()
        inputRef.current?.select()
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])

  useEffect(() => {
    if (q.trim().length < 2) { setHits(null); return }
    const t = setTimeout(async () => {
      try {
        const res = await fetch(`/api/v1/search?q=${encodeURIComponent(q.trim())}&limit=6`)
        const body = await res.json()
        const flat: SearchHit[] = Object.values(body.results ?? {}).flat() as SearchHit[]
        setHits(flat)
        setOpen(true)
      } catch { setHits(null) }
    }, 250)
    return () => clearTimeout(t)
  }, [q])

  useEffect(() => {
    const onClick = (e: MouseEvent) => {
      if (boxRef.current && !boxRef.current.contains(e.target as Node)) setOpen(false)
      if (bellRef.current && !bellRef.current.contains(e.target as Node)) setBellOpen(false)
    }
    document.addEventListener('mousedown', onClick)
    return () => document.removeEventListener('mousedown', onClick)
  }, [])

  const go = (hit: SearchHit) => {
    setOpen(false)
    setQ('')
    if (hit.type === 'vulnerability') navigate(`/vulnerabilities/${hit.id}`)
    else if (hit.type === 'indicator') navigate(`/indicators/${hit.id}`)
    else navigate(`/entities/${hit.id}`)
  }

  return (
    <div className="h-[76px] shrink-0 flex items-center gap-5 px-6 bg-[#0d0d0f]">
      {/* greeting */}
      <div className="shrink-0 hidden md:block">
        <div className="text-[13px] text-zinc-500">{greeting()}</div>
        <div className="text-[15px] font-medium text-zinc-100 -mt-0.5">Analyst</div>
      </div>

      {/* search pill */}
      <div ref={boxRef} className="relative flex-1 max-w-xl mx-auto">
        <div className="flex items-center bg-ink-850 border border-ink-600 rounded-full h-11 px-4 focus-within:border-blue-500/60 transition-colors">
          <Search size={15} className="text-zinc-500 shrink-0" />
          <input
            ref={inputRef}
            className="flex-1 bg-transparent outline-none border-0 px-3 text-sm text-zinc-200 placeholder:text-zinc-600"
            placeholder="Search anything..."
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onFocus={() => hits && setOpen(true)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && hits?.length) go(hits[0])
              if (e.key === 'Escape') setOpen(false)
            }}
          />
          <kbd className="hidden sm:inline-flex items-center gap-1 text-[10px] text-zinc-600 border border-ink-600 rounded-md px-1.5 py-0.5">
            ⌘ + F
          </kbd>
        </div>
        {open && hits && hits.length > 0 && (
          <div className="absolute top-full mt-2 w-full card shadow-2xl overflow-hidden z-50 rounded-2xl">
            {hits.map((hit) => (
              <button
                key={hit.type + hit.id}
                className="w-full text-left px-4 py-2.5 hover:bg-ink-800 border-b border-ink-800 last:border-0"
                onClick={() => go(hit)}
              >
                <div className="text-sm text-zinc-200">{hit.title}</div>
                <div className="text-xs text-zinc-500">{hit.type} · {hit.subtitle}</div>
              </button>
            ))}
          </div>
        )}
      </div>

      {/* right cluster */}
      <div className="ml-auto flex items-center gap-3 shrink-0">
        <button
          className="icon-btn"
          title="Integrations"
          onClick={() => navigate('/integrations')}
        >
          <Plug size={16} />
        </button>

        <div ref={bellRef} className="relative">
          <button
            className="icon-btn"
            onClick={() => setBellOpen((o) => !o)}
            aria-label="Platform events"
          >
            <Bell size={16} />
            {events.length > 0 && (
              <span className="absolute top-1.5 right-1.5 w-2 h-2 rounded-full bg-red-500 ring-2 ring-[#0d0d0f]" />
            )}
          </button>
          {bellOpen && (
            <div className="absolute right-0 top-full mt-2 w-80 card shadow-2xl z-50 overflow-hidden rounded-2xl">
              <div className="px-4 py-2.5 border-b border-ink-700 panel-label">Platform activity</div>
              <div className="max-h-72 overflow-y-auto">
                {events.length === 0 && (
                  <div className="px-4 py-6 text-center text-xs text-zinc-600">No events yet.</div>
                )}
                {events.map((ev, i) => (
                  <div key={i} className="flex items-center justify-between px-4 py-2.5 border-b border-ink-800 last:border-0">
                    <span className="text-xs text-zinc-300 mono">{ev.type}</span>
                    <span className="text-[10px] text-zinc-600">{fmtAgo(ev.timestamp)}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* user block */}
        <div className="flex items-center gap-3 pl-1 select-none">
          <div className="w-10 h-10 rounded-full bg-gradient-to-br from-blue-500 to-blue-600 flex items-center justify-center text-xs font-bold text-white">
            AN
          </div>
          <div className="hidden lg:block">
            <div className="text-[13px] font-medium text-zinc-100">Analyst</div>
            <div className="text-[11px] text-zinc-400 -mt-0.5">Threat Intel</div>
          </div>
        </div>
      </div>
    </div>
  )
}
