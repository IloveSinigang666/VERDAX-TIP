// Live event stream (SSE) shared across the app via a simple singleton.

import { useEffect, useState } from 'react'

export interface PlatformEvent {
  type: string
  timestamp: string
  data?: Record<string, unknown>
}

let source: EventSource | null = null
const listeners = new Set<(ev: PlatformEvent) => void>()

function ensureSource(): EventSource {
  if (!source) {
    source = new EventSource('/api/events')
    source.onmessage = (m) => {
      try {
        const ev = JSON.parse(m.data) as PlatformEvent
        listeners.forEach((fn) => fn(ev))
      } catch { /* ignore malformed */ }
    }
    source.addEventListener('ping', () => { /* keepalive */ })
    // Named event types (sync.started etc.) arrive without data field parsing
    // differences; handle generically:
    ;['sync.started', 'sync.finished', 'sync.failed', 'sync.canceled', 'indicators.new'].forEach((t) => {
      source!.addEventListener(t, (m) => {
        try {
          const ev = JSON.parse((m as MessageEvent).data) as PlatformEvent
          listeners.forEach((fn) => fn(ev))
        } catch { /* ignore */ }
      })
    })
    source.onerror = () => {
      // EventSource auto-reconnects; drop the reference so a fatal error
      // recreates the stream on next use.
      if (source && source.readyState === EventSource.CLOSED) {
        source = null
      }
    }
  }
  return source
}

export function usePlatformEvents(): PlatformEvent | null {
  const [last, setLast] = useState<PlatformEvent | null>(null)
  useEffect(() => {
    ensureSource()
    const fn = (ev: PlatformEvent) => setLast(ev)
    listeners.add(fn)
    return () => { listeners.delete(fn) }
  }, [])
  return last
}
