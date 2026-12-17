import { useCallback, useEffect, useRef, useState } from 'react'
import { useSearchParams, Link } from 'react-router-dom'
import cytoscape from 'cytoscape'
import { Network, Loader2 } from 'lucide-react'
import { api, type GraphNode, type GraphEdge, type EntityDetail } from '../lib/api'
import { PageHeader } from '../components/ui/ui'
import { typeColor } from '../lib/format'

interface GraphResp { root: string; nodes: GraphNode[]; edges: GraphEdge[] }

/** Short human-readable label: hashes collapse to a prefix, names stay. */
function shortLabel(raw: string): string {
  if (!raw) return ''
  if (raw.length <= 26) return raw
  if (/^[0-9a-f]{32,64}$/i.test(raw)) return raw.slice(0, 12) + '…'
  return raw.slice(0, 24) + '…'
}

export default function GraphPage() {
  const [params] = useSearchParams()
  const containerRef = useRef<HTMLDivElement>(null)
  const cyRef = useRef<cytoscape.Core | null>(null)
  const [root, setRoot] = useState(params.get('root') ?? '')
  const [hops, setHops] = useState(1)
  const [loading, setLoading] = useState(false)
  const [err, setErr] = useState('')
  const [stats, setStats] = useState<{ nodes: number; edges: number } | null>(null)
  const [selected, setSelected] = useState<GraphNode | null>(null)
  const [detail, setDetail] = useState<EntityDetail | null>(null)

  const load = useCallback(async (rootId: string, hopsN: number, attempt = 0) => {
    if (!rootId.trim()) return
    setLoading(true)
    setErr('')
    setSelected(null)
    setDetail(null)
    try {
      const g = await api.get<GraphResp>(
        `/graph?root=${encodeURIComponent(rootId.trim())}&hops=${hopsN}&limit=600`)
      setStats({ nodes: g.nodes.length, edges: g.edges.length })
      render(g, attempt)
    } catch (e) {
      setErr(String(e))
    } finally {
      setLoading(false)
    }
  }, [])

  const render = useCallback((g: GraphResp, attempt = 0) => {
    const container = containerRef.current
    if (!container) return
    const rect = container.getBoundingClientRect()
    if (rect.width < 10 || rect.height < 10) {
      // the card may still be settling after a navigation or HMR swap — retry
      if (attempt < 2) {
        setTimeout(() => render(g, attempt + 1), 150)
        return
      }
      setErr(
        `Graph container measured ${Math.round(rect.width)}x${Math.round(rect.height)} px` +
        ` (card: ${Math.round(container.parentElement?.getBoundingClientRect().width ?? 0)}x${Math.round(container.parentElement?.getBoundingClientRect().height ?? 0)} px)`,
      )
      return
    }
    cyRef.current?.destroy()
    setErr('')

    const nodeIds = new Set(g.nodes.map((n) => n.id))
    const elements = [
      ...g.nodes.map((n) => ({
        data: {
          id: n.id,
          label: shortLabel(n.name || n.type || n.id),
          full: n.name || n.id,
          type: n.type ?? 'unknown',
        },
      })),
      ...g.edges
        .filter((e) => e.source && e.target && nodeIds.has(e.source) && nodeIds.has(e.target))
        .map((e) => ({
          data: {
            id: e.stix_id,
            source: e.source,
            target: e.target,
            label: (e.type ?? '').replace(/-/g, ' '),
          },
        })),
    ]

    const cy = cytoscape({
      container,
      elements,
      style: [
        {
          selector: 'node',
          style: {
            label: 'data(label)',
            color: '#d4d4d8',
            'font-size': 10,
            'text-valign': 'bottom',
            'text-margin-y': 5,
            width: 20,
            height: 20,
            'border-width': 1.5,
            'border-color': '#0a0a0c',
            'text-background-color': '#0a0a0c',
            'text-background-opacity': 0.85,
            'text-background-padding': 2,
            'text-background-shape': 'roundrectangle',
          } as unknown as cytoscape.Css.Node,
        },
        {
          selector: 'edge',
          style: {
            width: 1.2,
            'line-color': '#3f3f46',
            'target-arrow-color': '#3f3f46',
            'target-arrow-shape': 'vee',
            'curve-style': 'bezier',
            'font-size': 8,
            color: '#a1a1aa',
            'text-rotation': 'autorotate',
            'text-background-color': '#0a0a0c',
            'text-background-opacity': 0.9,
            'text-background-padding': 2,
            'text-background-shape': 'roundrectangle',
          } as unknown as cytoscape.Css.Edge,
        },
        {
          selector: 'node:selected',
          style: { 'border-width': 3, 'border-color': '#6366f1' },
        },
        {
          selector: 'node.hover',
          style: { 'border-width': 2.5, 'border-color': '#a1a1aa' },
        },
        {
          selector: 'edge.hover',
          style: { label: 'data(label)', width: 2, 'line-color': '#71717a' },
        },
        {
          selector: 'node.dim',
          style: { opacity: 0.35 },
        },
        {
          selector: 'edge.dim',
          style: { opacity: 0.15 },
        },
      ],
      minZoom: 0.05,
      maxZoom: 2.5,
      wheelSensitivity: 0.2,
    })

    // type -> color (style sheets cannot call JS)
    cy.nodes().forEach((n) => {
      n.style('background-color', typeColor(n.data('type')))
    })

    // deterministic layout: compute positions synchronously, then fit
    cy.layout({
      name: 'cose',
      animate: false,
      padding: 40,
      idealEdgeLength: 140,
      nodeRepulsion: 12000,
      randomize: true,
      fit: false,
    } as cytoscape.LayoutOptions).run()
    cy.fit(undefined, 40)
    cy.center()

    // readability: show an edge label only while hovering it
    cy.on('mouseover', 'edge', (evt) => evt.target.addClass('hover'))
    cy.on('mouseout', 'edge', (evt) => evt.target.removeClass('hover'))
    cy.on('mouseover', 'node', (evt) => evt.target.addClass('hover'))
    cy.on('mouseout', 'node', (evt) => evt.target.removeClass('hover'))

    cy.on('tap', 'node', async (evt) => {
      const node = evt.target
      setSelected({ id: node.id(), type: node.data('type'), name: node.data('full') })
      // focus mode: dim everything not directly connected
      const connected = new Set<string>([node.id()])
      node.connectedEdges().forEach((edge: cytoscape.EdgeSingular) => {
        connected.add(edge.source().id())
        connected.add(edge.target().id())
      })
      cy.nodes().forEach((n) => { if (!connected.has(n.id())) n.addClass('dim') })
      cy.edges().forEach((e: cytoscape.EdgeSingular) => {
        if (!connected.has(e.source().id()) || !connected.has(e.target().id())) e.addClass('dim')
      })

      try {
        setDetail(await api.get<EntityDetail>(`/entities/${encodeURIComponent(node.id())}`))
      } catch {
        setDetail(null)
      }
    })
    cy.on('tap', (evt) => {
      if (evt.target === cy) {
        setSelected(null)
        setDetail(null)
        cy.nodes().removeClass('dim')
        cy.edges().removeClass('dim')
      }
    })

    cyRef.current = cy
  }, [])

  useEffect(() => {
    const r = params.get('root')
    if (r) {
      setRoot(r)
      load(r, 1)
    }
    return () => { cyRef.current?.destroy() }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  return (
    <div className="h-full flex flex-col">
      <PageHeader title="Relationship Graph" subtitle="Explore how entities connect across sources" />

      <div className="card p-3 mb-4 flex flex-wrap items-center gap-2">
        <input
          className="input flex-1 min-w-72 mono"
          placeholder="Root STIX ID (e.g. threat-actor--... or indicator--...)"
          value={root}
          onChange={(e) => setRoot(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && load(root, hops)}
        />
        <select className="input w-28" value={hops} onChange={(e) => setHops(Number(e.target.value))}>
          <option value={1}>1 hop</option>
          <option value={2}>2 hops</option>
          <option value={3}>3 hops</option>
        </select>
        <button className="btn-primary" disabled={loading || !root.trim()} onClick={() => load(root, hops)}>
          {loading ? <Loader2 size={14} className="animate-spin" /> : <Network size={14} />}
          Render
        </button>
        {stats && <span className="text-xs text-zinc-500 ml-1">{stats.nodes} nodes · {stats.edges} edges</span>}
      </div>

      {err && <div className="card p-4 border-red-500/30 bg-red-500/5 text-sm text-red-300 mb-4">{err}</div>}

      <div className="relative card overflow-hidden" style={{ height: 560 }}>
        <div ref={containerRef} style={{ position: 'absolute', top: 0, left: 0, right: 0, bottom: 0 }} />
        {!root && (
          <div
            className="flex items-center justify-center text-sm text-zinc-600 pointer-events-none"
            style={{ position: 'absolute', top: 0, left: 0, right: 0, bottom: 0 }}
          >
            Enter a STIX ID or open an entity page → "View in graph"
          </div>
        )}
        {selected && (
          <div className="absolute top-3 right-3 w-80 card p-4 shadow-2xl bg-ink-900/95 z-10">
            <div className="text-[10px] uppercase tracking-wider text-zinc-500 mb-1">{selected.type}</div>
            <div className="text-sm font-medium text-zinc-200 break-words">{selected.name}</div>
            <div className="mono text-[10px] text-zinc-600 mt-1 break-all">{selected.id}</div>
            {detail && (
              <div className="mt-3 space-y-1.5 max-h-56 overflow-y-auto">
                {detail.relations.length === 0 && <div className="text-xs text-zinc-500">No relationships.</div>}
                {detail.relations.slice(0, 30).map((rel) => (
                  <div key={rel.stix_id} className="text-xs flex items-start gap-1.5">
                    <span className={rel.direction === 'outgoing' ? 'text-blue-400' : 'text-violet-400'}>
                      {rel.direction === 'outgoing' ? '→' : '←'}
                    </span>
                    <span className="text-zinc-400">{rel.relationship_type}</span>
                    <span className="text-zinc-300 truncate">{rel.other_name || rel.other_type}</span>
                  </div>
                ))}
              </div>
            )}
            <div className="mt-3 flex gap-2">
              <button className="btn-ghost text-xs" onClick={() => { setRoot(selected.id); load(selected.id, hops) }}>
                Expand from here
              </button>
              <Link className="btn-ghost text-xs" to={`/entities/${selected.id}`}>Details</Link>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
