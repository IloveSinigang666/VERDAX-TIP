// Choropleth world map built on d3-geo + world-atlas (no map tiles, no API).

import { useMemo, useState } from 'react'
import { geoCentroid, geoNaturalEarth1, geoPath } from 'd3-geo'
import { feature } from 'topojson-client'
import topology from 'world-atlas/countries-110m.json'
import type { GeoCountry, GeoEvent } from '../../lib/api'

// Some world-atlas names differ from Intl.DisplayNames output.
const NAME_ALIASES: Record<string, string> = {
  'united states of america': 'US',
  'russia': 'RU',
  'dem. rep. congo': 'CD',
  'republic of the congo': 'CG',
  'czechia': 'CZ',
  'korea': 'KR',
  'dem. rep. korea': 'KP',
  'bosnia and herz.': 'BA',
  'central african rep.': 'CF',
  'dominican rep.': 'DO',
  'eq. guinea': 'GQ',
  's. sudan': 'SS',
  'solomon is.': 'SB',
  'w. sahara': 'EH',
  'côte d\'ivoire': 'CI',
  'türkiye': 'TR',
  'myanmar': 'MM',
  'lao pdr': 'LA',
  'n. cyprus': 'CY',
  'somaliland': 'SO',
  'syria': 'SY',
  'iran': 'IR',
  'venezuela': 'VE',
  'bolivia': 'BO',
  'tanzania': 'TZ',
  'moldova': 'MD',
  'macedonia': 'MK',
  'vietnam': 'VN',
  'laos': 'LA',
  'brunei': 'BN',
}

function normalizeName(name: string): string {
  return name.toLowerCase().replace(/\./g, '').replace(/\s+/g, ' ').trim()
}

/** ISO-2 code per topojson feature id, derived once from feature names. */
const featureISO: Record<string, string> = (() => {
  const dn = new Intl.DisplayNames(['en'], { type: 'region' })
  const nameToCode: Record<string, string> = {}
  for (let i = 0; i < 26 * 26; i++) {
    const a = String.fromCharCode(65 + Math.floor(i / 26))
    const b = String.fromCharCode(65 + (i % 26))
    const code = a + b
    try {
      const name = dn.of(code)
      if (name && name !== code) nameToCode[normalizeName(name)] = code
    } catch { /* invalid region code */ }
  }
  for (const [alias, code] of Object.entries(NAME_ALIASES)) {
    nameToCode[alias] = code
  }
  return nameToCode
})()

interface WorldMapProps {
  data: GeoCountry[]
  metric: 'origins' | 'targeted'
  onSelect?: (code: string) => void
  selected?: string
  /** Stream events drawn as origin→target arcs (unique key per animation). */
  liveEvents?: Array<{ key: string; event: GeoEvent }>
}

const WIDTH = 960
const HEIGHT = 500

// d3 color ramp: muted base → cyan, log-scaled
function colorFor(value: number, max: number): string {
  if (value <= 0) return '#1b1b1f'
  const t = Math.log10(value + 1) / Math.log10(max + 1)
  // interpolate #134e4a → #22d3ee
  const r = Math.round(19 + (34 - 19) * t)
  const g = Math.round(78 + (211 - 78) * t)
  const b = Math.round(74 + (238 - 74) * t)
  return `rgb(${r},${g},${b})`
}

export default function WorldMap({ data, metric, onSelect, selected, liveEvents }: WorldMapProps) {
  const [hover, setHover] = useState<{ code: string; name: string; x: number; y: number } | null>(null)

  const { paths, max, centroids } = useMemo(() => {
    const byCode: Record<string, GeoCountry> = {}
    for (const c of data) byCode[c.code] = c
    const maxValue = data.reduce((m, c) => Math.max(m, metric === 'origins' ? c.origins : c.targeted), 0)

    const topo = topology as unknown as Parameters<typeof feature>[0]
    const countries = feature(topo, (topo as { objects: Record<string, unknown> }).objects.countries as never) as unknown as {
      features: Array<{ id: string; properties: { name: string }; geometry: unknown }>
    }

    const projection = geoNaturalEarth1().fitExtent(
      [[4, 4], [WIDTH - 4, HEIGHT - 4]],
      { type: 'Sphere' } as never,
    )
    const path = geoPath(projection)

    const centroidByCode: Record<string, [number, number]> = {}
    const rendered = countries.features.map((f) => {
      const iso2 = featureISO[normalizeName(f.properties.name)] ?? ''
      const stat = iso2 ? byCode[iso2] : undefined
      const value = stat ? (metric === 'origins' ? stat.origins : stat.targeted) : 0
      if (iso2 && !centroidByCode[iso2]) {
        centroidByCode[iso2] = projection(geoCentroid(f as never)) ?? [0, 0]
      }
      return {
        iso2,
        name: f.properties.name,
        d: path(f as never) ?? '',
        fill: colorFor(value, maxValue),
        value,
        stat,
      }
    })
    return { paths: rendered, max: maxValue, centroids: centroidByCode }
  }, [data, metric])

  const legendPct = max > 0

  return (
    <div className="relative">
      <svg
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        className="w-full h-auto select-none"
        role="img"
        aria-label={`World map of ${metric} by country`}
      >
        <rect width={WIDTH} height={HEIGHT} fill="#0d0d0f" rx={12} />
        {paths.map((p) => {
          const isSelected = selected && p.iso2 && selected === p.iso2
          return (
            <path
              key={`${p.iso2}-${p.name}`}
              d={p.d}
              fill={p.fill}
              stroke={isSelected ? '#60a5fa' : '#0a0a0c'}
              strokeWidth={isSelected ? 1.6 : 0.5}
              className={p.iso2 && onSelect ? 'cursor-pointer hover:brightness-125' : 'cursor-default'}
              onMouseMove={(e) => {
                if (!p.iso2) { setHover(null); return }
                const rect = (e.currentTarget.ownerSVGElement as SVGSVGElement).getBoundingClientRect()
                setHover({
                  code: p.iso2, name: p.name,
                  x: e.clientX - rect.left, y: e.clientY - rect.top,
                })
              }}
              onMouseLeave={() => setHover(null)}
              onClick={() => p.iso2 && onSelect?.(p.iso2)}
            />
          )
        })}

        {/* live attack arcs */}
        {(liveEvents ?? []).map(({ key, event: ev }) => {
          const from = centroids[ev.origin_code]
          const to = ev.target_code ? centroids[ev.target_code] : undefined
          if (!from) return null
          if (to) {
            const mx = (from[0] + to[0]) / 2
            const my = (from[1] + to[1]) / 2 - Math.abs(to[0] - from[0]) * 0.25 - 12
            return (
              <g key={key}>
                <path
                  d={`M ${from[0]} ${from[1]} Q ${mx} ${my} ${to[0]} ${to[1]}`}
                  fill="none"
                  stroke="#fb7185"
                  strokeWidth={1.4}
                  strokeLinecap="round"
                  pathLength={1}
                  strokeDasharray={1}
                  style={{
                    animation: 'arc-draw 1.1s ease-out forwards, arc-fade 3.5s ease-in 1.1s forwards',
                  }}
                />
                <circle cx={to[0]} cy={to[1]} r={2.4} fill="#fb7185" opacity={0.9} />
              </g>
            )
          }
          return (
            <circle
              key={key}
              cx={from[0]}
              cy={from[1]}
              fill="none"
              stroke="#fb7185"
              strokeWidth={1.2}
              style={{ animation: 'ripple 2.2s ease-out forwards' }}
            />
          )
        })}
      </svg>

      {hover && (
        <div
          className="absolute pointer-events-none card px-3 py-2 rounded-xl bg-ink-800/95 shadow-xl z-10"
          style={{ left: Math.min(hover.x + 14, WIDTH - 160), top: hover.y + 10 }}
        >
          <div className="text-xs text-zinc-200 font-medium">{hover.name}</div>
          <div className="text-[11px] text-zinc-400">
            {(() => {
              const stat = data.find((d) => d.code === hover.code)
              if (!stat) return 'No data'
              return metric === 'origins'
                ? `${stat.origins.toLocaleString()} origin indicators`
                : `${stat.targeted.toLocaleString()} pulses targeting`
            })()}
          </div>
        </div>
      )}

      {/* legend */}
      <div className="flex items-center gap-2 mt-2 px-1">
        <span className="text-[10px] text-zinc-600">less</span>
        <div className="h-2 flex-1 max-w-56 rounded-full bg-gradient-to-r from-[#134e4a] to-[#22d3ee]" />
        <span className="text-[10px] text-zinc-600">more</span>
        {legendPct && <span className="text-[10px] text-zinc-600 mono">max {max.toLocaleString()}</span>}
      </div>
    </div>
  )
}
