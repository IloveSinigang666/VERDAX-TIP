// Semicircular gauge in the reference dashboard style.

interface GaugeProps {
  value: number // 0-100
  size?: number
  color?: string
  label?: string
  sub?: string
  pill?: { text: string; tone: 'green' | 'blue' }
}

const ARC_LEN = Math.PI * 42 // radius 42 semicircle

export default function Gauge({ value, size = 168, color = '#22d3ee', sub, pill }: GaugeProps) {
  const v = Math.max(0, Math.min(100, value))
  const filled = (v / 100) * ARC_LEN

  return (
    <div className="flex flex-col items-center" style={{ width: size }}>
      <svg viewBox="0 0 100 58" width={size} height={size * 0.58}>
        <path
          d="M 8 52 A 42 42 0 0 1 92 52"
          fill="none"
          stroke="#26262b"
          strokeWidth={9}
          strokeLinecap="round"
        />
        <path
          d="M 8 52 A 42 42 0 0 1 92 52"
          fill="none"
          stroke={color}
          strokeWidth={9}
          strokeLinecap="round"
          strokeDasharray={`${filled} ${ARC_LEN}`}
        />
      </svg>
      <div className="-mt-9 flex flex-col items-center">
        <div className="flex items-center gap-2">
          <span className="text-[26px] font-semibold text-zinc-50 tracking-tight">{v.toFixed(1)}%</span>
          {pill && (
            <span className={`text-[10px] font-semibold px-1.5 py-0.5 rounded-md ${
              pill.tone === 'green' ? 'bg-emerald-500/15 text-emerald-400' : 'bg-blue-500/15 text-blue-400'
            }`}>
              {pill.text}
            </span>
          )}
        </div>
        {sub && <div className="text-[11px] text-zinc-600 mt-0.5 text-center">{sub}</div>}
      </div>
    </div>
  )
}
