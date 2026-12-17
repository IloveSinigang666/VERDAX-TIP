import { NavLink } from 'react-router-dom'
import {
  LayoutDashboard, Search, Crosshair, Network, Globe2,
  Users, Bug, ShieldAlert, Swords, Grid3x3,
  Rss, FolderSearch, FileText, Plug,
  Settings, CircleHelp,
} from 'lucide-react'

interface NavItem {
  to: string
  label: string
  icon: typeof LayoutDashboard
  end?: boolean
}

const groups: { title?: string; items: NavItem[] }[] = [
  {
    items: [
      { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
      { to: '/search', label: 'Intelligence Search', icon: Search },
      { to: '/indicators', label: 'Indicators', icon: Crosshair },
      { to: '/geo', label: 'Geo Activity', icon: Globe2 },
      { to: '/graph', label: 'Relationship Graph', icon: Network },
    ],
  },
  {
    title: 'Threat Intelligence',
    items: [
      { to: '/actors', label: 'Threat Actors', icon: Users },
      { to: '/malware', label: 'Malware Families', icon: Bug },
      { to: '/vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
      { to: '/campaigns', label: 'Campaigns', icon: Swords },
      { to: '/attack', label: 'MITRE ATT&CK', icon: Grid3x3 },
    ],
  },
  {
    title: 'Operations',
    items: [
      { to: '/feeds', label: 'Threat Feeds', icon: Rss },
      { to: '/investigations', label: 'Investigations', icon: FolderSearch },
      { to: '/reports', label: 'Reports', icon: FileText },
      { to: '/integrations', label: 'Integrations', icon: Plug },
    ],
  },
]

export default function Sidebar() {
  return (
    <aside className="w-[232px] shrink-0 border-r border-ink-700/70 bg-[#0d0d0f] flex flex-col py-5">
      {/* brand */}
      <div className="flex items-center gap-3 px-5 mb-6">
        <div className="w-10 h-10 rounded-xl bg-blue-600 flex items-center justify-center">
          <Crosshair size={19} className="text-white" />
        </div>
        <span className="text-[17px] font-semibold text-zinc-50 tracking-tight">TIP</span>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 space-y-0.5">
        {groups.map((group, gi) => (
          <div key={gi}>
            {gi > 0 && group.title && (
              <div className="px-3.5 pt-5 pb-1.5 text-[10px] font-semibold uppercase tracking-[0.12em] text-zinc-600">
                {group.title}
              </div>
            )}
            {group.items.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) => `nav-row ${isActive ? 'nav-row-active' : ''}`}
              >
                <item.icon size={16} className="shrink-0" />
                <span className="truncate">{item.label}</span>
              </NavLink>
            ))}
          </div>
        ))}
      </nav>

      <div className="px-3 pt-4 space-y-0.5 border-t border-ink-700/60 mt-4">
        <a
          href="https://oasis-open.github.io/cti-documentation/"
          target="_blank"
          rel="noreferrer"
          className="nav-row"
        >
          <CircleHelp size={16} className="shrink-0" />
          <span>STIX Docs</span>
        </a>
        <NavLink to="/settings" className={({ isActive }) => `nav-row ${isActive ? 'nav-row-active' : ''}`}>
          <Settings size={16} className="shrink-0" />
          <span>Settings</span>
        </NavLink>
      </div>
    </aside>
  )
}
