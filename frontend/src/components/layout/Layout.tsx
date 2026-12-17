import { Outlet } from 'react-router-dom'
import Sidebar from './Sidebar'
import Topbar from './Topbar'

export default function Layout() {
  return (
    /* light desk + dark rounded shell */
    <div className="h-full p-0 md:p-5 lg:p-7">
      <div className="shell h-full rounded-none md:rounded-[26px]">
        <Sidebar />
        <div className="flex-1 flex flex-col min-w-0 bg-[#0a0a0c] rounded-l-none">
          <Topbar />
          <main className="flex-1 overflow-y-auto border-t border-ink-700/50">
            <div className="p-6 max-w-[1500px] mx-auto">
              <Outlet />
            </div>
          </main>
        </div>
      </div>
    </div>
  )
}
