import { Outlet, NavLink } from 'react-router-dom'
import { 
  HomeIcon, 
  ShieldExclamationIcon, 
  DocumentTextIcon, 
  ClipboardDocumentListIcon,
  Cog6ToothIcon,
  BellIcon 
} from '@heroicons/react/24/outline'
import clsx from 'clsx'

const navigation = [
  { name: 'Dashboard', href: '/', icon: HomeIcon },
  { name: 'Active Threats', href: '/threats', icon: ShieldExclamationIcon },
  { name: 'Policies', href: '/policies', icon: DocumentTextIcon },
  { name: 'Audit Logs', href: '/audit', icon: ClipboardDocumentListIcon },
  { name: 'Settings', href: '/settings', icon: Cog6ToothIcon },
]

export default function Layout() {
  return (
    <div className="flex h-screen bg-gray-900">
      {/* Sidebar */}
      <div className="hidden md:flex md:w-64 md:flex-col">
        <div className="flex min-h-0 flex-1 flex-col bg-gray-800 border-r border-gray-700">
          {/* Logo */}
          <div className="flex h-16 flex-shrink-0 items-center px-4 border-b border-gray-700">
            <div className="flex items-center gap-3">
              <div className="h-8 w-8 rounded-lg bg-gradient-to-br from-prometheus-500 to-prometheus-700 flex items-center justify-center">
                <span className="text-white font-bold text-lg">P</span>
              </div>
              <div>
                <h1 className="text-lg font-bold text-white">PROMETHEUS</h1>
                <p className="text-xs text-gray-400">v2.0 Governance</p>
              </div>
            </div>
          </div>
          
          {/* Navigation */}
          <div className="flex flex-1 flex-col overflow-y-auto pt-5 pb-4">
            <nav className="flex-1 space-y-1 px-2">
              {navigation.map((item) => (
                <NavLink
                  key={item.name}
                  to={item.href}
                  className={({ isActive }) =>
                    clsx(
                      'group flex items-center px-3 py-2 text-sm font-medium rounded-lg transition-colors',
                      isActive
                        ? 'bg-prometheus-600/20 text-prometheus-400 border-l-2 border-prometheus-500'
                        : 'text-gray-300 hover:bg-gray-700 hover:text-white'
                    )
                  }
                >
                  <item.icon className="mr-3 h-5 w-5 flex-shrink-0" />
                  {item.name}
                </NavLink>
              ))}
            </nav>
          </div>
          
          {/* System Status */}
          <div className="flex-shrink-0 p-4 border-t border-gray-700">
            <div className="flex items-center">
              <div className="h-3 w-3 rounded-full bg-green-400 animate-pulse"></div>
              <span className="ml-2 text-sm text-gray-400">System Healthy</span>
            </div>
          </div>
        </div>
      </div>
      
      {/* Main Content */}
      <div className="flex flex-1 flex-col overflow-hidden">
        {/* Top Header */}
        <header className="bg-gray-800 border-b border-gray-700">
          <div className="flex h-16 items-center justify-between px-6">
            <h2 className="text-xl font-semibold text-white">
              Security Operations Center
            </h2>
            
            <div className="flex items-center gap-4">
              {/* Notifications */}
              <button className="relative p-2 text-gray-400 hover:text-white rounded-lg hover:bg-gray-700">
                <BellIcon className="h-6 w-6" />
                <span className="absolute top-1 right-1 h-2 w-2 rounded-full bg-prometheus-500"></span>
              </button>
              
              {/* User Menu */}
              <div className="flex items-center gap-3">
                <div className="text-right">
                  <p className="text-sm font-medium text-white">Admin User</p>
                  <p className="text-xs text-gray-400">OEM Security Team</p>
                </div>
                <div className="h-10 w-10 rounded-full bg-prometheus-600 flex items-center justify-center">
                  <span className="text-white font-medium">A</span>
                </div>
              </div>
            </div>
          </div>
        </header>
        
        {/* Page Content */}
        <main className="flex-1 overflow-y-auto bg-gray-900 p-6">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
