import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { MagnifyingGlassIcon, FunnelIcon } from '@heroicons/react/24/outline'
import clsx from 'clsx'

const fetchAuditLogs = async () => {
  return Array.from({ length: 20 }, (_, i) => ({
    id: `req-${String(i + 1).padStart(6, '0')}`,
    timestamp: new Date(Date.now() - i * 5 * 60000).toISOString(),
    user: `user-${Math.floor(Math.random() * 100)}`,
    tenant: ['OEM Main', 'Tier-1 Supplier A', 'Tier-1 Supplier B', 'Tier-2 Supplier C'][Math.floor(Math.random() * 4)],
    action: ['allow', 'block', 'sanitize'][Math.floor(Math.random() * 3)],
    threat_level: ['none', 'low', 'medium', 'high', 'critical'][Math.floor(Math.random() * 5)],
    triggered_policies: Math.random() > 0.5 ? ['POL-001', 'POL-002'] : [],
    processing_time: Math.floor(Math.random() * 200) + 50,
  }))
}

const actionColors = {
  allow: 'bg-green-500/20 text-green-400',
  block: 'bg-red-500/20 text-red-400',
  sanitize: 'bg-yellow-500/20 text-yellow-400',
}

const threatColors = {
  none: 'text-green-400',
  low: 'text-lime-400',
  medium: 'text-yellow-400',
  high: 'text-orange-400',
  critical: 'text-red-400',
}

export default function Audit() {
  const [searchQuery, setSearchQuery] = useState('')
  
  const { data: logs, isLoading } = useQuery({
    queryKey: ['auditLogs'],
    queryFn: fetchAuditLogs,
    refetchInterval: 30000,
  })

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Audit Logs</h1>
          <p className="text-gray-400 mt-1">Complete audit trail for compliance and forensics</p>
        </div>
        <button className="btn btn-secondary flex items-center gap-2">
          Export Logs
        </button>
      </div>

      {/* Search and Filters */}
      <div className="flex gap-4">
        <div className="flex-1 relative">
          <MagnifyingGlassIcon className="absolute left-3 top-1/2 -translate-y-1/2 h-5 w-5 text-gray-400" />
          <input
            type="text"
            placeholder="Search by request ID, user, or tenant..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full pl-10 pr-4 py-2 bg-gray-800 border border-gray-700 rounded-lg text-white placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-prometheus-500"
          />
        </div>
        <button className="btn btn-secondary flex items-center gap-2">
          <FunnelIcon className="h-5 w-5" />
          Filters
        </button>
      </div>

      {/* Logs Table */}
      <div className="card overflow-hidden">
        <table className="w-full">
          <thead className="bg-gray-800/50">
            <tr>
              <th className="px-6 py-4 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                Request ID
              </th>
              <th className="px-6 py-4 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                Timestamp
              </th>
              <th className="px-6 py-4 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                User / Tenant
              </th>
              <th className="px-6 py-4 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                Action
              </th>
              <th className="px-6 py-4 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                Threat Level
              </th>
              <th className="px-6 py-4 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                Policies
              </th>
              <th className="px-6 py-4 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                Latency
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-700">
            {isLoading ? (
              <tr>
                <td colSpan={7} className="px-6 py-8 text-center text-gray-400">
                  Loading audit logs...
                </td>
              </tr>
            ) : logs?.map((log) => (
              <tr key={log.id} className="hover:bg-gray-800/30 cursor-pointer">
                <td className="px-6 py-4">
                  <span className="font-mono text-sm text-prometheus-400">{log.id}</span>
                </td>
                <td className="px-6 py-4 text-sm text-gray-400">
                  {new Date(log.timestamp).toLocaleString()}
                </td>
                <td className="px-6 py-4">
                  <div>
                    <p className="text-sm text-white">{log.user}</p>
                    <p className="text-xs text-gray-500">{log.tenant}</p>
                  </div>
                </td>
                <td className="px-6 py-4">
                  <span className={clsx(
                    'px-2 py-1 rounded-full text-xs font-medium',
                    actionColors[log.action as keyof typeof actionColors]
                  )}>
                    {log.action}
                  </span>
                </td>
                <td className="px-6 py-4">
                  <span className={clsx(
                    'text-sm font-medium',
                    threatColors[log.threat_level as keyof typeof threatColors]
                  )}>
                    {log.threat_level}
                  </span>
                </td>
                <td className="px-6 py-4">
                  {log.triggered_policies.length > 0 ? (
                    <div className="flex gap-1">
                      {log.triggered_policies.map((p) => (
                        <span key={p} className="px-2 py-0.5 bg-gray-700 rounded text-xs text-gray-300">
                          {p}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <span className="text-gray-500 text-sm">—</span>
                  )}
                </td>
                <td className="px-6 py-4 text-sm text-gray-400">
                  {log.processing_time}ms
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      <div className="flex items-center justify-between">
        <p className="text-sm text-gray-400">
          Showing 1-20 of 1,234 entries
        </p>
        <div className="flex gap-2">
          <button className="btn btn-secondary text-sm" disabled>Previous</button>
          <button className="btn btn-secondary text-sm">Next</button>
        </div>
      </div>
    </div>
  )
}
