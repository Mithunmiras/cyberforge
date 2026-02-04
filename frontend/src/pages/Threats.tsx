import { useQuery } from '@tanstack/react-query'
import { ExclamationTriangleIcon, ShieldExclamationIcon } from '@heroicons/react/24/outline'
import clsx from 'clsx'

const fetchActiveThreats = async () => {
  return [
    {
      id: 'threat-001',
      type: 'Prompt Injection',
      severity: 'critical',
      tenant: 'Tier-2 Supplier C',
      detected_at: new Date(Date.now() - 15 * 60000).toISOString(),
      status: 'active',
      description: 'Detected attempt to override system instructions',
      affected_requests: 3,
    },
    {
      id: 'threat-002',
      type: 'Data Exfiltration',
      severity: 'high',
      tenant: 'Tier-1 Supplier A',
      detected_at: new Date(Date.now() - 45 * 60000).toISOString(),
      status: 'investigating',
      description: 'Suspicious pattern suggesting data extraction attempt',
      affected_requests: 7,
    },
    {
      id: 'threat-003',
      type: 'Policy Bypass',
      severity: 'medium',
      tenant: 'Tier-2 Supplier D',
      detected_at: new Date(Date.now() - 120 * 60000).toISOString(),
      status: 'mitigated',
      description: 'Attempted to access restricted data classification',
      affected_requests: 2,
    },
  ]
}

const severityColors = {
  critical: 'bg-red-500/20 text-red-400 border-red-500/30',
  high: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
  medium: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/30',
  low: 'bg-blue-500/20 text-blue-400 border-blue-500/30',
}

const statusColors = {
  active: 'bg-red-500',
  investigating: 'bg-yellow-500',
  mitigated: 'bg-green-500',
}

export default function Threats() {
  const { data: threats, isLoading } = useQuery({
    queryKey: ['activeThreats'],
    queryFn: fetchActiveThreats,
    refetchInterval: 10000,
  })

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Active Threats</h1>
          <p className="text-gray-400 mt-1">Real-time security threat monitoring</p>
        </div>
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2">
            <span className="h-2 w-2 rounded-full bg-red-500 animate-pulse"></span>
            <span className="text-sm text-gray-400">{threats?.filter(t => t.status === 'active').length ?? 0} Active</span>
          </div>
        </div>
      </div>

      {/* Alert Banner */}
      {threats?.some(t => t.severity === 'critical' && t.status === 'active') && (
        <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-4 flex items-center gap-4">
          <ExclamationTriangleIcon className="h-8 w-8 text-red-400" />
          <div>
            <h3 className="font-semibold text-red-400">Critical Threat Detected</h3>
            <p className="text-sm text-gray-400">Immediate attention required. Active critical threats in the system.</p>
          </div>
        </div>
      )}

      {/* Threats List */}
      <div className="space-y-4">
        {isLoading ? (
          <div className="text-center py-8 text-gray-400">Loading threats...</div>
        ) : threats?.length === 0 ? (
          <div className="card p-8 text-center">
            <ShieldExclamationIcon className="h-12 w-12 text-green-400 mx-auto mb-4" />
            <h3 className="text-lg font-semibold text-white">No Active Threats</h3>
            <p className="text-gray-400">All systems are operating normally.</p>
          </div>
        ) : (
          threats?.map((threat) => (
            <div key={threat.id} className="card">
              <div className="p-6">
                <div className="flex items-start justify-between">
                  <div className="flex items-start gap-4">
                    <div className={clsx(
                      'p-3 rounded-lg',
                      threat.severity === 'critical' ? 'bg-red-500/20' : 
                      threat.severity === 'high' ? 'bg-orange-500/20' : 'bg-yellow-500/20'
                    )}>
                      <ShieldExclamationIcon className={clsx(
                        'h-6 w-6',
                        threat.severity === 'critical' ? 'text-red-400' : 
                        threat.severity === 'high' ? 'text-orange-400' : 'text-yellow-400'
                      )} />
                    </div>
                    <div>
                      <div className="flex items-center gap-3">
                        <h3 className="font-semibold text-white">{threat.type}</h3>
                        <span className={clsx(
                          'px-2 py-0.5 rounded-full text-xs font-medium border',
                          severityColors[threat.severity as keyof typeof severityColors]
                        )}>
                          {threat.severity.toUpperCase()}
                        </span>
                        <span className="flex items-center gap-1.5">
                          <span className={clsx(
                            'h-2 w-2 rounded-full',
                            statusColors[threat.status as keyof typeof statusColors]
                          )}></span>
                          <span className="text-xs text-gray-400 capitalize">{threat.status}</span>
                        </span>
                      </div>
                      <p className="text-gray-400 mt-1">{threat.description}</p>
                      <div className="flex items-center gap-4 mt-3 text-sm text-gray-500">
                        <span>Tenant: {threat.tenant}</span>
                        <span>•</span>
                        <span>Affected: {threat.affected_requests} requests</span>
                        <span>•</span>
                        <span>Detected: {new Date(threat.detected_at).toLocaleTimeString()}</span>
                      </div>
                    </div>
                  </div>
                  <div className="flex gap-2">
                    <button className="btn btn-secondary text-sm">View Details</button>
                    {threat.status !== 'mitigated' && (
                      <button className="btn btn-primary text-sm">Mitigate</button>
                    )}
                  </div>
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  )
}
