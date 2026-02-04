import { useQuery } from '@tanstack/react-query'
import { 
  ShieldCheckIcon, 
  ShieldExclamationIcon, 
  NoSymbolIcon,
  AdjustmentsHorizontalIcon,
  ClockIcon,
  UserGroupIcon 
} from '@heroicons/react/24/outline'
import { 
  LineChart, 
  Line, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
} from 'recharts'
import clsx from 'clsx'

// Simulated API call - replace with actual API
const fetchMetrics = async () => {
  // In production, this would call the actual API
  return {
    total_requests: 4523,
    requests_allowed: 3845,
    requests_blocked: 226,
    requests_sanitized: 452,
    active_threats: 3,
    policy_violations_24h: 67,
    average_processing_time_ms: 127.5,
    top_threat_types: [
      { type: 'Prompt Injection', count: 45 },
      { type: 'Data Exfiltration', count: 23 },
      { type: 'Policy Bypass', count: 15 },
      { type: 'Privilege Escalation', count: 8 },
    ],
    requests_by_tenant: {
      'OEM Main': 1500,
      'Tier-1 Supplier A': 1200,
      'Tier-1 Supplier B': 900,
      'Tier-2 Supplier C': 523,
      'Tier-2 Supplier D': 400,
    },
  }
}

const fetchTimeseries = async () => {
  // Generate sample time series data
  const data = []
  const now = new Date()
  for (let i = 23; i >= 0; i--) {
    const time = new Date(now.getTime() - i * 60 * 60 * 1000)
    data.push({
      time: time.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }),
      requests: Math.floor(Math.random() * 200) + 100,
      blocked: Math.floor(Math.random() * 15) + 1,
      threat_level: Math.random() * 0.5,
    })
  }
  return data
}

const COLORS = ['#22c55e', '#f97316', '#ef4444', '#8b5cf6']

export default function Dashboard() {
  const { data: metrics } = useQuery({
    queryKey: ['metrics'],
    queryFn: fetchMetrics,
    refetchInterval: 30000,
  })

  const { data: timeseries } = useQuery({
    queryKey: ['timeseries'],
    queryFn: fetchTimeseries,
    refetchInterval: 60000,
  })

  const stats = [
    {
      name: 'Total Requests (24h)',
      value: metrics?.total_requests?.toLocaleString() ?? '—',
      icon: UserGroupIcon,
      color: 'text-blue-400',
      bgColor: 'bg-blue-500/10',
    },
    {
      name: 'Requests Allowed',
      value: metrics?.requests_allowed?.toLocaleString() ?? '—',
      icon: ShieldCheckIcon,
      color: 'text-green-400',
      bgColor: 'bg-green-500/10',
    },
    {
      name: 'Requests Blocked',
      value: metrics?.requests_blocked?.toLocaleString() ?? '—',
      icon: NoSymbolIcon,
      color: 'text-red-400',
      bgColor: 'bg-red-500/10',
    },
    {
      name: 'Requests Sanitized',
      value: metrics?.requests_sanitized?.toLocaleString() ?? '—',
      icon: AdjustmentsHorizontalIcon,
      color: 'text-yellow-400',
      bgColor: 'bg-yellow-500/10',
    },
    {
      name: 'Active Threats',
      value: metrics?.active_threats?.toString() ?? '—',
      icon: ShieldExclamationIcon,
      color: 'text-orange-400',
      bgColor: 'bg-orange-500/10',
    },
    {
      name: 'Avg Response Time',
      value: metrics ? `${metrics.average_processing_time_ms.toFixed(0)}ms` : '—',
      icon: ClockIcon,
      color: 'text-purple-400',
      bgColor: 'bg-purple-500/10',
    },
  ]

  const pieData = metrics ? [
    { name: 'Allowed', value: metrics.requests_allowed, color: '#22c55e' },
    { name: 'Blocked', value: metrics.requests_blocked, color: '#ef4444' },
    { name: 'Sanitized', value: metrics.requests_sanitized, color: '#f59e0b' },
  ] : []

  const tenantData = metrics ? Object.entries(metrics.requests_by_tenant).map(([name, value]) => ({
    name: name.replace('Supplier ', 'S'),
    requests: value,
  })) : []

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Dashboard</h1>
          <p className="text-gray-400 mt-1">Real-time AI governance monitoring</p>
        </div>
        <div className="flex items-center gap-2 text-sm text-gray-400">
          <span className="h-2 w-2 rounded-full bg-green-400 animate-pulse"></span>
          Live • Last updated: {new Date().toLocaleTimeString()}
        </div>
      </div>

      {/* Stats Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        {stats.map((stat) => (
          <div key={stat.name} className="card">
            <div className="p-4">
              <div className="flex items-center gap-3">
                <div className={clsx('p-2 rounded-lg', stat.bgColor)}>
                  <stat.icon className={clsx('h-5 w-5', stat.color)} />
                </div>
                <div>
                  <p className="text-2xl font-bold text-white">{stat.value}</p>
                  <p className="text-xs text-gray-400">{stat.name}</p>
                </div>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Request Timeline */}
        <div className="lg:col-span-2 card">
          <div className="card-header">
            <h3 className="text-lg font-semibold text-white">Request Volume (24h)</h3>
          </div>
          <div className="card-body">
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={timeseries}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                  <XAxis dataKey="time" stroke="#9ca3af" tick={{ fontSize: 12 }} />
                  <YAxis stroke="#9ca3af" tick={{ fontSize: 12 }} />
                  <Tooltip 
                    contentStyle={{ 
                      backgroundColor: '#1f2937', 
                      border: '1px solid #374151',
                      borderRadius: '8px',
                    }}
                  />
                  <Line 
                    type="monotone" 
                    dataKey="requests" 
                    stroke="#3b82f6" 
                    strokeWidth={2}
                    dot={false}
                  />
                  <Line 
                    type="monotone" 
                    dataKey="blocked" 
                    stroke="#ef4444" 
                    strokeWidth={2}
                    dot={false}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {/* Enforcement Breakdown */}
        <div className="card">
          <div className="card-header">
            <h3 className="text-lg font-semibold text-white">Enforcement Actions</h3>
          </div>
          <div className="card-body">
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={pieData}
                    cx="50%"
                    cy="50%"
                    innerRadius={60}
                    outerRadius={80}
                    paddingAngle={5}
                    dataKey="value"
                  >
                    {pieData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip 
                    contentStyle={{ 
                      backgroundColor: '#1f2937', 
                      border: '1px solid #374151',
                      borderRadius: '8px',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="flex justify-center gap-4 mt-4">
              {pieData.map((entry) => (
                <div key={entry.name} className="flex items-center gap-2">
                  <div className="h-3 w-3 rounded-full" style={{ backgroundColor: entry.color }}></div>
                  <span className="text-sm text-gray-400">{entry.name}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Bottom Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Top Threats */}
        <div className="card">
          <div className="card-header">
            <h3 className="text-lg font-semibold text-white">Top Threat Types (24h)</h3>
          </div>
          <div className="card-body">
            <div className="space-y-4">
              {metrics?.top_threat_types.map((threat, index) => (
                <div key={threat.type} className="flex items-center gap-4">
                  <span className="text-sm text-gray-400 w-4">{index + 1}</span>
                  <div className="flex-1">
                    <div className="flex justify-between mb-1">
                      <span className="text-sm text-white">{threat.type}</span>
                      <span className="text-sm text-gray-400">{threat.count}</span>
                    </div>
                    <div className="h-2 bg-gray-700 rounded-full overflow-hidden">
                      <div 
                        className="h-full rounded-full"
                        style={{ 
                          width: `${(threat.count / (metrics?.top_threat_types[0]?.count ?? 1)) * 100}%`,
                          backgroundColor: COLORS[index % COLORS.length],
                        }}
                      />
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Requests by Tenant */}
        <div className="card">
          <div className="card-header">
            <h3 className="text-lg font-semibold text-white">Requests by Tenant</h3>
          </div>
          <div className="card-body">
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={tenantData} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                  <XAxis type="number" stroke="#9ca3af" />
                  <YAxis dataKey="name" type="category" stroke="#9ca3af" width={100} />
                  <Tooltip 
                    contentStyle={{ 
                      backgroundColor: '#1f2937', 
                      border: '1px solid #374151',
                      borderRadius: '8px',
                    }}
                  />
                  <Bar dataKey="requests" fill="#3b82f6" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
