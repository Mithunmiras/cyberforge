import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { PlusIcon, PencilIcon, TrashIcon } from '@heroicons/react/24/outline'
import clsx from 'clsx'

const fetchPolicies = async () => {
  return [
    {
      id: 'POL-001',
      name: 'IP Protection - Manufacturing',
      type: 'security',
      enforcement: 'block',
      priority: 1,
      active: true,
      triggers_24h: 45,
    },
    {
      id: 'POL-002',
      name: 'Data Classification Enforcement',
      type: 'access_control',
      enforcement: 'block',
      priority: 2,
      active: true,
      triggers_24h: 23,
    },
    {
      id: 'POL-003',
      name: 'Tier-2 Supplier Restrictions',
      type: 'access_control',
      enforcement: 'block',
      priority: 3,
      active: true,
      triggers_24h: 12,
    },
    {
      id: 'POL-004',
      name: 'Personal Data Protection',
      type: 'privacy',
      enforcement: 'sanitize',
      priority: 4,
      active: true,
      triggers_24h: 67,
    },
    {
      id: 'POL-005',
      name: 'Export Control Compliance',
      type: 'compliance',
      enforcement: 'block',
      priority: 5,
      active: true,
      triggers_24h: 3,
    },
  ]
}

const typeColors = {
  security: 'bg-red-500/20 text-red-400',
  access_control: 'bg-blue-500/20 text-blue-400',
  privacy: 'bg-purple-500/20 text-purple-400',
  compliance: 'bg-green-500/20 text-green-400',
}

const enforcementColors = {
  block: 'bg-red-500/20 text-red-400',
  sanitize: 'bg-yellow-500/20 text-yellow-400',
  allow: 'bg-green-500/20 text-green-400',
}

export default function Policies() {
  const [filter, setFilter] = useState('all')
  
  const { data: policies, isLoading } = useQuery({
    queryKey: ['policies'],
    queryFn: fetchPolicies,
  })

  const filteredPolicies = policies?.filter(p => 
    filter === 'all' || p.type === filter
  )

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Policy Management</h1>
          <p className="text-gray-400 mt-1">Configure and manage OEM governance policies</p>
        </div>
        <button className="btn btn-primary flex items-center gap-2">
          <PlusIcon className="h-5 w-5" />
          Create Policy
        </button>
      </div>

      {/* Filters */}
      <div className="flex gap-2">
        {['all', 'security', 'access_control', 'privacy', 'compliance'].map((type) => (
          <button
            key={type}
            onClick={() => setFilter(type)}
            className={clsx(
              'px-4 py-2 rounded-lg text-sm font-medium transition-colors',
              filter === type 
                ? 'bg-prometheus-600 text-white' 
                : 'bg-gray-800 text-gray-400 hover:bg-gray-700'
            )}
          >
            {type === 'all' ? 'All Policies' : type.replace('_', ' ').replace(/\b\w/g, l => l.toUpperCase())}
          </button>
        ))}
      </div>

      {/* Policies Table */}
      <div className="card overflow-hidden">
        <table className="w-full">
          <thead className="bg-gray-800/50">
            <tr>
              <th className="px-6 py-4 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                Policy
              </th>
              <th className="px-6 py-4 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                Type
              </th>
              <th className="px-6 py-4 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                Enforcement
              </th>
              <th className="px-6 py-4 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                Priority
              </th>
              <th className="px-6 py-4 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                Triggers (24h)
              </th>
              <th className="px-6 py-4 text-left text-xs font-medium text-gray-400 uppercase tracking-wider">
                Status
              </th>
              <th className="px-6 py-4 text-right text-xs font-medium text-gray-400 uppercase tracking-wider">
                Actions
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-700">
            {isLoading ? (
              <tr>
                <td colSpan={7} className="px-6 py-8 text-center text-gray-400">
                  Loading policies...
                </td>
              </tr>
            ) : filteredPolicies?.map((policy) => (
              <tr key={policy.id} className="hover:bg-gray-800/30">
                <td className="px-6 py-4">
                  <div>
                    <p className="font-medium text-white">{policy.name}</p>
                    <p className="text-sm text-gray-500">{policy.id}</p>
                  </div>
                </td>
                <td className="px-6 py-4">
                  <span className={clsx(
                    'px-2 py-1 rounded-full text-xs font-medium',
                    typeColors[policy.type as keyof typeof typeColors]
                  )}>
                    {policy.type.replace('_', ' ')}
                  </span>
                </td>
                <td className="px-6 py-4">
                  <span className={clsx(
                    'px-2 py-1 rounded-full text-xs font-medium',
                    enforcementColors[policy.enforcement as keyof typeof enforcementColors]
                  )}>
                    {policy.enforcement}
                  </span>
                </td>
                <td className="px-6 py-4 text-gray-300">
                  {policy.priority}
                </td>
                <td className="px-6 py-4 text-gray-300">
                  {policy.triggers_24h}
                </td>
                <td className="px-6 py-4">
                  <span className={clsx(
                    'px-2 py-1 rounded-full text-xs font-medium',
                    policy.active ? 'bg-green-500/20 text-green-400' : 'bg-gray-500/20 text-gray-400'
                  )}>
                    {policy.active ? 'Active' : 'Inactive'}
                  </span>
                </td>
                <td className="px-6 py-4 text-right">
                  <div className="flex justify-end gap-2">
                    <button className="p-2 text-gray-400 hover:text-white hover:bg-gray-700 rounded-lg">
                      <PencilIcon className="h-4 w-4" />
                    </button>
                    <button className="p-2 text-gray-400 hover:text-red-400 hover:bg-gray-700 rounded-lg">
                      <TrashIcon className="h-4 w-4" />
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
