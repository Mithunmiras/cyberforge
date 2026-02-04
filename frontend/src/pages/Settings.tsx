import { useState } from 'react'
import { Switch } from '@headlessui/react'
import clsx from 'clsx'

export default function Settings() {
  const [settings, setSettings] = useState({
    enableLLMEscalation: true,
    enableOutputMonitoring: true,
    enableKillSwitch: true,
    enableAuditLogging: true,
    strictMode: false,
    rateLimitRequests: 100,
    rateLimitWindow: 60,
  })

  const toggleSetting = (key: keyof typeof settings) => {
    setSettings(prev => ({
      ...prev,
      [key]: !prev[key],
    }))
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-2xl font-bold text-white">Settings</h1>
        <p className="text-gray-400 mt-1">Configure PROMETHEUS governance settings</p>
      </div>

      {/* Feature Flags */}
      <div className="card">
        <div className="card-header">
          <h3 className="text-lg font-semibold text-white">Feature Configuration</h3>
        </div>
        <div className="card-body space-y-6">
          {[
            {
              key: 'enableLLMEscalation',
              title: 'LLM Escalation',
              description: 'Enable LLM-based intent classification for ambiguous edge cases',
            },
            {
              key: 'enableOutputMonitoring',
              title: 'Output Monitoring',
              description: 'Scan AI-generated outputs before delivery for policy violations',
            },
            {
              key: 'enableKillSwitch',
              title: 'Kill Switch',
              description: 'Block responses when critical violations are detected in output',
            },
            {
              key: 'enableAuditLogging',
              title: 'Audit Logging',
              description: 'Maintain complete audit trail of all AI interactions',
            },
            {
              key: 'strictMode',
              title: 'Strict Mode',
              description: 'Block all ambiguous requests instead of sanitizing them',
            },
          ].map((item) => (
            <div key={item.key} className="flex items-center justify-between">
              <div>
                <h4 className="font-medium text-white">{item.title}</h4>
                <p className="text-sm text-gray-400">{item.description}</p>
              </div>
              <Switch
                checked={settings[item.key as keyof typeof settings] as boolean}
                onChange={() => toggleSetting(item.key as keyof typeof settings)}
                className={clsx(
                  'relative inline-flex h-6 w-11 items-center rounded-full transition-colors',
                  settings[item.key as keyof typeof settings] ? 'bg-prometheus-600' : 'bg-gray-600'
                )}
              >
                <span
                  className={clsx(
                    'inline-block h-4 w-4 transform rounded-full bg-white transition-transform',
                    settings[item.key as keyof typeof settings] ? 'translate-x-6' : 'translate-x-1'
                  )}
                />
              </Switch>
            </div>
          ))}
        </div>
      </div>

      {/* Rate Limiting */}
      <div className="card">
        <div className="card-header">
          <h3 className="text-lg font-semibold text-white">Rate Limiting</h3>
        </div>
        <div className="card-body space-y-4">
          <div>
            <label className="block text-sm font-medium text-gray-400 mb-2">
              Requests per window
            </label>
            <input
              type="number"
              value={settings.rateLimitRequests}
              onChange={(e) => setSettings(prev => ({ ...prev, rateLimitRequests: parseInt(e.target.value) }))}
              className="w-full px-4 py-2 bg-gray-700 border border-gray-600 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-prometheus-500"
            />
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-400 mb-2">
              Window duration (seconds)
            </label>
            <input
              type="number"
              value={settings.rateLimitWindow}
              onChange={(e) => setSettings(prev => ({ ...prev, rateLimitWindow: parseInt(e.target.value) }))}
              className="w-full px-4 py-2 bg-gray-700 border border-gray-600 rounded-lg text-white focus:outline-none focus:ring-2 focus:ring-prometheus-500"
            />
          </div>
        </div>
      </div>

      {/* Save Button */}
      <div className="flex justify-end gap-4">
        <button className="btn btn-secondary">Reset to Defaults</button>
        <button className="btn btn-primary">Save Changes</button>
      </div>
    </div>
  )
}
