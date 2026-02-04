import axios from 'axios'

const api = axios.create({
  baseURL: '/api/v1',
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
})

// Request interceptor for auth
api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('prometheus_token')
    if (token) {
      config.headers.Authorization = `Bearer ${token}`
    }
    return config
  },
  (error) => Promise.reject(error)
)

// Response interceptor for error handling
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('prometheus_token')
      window.location.href = '/login'
    }
    return Promise.reject(error)
  }
)

export interface PromptRequest {
  prompt: string
  model_id: string
  context?: Record<string, unknown>
  documents?: Document[]
}

export interface Document {
  id: string
  content: string
  metadata?: Record<string, unknown>
}

export interface EnforcementDecision {
  request_id: string
  timestamp: string
  tenant_id: string
  action: 'allow' | 'block' | 'sanitize'
  threat_level: 'none' | 'low' | 'medium' | 'high' | 'critical'
  final_prompt?: string
  blocked_reason?: string
  detection_results: DetectionResult[]
  policy_violations: PolicyViolation[]
  processing_time_ms: number
  audit_trail_id: string
  explainability: Explainability
}

export interface DetectionResult {
  agent: string
  threat_detected: boolean
  threat_type?: string
  confidence: number
  details?: Record<string, unknown>
}

export interface PolicyViolation {
  policy_id: string
  policy_name: string
  severity: string
  description: string
}

export interface Explainability {
  summary: string
  factors: Factor[]
  recommendations: string[]
}

export interface Factor {
  name: string
  weight: number
  value: number
  description: string
}

// Governance API
export const governanceApi = {
  processPrompt: async (request: PromptRequest): Promise<EnforcementDecision> => {
    const response = await api.post('/governance/process', request)
    return response.data
  },

  getEnforcementDecision: async (requestId: string): Promise<EnforcementDecision> => {
    const response = await api.get(`/governance/decisions/${requestId}`)
    return response.data
  },
}

// Policies API
export interface Policy {
  id: string
  name: string
  type: string
  enforcement: string
  priority: number
  active: boolean
  rules: PolicyRule[]
  created_at: string
  updated_at: string
}

export interface PolicyRule {
  field: string
  operator: string
  value: string
  action: string
}

export const policiesApi = {
  list: async (): Promise<Policy[]> => {
    const response = await api.get('/policies')
    return response.data
  },

  get: async (id: string): Promise<Policy> => {
    const response = await api.get(`/policies/${id}`)
    return response.data
  },

  create: async (policy: Omit<Policy, 'id' | 'created_at' | 'updated_at'>): Promise<Policy> => {
    const response = await api.post('/policies', policy)
    return response.data
  },

  update: async (id: string, policy: Partial<Policy>): Promise<Policy> => {
    const response = await api.put(`/policies/${id}`, policy)
    return response.data
  },

  delete: async (id: string): Promise<void> => {
    await api.delete(`/policies/${id}`)
  },
}

// Dashboard API
export interface DashboardMetrics {
  total_requests: number
  requests_allowed: number
  requests_blocked: number
  requests_sanitized: number
  active_threats: number
  policy_violations_24h: number
  average_processing_time_ms: number
  top_threat_types: { type: string; count: number }[]
  requests_by_tenant: Record<string, number>
}

export const dashboardApi = {
  getMetrics: async (): Promise<DashboardMetrics> => {
    const response = await api.get('/dashboard/metrics')
    return response.data
  },

  getActiveThreats: async () => {
    const response = await api.get('/dashboard/active-threats')
    return response.data
  },

  getThreatTimeseries: async (hours = 24) => {
    const response = await api.get(`/dashboard/threats/timeseries?hours=${hours}`)
    return response.data
  },
}

// Audit API
export interface AuditEntry {
  id: string
  timestamp: string
  request_id: string
  user_id: string
  tenant_id: string
  action: string
  threat_level: string
  triggered_policies: string[]
  processing_time_ms: number
  details: Record<string, unknown>
}

export const auditApi = {
  list: async (params?: {
    page?: number
    limit?: number
    start_date?: string
    end_date?: string
    action?: string
    tenant_id?: string
  }): Promise<{ items: AuditEntry[]; total: number }> => {
    const response = await api.get('/audit', { params })
    return response.data
  },

  get: async (id: string): Promise<AuditEntry> => {
    const response = await api.get(`/audit/${id}`)
    return response.data
  },

  export: async (params: {
    start_date: string
    end_date: string
    format: 'json' | 'csv'
  }): Promise<Blob> => {
    const response = await api.get('/audit/export', {
      params,
      responseType: 'blob',
    })
    return response.data
  },
}

// Health API
export const healthApi = {
  check: async () => {
    const response = await api.get('/health')
    return response.data
  },

  ready: async () => {
    const response = await api.get('/health/ready')
    return response.data
  },
}

export default api
