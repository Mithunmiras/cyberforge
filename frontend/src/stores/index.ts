import { create } from 'zustand'
import { persist } from 'zustand/middleware'

interface AuthState {
  token: string | null
  user: {
    id: string
    email: string
    name: string
    role: string
    tenant_id: string
  } | null
  isAuthenticated: boolean
  login: (token: string, user: AuthState['user']) => void
  logout: () => void
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set) => ({
      token: null,
      user: null,
      isAuthenticated: false,
      login: (token, user) =>
        set({
          token,
          user,
          isAuthenticated: true,
        }),
      logout: () =>
        set({
          token: null,
          user: null,
          isAuthenticated: false,
        }),
    }),
    {
      name: 'prometheus-auth',
    }
  )
)

interface NotificationState {
  notifications: Array<{
    id: string
    type: 'info' | 'success' | 'warning' | 'error'
    title: string
    message: string
    timestamp: Date
    read: boolean
  }>
  addNotification: (notification: Omit<NotificationState['notifications'][0], 'id' | 'timestamp' | 'read'>) => void
  markAsRead: (id: string) => void
  clearAll: () => void
}

export const useNotificationStore = create<NotificationState>((set) => ({
  notifications: [],
  addNotification: (notification) =>
    set((state) => ({
      notifications: [
        {
          ...notification,
          id: Math.random().toString(36).substr(2, 9),
          timestamp: new Date(),
          read: false,
        },
        ...state.notifications,
      ].slice(0, 50), // Keep last 50 notifications
    })),
  markAsRead: (id) =>
    set((state) => ({
      notifications: state.notifications.map((n) =>
        n.id === id ? { ...n, read: true } : n
      ),
    })),
  clearAll: () => set({ notifications: [] }),
}))

interface SettingsState {
  theme: 'dark' | 'light'
  refreshInterval: number
  enableSounds: boolean
  enableDesktopNotifications: boolean
  setTheme: (theme: 'dark' | 'light') => void
  setRefreshInterval: (interval: number) => void
  toggleSounds: () => void
  toggleDesktopNotifications: () => void
}

export const useSettingsStore = create<SettingsState>()(
  persist(
    (set) => ({
      theme: 'dark',
      refreshInterval: 30000,
      enableSounds: true,
      enableDesktopNotifications: true,
      setTheme: (theme) => set({ theme }),
      setRefreshInterval: (refreshInterval) => set({ refreshInterval }),
      toggleSounds: () => set((state) => ({ enableSounds: !state.enableSounds })),
      toggleDesktopNotifications: () =>
        set((state) => ({ enableDesktopNotifications: !state.enableDesktopNotifications })),
    }),
    {
      name: 'prometheus-settings',
    }
  )
)

interface ThreatFilterState {
  severityFilter: string[]
  typeFilter: string[]
  statusFilter: string[]
  timeRange: '1h' | '6h' | '24h' | '7d' | '30d'
  setSeverityFilter: (filter: string[]) => void
  setTypeFilter: (filter: string[]) => void
  setStatusFilter: (filter: string[]) => void
  setTimeRange: (range: ThreatFilterState['timeRange']) => void
  clearFilters: () => void
}

export const useThreatFilterStore = create<ThreatFilterState>((set) => ({
  severityFilter: [],
  typeFilter: [],
  statusFilter: [],
  timeRange: '24h',
  setSeverityFilter: (severityFilter) => set({ severityFilter }),
  setTypeFilter: (typeFilter) => set({ typeFilter }),
  setStatusFilter: (statusFilter) => set({ statusFilter }),
  setTimeRange: (timeRange) => set({ timeRange }),
  clearFilters: () =>
    set({
      severityFilter: [],
      typeFilter: [],
      statusFilter: [],
    }),
}))
