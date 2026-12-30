import { useQueryClient } from '@tanstack/react-query'
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { get, http, send } from '../api/client'
import { USER_KEY, clearTokens, endSession, hasStoredSession, idleExpired, onSessionEnd, refreshSession, storeTokens, touchActivity } from '../api/tokens'
import type { Me, TokenPair } from '../api/types'

interface Auth {
  status: 'loading' | 'in' | 'out' | 'offline'
  me: Me | null
  can: (permission: string) => boolean
  login: (email: string, password: string) => Promise<void>
  logout: () => Promise<void>
  retry: () => void
}

export const AuthContext = createContext<Auth | null>(null)
export function useAuth() {
  const value = useContext(AuthContext)
  if (!value) throw new Error('AuthProvider missing')
  return value
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<Auth['status']>('loading')
  const [me, setMe] = useState<Me | null>(null)
  const queries = useQueryClient()

  const drop = useCallback(() => {
    queries.clear() // never show one user's cached data to the next
    setMe(null)
    setStatus('out')
  }, [queries])

  const loadMe = useCallback(async () => {
    const user = await get<Me>('/auth/me')
    localStorage.setItem(USER_KEY, user.id)
    setMe(user)
    setStatus('in')
  }, [])

  const restore = useCallback(async () => {
    if (!hasStoredSession() || idleExpired()) {
      clearTokens()
      return drop()
    }
    setStatus('loading')
    try {
      await refreshSession()
      await loadMe()
    } catch {
      if (hasStoredSession()) setStatus('offline')
      else drop()
    }
  }, [drop, loadMe])

  useEffect(() => onSessionEnd(drop), [drop])
  useEffect(() => void restore(), [restore])

  // Another tab signed out or signed in as someone else.
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === USER_KEY && e.oldValue !== e.newValue) {
        if (!e.newValue) endSession()
        else if (me && e.newValue !== me.id) window.location.reload()
      }
    }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [me])

  // Permissions can change server-side; re-read them periodically. Also enforce the idle limit.
  useEffect(() => {
    if (status !== 'in') return
    const activity = () => { if (idleExpired()) void http.post('/auth/logout').catch(() => {}).finally(endSession); else touchActivity() }
    const timer = setInterval(() => {
      if (idleExpired()) void http.post('/auth/logout').catch(() => {}).finally(endSession)
      else void http.get<Me>('/auth/me').then((r) => setMe(r.data)).catch(() => {})
    }, 60000)
    window.addEventListener('pointerdown', activity)
    window.addEventListener('keydown', activity)
    window.addEventListener('wheel', activity, { passive: true })
    return () => { clearInterval(timer); window.removeEventListener('pointerdown', activity); window.removeEventListener('keydown', activity); window.removeEventListener('wheel', activity) }
  }, [status])

  const value = useMemo<Auth>(() => ({
    status,
    me,
    can: (p) => me?.permissions.includes(p) ?? false,
    login: async (email, password) => {
      const pair = await send<TokenPair>('post', '/auth/login', { email, password })
      queries.clear()
      storeTokens(pair)
      touchActivity()
      await loadMe()
    },
    logout: async () => {
      try {
        await http.post('/auth/logout')
      } finally {
        endSession()
      }
    },
    retry: () => void restore(),
  }), [status, me, queries, loadMe, restore])

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}
