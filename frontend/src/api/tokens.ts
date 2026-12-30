/**
 * Token custody.
 * - The access token lives only in memory.
 * - The refresh token is in localStorage so every tab shares ONE rotation chain: the backend revokes the
 *   session if a rotated token is replayed, so refresh is single-flight here and serialized across tabs
 *   with the Web Locks API.
 * - A stored session idle for more than IDLE_LIMIT_MS is discarded rather than resumed.
 */
import axios from 'axios'
import { API_BASE } from './config'
import type { TokenPair } from './types'

const REFRESH = 'so.rt'
const ACTIVITY = 'so.at'
export const USER_KEY = 'so.uid'
export const IDLE_LIMIT_MS = 60 * 60 * 1000

let accessToken: string | null = null
let inflight: Promise<void> | null = null
const listeners = new Set<() => void>()

export const getAccessToken = () => accessToken
export const hasStoredSession = () => localStorage.getItem(REFRESH) !== null
export const touchActivity = () => localStorage.setItem(ACTIVITY, String(Date.now()))
export const idleExpired = () => Date.now() - Number(localStorage.getItem(ACTIVITY) ?? 0) > IDLE_LIMIT_MS
export const onSessionEnd = (fn: () => void) => {
  listeners.add(fn)
  return () => void listeners.delete(fn)
}

export function storeTokens(pair: TokenPair) {
  accessToken = pair.access_token
  localStorage.setItem(REFRESH, pair.refresh_token)
}

export function clearTokens() {
  accessToken = null
  localStorage.removeItem(REFRESH)
  localStorage.removeItem(USER_KEY)
  localStorage.removeItem(ACTIVITY)
}

export function endSession() {
  clearTokens()
  listeners.forEach((fn) => fn())
}

async function rotate(): Promise<void> {
  // Read inside the lock: another tab may have rotated while we waited.
  const refresh = localStorage.getItem(REFRESH)
  if (!refresh) {
    endSession()
    throw new Error('No session')
  }
  try {
    const { data } = await axios.post<TokenPair>(`${API_BASE}/api/v1/auth/refresh`, { refresh_token: refresh }, { timeout: 15000 })
    // Signed out while the request was in flight: do not resurrect the session.
    if (localStorage.getItem(REFRESH) !== refresh) throw new Error('Session changed')
    storeTokens(data)
  } catch (error) {
    // Only a definite rejection ends the session; outages and rate limits keep it.
    if (axios.isAxiosError(error) && (error.response?.status === 401 || error.response?.status === 422)) endSession()
    throw error
  }
}

export function refreshSession(): Promise<void> {
  inflight ??= (async () => {
    if (navigator.locks) await navigator.locks.request('so-refresh', rotate)
    else await rotate()
  })().finally(() => {
    inflight = null
  })
  return inflight
}
