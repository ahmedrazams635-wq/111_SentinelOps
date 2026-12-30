import axios, { AxiosError, type InternalAxiosRequestConfig } from 'axios'
import { API_BASE } from './config'
import { endSession, getAccessToken, refreshSession, touchActivity } from './tokens'

export const http = axios.create({ baseURL: `${API_BASE}/api/v1`, timeout: 20000 })

http.interceptors.request.use((config) => {
  const token = getAccessToken()
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

type Retriable = InternalAxiosRequestConfig & { retried?: boolean }

http.interceptors.response.use(undefined, async (error: AxiosError) => {
  const config = error.config as Retriable | undefined
  if (error.response?.status !== 401 || !config || config.url?.startsWith('/auth/login')) throw error
  if (config.retried) {
    endSession()
    throw error
  }
  config.retried = true
  try {
    await refreshSession()
  } catch {
    throw error
  }
  return http(config)
})

export interface ApiError {
  status: number
  code: string
  message: string
  fields: string[]
}

export function apiError(error: unknown): ApiError {
  if (axios.isAxiosError(error)) {
    const res = error.response
    if (!res) return { status: 0, code: 'network', message: 'Cannot reach the SentinelOps API.', fields: [] }
    const body = (res.data as { error?: { code?: string; message?: string; details?: unknown } })?.error
    const fields = Array.isArray(body?.details)
      ? (body.details as { field?: string; message?: string }[]).map((d) => `${d.field ?? ''}: ${d.message ?? ''}`)
      : []
    let message = body?.message ?? `Request failed (${res.status})`
    if (res.status === 429) {
      const wait = res.headers['retry-after']
      message = `Rate limit reached.${wait ? ` Try again in ${wait} seconds.` : ''}`
    }
    return { status: res.status, code: body?.code ?? 'error', message, fields }
  }
  return { status: 0, code: 'error', message: 'Unexpected error', fields: [] }
}

/** GET helper: drops empty filter values. Reads never count as user activity, so polling cannot defeat the idle limit. */
export async function get<T>(url: string, params?: Record<string, unknown>): Promise<T> {
  const clean = params && Object.fromEntries(Object.entries(params).filter(([, v]) => v !== '' && v !== undefined && v !== null))
  return (await http.get<T>(url, { params: clean })).data
}

export async function send<T>(method: 'post' | 'patch' | 'put' | 'delete', url: string, body?: unknown): Promise<T> {
  touchActivity()
  return (await http.request<T>({ method, url, data: body })).data
}
