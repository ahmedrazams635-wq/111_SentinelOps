/**
 * In-memory stand-in for the SentinelOps API, installed as the axios adapter so the real client,
 * interceptors and token handling run. These tests prove UI behaviour, not backend integration.
 */
import { render } from '@testing-library/react'
import axios, { AxiosError, type InternalAxiosRequestConfig } from 'axios'
import { MemoryRouter } from 'react-router'
import App from '../App'
import { http } from '../api/client'
import { API_BASE } from '../api/config'
import { clearTokens } from '../api/tokens'
import { Providers, makeQueryClient } from '../Providers'

export interface Call { method: string; path: string; params: Record<string, unknown>; body: any; auth: string | null }
type Reply = [number, unknown]
type Handler = (call: Call) => Reply | unknown

const READ = ['events:read', 'sources:read', 'rules:read', 'detections:read', 'alerts:read', 'incidents:read', 'analytics:read']
const ANALYST = [...READ, 'events:raw', 'alerts:manage', 'incidents:write']
export const PERMISSIONS = {
  read_only: READ,
  soc_analyst: ANALYST,
  incident_responder: [...ANALYST, 'incidents:close'],
  security_admin: [...ANALYST, 'incidents:close', 'events:manage', 'sources:manage', 'rules:manage', 'users:manage', 'audit:read'],
}
export type Role = keyof typeof PERMISSIONS

export const reply = (status: number, data: unknown = {}) => ({ __reply: [status, data] as Reply })
export const failure = (status: number, message: string) => reply(status, { error: { code: 'x', message, details: [] } })
export const page = <T,>(items: T[], total = items.length, n = 1) => ({ items, total, page: n, page_size: 25 })

export const user = (role: Role) => ({ id: 'u-1', email: 'user@example.com', full_name: 'Test User', role, permissions: PERMISSIONS[role] })

export function fakeApi(role: Role, routes: Record<string, Handler | object> = {}) {
  const calls: Call[] = []
  const defaults: Record<string, Handler | object> = {
    'POST /auth/refresh': { access_token: 'access-2', refresh_token: 'refresh-2' },
    'GET /auth/me': user(role),
    'POST /auth/logout': reply(204),
    'GET /users/assignees': [{ id: 'u-1', full_name: 'Test User', role }],
  }
  const adapter = async (config: InternalAxiosRequestConfig) => {
    const url = (config.url ?? '').replace(`${API_BASE}/api/v1`, '')
    const call: Call = {
      method: (config.method ?? 'get').toUpperCase(), path: url, params: config.params ?? {},
      body: config.data ? JSON.parse(config.data) : undefined, auth: (config.headers.Authorization as string) ?? null,
    }
    calls.push(call)
    const route = routes[`${call.method} ${url}`] ?? defaults[`${call.method} ${url}`]
    let result: unknown = typeof route === 'function' ? (route as Handler)(call) : route
    // Unlisted reads answer as an empty collection so pages render.
    if (result === undefined) result = call.method === 'GET' ? page([]) : reply(500)
    const [status, data] = (result as { __reply?: Reply }).__reply ?? [200, result]
    const response = { data, status, statusText: String(status), headers: {}, config, request: {} }
    if (status >= 400) throw new AxiosError(`HTTP ${status}`, 'ERR_BAD_REQUEST', config, {}, response)
    return response
  }
  axios.defaults.adapter = adapter
  http.defaults.adapter = adapter
  return { calls, of: (key: string) => calls.filter((c) => `${c.method} ${c.path}` === key) }
}

/** Renders the whole app at a path, with a stored session unless signedIn is false. */
export function renderApp(path: string, { signedIn = true, idleFor = 0 } = {}) {
  clearTokens()
  if (signedIn) {
    localStorage.setItem('so.rt', 'refresh-1')
    localStorage.setItem('so.at', String(Date.now() - idleFor))
  }
  const client = makeQueryClient()
  client.setDefaultOptions({ queries: { retry: false } })
  return render(
    <Providers client={client}>
      <MemoryRouter initialEntries={[path]}><App /></MemoryRouter>
    </Providers>,
  )
}
