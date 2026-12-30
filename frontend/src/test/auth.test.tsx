import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { apiError, get } from '../api/client'
import { IDLE_LIMIT_MS, getAccessToken, refreshSession } from '../api/tokens'
import { failure, fakeApi, page, renderApp, reply, user } from './api'

describe('authentication', () => {
  it('redirects a protected route to sign-in, then returns there after signing in', async () => {
    const api = fakeApi('soc_analyst', { 'POST /auth/login': { access_token: 'access-1', refresh_token: 'refresh-1' } })
    renderApp('/alerts', { signedIn: false })
    await userEvent.type(await screen.findByLabelText('Email'), 'user@example.com')
    await userEvent.type(screen.getByLabelText('Password'), 'a-long-password-1A')
    expect(api.of('GET /alerts')).toHaveLength(0)
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('heading', { name: 'Alert Queue' })).toBeInTheDocument()
    expect(api.of('GET /auth/me')[0].auth).toBe('Bearer access-1')
    expect(Object.values(localStorage)).not.toContain('access-1')
  })

  it('validates the form before calling the API', async () => {
    const api = fakeApi('soc_analyst')
    renderApp('/login', { signedIn: false })
    await userEvent.click(await screen.findByRole('button', { name: 'Sign in' }))
    expect(await screen.findByText('Email is required')).toBeInTheDocument()
    expect(screen.getByText('Password is required')).toBeInTheDocument()
    expect(api.calls).toHaveLength(0)
  })

  it('shows the server message for wrong credentials and clears the password', async () => {
    fakeApi('soc_analyst', { 'POST /auth/login': failure(401, 'Invalid email or password') })
    renderApp('/login', { signedIn: false })
    await userEvent.type(await screen.findByLabelText('Email'), 'user@example.com')
    await userEvent.type(screen.getByLabelText('Password'), 'wrong')
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByText(/Invalid email or password/)).toBeInTheDocument()
    expect(screen.getByLabelText('Password')).toHaveValue('')
  })

  it('refreshes once and retries when an access token has expired', async () => {
    let expired = true
    const api = fakeApi('soc_analyst', { 'GET /alerts': () => (expired ? ((expired = false), failure(401, 'expired')) : page([])) })
    renderApp('/alerts')
    expect(await screen.findByText('No alerts match these filters.')).toBeInTheDocument()
    expect(api.of('GET /alerts')).toHaveLength(2)
    expect(api.of('POST /auth/refresh')).toHaveLength(2) // session restore, then the retry
    expect(localStorage.getItem('so.rt')).toBe('refresh-2')
  })

  it('shares one refresh between concurrent callers so the rotated token is never replayed', async () => {
    const api = fakeApi('soc_analyst')
    localStorage.setItem('so.rt', 'refresh-1')
    await Promise.all([refreshSession(), refreshSession(), refreshSession()])
    expect(api.of('POST /auth/refresh')).toHaveLength(1)
    expect(getAccessToken()).toBe('access-2')
  })

  it('returns to sign-in when the refresh token is rejected', async () => {
    fakeApi('soc_analyst', { 'POST /auth/refresh': failure(401, 'Session revoked') })
    renderApp('/alerts')
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument()
    expect(localStorage.getItem('so.rt')).toBeNull()
  })

  it('keeps the session and offers a retry when the API is unavailable', async () => {
    let down = true
    fakeApi('soc_analyst', { 'POST /auth/refresh': () => (down ? failure(503, 'down') : { access_token: 'a', refresh_token: 'r' }) })
    renderApp('/alerts')
    expect(await screen.findByText(/Your session is kept/)).toBeInTheDocument()
    expect(localStorage.getItem('so.rt')).toBe('refresh-1')
    down = false
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByRole('heading', { name: 'Alert Queue' })).toBeInTheDocument()
  })

  it('does not resume a session idle past the limit', async () => {
    const api = fakeApi('soc_analyst')
    renderApp('/alerts', { idleFor: IDLE_LIMIT_MS + 1000 })
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument()
    expect(api.of('POST /auth/refresh')).toHaveLength(0)
    expect(localStorage.getItem('so.rt')).toBeNull()
  })

  it('signs out on request', async () => {
    const api = fakeApi('soc_analyst')
    renderApp('/alerts')
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }))
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument()
    expect(api.of('POST /auth/logout')).toHaveLength(1)
    expect(localStorage.getItem('so.rt')).toBeNull()
  })
})

describe('role-aware rendering', () => {
  it('hides admin navigation and pages from an analyst', async () => {
    const api = fakeApi('soc_analyst')
    renderApp('/users')
    expect(await screen.findByText('Your role does not permit this page.')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Users' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Audit Log' })).not.toBeInTheDocument()
    expect(api.of('GET /users')).toHaveLength(0)
  })

  it('shows user management to an administrator', async () => {
    fakeApi('security_admin', { 'GET /users': page([{ ...user('soc_analyst'), is_active: true, locked_until: null, last_login_at: null, created_at: '2026-12-30T00:00:00Z' }]) })
    renderApp('/users')
    expect(await screen.findByRole('button', { name: 'Create user' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Audit Log' })).toBeInTheDocument()
  })
})

describe('API failure handling', () => {
  it('shows an error with a retry that recovers', async () => {
    let fail = true
    fakeApi('soc_analyst', { 'GET /alerts': () => (fail ? failure(500, 'Internal error') : page([])) })
    renderApp('/alerts')
    expect(await screen.findByText('Internal error')).toBeInTheDocument()
    fail = false
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('No alerts match these filters.')).toBeInTheDocument()
  })

  it('labels a server-side denial and offers no retry', async () => {
    fakeApi('soc_analyst', { 'GET /incidents': failure(403, 'Insufficient permissions') })
    renderApp('/incidents')
    expect(await screen.findByText(/Access denied/)).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Retry' })).not.toBeInTheDocument())
  })

  it('explains rate limiting and unreachable servers', async () => {
    fakeApi('soc_analyst', { 'GET /x': reply(429) })
    await expect(get('/x').catch((e) => apiError(e).message)).resolves.toBe('Rate limit reached.')
    expect(apiError(new Error('boom')).message).toBe('Unexpected error')
  })
})
