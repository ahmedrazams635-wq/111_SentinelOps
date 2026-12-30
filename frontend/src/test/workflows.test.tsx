import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { failure, fakeApi, page, renderApp } from './api'
import { alert, alertDetail, event, incident, rule } from './fixtures'

describe('dashboard', () => {
  it('computes tiles from analytics and incident responses', async () => {
    const api = fakeApi('soc_analyst', {
      'GET /analytics/events-by-category': [{ key: 'authentication', count: 40 }, { key: 'cloud', count: 2 }],
      'GET /analytics/alerts-by-severity': [{ key: 'high', count: 7 }],
      'GET /analytics/activity': [], 'GET /analytics/detection-trends': [], 'GET /analytics/top-sources': [],
      'GET /analytics/top-rules': [], 'GET /analytics/mitre-techniques': [],
      'GET /incidents': (c) => page([], c.params.status === 'open' ? 2 : c.params.status === 'investigating' ? 1 : 0),
      'GET /alerts': page([alert()]),
    })
    renderApp('/')
    const tile = (name: string) => screen.getByText(name).closest('a')!
    await screen.findByRole('heading', { name: 'Security Operations Dashboard' })
    await waitFor(() => expect(tile('Security events')).toHaveTextContent('42'))
    expect(tile('High alerts')).toHaveTextContent('7')
    expect(tile('Critical alerts')).toHaveTextContent('0')
    await waitFor(() => expect(tile('Active incidents (now)')).toHaveTextContent('3'))
    expect(await screen.findByRole('link', { name: 'Repeated failed authentication' })).toHaveAttribute('href', '/alerts/a-1')
    expect(api.of('GET /analytics/events-by-category')[0].params.start).toMatch(/^\d{4}-\d\d-\d\dT/)
  })
})

describe('event explorer', () => {
  it('filters and paginates on the server, returning to page 1 when a filter changes', async () => {
    const api = fakeApi('soc_analyst', { 'GET /events': (c) => page([event()], 60, Number(c.params.page)) })
    renderApp('/events')
    expect(await screen.findByText('60 results · page 1 of 3')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(await screen.findByText('60 results · page 2 of 3')).toBeInTheDocument()
    await userEvent.selectOptions(screen.getByLabelText('Severity'), 'high')
    await waitFor(() => expect(api.of('GET /events').at(-1)!.params).toMatchObject({ severity: 'high', page: 1 }))
    await userEvent.type(screen.getByLabelText('User'), 'mallory{Enter}')
    await waitFor(() => expect(api.of('GET /events').at(-1)!.params).toMatchObject({ severity: 'high', username: 'mallory' }))
    expect(api.of('GET /events').at(-1)!.params).not.toHaveProperty('host')
    expect(screen.getByText('SYNTHETIC')).toBeInTheDocument()
  })

  it('falls back to the database filter when full-text search is unavailable', async () => {
    const api = fakeApi('soc_analyst', { 'GET /events/search': failure(503, 'Search unavailable'), 'GET /events': page([event()]) })
    renderApp('/events?search=failed')
    expect(await screen.findByText(/Full-text search is unavailable/)).toBeInTheDocument()
    await waitFor(() => expect(api.of('GET /events').at(-1)?.params).toMatchObject({ q: 'failed' }))
  })

  it('renders hostile event text as text and withholds raw payloads from read-only users', async () => {
    const hostile = '<img src=x onerror=alert(1)>'
    fakeApi('read_only', {
      'GET /events/e-1': { ...event({ description: hostile }), normalized: {}, raw: null, enrichment: {}, received_at: '2026-12-30T10:00:01Z', source_id: 's-1', source_type: 'auth', privileged: false, off_hours: false, processing_status: 'processed' },
    })
    const { container } = renderApp('/events/e-1')
    expect(await screen.findByText(hostile)).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()
    expect(screen.getByText('Your role does not permit viewing raw payloads.')).toBeInTheDocument()
  })
})

describe('detection management', () => {
  it('asks for confirmation before disabling a rule', async () => {
    const api = fakeApi('security_admin', { 'GET /rules': page([rule()]), 'PATCH /rules/r-1': rule({ enabled: false }) })
    renderApp('/detections')
    await userEvent.click(await screen.findByRole('button', { name: /^Disable/ }))
    expect(api.of('PATCH /rules/r-1')).toHaveLength(0)
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(api.of('PATCH /rules/r-1')[0]?.body).toEqual({ enabled: false }))
    expect(await screen.findByText(/Rule disabled/)).toBeInTheDocument()
  })

  it('shows no rule controls without rules:manage', async () => {
    fakeApi('soc_analyst', { 'GET /rules': page([rule()]) })
    renderApp('/detections')
    expect(await screen.findByText('Enabled', { selector: 'span' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Disable/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'New rule' })).not.toBeInTheDocument()
  })

  it('validates the rule form and sends typed values', async () => {
    const api = fakeApi('security_admin', { 'GET /rules/mitre-catalog': { techniques: [], tactics: [] }, 'GET /rules': page([]), 'POST /rules': rule({ id: 'r-2' }), 'GET /rules/r-2': rule({ id: 'r-2' }) })
    renderApp('/detections')
    await userEvent.click(await screen.findByRole('button', { name: 'New rule' }))
    const dialog = within(screen.getByRole('dialog'))
    await userEvent.click(dialog.getByRole('button', { name: 'Save rule' }))
    expect(await dialog.findByText(/3-64 lower-case/)).toBeInTheDocument()
    expect(dialog.getByText('Value is required')).toBeInTheDocument()
    expect(api.of('POST /rules')).toHaveLength(0)
    await userEvent.type(dialog.getByLabelText('Key'), 'new-rule')
    await userEvent.type(dialog.getByRole('textbox', { name: 'Name' }), 'New rule')
    await userEvent.type(dialog.getByLabelText('Description'), 'Test')
    await userEvent.type(dialog.getByLabelText('Condition value 1'), 'authentication')
    await userEvent.click(dialog.getByRole('button', { name: 'Save rule' }))
    await waitFor(() => expect(api.of('POST /rules')[0]?.body).toMatchObject({ key: 'new-rule', definition: { threshold: 5, window_seconds: 300, group_by: ['username'] } }))
  })
})

describe('alert triage', () => {
  it('assigns and changes status using the current version, requiring a reason to close', async () => {
    const api = fakeApi('soc_analyst', {
      'GET /alerts/a-1': alertDetail(), 'GET /alerts/a-1/related': [],
      'PATCH /alerts/a-1/assignee': alertDetail(), 'PATCH /alerts/a-1/status': alertDetail(),
    })
    renderApp('/alerts/a-1')
    await userEvent.click(await screen.findByRole('button', { name: 'Assign to me' }))
    await waitFor(() => expect(api.of('PATCH /alerts/a-1/assignee')[0]?.body).toEqual({ assignee_id: 'u-1', version: 3 }))
    await userEvent.click(screen.getByRole('button', { name: 'Acknowledged' }))
    await waitFor(() => expect(api.of('PATCH /alerts/a-1/status')[0]?.body).toEqual({ status: 'acknowledged', version: 3 }))
    await userEvent.click(screen.getByRole('button', { name: 'Resolved' }))
    const dialog = within(screen.getByRole('dialog'))
    expect(dialog.getByRole('button', { name: 'Confirm' })).toBeDisabled()
    await userEvent.type(dialog.getByLabelText('Reason (required)'), 'Benign')
    await userEvent.click(dialog.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(api.of('PATCH /alerts/a-1/status')[1]?.body).toEqual({ status: 'resolved', reason: 'Benign', version: 3 }))
  })

  it('reports a version conflict and reloads the alert', async () => {
    const api = fakeApi('soc_analyst', { 'GET /alerts/a-1': alertDetail(), 'GET /alerts/a-1/related': [], 'PATCH /alerts/a-1/status': failure(409, 'Alert was modified by someone else') })
    renderApp('/alerts/a-1')
    await userEvent.click(await screen.findByRole('button', { name: 'Acknowledged' }))
    expect(await screen.findByText(/modified by someone else/)).toBeInTheDocument()
    await waitFor(() => expect(api.of('GET /alerts/a-1').length).toBeGreaterThan(1))
  })

  it('offers no triage controls to a read-only user', async () => {
    fakeApi('read_only', { 'GET /alerts/a-1': alertDetail(), 'GET /alerts/a-1/related': [] })
    renderApp('/alerts/a-1')
    expect(await screen.findByText('Read only')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Assign to me' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Escalate to incident' })).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Investigation note')).not.toBeInTheDocument()
  })
})

describe('incident workflows', () => {
  const routes = { 'GET /incidents/i-1': incident(), 'GET /incidents/i-1/timeline': [], 'GET /incidents/i-1/history': [] }

  it('creates an incident from an alert', async () => {
    const api = fakeApi('soc_analyst', { ...routes, 'GET /alerts/a-1': alertDetail(), 'GET /alerts/a-1/related': [], 'POST /incidents': incident() })
    renderApp('/alerts/a-1')
    await userEvent.click(await screen.findByRole('button', { name: 'Escalate to incident' }))
    await userEvent.click(screen.getByRole('button', { name: 'Create incident' }))
    await waitFor(() => expect(api.of('POST /incidents')[0]?.body).toMatchObject({ title: 'Repeated failed authentication', alert_ids: ['a-1'] }))
    expect(await screen.findByRole('heading', { name: 'Password guessing' })).toBeInTheDocument()
  })

  it('adds an investigation note', async () => {
    const api = fakeApi('soc_analyst', { ...routes, 'POST /incidents/i-1/notes': {} })
    renderApp('/incidents/i-1')
    await userEvent.type(await screen.findByLabelText('Investigation note'), 'Scope confirmed')
    await userEvent.click(screen.getByRole('button', { name: 'Add note' }))
    await waitFor(() => expect(api.of('POST /incidents/i-1/notes')[0]?.body).toEqual({ body: 'Scope confirmed' }))
  })

  it('does not offer resolution or classification to an analyst', async () => {
    fakeApi('soc_analyst', routes)
    renderApp('/incidents/i-1')
    expect(await screen.findByRole('button', { name: 'Contained' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Resolved' })).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Classification')).not.toBeInTheDocument()
  })

  it('lets a responder resolve with a recorded reason', async () => {
    const api = fakeApi('incident_responder', { ...routes, 'PATCH /incidents/i-1': incident({ status: 'resolved' }) })
    renderApp('/incidents/i-1')
    await userEvent.click(await screen.findByRole('button', { name: 'Resolved' }))
    const dialog = within(screen.getByRole('dialog'))
    await userEvent.type(dialog.getByLabelText('Reason (required)'), 'Contained and reset')
    await userEvent.click(dialog.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => expect(api.of('PATCH /incidents/i-1')[0]?.body).toEqual({ status: 'resolved', reason: 'Contained and reset', version: 2 }))
  })
})
