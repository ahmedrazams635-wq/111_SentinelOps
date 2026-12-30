export const event = (over = {}) => ({
  id: 'e-1', event_time: '2026-12-30T10:00:00Z', severity: 'high', category: 'authentication', action: 'login', outcome: 'failure',
  description: 'Sign-in failed', username: 'mallory', host: 'syn-01', src_ip: '203.0.113.7', is_synthetic: true, ...over,
})
export const alert = (over = {}) => ({
  id: 'a-1', title: 'Repeated failed authentication', description: 'Six failures', severity: 'medium', status: 'new', assignee_id: null,
  occurrence_count: 1, first_seen: '2026-12-30T10:00:00Z', last_seen: '2026-12-30T10:01:00Z', is_synthetic: false, version: 3,
  rule_id: 'r-1', entities: { usernames: ['mallory'] }, ...over,
})
export const alertDetail = (over = {}) => ({ ...alert(), allowed_statuses: ['acknowledged', 'resolved'], detections: [], notes: [], history: [], ...over })
export const incident = (over = {}) => ({
  id: 'i-1', title: 'Password guessing', description: 'Under review', severity: 'medium', status: 'investigating', classification: 'suspected',
  assignee_id: null, created_by: 'u-1', created_at: '2026-12-30T10:02:00Z', updated_at: '2026-12-30T10:02:00Z', closed_at: null, version: 2,
  allowed_statuses: ['contained', 'resolved'], alerts: [alert()], notes: [], ...over,
})
export const rule = (over = {}) => ({
  id: 'r-1', key: 'failed-logins', name: 'Repeated failed authentication', description: 'Failures', severity: 'medium', enabled: true, version: 1,
  updated_at: '2026-12-30T09:00:00Z', mitre: [],
  definition: { type: 'threshold', conditions: [{ field: 'category', op: 'eq', value: 'authentication' }], group_by: ['username'], window_seconds: 300, threshold: 5, suppression_seconds: 900, explanation: 'x' },
  ...over,
})
