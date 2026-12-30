/** Table column sets and panels shared by several pages. */
import { useState } from 'react'
import { Link } from 'react-router'
import type { Alert, Detection, EventSummary, History, Mapping, Note } from '../api/types'
import { useAssignees } from '../api/hooks'
import { label, when } from '../lib/format'
import { Empty, Field, Origin, Severity, Status, Tag, type Column } from './ui'

export const eventColumns: Column<EventSummary>[] = [
  { head: 'Time (UTC)', cell: (e) => <span className="mono whitespace-nowrap">{when(e.event_time)}</span> },
  { head: 'Severity', cell: (e) => <Severity value={e.severity} /> },
  { head: 'Event', cell: (e) => (
    <>
      <Link to={`/events/${e.id}`}>{label(e.category)} · {e.action}</Link>
      <div className="max-w-md truncate text-mute" title={e.description}>{e.description}</div>
    </>
  ) },
  { head: 'Outcome', cell: (e) => e.outcome },
  { head: 'User', cell: (e) => <span className="mono break-all">{e.username ?? '—'}</span> },
  { head: 'Host', cell: (e) => <span className="mono break-all">{e.host ?? '—'}</span> },
  { head: 'Source IP', cell: (e) => <span className="mono">{e.src_ip ?? '—'}</span> },
  { head: 'Origin', cell: (e) => <Origin synthetic={e.is_synthetic} /> },
]

export function useAlertColumns(): Column<Alert>[] {
  const { name } = useAssignees()
  return [
    { head: 'Severity', cell: (a) => <Severity value={a.severity} /> },
    { head: 'Alert', cell: (a) => <Link className="break-words" to={`/alerts/${a.id}`}>{a.title}</Link> },
    { head: 'Status', cell: (a) => <Status value={a.status} /> },
    { head: 'Assignee', cell: (a) => name(a.assignee_id) },
    { head: 'Count', cell: (a) => a.occurrence_count },
    { head: 'Last seen', cell: (a) => <span className="mono whitespace-nowrap">{when(a.last_seen)}</span> },
    { head: 'Origin', cell: (a) => <Origin synthetic={a.is_synthetic} /> },
  ]
}

export function Techniques({ mitre }: { mitre: Record<string, unknown>[] }) {
  if (!mitre.length) return <span className="text-mute">Unmapped</span>
  return (
    <span className="flex flex-wrap gap-1">
      {(mitre as unknown as Mapping[]).map((m) => (
        <Link key={m.technique_id} to={`/mitre?technique=${encodeURIComponent(m.technique_id)}`} title={m.technique}>
          <Tag>{m.technique_id}</Tag>
        </Link>
      ))}
    </span>
  )
}

export const detectionColumns: Column<Detection>[] = [
  { head: 'Last event', cell: (d) => <span className="mono whitespace-nowrap">{when(d.last_event_at)}</span> },
  { head: 'Severity', cell: (d) => <Severity value={d.severity} /> },
  { head: 'Indicator', cell: (d) => <Link to={`/detections/${d.id}`}>{d.explanation}</Link> },
  { head: 'Events', cell: (d) => d.event_count },
  { head: 'ATT&CK', cell: (d) => <Techniques mitre={d.mitre} /> },
  { head: 'Alert', cell: (d) => (d.alert_id ? <Link to={`/alerts/${d.alert_id}`}>Open</Link> : '—') },
]

export function Notes({ notes, canAdd, busy, onAdd }: { notes: Note[]; canAdd: boolean; busy: boolean; onAdd: (body: string, done: () => void) => void }) {
  const [body, setBody] = useState('')
  const { name } = useAssignees()
  return (
    <>
      {notes.length === 0 && <Empty>No notes yet.</Empty>}
      <ul className="space-y-2">
        {notes.map((n) => (
          <li key={n.id} className="rounded border border-line p-2">
            <p className="text-xs text-mute">{name(n.author_id)} · {when(n.created_at)}</p>
            <p className="break-words whitespace-pre-wrap">{n.body}</p>
          </li>
        ))}
      </ul>
      {canAdd && (
        <form className="mt-3" onSubmit={(e) => { e.preventDefault(); if (body.trim()) onAdd(body.trim(), () => setBody('')) }}>
          <Field label="Investigation note">
            <textarea className="input" rows={3} maxLength={5000} value={body} onChange={(e) => setBody(e.target.value)} />
          </Field>
          <button className="btn btn-primary mt-2" disabled={busy || !body.trim()}>Add note</button>
        </form>
      )}
    </>
  )
}

export function HistoryList({ items }: { items: History[] }) {
  const { name } = useAssignees()
  const describe = (details: Record<string, unknown>) =>
    Object.entries(details)
      .filter(([k, v]) => v !== null && v !== '' && !k.endsWith('_id'))
      .map(([k, v]) => `${label(k)}: ${String(v)}`)
      .concat('assignee_id' in details ? [`Assignee: ${name(details.assignee_id as string | null)}`] : [])
      .join(' · ')
  if (!items.length) return <Empty>No history.</Empty>
  return (
    <ol className="space-y-1">
      {items.map((h) => (
        <li key={h.id} className="border-l-2 border-line pl-2">
          <span className="mono text-mute">{when(h.created_at)}</span> <strong>{label(h.action)}</strong>{' '}
          <span className="text-mute">by {name(h.actor_id, 'system')}</span>
          <div className="break-words text-mute">{describe(h.details)}</div>
        </li>
      ))}
    </ol>
  )
}
