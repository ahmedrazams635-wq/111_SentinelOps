import { useState } from 'react'
import { Link, useParams } from 'react-router'
import { send, useAction, useApi, useAssignees, usePage } from '../api/hooks'
import { CLASSIFICATIONS, INCIDENT_STATUSES, SEVERITIES, type EventSummary, type History, type Incident, type IncidentDetail, type TimelineItem } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { HistoryList, Notes, eventColumns, useAlertColumns } from '../components/records'
import { Card, Confirm, Empty, Facts, Field, FilterBar, PageHeader, Pagination, Query, Select, Severity, Status, Table, Tag, TextFilter } from '../components/ui'
import { label, when } from '../lib/format'
import { useFilters } from '../lib/useFilters'

const PAGE_SIZE = 25

export default function Incidents() {
  const f = useFilters()
  const { list, name } = useAssignees()
  const query = usePage<Incident>('/incidents', { status: f.value('status'), severity: f.value('severity'), assignee_id: f.value('assignee'), q: f.value('q'), sort: '-updated_at', page: f.page, page_size: PAGE_SIZE }, { refetchInterval: 30000 })
  return (
    <>
      <PageHeader title="Incidents" subtitle="Create an incident from an alert's “Escalate to incident” action" actions={<button className="btn" onClick={f.reset}>Clear filters</button>} />
      <Card>
        <FilterBar>
          <TextFilter label="Search title" value={f.value('q')} onApply={(v) => f.set({ q: v })} />
          <Select label="Status" value={f.value('status')} onChange={(v) => f.set({ status: v })} options={INCIDENT_STATUSES} />
          <Select label="Severity" value={f.value('severity')} onChange={(v) => f.set({ severity: v })} options={SEVERITIES} />
          <Select label="Assignee" value={f.value('assignee')} onChange={(v) => f.set({ assignee: v })} options={list.map((u) => [u.id, u.full_name] as [string, string])} />
        </FilterBar>
        <Query query={query}>
          {(d) => (
            <>
              <Table caption="Incidents" rows={d.items} empty="No incidents match these filters." columns={[
                { head: 'Severity', cell: (i) => <Severity value={i.severity} /> },
                { head: 'Incident', cell: (i) => <Link to={`/incidents/${i.id}`}>{i.title}</Link> },
                { head: 'Status', cell: (i) => <Status value={i.status} /> },
                { head: 'Classification', cell: (i) => label(i.classification) },
                { head: 'Assignee', cell: (i) => name(i.assignee_id) },
                { head: 'Updated', cell: (i) => <span className="mono whitespace-nowrap">{when(i.updated_at)}</span> },
              ]} />
              <Pagination page={f.page} pageSize={PAGE_SIZE} total={d.total} onPage={(p) => f.set({ page: String(p) })} />
            </>
          )}
        </Query>
      </Card>
    </>
  )
}

export function IncidentPage() {
  const { id = '' } = useParams()
  const base = `/incidents/${encodeURIComponent(id)}`
  const f = useFilters()
  const incident = useApi<IncidentDetail>(base, undefined, { refetchInterval: 30000 })
  const timeline = useApi<TimelineItem[]>(`${base}/timeline`)
  const history = useApi<History[]>(`${base}/history`)
  const events = usePage<EventSummary>(`${base}/events`, { page: f.page, page_size: 10 })
  const columns = useAlertColumns()
  const { can } = useAuth()
  const { name } = useAssignees()
  const note = useAction((body: string) => send('post', `${base}/notes`, { body }), 'Note added')
  return (
    <Query query={incident}>
      {(i) => (
        <>
          <PageHeader title={i.title} subtitle={<><Severity value={i.severity} /><Status value={i.status} /><Tag tone={i.classification === 'confirmed' ? 'warn' : 'plain'}>{label(i.classification)}</Tag></>} />
          <div className="grid gap-4 xl:grid-cols-3">
            <Card title="Summary" className="xl:col-span-2">
              <p className="mb-3 break-words whitespace-pre-wrap">{i.description || 'No description.'}</p>
              <Facts items={[['Assignee', name(i.assignee_id)], ['Opened by', name(i.created_by)], ['Created', when(i.created_at)], ['Updated', when(i.updated_at)], ['Closed', when(i.closed_at)]]} />
            </Card>
            <Card title="Manage">{can('incidents:write') ? <Manage incident={i} /> : <p className="text-mute">Your role has read-only access to incidents.</p>}</Card>
          </div>
          <Card title="Related alerts" className="mt-4"><Table caption="Related alerts" rows={i.alerts} columns={columns} /></Card>
          <div className="mt-4 grid gap-4 xl:grid-cols-2">
            <Card title="Investigation notes">
              <Notes notes={i.notes} canAdd={can('incidents:write')} busy={note.isPending} onAdd={(body, done) => note.mutate(body, { onSuccess: done })} />
            </Card>
            <Card title="Audit history"><Query query={history}>{(h) => <HistoryList items={h} />}</Query></Card>
          </div>
          <Card title="Chronological timeline" className="mt-4">
            <Query query={timeline}>{(items) => <Timeline items={items} />}</Query>
          </Card>
          <Card title="Evidence events" className="mt-4">
            <Query query={events}>
              {(d) => (
                <>
                  <Table caption="Evidence events" rows={d.items} columns={eventColumns} />
                  <Pagination page={f.page} pageSize={10} total={d.total} onPage={(p) => f.set({ page: String(p) })} />
                </>
              )}
            </Query>
          </Card>
        </>
      )}
    </Query>
  )
}

function Timeline({ items }: { items: TimelineItem[] }) {
  const { name } = useAssignees()
  if (!items.length) return <Empty>Nothing on the timeline.</Empty>
  return (
    <ol className="max-h-[32rem] space-y-1 overflow-y-auto" tabIndex={0} aria-label="Incident timeline">
      {items.map((t) => (
        <li key={`${t.kind}-${t.id}`} className="flex flex-wrap gap-2 border-l-2 border-line pl-2">
          <span className="mono whitespace-nowrap text-mute">{when(t.time)}</span>
          <Tag tone={t.kind === 'alert' ? 'warn' : 'plain'}>{label(t.kind)}</Tag>
          <span className="min-w-0 break-words">
            {t.kind === 'alert' ? <Link to={`/alerts/${t.id}`}>{t.summary}</Link> : t.kind === 'event' ? <Link to={`/events/${t.id}`}>{t.summary}</Link> : t.kind === 'activity' ? label(t.summary) : t.summary}
          </span>
          {t.actor_id && <span className="text-mute">— {name(t.actor_id)}</span>}
        </li>
      ))}
    </ol>
  )
}

function Manage({ incident }: { incident: IncidentDetail }) {
  const { can } = useAuth()
  const { list, name } = useAssignees()
  const [pending, setPending] = useState<{ status?: string; classification?: string } | null>(null)
  const update = useAction((body: Record<string, unknown>) => send('patch', `/incidents/${incident.id}`, { ...body, version: incident.version }), 'Incident updated', () => setPending(null))
  const senior = can('incidents:close')
  // Mirrors the backend rule: resolving, closing, reopening a closed incident and classification need incidents:close.
  const statuses = incident.allowed_statuses.filter((s) => senior || (incident.status !== 'closed' && s !== 'resolved' && s !== 'closed'))
  const needsReason = (s: string) => s === 'resolved' || s === 'closed'
  return (
    <div className="space-y-3">
      <Field label="Assignee">
        <select className="input" value={incident.assignee_id ?? ''} disabled={update.isPending} onChange={(e) => update.mutate({ assignee_id: e.target.value || null })}>
          <option value="">Unassigned</option>
          {incident.assignee_id && !list.some((u) => u.id === incident.assignee_id) && <option value={incident.assignee_id}>{name(incident.assignee_id)}</option>}
          {list.map((u) => <option key={u.id} value={u.id}>{u.full_name} ({label(u.role)})</option>)}
        </select>
      </Field>
      <Select label="Severity" all={null} value={incident.severity} options={SEVERITIES} onChange={(severity) => update.mutate({ severity })} />
      <div>
        <p className="mb-1 text-xs font-medium text-mute">Move status to</p>
        <div className="flex flex-wrap gap-2">
          {statuses.map((s) => <button key={s} className="btn" disabled={update.isPending} onClick={() => (needsReason(s) ? setPending({ status: s }) : update.mutate({ status: s }))}>{label(s)}</button>)}
          {statuses.length === 0 && <span className="text-mute">No transitions available to your role.</span>}
        </div>
      </div>
      {senior ? (
        <Select label="Classification" all={null} value={incident.classification} options={CLASSIFICATIONS} onChange={(classification) => setPending({ classification })} />
      ) : <p className="text-mute">Resolving, closing and classification need an Incident Responder.</p>}
      {pending && (
        <Confirm title={pending.status ? `Mark incident ${pending.status}` : `Classify as ${label(pending.classification!).toLowerCase()}`} reason busy={update.isPending}
          message="The reason is recorded in the incident's audit history." onClose={() => setPending(null)} onConfirm={(reason) => update.mutate({ ...pending, reason })} />
      )}
    </div>
  )
}
