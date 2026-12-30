import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router'
import { send, useAction, useApi, useAssignees, usePage } from '../api/hooks'
import { ALERT_STATUSES, SEVERITIES, type Alert, type AlertDetail, type EventSummary, type Incident, type IncidentDetail } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { Can } from '../auth/guards'
import { HistoryList, Notes, Techniques, detectionColumns, eventColumns, useAlertColumns } from '../components/records'
import { Card, Confirm, Facts, Field, FilterBar, Modal, Origin, PageHeader, Pagination, Query, Select, Severity, Status, Table, TextFilter } from '../components/ui'
import { label, when } from '../lib/format'
import { useFilters } from '../lib/useFilters'

const PAGE_SIZE = 25

export default function Alerts() {
  const f = useFilters()
  const { me } = useAuth()
  const { list: assignees } = useAssignees()
  const columns = useAlertColumns()
  const assignee = f.value('assignee')
  const query = usePage<Alert>('/alerts', {
    status: f.value('status'), severity: f.value('severity'), q: f.value('q'), technique: f.value('technique'),
    rule_id: f.value('rule_id'), sort: f.value('sort') || '-last_seen', page: f.page, page_size: PAGE_SIZE,
    ...(assignee === 'none' ? { unassigned: true } : { assignee_id: assignee }),
  }, { refetchInterval: 20000 })
  const people: [string, string][] = [['none', 'Unassigned'], ...(me && me.role !== 'read_only' ? [[me.id, 'Assigned to me'] as [string, string]] : []),
    ...assignees.filter((u) => u.id !== me?.id).map((u) => [u.id, u.full_name] as [string, string])]
  return (
    <>
      <PageHeader title="Alert Queue" subtitle="Suspicious indicators awaiting triage" actions={<button className="btn" onClick={f.reset}>Clear filters</button>} />
      <Card>
        <FilterBar>
          <TextFilter label="Search title or description" value={f.value('q')} onApply={(v) => f.set({ q: v })} />
          <Select label="Status" value={f.value('status')} onChange={(v) => f.set({ status: v })} options={ALERT_STATUSES} />
          <Select label="Severity" value={f.value('severity')} onChange={(v) => f.set({ severity: v })} options={SEVERITIES} />
          <Select label="Assignee" value={assignee} onChange={(v) => f.set({ assignee: v })} options={people} />
          <Select label="Sort" all={null} value={f.value('sort') || '-last_seen'} onChange={(v) => f.set({ sort: v })} options={[['-last_seen', 'Latest activity'], ['-severity', 'Severity'], ['-created_at', 'Newest'], ['last_seen', 'Oldest activity']]} />
        </FilterBar>
        {(f.value('technique') || f.value('rule_id')) && <p className="mb-2 text-mute">Filtered by {f.value('technique') || 'rule'}.</p>}
        <Query query={query}>
          {(d) => (
            <>
              <Table caption="Alerts" rows={d.items} columns={columns} empty="No alerts match these filters." />
              <Pagination page={f.page} pageSize={PAGE_SIZE} total={d.total} onPage={(p) => f.set({ page: String(p) })} />
            </>
          )}
        </Query>
      </Card>
    </>
  )
}

export function AlertPage() {
  const { id = '' } = useParams()
  const f = useFilters()
  const alert = useApi<AlertDetail>(`/alerts/${encodeURIComponent(id)}`, undefined, { refetchInterval: 30000 })
  const events = usePage<EventSummary>(`/alerts/${encodeURIComponent(id)}/events`, { page: f.page, page_size: 10 })
  const related = useApi<Alert[]>(`/alerts/${encodeURIComponent(id)}/related`)
  const incidents = usePage<Incident>('/incidents', { alert_id: id, page_size: 20 })
  const columns = useAlertColumns()
  return (
    <Query query={alert}>
      {(a) => (
        <>
          <PageHeader title={a.title} subtitle={<><Severity value={a.severity} /><Status value={a.status} /><Origin synthetic={a.is_synthetic} /></>}
            actions={<Can permission="incidents:write">{a.status !== 'false_positive' && <Escalate alert={a} />}</Can>} />
          <div className="grid gap-4 xl:grid-cols-3">
            <Card title="Investigation context" className="xl:col-span-2">
              <p className="mb-3 break-words">{a.description}</p>
              <Facts items={[
                ['First seen', when(a.first_seen)], ['Last seen', when(a.last_seen)], ['Correlated detections', a.occurrence_count],
                ...Object.entries(a.entities as Record<string, string[]>).map(([k, v]) => [label(k), v.length ? v.join(', ') : '—'] as [string, string]),
                ['ATT&CK', <Techniques key="m" mitre={a.detections.flatMap((d) => d.mitre).filter((m, i, all) => all.findIndex((x) => x.technique_id === m.technique_id) === i)} />],
                ['Incidents', incidents.data?.items.length ? incidents.data.items.map((i) => <Link key={i.id} className="mr-2" to={`/incidents/${i.id}`}>{i.title}</Link>) : 'None'],
              ]} />
            </Card>
            <Card title="Triage"><Triage alert={a} /></Card>
          </div>
          <Card title="Detections" className="mt-4"><Table caption="Detections" rows={a.detections} columns={detectionColumns} /></Card>
          <Card title="Supporting events" className="mt-4">
            <Query query={events}>
              {(d) => (
                <>
                  <Table caption="Supporting events" rows={d.items} columns={eventColumns} />
                  <Pagination page={f.page} pageSize={10} total={d.total} onPage={(p) => f.set({ page: String(p) })} />
                </>
              )}
            </Query>
          </Card>
          <div className="mt-4 grid gap-4 xl:grid-cols-2">
            <Card title="Analyst notes"><AlertNotes alert={a} /></Card>
            <Card title="Alert history"><HistoryList items={a.history} /></Card>
          </div>
          <Card title="Related alerts (shared user, address or host)" className="mt-4">
            <Query query={related}>{(rows) => <Table caption="Related alerts" rows={rows} columns={columns} empty="No related alerts." />}</Query>
          </Card>
        </>
      )}
    </Query>
  )
}

function Triage({ alert }: { alert: AlertDetail }) {
  const { can, me } = useAuth()
  const { list, name } = useAssignees()
  const [target, setTarget] = useState<string | null>(null)
  const assign = useAction((assignee: string | null) => send('patch', `/alerts/${alert.id}/assignee`, { assignee_id: assignee, version: alert.version }), 'Assignment updated')
  const status = useAction((v: { status: string; reason?: string }) => send('patch', `/alerts/${alert.id}/status`, { ...v, version: alert.version }), 'Status updated', () => setTarget(null))
  if (!can('alerts:manage')) return <Facts items={[['Assignee', name(alert.assignee_id)], ['Status', label(alert.status)], ['Access', 'Read only']]} />
  const closing = (s: string) => s === 'resolved' || s === 'false_positive'
  return (
    <div className="space-y-3">
      <Field label="Assignee">
        <select className="input" value={alert.assignee_id ?? ''} disabled={assign.isPending} onChange={(e) => assign.mutate(e.target.value || null)}>
          <option value="">Unassigned</option>
          {alert.assignee_id && !list.some((u) => u.id === alert.assignee_id) && <option value={alert.assignee_id}>{name(alert.assignee_id)}</option>}
          {list.map((u) => <option key={u.id} value={u.id}>{u.full_name} ({label(u.role)})</option>)}
        </select>
      </Field>
      {me && alert.assignee_id !== me.id && <button className="btn" disabled={assign.isPending} onClick={() => assign.mutate(me.id)}>Assign to me</button>}
      <div>
        <p className="mb-1 text-xs font-medium text-mute">Move status to</p>
        <div className="flex flex-wrap gap-2">
          {alert.allowed_statuses.map((s) => (
            <button key={s} className="btn" disabled={status.isPending} onClick={() => (closing(s) ? setTarget(s) : status.mutate({ status: s }))}>{label(s)}</button>
          ))}
        </div>
      </div>
      {target && (
        <Confirm title={`Mark alert as ${label(target).toLowerCase()}`} reason busy={status.isPending}
          message="Closing an alert records your reason. Its current evidence will not raise it again."
          onClose={() => setTarget(null)} onConfirm={(reason) => status.mutate({ status: target, reason })} />
      )}
    </div>
  )
}

function AlertNotes({ alert }: { alert: AlertDetail }) {
  const { can } = useAuth()
  const add = useAction((body: string) => send('post', `/alerts/${alert.id}/notes`, { body }), 'Note added')
  return <Notes notes={alert.notes} canAdd={can('alerts:manage')} busy={add.isPending} onAdd={(body, done) => add.mutate(body, { onSuccess: done })} />
}

function Escalate({ alert }: { alert: AlertDetail }) {
  const [open, setOpen] = useState(false)
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [existing, setExisting] = useState('')
  const navigate = useNavigate()
  const incidents = usePage<Incident>('/incidents', { page_size: 100, sort: '-updated_at' }, { enabled: open })
  const create = useAction(
    () => send<IncidentDetail>('post', '/incidents', { title: title.trim(), description: description.trim(), alert_ids: [alert.id] }),
    'Incident created', (i) => navigate(`/incidents/${i.id}`))
  const link = useAction(
    () => send<IncidentDetail>('post', `/incidents/${existing}/alerts`, { alert_ids: [alert.id] }),
    'Alert linked to incident', (i) => navigate(`/incidents/${i.id}`))
  return (
    <>
      <button className="btn btn-primary" onClick={() => { setTitle(alert.title.slice(0, 255)); setOpen(true) }}>Escalate to incident</button>
      {open && (
        <Modal title="Escalate to incident" onClose={() => setOpen(false)}>
          <form onSubmit={(e) => { e.preventDefault(); create.mutate() }} className="space-y-2">
            <Field label="Title"><input className="input" required minLength={3} maxLength={255} value={title} onChange={(e) => setTitle(e.target.value)} /></Field>
            <Field label="Description"><textarea className="input" rows={3} maxLength={5000} value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
            <button className="btn btn-primary" disabled={create.isPending || title.trim().length < 3}>Create incident</button>
          </form>
          <hr className="my-3 border-line" />
          <Select label="Or add to an existing incident" all="Choose…" value={existing} onChange={setExisting}
            options={(incidents.data?.items ?? []).filter((i) => i.status !== 'closed').map((i) => [i.id, i.title] as [string, string])} />
          <div className="mt-3 flex justify-between">
            <button className="btn" disabled={!existing || link.isPending} onClick={() => link.mutate()}>Link alert</button>
            <button className="btn" onClick={() => setOpen(false)}>Cancel</button>
          </div>
        </Modal>
      )}
    </>
  )
}
