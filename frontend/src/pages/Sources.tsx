import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { Link, useParams } from 'react-router'
import { z } from 'zod'
import { send, useAction, useApi, usePage } from '../api/hooks'
import { CATEGORIES, type ContextEntry, type EventSummary, type Failure, type Source, type SourceWithKey } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { Can } from '../auth/guards'
import { eventColumns } from '../components/records'
import { Card, Confirm, Empty, Facts, Field, Json, Modal, Origin, PageHeader, Pagination, Query, Select, Table, Tag } from '../components/ui'
import { label, when } from '../lib/format'
import { useFilters } from '../lib/useFilters'

const ip = z.union([z.ipv4(), z.ipv6()])
export const sourceSchema = z.object({
  name: z.string().trim().regex(/^[A-Za-z0-9_.-]{3,100}$/, '3-100 letters, digits, dot, dash or underscore'),
  source_type: z.enum(CATEGORIES),
  description: z.string().max(500),
  allowed_categories: z.array(z.enum(CATEGORIES)),
  syslog_ips: z.string().refine((v) => split(v).length <= 20 && split(v).every((x) => ip.safeParse(x).success), 'Enter up to 20 IP addresses, comma separated'),
})
const split = (v: string) => v.split(',').map((s) => s.trim()).filter(Boolean)
type Values = z.infer<typeof sourceSchema>

const state = (s: Source) => <Tag tone={s.is_active ? 'ok' : 'warn'}>{s.is_active ? 'Active' : 'Disabled'}</Tag>

function SourceForm({ source, onClose, onKey }: { source?: Source; onClose: () => void; onKey: (s: SourceWithKey) => void }) {
  const { register, handleSubmit, formState: { errors } } = useForm<Values>({
    resolver: zodResolver(sourceSchema),
    defaultValues: {
      name: source?.name ?? '', source_type: (source?.source_type ?? 'authentication') as Values['source_type'], description: source?.description ?? '',
      allowed_categories: (source?.allowed_categories ?? []) as Values['allowed_categories'], syslog_ips: source?.syslog_ips.join(', ') ?? '',
    },
  })
  const save = useAction(
    (v: Values) => source
      ? send<SourceWithKey>('patch', `/sources/${source.id}`, { description: v.description, allowed_categories: v.allowed_categories, syslog_ips: split(v.syslog_ips) })
      : send<SourceWithKey>('post', '/sources', { ...v, syslog_ips: split(v.syslog_ips) }),
    source ? 'Source updated' : 'Source registered', (r) => { onClose(); if (!source) onKey(r) })
  return (
    <Modal title={source ? 'Configure source' : 'Register event source'} onClose={onClose}>
      <form noValidate className="space-y-3" onSubmit={handleSubmit((v) => save.mutate(v))}>
        <Field label="Name" error={errors.name?.message}><input className="input" readOnly={!!source} {...register('name')} /></Field>
        <Field label="Source type"><select className="input" disabled={!!source} {...register('source_type')}>{CATEGORIES.map((c) => <option key={c} value={c}>{label(c)}</option>)}</select></Field>
        <Field label="Description" error={errors.description?.message}><input className="input" {...register('description')} /></Field>
        <fieldset>
          <legend className="text-xs text-mute">Allowed event categories (none selected = any)</legend>
          <div className="flex flex-wrap gap-x-3">{CATEGORIES.map((c) => <label key={c} className="inline-flex items-center gap-1"><input type="checkbox" value={c} {...register('allowed_categories')} />{label(c)}</label>)}</div>
        </fieldset>
        <Field label="Syslog peer IPs" error={errors.syslog_ips?.message}><input className="input" {...register('syslog_ips')} /></Field>
        <div className="flex justify-end gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" disabled={save.isPending}>Save</button></div>
      </form>
    </Modal>
  )
}

/** The key is shown once and held only in this component's state. */
function KeyDialog({ source, onClose }: { source: SourceWithKey; onClose: () => void }) {
  return (
    <Modal title={`API key for ${source.name}`} onClose={onClose}>
      <p className="mb-2 text-sev-medium">⚠ Copy this key now. It is shown once and cannot be recovered.</p>
      <input readOnly aria-label="API key" className="input mono" value={source.api_key} onFocus={(e) => e.target.select()} />
      <div className="mt-3 flex justify-end"><button className="btn btn-primary" onClick={onClose}>I have stored it</button></div>
    </Modal>
  )
}

export default function Sources() {
  const f = useFilters()
  const query = usePage<Source>('/sources', { active: f.value('active'), page: f.page, page_size: 25 }, { refetchInterval: 30000 })
  const [creating, setCreating] = useState(false)
  const [key, setKey] = useState<SourceWithKey | null>(null)
  const { can } = useAuth()
  return (
    <>
      <PageHeader title="Event Sources" actions={<Can permission="sources:manage"><button className="btn btn-primary" onClick={() => setCreating(true)}>Register source</button></Can>} />
      <Card>
        <div className="mb-3 max-w-48"><Select label="Status" value={f.value('active')} onChange={(v) => f.set({ active: v })} options={[['true', 'Active'], ['false', 'Disabled']]} /></div>
        <Query query={query}>
          {(d) => (
            <>
              <Table caption="Event sources" rows={d.items} empty="No sources registered." columns={[
                { head: 'Name', cell: (s) => <Link to={`/sources/${s.id}`}>{s.name}</Link> },
                { head: 'Type', cell: (s) => label(s.source_type) },
                { head: 'Status', cell: state },
                { head: 'Origin', cell: (s) => <Origin synthetic={s.is_synthetic} /> },
                { head: 'Last seen', cell: (s) => <span className="mono">{when(s.last_seen_at)}</span> },
                { head: 'Description', cell: (s) => <span className="text-mute">{s.description}</span> },
              ]} />
              <Pagination page={f.page} pageSize={25} total={d.total} onPage={(p) => f.set({ page: String(p) })} />
            </>
          )}
        </Query>
      </Card>
      {can('events:manage') && <Failures />}
      <ContextEntries />
      {creating && <SourceForm onClose={() => setCreating(false)} onKey={setKey} />}
      {key && <KeyDialog source={key} onClose={() => setKey(null)} />}
    </>
  )
}

export function Failures({ sourceId }: { sourceId?: string }) {
  const [page, setPage] = useState(1)
  const [ask, setAsk] = useState(false)
  const query = usePage<Failure>('/events/failures', { source_id: sourceId, page, page_size: 10 })
  const reprocess = useAction(() => send<{ requeued: number }>('post', '/events/reprocess'), 'Failed events requeued', () => setAsk(false))
  return (
    <Card title="Ingestion errors (rejected items)" className="mt-4" actions={<button className="btn" onClick={() => setAsk(true)}>Retry failed processing</button>}>
      <Query query={query}>
        {(d) => (
          <>
            <Table caption="Rejected ingestion items" rows={d.items} empty="No rejected items." columns={[
              { head: 'Time', cell: (x) => <span className="mono whitespace-nowrap">{when(x.created_at)}</span> },
              { head: 'Errors', cell: (x) => (x.errors as { field?: string; message?: string }[]).map((e) => `${e.field}: ${e.message}`).join('; ') },
              { head: 'Payload', cell: (x) => <details><summary>Show redacted payload</summary><Json title="Rejected payload" value={x.payload} /></details> },
            ]} />
            <Pagination page={page} pageSize={10} total={d.total} onPage={setPage} />
          </>
        )}
      </Query>
      {ask && <Confirm title="Retry failed events" message="Requeue up to 500 events whose processing failed." busy={reprocess.isPending} onClose={() => setAsk(false)} onConfirm={() => reprocess.mutate()} />}
    </Card>
  )
}

function ContextEntries() {
  const { can } = useAuth()
  const query = useApi<ContextEntry[]>('/sources/context')
  const [kind, setKind] = useState('identity')
  const [key, setKey] = useState('')
  const [attributes, setAttributes] = useState('{"privileged": false}')
  const [error, setError] = useState('')
  const [remove, setRemove] = useState<ContextEntry | null>(null)
  const save = useAction((body: unknown) => send('put', '/sources/context', body), 'Context saved', () => setKey(''))
  const drop = useAction((id: string) => send('delete', `/sources/context/${id}`), 'Context deleted', () => setRemove(null))
  const submit = () => {
    const parsed = (() => { try { return JSON.parse(attributes) as unknown } catch { return null } })()
    const ok = z.record(z.string(), z.union([z.string(), z.boolean(), z.number().int()])).safeParse(parsed)
    if (!key.trim() || !ok.success) return setError('Enter a key and a flat JSON object of text, boolean or whole-number values.')
    setError('')
    save.mutate({ kind, key: key.trim(), attributes: ok.data })
  }
  return (
    <Card title="Enrichment context (identities, hosts, networks)" className="mt-4">
      <Query query={query}>
        {(rows) => <Table caption="Enrichment context" rows={rows} empty="No context entries." columns={[
          { head: 'Kind', cell: (c) => label(c.kind) },
          { head: 'Key', cell: (c) => <span className="mono">{c.key}</span> },
          { head: 'Attributes', cell: (c) => <span className="mono">{JSON.stringify(c.attributes)}</span> },
          ...(can('sources:manage') ? [{ head: 'Actions', cell: (c: ContextEntry) => <button className="btn btn-danger" onClick={() => setRemove(c)}>Delete<span className="sr-only"> {c.key}</span></button> }] : []),
        ]} />}
      </Query>
      {can('sources:manage') && (
        <form className="mt-3 grid gap-2 sm:grid-cols-[10rem_1fr_2fr_auto] sm:items-end" onSubmit={(e) => { e.preventDefault(); submit() }}>
          <Select label="Kind" all={null} value={kind} onChange={setKind} options={['identity', 'host', 'network']} />
          <Field label="Key (name or CIDR)"><input className="input" maxLength={255} value={key} onChange={(e) => setKey(e.target.value)} /></Field>
          <Field label="Attributes (JSON)"><input className="input mono" value={attributes} onChange={(e) => setAttributes(e.target.value)} /></Field>
          <button className="btn" disabled={save.isPending}>Save entry</button>
          {error && <p role="alert" className="text-sev-critical sm:col-span-4">{error}</p>}
        </form>
      )}
      {remove && <Confirm title="Delete context entry" message={`Delete the ${remove.kind} entry “${remove.key}”?`} busy={drop.isPending} onClose={() => setRemove(null)} onConfirm={() => drop.mutate(remove.id)} />}
    </Card>
  )
}

export function SourcePage() {
  const { id = '' } = useParams()
  const { can } = useAuth()
  // The API has no single-source GET; the list is the contract.
  const sources = usePage<Source>('/sources', { page_size: 200 }, { refetchInterval: 30000 })
  const events = usePage<EventSummary>('/events', { source_id: id, page_size: 10, sort: '-received_at' })
  const [editing, setEditing] = useState(false)
  const [ask, setAsk] = useState<'toggle' | 'rotate' | null>(null)
  const [key, setKey] = useState<SourceWithKey | null>(null)
  const toggle = useAction((active: boolean) => send('patch', `/sources/${id}`, { is_active: active }), 'Source updated', () => setAsk(null))
  const rotate = useAction(() => send<SourceWithKey>('post', `/sources/${id}/rotate-key`), 'Key rotated', (r) => { setAsk(null); setKey(r) })
  return (
    <Query query={sources}>
      {(d) => {
        const s = d.items.find((x) => x.id === id)
        if (!s) return <Empty>Source not found.</Empty>
        return (
          <>
            <PageHeader title={s.name} subtitle={<>{state(s)}<Origin synthetic={s.is_synthetic} /></>} actions={
              <Can permission="sources:manage">
                <button className="btn" onClick={() => setEditing(true)}>Configure</button>
                <button className="btn" onClick={() => setAsk('rotate')}>Rotate key</button>
                <button className={`btn ${s.is_active ? 'btn-danger' : ''}`} onClick={() => setAsk('toggle')}>{s.is_active ? 'Disable' : 'Enable'}</button>
              </Can>} />
            <Card title="Metadata">
              <Facts items={[['Type', label(s.source_type)], ['Description', s.description], ['Key ID', <span key="k" className="mono">{s.key_id}</span>],
                ['Allowed categories', s.allowed_categories.join(', ') || 'Any'], ['Syslog IPs', s.syslog_ips.join(', ')],
                ['Registered', when(s.created_at)], ['Last seen', when(s.last_seen_at)], ['Stored events', events.data?.total.toLocaleString()]]} />
            </Card>
            <Card title="Recent ingestion" className="mt-4" actions={<Link to={`/events?source_id=${s.id}`}>All events</Link>}>
              <Query query={events}>{(e) => <Table caption="Recent events" rows={e.items} columns={eventColumns} empty="No events received." />}</Query>
            </Card>
            {can('events:manage') && <Failures sourceId={s.id} />}
            {editing && <SourceForm source={s} onClose={() => setEditing(false)} onKey={setKey} />}
            {ask === 'rotate' && <Confirm title="Rotate API key" message="The current key stops working immediately." busy={rotate.isPending} onClose={() => setAsk(null)} onConfirm={() => rotate.mutate()} />}
            {ask === 'toggle' && <Confirm title={`${s.is_active ? 'Disable' : 'Enable'} source`} message={s.is_active ? 'Events from this source will be rejected, reducing monitoring coverage.' : 'Events from this source will be accepted again.'} busy={toggle.isPending} onClose={() => setAsk(null)} onConfirm={() => toggle.mutate(!s.is_active)} />}
            {key && <KeyDialog source={key} onClose={() => setKey(null)} />}
          </>
        )
      }}
    </Query>
  )
}

