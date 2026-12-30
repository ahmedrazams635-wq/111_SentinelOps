import { useParams, Link } from 'react-router'
import { apiError } from '../api/client'
import { useApi, usePage } from '../api/hooks'
import { CATEGORIES, SEVERITIES, type Alert, type Detection, type EventDetail, type EventSummary, type Source } from '../api/types'
import { detectionColumns, eventColumns } from '../components/records'
import { Card, Facts, Field, FilterBar, Json, Origin, PageHeader, Pagination, Query, Select, Severity, Table, TextFilter } from '../components/ui'
import { label, utcInput, when } from '../lib/format'
import { useFilters } from '../lib/useFilters'

const PAGE_SIZE = 25
type SearchHit = Pick<EventSummary, 'id' | 'event_time' | 'severity' | 'category' | 'action' | 'description' | 'username' | 'host' | 'src_ip' | 'outcome' | 'is_synthetic'>

export default function Events() {
  const f = useFilters()
  const fullText = f.value('search')
  const sources = usePage<Source>('/sources', { page_size: 200 })
  const structured = {
    category: f.value('category'), severity: f.value('severity'), source_id: f.value('source_id'),
    host: f.value('host'), username: f.value('username'), ip: f.value('ip'), outcome: f.value('outcome'), q: f.value('q'),
    start: utcInput(f.value('start')), end: utcInput(f.value('end')),
  }
  const hits = usePage<SearchHit>('/events/search', { q: fullText, category: structured.category, severity: structured.severity, page: f.page, page_size: PAGE_SIZE }, { enabled: !!fullText })
  // Full-text search is optional on the server. If it is unavailable, fall back to the database description filter.
  const unavailable = !!fullText && apiError(hits.error).status === 503
  const list = usePage<EventSummary>('/events', { ...structured, q: unavailable ? fullText.slice(0, 100) : structured.q, page: f.page, page_size: PAGE_SIZE }, { enabled: !fullText || unavailable, refetchInterval: f.page === 1 ? 30000 : undefined })
  const query = fullText && !unavailable ? hits : list

  const when_ = (key: 'start' | 'end', text: string) => (
    <Field label={text}>
      <input className="input" type="datetime-local" value={f.value(key)} onChange={(e) => f.set({ [key]: e.target.value })} />
    </Field>
  )

  return (
    <>
      <PageHeader title="Security Event Explorer" subtitle="Server-side filtering over stored events" actions={<button className="btn" onClick={f.reset}>Clear filters</button>} />
      <Card>
        <FilterBar>
          <TextFilter label="Full-text search" value={fullText} onApply={(v) => f.set({ search: v })} placeholder="terms, then Enter" />
          <TextFilter label="Description contains" value={f.value('q')} onApply={(v) => f.set({ q: v })} />
          <Select label="Severity" value={structured.severity} onChange={(v) => f.set({ severity: v })} options={SEVERITIES} />
          <Select label="Category" value={structured.category} onChange={(v) => f.set({ category: v })} options={CATEGORIES} />
          <Select label="Source" value={structured.source_id} onChange={(v) => f.set({ source_id: v })} options={(sources.data?.items ?? []).map((s) => [s.id, s.name] as [string, string])} />
          <TextFilter label="Host" value={structured.host} onApply={(v) => f.set({ host: v })} />
          <TextFilter label="User" value={structured.username} onApply={(v) => f.set({ username: v })} />
          <TextFilter label="IP (source or destination)" value={structured.ip} onApply={(v) => f.set({ ip: v })} />
          <Select label="Outcome" value={structured.outcome} onChange={(v) => f.set({ outcome: v })} options={['success', 'failure', 'unknown']} />
          {when_('start', 'From (UTC)')}
          {when_('end', 'To (UTC)')}
        </FilterBar>
        {fullText && !unavailable && <p className="mb-2 text-mute">Full-text results. Only the category and severity filters apply.</p>}
        {unavailable && <p role="status" className="mb-2 text-sev-medium">⚠ Full-text search is unavailable; matching descriptions in the database instead.</p>}
        <Query query={query}>
          {(d) => (
            <>
              <Table caption="Security events" rows={d.items as EventSummary[]} columns={eventColumns} empty="No events match these filters." />
              <Pagination page={f.page} pageSize={PAGE_SIZE} total={d.total} onPage={(p) => f.set({ page: String(p) })} />
            </>
          )}
        </Query>
      </Card>
    </>
  )
}

export function EventPage() {
  const { id = '' } = useParams()
  const event = useApi<EventDetail>(`/events/${encodeURIComponent(id)}`)
  const detections = usePage<Detection>('/detections', { event_id: id, page_size: 50 })
  const alertIds = [...new Set(detections.data?.items.map((d) => d.alert_id).filter(Boolean) as string[] | undefined)]
  const sources = usePage<Source>('/sources', { page_size: 200 })
  return (
    <Query query={event}>
      {(e) => (
        <>
          <PageHeader title={`${label(e.category)} · ${e.action}`} subtitle={<><Severity value={e.severity} /><Origin synthetic={e.is_synthetic} /><span className="mono">{e.id}</span></>} />
          <div className="grid gap-4 xl:grid-cols-2">
            <Card title="Event">
              <Facts items={[
                ['Description', e.description], ['Event time', when(e.event_time) + (e.time_inferred ? ' (inferred from receipt)' : '')],
                ['Received', when(e.received_at)], ['Outcome', e.outcome],
                ['Source', sources.data?.items.find((s) => s.id === e.source_id)?.name ?? e.source_id], ['Source type', e.source_type],
                ['User', e.username], ['Host', e.host], ['Source IP', e.src_ip], ['Destination', e.dst_ip && `${e.dst_ip}${e.dst_port !== null ? `:${e.dst_port}` : ''}`],
                ['Resource', e.resource], ['Process', e.process], ['Privileged', e.privileged ? 'Yes' : 'No'], ['Off hours', e.off_hours ? 'Yes' : 'No'],
                ['Processing', e.processing_status + (e.last_error ? ` (${e.last_error})` : '')], ['External ID', e.external_id],
              ]} />
            </Card>
            <Card title="Related alerts">
              {alertIds.length === 0 ? <p className="text-mute">No alert references this event.</p> : (
                <ul className="space-y-1">{alertIds.map((a) => <li key={a}><RelatedAlert id={a} /></li>)}</ul>
              )}
              <p className="mt-3 text-mute">Entity searches: {e.username && <Link className="mr-2" to={`/events?username=${encodeURIComponent(e.username)}`}>same user</Link>}{e.host && <Link className="mr-2" to={`/events?host=${encodeURIComponent(e.host)}`}>same host</Link>}{e.src_ip && <Link to={`/events?ip=${encodeURIComponent(e.src_ip)}`}>same source IP</Link>}</p>
            </Card>
            <Card title="Normalized"><Json title="Normalized event" value={e.normalized} /></Card>
            <Card title="Raw (redacted at ingestion)">
              {e.raw === null ? <p className="text-mute">Your role does not permit viewing raw payloads.</p> : <Json title="Raw event" value={e.raw} />}
            </Card>
            <Card title="Enrichment"><Json title="Enrichment" value={e.enrichment} /></Card>
          </div>
          <Card title="Detections supported by this event" className="mt-4">
            <Query query={detections}>{(d) => <Table caption="Detections for event" rows={d.items} columns={detectionColumns} empty="No detection uses this event." />}</Query>
          </Card>
        </>
      )}
    </Query>
  )
}

function RelatedAlert({ id }: { id: string }) {
  const alert = useApi<Alert>(`/alerts/${id}`)
  return alert.data ? <><Severity value={alert.data.severity} /> <Link to={`/alerts/${id}`}>{alert.data.title}</Link></> : <Link to={`/alerts/${id}`}>Alert {id.slice(0, 8)}</Link>
}
