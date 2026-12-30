import { Link } from 'react-router'
import { useApi, usePage } from '../api/hooks'
import type { Alert, CountItem, Incident, NamedCount, SeriesItem, TechniqueCount } from '../api/types'
import { HorizontalBars, SEVERITY_COLOR, TimeSeries } from '../components/charts'
import { useAlertColumns } from '../components/records'
import { Card, PageHeader, Query, Select, Table } from '../components/ui'
import { RANGES, label, rangeStart, type Range } from '../lib/format'
import { useFilters } from '../lib/useFilters'

const POLL = 30000

function Tile({ title, value, to, color }: { title: string; value: number | undefined; to: string; color?: string }) {
  return (
    <Link to={to} className="block rounded-md border border-line bg-panel p-3 text-ink no-underline hover:border-accent" style={color ? { borderTop: `3px solid ${color}` } : undefined}>
      <span className="block text-xs text-mute">{title}</span>
      <span className="text-2xl font-semibold">{value === undefined ? '…' : value.toLocaleString()}</span>
    </Link>
  )
}

export default function Dashboard() {
  const f = useFilters()
  const range = (f.value('range') in RANGES ? f.value('range') : '7d') as Range
  const params = { start: rangeStart(range) }
  const interval = range === '24h' ? 'hour' : 'day'
  const live = { refetchInterval: POLL }

  const categories = useApi<CountItem[]>('/analytics/events-by-category', params, live)
  const severities = useApi<CountItem[]>('/analytics/alerts-by-severity', params, live)
  const activity = useApi<SeriesItem[]>('/analytics/activity', { ...params, interval }, live)
  const detections = useApi<SeriesItem[]>('/analytics/detection-trends', { ...params, interval }, live)
  const sources = useApi<NamedCount[]>('/analytics/top-sources', { ...params, limit: 8 }, live)
  const rules = useApi<NamedCount[]>('/analytics/top-rules', { ...params, limit: 8 }, live)
  const techniques = useApi<TechniqueCount[]>('/analytics/mitre-techniques', params, live)
  const recent = usePage<Alert>('/alerts', { page_size: 8, sort: '-last_seen' }, live)
  const open = usePage<Incident>('/incidents', { status: 'open', page_size: 1 }, live)
  const investigating = usePage<Incident>('/incidents', { status: 'investigating', page_size: 1 }, live)
  const contained = usePage<Incident>('/incidents', { status: 'contained', page_size: 1 }, live)
  const alertColumns = useAlertColumns()

  const total = categories.data?.reduce((n, c) => n + c.count, 0)
  const bySeverity = (s: string) => severities.data && (severities.data.find((c) => c.key === s)?.count ?? 0)
  const active = open.data && investigating.data && contained.data ? open.data.total + investigating.data.total + contained.data.total : undefined
  const failed = [categories, severities, open, investigating, contained].find((q) => q.error)

  return (
    <>
      <PageHeader title="Security Operations Dashboard" subtitle="Live data, refreshed every 30 seconds"
        actions={<Select label="Time range" all={null} value={range} onChange={(v) => f.set({ range: v })} options={Object.keys(RANGES).map((r) => [r, `Last ${r}`] as [string, string])} />} />
      {failed && <p role="alert" className="mb-3 text-sev-critical">✖ Some metrics could not be loaded.</p>}
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Tile title="Security events" value={total} to="/events" />
        {(['critical', 'high', 'medium', 'low'] as const).map((s) => (
          <Tile key={s} title={`${label(s)} alerts`} value={bySeverity(s)} to={`/alerts?severity=${s}`} color={SEVERITY_COLOR[s]} />
        ))}
        <Tile title="Active incidents (now)" value={active} to="/incidents" />
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Event activity by category">
          <Query query={activity}>{(d) => <TimeSeries items={d} interval={interval} title="Event activity by category" />}</Query>
        </Card>
        <Card title="Detection activity by severity">
          <Query query={detections}>{(d) => <TimeSeries items={d} interval={interval} title="Detection activity" colors={SEVERITY_COLOR} order={['critical', 'high', 'medium', 'low', 'informational']} />}</Query>
        </Card>
        <Card title="Security event distribution">
          <Query query={categories}>{(d) => <HorizontalBars title="Events by category" data={d.map((c) => ({ name: label(c.key), count: c.count }))} />}</Query>
        </Card>
        <Card title="Top event sources">
          <Query query={sources}>{(d) => <HorizontalBars title="Top event sources" data={d} />}</Query>
        </Card>
        <Card title="Most frequent detection rules">
          <Query query={rules}>{(d) => <HorizontalBars title="Most frequent detection rules" data={d} />}</Query>
        </Card>
        <Card title="MITRE ATT&CK technique distribution">
          <Query query={techniques}>{(d) => <HorizontalBars title="Detections by ATT&CK technique" data={d.map((t) => ({ name: `${t.technique_id} ${t.technique}`, count: t.count }))} />}</Query>
        </Card>
      </div>
      <Card title="Recent security alerts" className="mt-4" actions={<Link to="/alerts">All alerts</Link>}>
        <Query query={recent}>{(d) => <Table caption="Recent alerts" rows={d.items} columns={alertColumns} empty="No alerts yet." />}</Query>
      </Card>
    </>
  )
}
