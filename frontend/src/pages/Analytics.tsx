import { get } from '../api/client'
import { useApi } from '../api/hooks'
import type { Alert, CountItem, NamedCount, Page, SeriesItem, TechniqueCount } from '../api/types'
import { HorizontalBars, SEVERITY_COLOR, TimeSeries } from '../components/charts'
import { useToast } from '../components/toast'
import { Card, PageHeader, Query, Select } from '../components/ui'
import { downloadCsv, toCsv } from '../lib/csv'
import { RANGES, label, rangeStart, type Range } from '../lib/format'
import { useFilters } from '../lib/useFilters'

const EXPORT_PAGES = 10

export default function Analytics() {
  const f = useFilters()
  const toast = useToast()
  const range = (f.value('range') in RANGES ? f.value('range') : '30d') as Range
  const params = { start: rangeStart(range) }
  const interval = range === '24h' ? 'hour' : 'day'
  const activity = useApi<SeriesItem[]>('/analytics/activity', { ...params, interval })
  const detections = useApi<SeriesItem[]>('/analytics/detection-trends', { ...params, interval })
  const categories = useApi<CountItem[]>('/analytics/events-by-category', params)
  const severities = useApi<CountItem[]>('/analytics/alerts-by-severity', params)
  const incidents = useApi<CountItem[]>('/analytics/incident-status', params)
  const rules = useApi<NamedCount[]>('/analytics/top-rules', { ...params, limit: 20 })
  const sources = useApi<NamedCount[]>('/analytics/top-sources', { ...params, limit: 20 })
  const techniques = useApi<TechniqueCount[]>('/analytics/mitre-techniques', params)
  const all = [categories, severities, incidents, rules, sources, techniques]

  const exportSummary = () => {
    const rows: (string | number)[][] = []
    const add = (section: string, items: { name: string; count: number }[]) => items.forEach((i) => rows.push([section, i.name, i.count]))
    add('Events by category', categories.data!.map((c) => ({ name: c.key, count: c.count })))
    add('Alerts by severity', severities.data!.map((c) => ({ name: c.key, count: c.count })))
    add('Incidents by status', incidents.data!.map((c) => ({ name: c.key, count: c.count })))
    add('Detections by rule (top 20)', rules.data!)
    add('Events by source (top 20)', sources.data!)
    add('Detections by technique', techniques.data!.map((t) => ({ name: `${t.technique_id} ${t.technique}`, count: t.count })))
    downloadCsv(`sentinelops-summary-${range}.csv`, toCsv(['Section', 'Item', 'Count'], rows))
  }

  const exportAlerts = async () => {
    try {
      const items: Alert[] = []
      let total = 0
      for (let page = 1; page <= EXPORT_PAGES; page++) {
        const d = await get<Page<Alert>>('/alerts', { ...params, page, page_size: 200 })
        items.push(...d.items)
        total = d.total
        if (items.length >= total || !d.items.length) break
      }
      downloadCsv(`sentinelops-alerts-${range}.csv`, toCsv(
        ['id', 'title', 'severity', 'status', 'occurrences', 'first_seen', 'last_seen', 'synthetic'],
        items.map((a) => [a.id, a.title, a.severity, a.status, a.occurrence_count, a.first_seen, a.last_seen, String(a.is_synthetic)])))
      toast(items.length < total ? 'error' : 'success', items.length < total ? `Export limited to ${items.length} of ${total} alerts.` : `Exported ${items.length} alerts.`)
    } catch {
      toast('error', 'Export failed.')
    }
  }

  return (
    <>
      <PageHeader title="Analytics & Reports" actions={
        <>
          <Select label="Time range" all={null} value={range} onChange={(v) => f.set({ range: v })} options={Object.keys(RANGES).map((r) => [r, `Last ${r}`] as [string, string])} />
          <button className="btn" disabled={!all.every((q) => q.data && !q.isPlaceholderData)} onClick={exportSummary}>Export summary CSV</button>
          <button className="btn" onClick={() => void exportAlerts()}>Export alerts CSV</button>
        </>} />
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Event trend"><Query query={activity}>{(d) => <TimeSeries items={d} interval={interval} title="Event trend" />}</Query></Card>
        <Card title="Detection trend"><Query query={detections}>{(d) => <TimeSeries items={d} interval={interval} title="Detection trend" colors={SEVERITY_COLOR} order={['critical', 'high', 'medium', 'low', 'informational']} />}</Query></Card>
        <Card title="Alerts by severity"><Query query={severities}>{(d) => <HorizontalBars title="Alerts by severity" colors={SEVERITY_COLOR} data={d.map((c) => ({ key: c.key, name: label(c.key), count: c.count }))} />}</Query></Card>
        <Card title="Incidents created, by current status"><Query query={incidents}>{(d) => <HorizontalBars title="Incidents by status" data={d.map((c) => ({ name: label(c.key), count: c.count }))} />}</Query></Card>
        <Card title="Detections by rule"><Query query={rules}>{(d) => <HorizontalBars title="Detections by rule" data={d} />}</Query></Card>
        <Card title="Events by source"><Query query={sources}>{(d) => <HorizontalBars title="Events by source" data={d} />}</Query></Card>
      </div>
    </>
  )
}
