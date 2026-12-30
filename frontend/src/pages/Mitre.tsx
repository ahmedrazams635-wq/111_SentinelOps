import { Link } from 'react-router'
import { useApi, usePage } from '../api/hooks'
import type { Alert, Catalog, Mapping, Rule, TechniqueCount } from '../api/types'
import { useAlertColumns } from '../components/records'
import { Card, Empty, FilterBar, PageHeader, Query, Select, Severity, Table, Tag } from '../components/ui'
import { rangeStart } from '../lib/format'
import { useFilters } from '../lib/useFilters'

export default function Mitre() {
  const f = useFilters()
  const catalog = useApi<Catalog>('/rules/mitre-catalog')
  const rules = usePage<Rule>('/rules', { page_size: 200, sort: 'name' })
  const counts = useApi<TechniqueCount[]>('/analytics/mitre-techniques', { start: rangeStart('365d') })
  const tactic = f.value('tactic')
  const technique = f.value('technique')
  const alerts = usePage<Alert>('/alerts', { technique, page_size: 25 }, { enabled: !!technique })
  const columns = useAlertColumns()

  return (
    <Query query={catalog}>
      {(c) => {
        const all = Object.entries(c.techniques)
        const tactics = [...new Map(all.flatMap(([, t]) => t.tactics).map((t) => [t.id, t.name]))].sort()
        const shown = all.filter(([id, t]) => (!tactic || t.tactics.some((x) => x.id === tactic)) && (!technique || id === technique))
        const rulesFor = (id: string) => (rules.data?.items ?? []).filter((r) => (r.mitre as unknown as Mapping[]).some((m) => m.technique_id === id))
        return (
          <>
            <PageHeader title="MITRE ATT&CK Explorer" subtitle={<>Enterprise ATT&CK v{c.attack_version}. Techniques mapped by this deployment's catalog; counts cover 365 days. A mapping describes what a rule looks for, not that an attack happened.</>}
              actions={<a href="https://attack.mitre.org/" target="_blank" rel="noopener noreferrer">attack.mitre.org ↗</a>} />
            <FilterBar>
              <Select label="Tactic" value={tactic} onChange={(v) => f.set({ tactic: v, technique: '' })} options={tactics.map(([id, n]) => [id, `${id} ${n}`] as [string, string])} />
              <Select label="Technique" value={technique} onChange={(v) => f.set({ technique: v })} options={all.map(([id, t]) => [id, `${id} ${t.name}`] as [string, string])} />
            </FilterBar>
            {shown.length === 0 && <Empty>No technique matches.</Empty>}
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {shown.map(([id, t]) => {
                const mapped = rulesFor(id)
                return (
                  <Card key={id} title={`${id} ${t.name}`}>
                    <p className="flex flex-wrap gap-1">{t.tactics.map((x) => <Tag key={x.id}>{x.name}</Tag>)}</p>
                    <p className="my-2 text-mute">Detections (365d): <strong className="text-ink">{counts.data?.find((n) => n.technique_id === id)?.count ?? (counts.data ? 0 : '…')}</strong></p>
                    {mapped.length === 0 && <p className="text-mute">No rule maps to this technique.</p>}
                    <ul className="space-y-1">
                      {mapped.map((r) => (
                        <li key={r.id}>
                          <Severity value={r.severity} /> <Link to={`/detections/rules/${r.id}`}>{r.name}</Link>
                          {technique === id && <div className="text-mute">{(r.mitre as unknown as Mapping[]).find((m) => m.technique_id === id)?.rationale}</div>}
                        </li>
                      ))}
                    </ul>
                    <p className="mt-2 flex gap-3">
                      {technique !== id && <button className="btn" onClick={() => f.set({ technique: id })}>Show alerts<span className="sr-only"> for {id}</span></button>}
                      <a href={t.url.startsWith('https://attack.mitre.org/') ? t.url : 'https://attack.mitre.org/'} target="_blank" rel="noopener noreferrer">Reference ↗</a>
                    </p>
                  </Card>
                )
              })}
            </div>
            {technique && (
              <Card title={`Alerts with ${technique}`} className="mt-4">
                <Query query={alerts}>{(d) => <Table caption="Alerts for technique" rows={d.items} columns={columns} empty="No alerts for this technique." />}</Query>
              </Card>
            )}
          </>
        )
      }}
    </Query>
  )
}
