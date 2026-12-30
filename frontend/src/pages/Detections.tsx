import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router'
import { send, useAction, useApi, usePage } from '../api/hooks'
import { SEVERITIES, type Detection, type DetectionDetail, type Mapping, type Rule } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { Can } from '../auth/guards'
import { Techniques, detectionColumns, eventColumns } from '../components/records'
import { Card, Confirm, Facts, FilterBar, Json, PageHeader, Pagination, Query, Select, Severity, Table, Tag } from '../components/ui'
import { label, when } from '../lib/format'
import { useFilters } from '../lib/useFilters'
import RuleForm from './RuleForm'

function Toggle({ rule }: { rule: Rule }) {
  const { can } = useAuth()
  const [ask, setAsk] = useState(false)
  const toggle = useAction(() => send('patch', `/rules/${rule.id}`, { enabled: !rule.enabled }), `Rule ${rule.enabled ? 'disabled' : 'enabled'}`, () => setAsk(false))
  const state = <Tag tone={rule.enabled ? 'ok' : 'warn'}>{rule.enabled ? 'Enabled' : 'Disabled'}</Tag>
  if (!can('rules:manage')) return state
  return (
    <span className="inline-flex items-center gap-2">
      {state}
      <button className={`btn ${rule.enabled ? 'btn-danger' : ''}`} onClick={() => setAsk(true)}>{rule.enabled ? 'Disable' : 'Enable'}<span className="sr-only"> {rule.name}</span></button>
      {ask && (
        <Confirm title={`${rule.enabled ? 'Disable' : 'Enable'} detection rule`} busy={toggle.isPending} onClose={() => setAsk(false)} onConfirm={() => toggle.mutate()}
          message={rule.enabled ? `“${rule.name}” will stop detecting. Monitoring coverage is reduced until it is re-enabled. The change is audited.` : `“${rule.name}” will evaluate new events. It is not applied retroactively.`} />
      )}
    </span>
  )
}

export default function Detections() {
  const f = useFilters()
  const history = f.value('tab') === 'history'
  const rules = usePage<Rule>('/rules', { page_size: 200, enabled: f.value('enabled'), sort: 'name' }, { enabled: !history })
  const detections = usePage<Detection>('/detections', { severity: f.value('severity'), technique: f.value('technique'), page: f.page, page_size: 25 }, { enabled: history, refetchInterval: 30000 })
  const [creating, setCreating] = useState(false)
  const navigate = useNavigate()
  return (
    <>
      <PageHeader title="Detection Management" subtitle="A detection is a suspicious indicator, not proof of an attack"
        actions={<Can permission="rules:manage"><button className="btn btn-primary" onClick={() => setCreating(true)}>New rule</button></Can>} />
      <div className="mb-3 flex gap-2" role="group" aria-label="View">
        <button className={`btn ${history ? '' : 'btn-primary'}`} aria-pressed={!history} onClick={() => f.set({ tab: '' })}>Rules</button>
        <button className={`btn ${history ? 'btn-primary' : ''}`} aria-pressed={history} onClick={() => f.set({ tab: 'history' })}>Detection history</button>
      </div>
      {history ? (
        <Card>
          <FilterBar><Select label="Severity" value={f.value('severity')} onChange={(v) => f.set({ tab: 'history', severity: v })} options={SEVERITIES} /></FilterBar>
          <Query query={detections}>
            {(d) => (
              <>
                <Table caption="Detection history" rows={d.items} columns={detectionColumns} empty="No detections recorded." />
                <Pagination page={f.page} pageSize={25} total={d.total} onPage={(p) => f.set({ tab: 'history', page: String(p) })} />
              </>
            )}
          </Query>
        </Card>
      ) : (
        <Card>
          <FilterBar><Select label="State" value={f.value('enabled')} onChange={(v) => f.set({ enabled: v })} options={[['true', 'Enabled'], ['false', 'Disabled']]} /></FilterBar>
          <Query query={rules}>
            {(d) => <Table caption="Detection rules" rows={d.items} empty="No rules." columns={[
              { head: 'Severity', cell: (r) => <Severity value={r.severity} /> },
              { head: 'Rule', cell: (r) => <><Link to={`/detections/rules/${r.id}`}>{r.name}</Link><div className="max-w-xl text-mute">{r.description}</div></> },
              { head: 'Type', cell: (r) => label(String(r.definition.type)) },
              { head: 'ATT&CK', cell: (r) => <Techniques mitre={r.mitre} /> },
              { head: 'State', cell: (r) => <Toggle rule={r} /> },
            ]} />}
          </Query>
        </Card>
      )}
      {creating && <RuleForm onClose={() => setCreating(false)} onSaved={(rule) => navigate(`/detections/rules/${rule.id}`)} />}
    </>
  )
}

export function RulePage() {
  const { id = '' } = useParams()
  const f = useFilters()
  const rule = useApi<Rule>(`/rules/${encodeURIComponent(id)}`)
  const detections = usePage<Detection>('/detections', { rule_id: id, page: f.page, page_size: 10 })
  const [editing, setEditing] = useState(false)
  return (
    <Query query={rule}>
      {(r) => (
        <>
          <PageHeader title={r.name} subtitle={<><Severity value={r.severity} /><span className="mono">{r.key}</span><span>version {r.version}</span></>}
            actions={<><Toggle rule={r} /><Can permission="rules:manage"><button className="btn" onClick={() => setEditing(true)}>Edit rule</button></Can></>} />
          <div className="grid gap-4 xl:grid-cols-2">
            <Card title="Description">
              <Facts items={[['Purpose', r.description], ['Updated', when(r.updated_at)], ['Type', label(String(r.definition.type))], ['Alerts', <Link key="a" to={`/alerts?rule_id=${r.id}`}>View alerts from this rule</Link>]]} />
              <h3 className="mt-3 mb-1 font-semibold">MITRE ATT&CK mappings</h3>
              {r.mitre.length === 0 && <p className="text-mute">This rule is deliberately unmapped.</p>}
              <ul className="space-y-2">
                {(r.mitre as unknown as Mapping[]).map((m) => (
                  <li key={m.technique_id}><Link to={`/mitre?technique=${m.technique_id}`}>{m.technique_id} {m.technique}</Link><div className="text-mute">{m.rationale}</div></li>
                ))}
              </ul>
            </Card>
            <Card title="Rule definition"><Json title="Rule definition" value={r.definition} /></Card>
          </div>
          <Card title="Detection history" className="mt-4">
            <Query query={detections}>
              {(d) => (
                <>
                  <Table caption="Detections from this rule" rows={d.items} columns={detectionColumns} empty="This rule has not fired." />
                  <Pagination page={f.page} pageSize={10} total={d.total} onPage={(p) => f.set({ page: String(p) })} />
                </>
              )}
            </Query>
          </Card>
          {editing && <RuleForm rule={r} onClose={() => setEditing(false)} onSaved={() => setEditing(false)} />}
        </>
      )}
    </Query>
  )
}

export function DetectionPage() {
  const { id = '' } = useParams()
  const detection = useApi<DetectionDetail>(`/detections/${encodeURIComponent(id)}`)
  return (
    <Query query={detection}>
      {(d) => (
        <>
          <PageHeader title="Detection" subtitle={<><Severity value={d.severity} /><Tag>Suspicious indicator</Tag></>} />
          <Card title="Explanation">
            <p className="mb-3">{d.explanation}</p>
            <Facts items={[
              ['Rule', <Link key="r" to={`/detections/rules/${d.rule_id}`}>View rule (detected with version {d.rule_version})</Link>],
              ['Window', `${when(d.first_event_at)} to ${when(d.last_event_at)}`], ['Events', d.event_count],
              ...Object.entries(d.group_values).map(([k, v]) => [label(k), String(v)] as [string, string]),
              ['ATT&CK', <Techniques key="m" mitre={d.mitre} />],
              ['Alert', d.alert_id ? <Link key="a" to={`/alerts/${d.alert_id}`}>Open alert</Link> : null],
            ]} />
          </Card>
          <Card title="Supporting events" className="mt-4">
            {d.events_truncated && <p className="mb-2 text-sev-medium">⚠ Showing the first {d.events.length} of {d.event_count} events.</p>}
            <Table caption="Supporting events" rows={d.events} columns={eventColumns} />
          </Card>
        </>
      )}
    </Query>
  )
}
