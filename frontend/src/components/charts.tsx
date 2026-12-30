/** Charts. One hue for magnitude; severity uses the reserved status colors with labels. Each has a table view. */
import { Bar, BarChart, CartesianGrid, Cell, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import type { SeriesItem } from '../api/types'
import { label } from '../lib/format'
import { Empty } from './ui'

export const SEVERITY_COLOR: Record<string, string> = {
  critical: '#eb6263', high: '#e76624', medium: '#d28e05', low: '#338ced', informational: '#8b94a3',
}
const SERIES = ['#338ced', '#e76624', '#00a888', '#d28e05', '#e24d8b', '#0aac23', '#9887ef', '#eb6263']
const axis = { stroke: '#9aa5b4', fontSize: 11, tickLine: false }
const tooltip = { contentStyle: { background: '#1c222a', border: '1px solid #2a323d', borderRadius: 4 }, labelStyle: { color: '#e9ecf1' }, itemStyle: { color: '#e9ecf1' }, cursor: { fill: '#ffffff10' } }

function DataTable({ head, rows }: { head: string[]; rows: (string | number)[][] }) {
  return (
    <details className="mt-1 text-xs text-mute">
      <summary className="cursor-pointer">View as table</summary>
      <div className="max-h-48 overflow-auto">
        <table className="tbl">
          <thead><tr>{head.map((h) => <th key={h} scope="col">{h}</th>)}</tr></thead>
          <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j}>{c}</td>)}</tr>)}</tbody>
        </table>
      </div>
    </details>
  )
}

export function HorizontalBars({ data, title, colors }: { data: { name: string; count: number; key?: string }[]; title: string; colors?: Record<string, string> }) {
  if (!data.length) return <Empty>No data in this period.</Empty>
  return (
    <figure aria-label={title}>
      <ResponsiveContainer width="100%" height={Math.max(120, data.length * 30)}>
        <BarChart data={data} layout="vertical" margin={{ left: 0, right: 16 }}>
          <XAxis type="number" allowDecimals={false} {...axis} />
          <YAxis type="category" dataKey="name" width={210} {...axis} interval={0}
            tickFormatter={(v: string) => (v.length > 34 ? `${v.slice(0, 33)}…` : v)} />
          <Tooltip {...tooltip} />
          <Bar dataKey="count" name="Count" fill={SERIES[0]} radius={[0, 4, 4, 0]} barSize={16} isAnimationActive={false}>
            {data.map((d) => <Cell key={d.name} fill={colors?.[d.key ?? ''] ?? SERIES[0]} />)}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
      <DataTable head={['Name', 'Count']} rows={data.map((d) => [d.name, d.count])} />
    </figure>
  )
}

/** Pivot series rows into one object per time bucket. Keys beyond the palette fold into "other". */
export function pivot(items: SeriesItem[], order?: string[]) {
  const totals = new Map<string, number>()
  items.forEach((i) => totals.set(i.key, (totals.get(i.key) ?? 0) + i.count))
  let keys = order ? order.filter((k) => totals.has(k)) : [...totals].sort((a, b) => b[1] - a[1]).map(([k]) => k)
  const folded = keys.length > SERIES.length ? new Set(keys.slice(SERIES.length - 1)) : new Set<string>()
  if (folded.size) keys = [...keys.slice(0, SERIES.length - 1), 'other']
  const buckets = new Map<string, Record<string, string | number>>()
  for (const i of items) {
    const row = buckets.get(i.time) ?? { time: i.time }
    const key = folded.has(i.key) ? 'other' : i.key
    row[key] = Number(row[key] ?? 0) + i.count
    buckets.set(i.time, row)
  }
  return { keys, rows: [...buckets.values()].sort((a, b) => String(a.time).localeCompare(String(b.time))) }
}

export function TimeSeries({ items, interval, title, colors, order }: {
  items: SeriesItem[]; interval: 'hour' | 'day'; title: string; colors?: Record<string, string>; order?: string[]
}) {
  if (!items.length) return <Empty>No data in this period.</Empty>
  const { keys, rows } = pivot(items, order)
  const tick = (t: string) => (interval === 'day' ? t.slice(5, 10) : `${t.slice(5, 10)} ${t.slice(11, 13)}h`)
  return (
    <figure aria-label={title}>
      <ResponsiveContainer width="100%" height={260}>
        <BarChart data={rows}>
          <CartesianGrid stroke="#2a323d" vertical={false} />
          <XAxis dataKey="time" tickFormatter={tick} {...axis} minTickGap={24} />
          <YAxis allowDecimals={false} width={36} {...axis} />
          <Tooltip {...tooltip} labelFormatter={(t) => tick(String(t))} />
          <Legend wrapperStyle={{ fontSize: 11 }} formatter={(v: string) => <span style={{ color: '#9aa5b4' }}>{label(v)}</span>} />
          {keys.map((k, i) => (
            <Bar key={k} dataKey={k} name={k} stackId="a" fill={colors?.[k] ?? SERIES[i]} stroke="#15191f" strokeWidth={1} isAnimationActive={false} />
          ))}
        </BarChart>
      </ResponsiveContainer>
      <DataTable head={['Time (UTC)', ...keys.map(label)]} rows={rows.map((r) => [tick(String(r.time)), ...keys.map((k) => Number(r[k] ?? 0))])} />
    </figure>
  )
}
