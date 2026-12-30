/** Shared presentation. Event, alert and note text is attacker-influenced: it is only ever rendered as text. */
import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { apiError } from '../api/client'
import { label } from '../lib/format'

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="mb-4 flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold break-words">{title}</h1>
        {subtitle && <div className="mt-1 flex flex-wrap items-center gap-2 text-mute">{subtitle}</div>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  )
}

export function Card({ title, actions, children, className = '' }: { title?: string; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`min-w-0 rounded-md border border-line bg-panel ${className}`}>
      {(title || actions) && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-3 py-2">
          <h2 className="text-sm font-semibold">{title}</h2>
          {actions}
        </div>
      )}
      <div className="p-3">{children}</div>
    </section>
  )
}

const SEVERITY_STYLE: Record<string, [string, string]> = {
  critical: ['text-sev-critical border-sev-critical', '◆'],
  high: ['text-sev-high border-sev-high', '▲'],
  medium: ['text-sev-medium border-sev-medium', '●'],
  low: ['text-sev-low border-sev-low', '▼'],
  informational: ['text-sev-info border-sev-info', '○'],
}

export function Severity({ value }: { value: string }) {
  const [style, icon] = SEVERITY_STYLE[value] ?? SEVERITY_STYLE.informational
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-1.5 text-xs font-semibold whitespace-nowrap ${style}`}>
      <span aria-hidden>{icon}</span>{label(value)}
    </span>
  )
}

export function Tag({ children, tone = 'plain' }: { children: ReactNode; tone?: 'plain' | 'synthetic' | 'ok' | 'warn' }) {
  const style = { plain: 'border-line text-ink', synthetic: 'border-[#9887ef] text-[#b8acf5] border-dashed', ok: 'border-ok text-ok', warn: 'border-sev-medium text-sev-medium' }[tone]
  return <span className={`inline-block rounded border px-1.5 text-xs whitespace-nowrap ${style}`}>{children}</span>
}

export const Status = ({ value }: { value: string }) => <Tag>{label(value)}</Tag>
export const Origin = ({ synthetic }: { synthetic: boolean }) =>
  synthetic ? <Tag tone="synthetic">SYNTHETIC</Tag> : <Tag>Ingested</Tag>

export const Loading = () => <p role="status" className="p-4 text-mute">Loading…</p>
export const Empty = ({ children = 'Nothing to show.' }: { children?: ReactNode }) => <p className="p-4 text-center text-mute">{children}</p>

export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  const e = apiError(error)
  const title = e.status === 403 ? 'Access denied' : e.status === 404 ? 'Not found' : 'Could not load data'
  return (
    <div role="alert" className="rounded border border-sev-critical p-4">
      <p className="font-semibold text-sev-critical">✖ {title}</p>
      <p className="text-mute">{e.message}</p>
      {retry && e.status !== 403 && e.status !== 404 && <button className="btn mt-2" onClick={retry}>Retry</button>}
    </div>
  )
}

interface QueryLike<T> { data: T | undefined; error: unknown; isPending: boolean; refetch: () => unknown }

export function Query<T>({ query, children }: { query: QueryLike<T>; children: (data: T) => ReactNode }) {
  if (query.data !== undefined) {
    return (
      <>
        {!!query.error && <p role="alert" className="mb-2 text-sev-medium">⚠ Refresh failed; showing earlier data. {apiError(query.error).message}</p>}
        {children(query.data)}
      </>
    )
  }
  if (query.error) return <ErrorState error={query.error} retry={() => void query.refetch()} />
  return query.isPending ? <Loading /> : null
}

export interface Column<T> { head: string; cell: (row: T) => ReactNode; className?: string }

export function Table<T extends { id: string }>({ rows, columns, empty, caption }: { rows: T[]; columns: Column<T>[]; empty?: string; caption: string }) {
  if (!rows.length) return <Empty>{empty}</Empty>
  return (
    <div className="overflow-x-auto">
      <table className="tbl">
        <caption className="sr-only">{caption}</caption>
        <thead><tr>{columns.map((c) => <th key={c.head} scope="col">{c.head}</th>)}</tr></thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.id}>{columns.map((c) => <td key={c.head} className={c.className}>{c.cell(row)}</td>)}</tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function Pagination({ page, pageSize, total, onPage }: { page: number; pageSize: number; total: number; onPage: (page: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize))
  return (
    <nav aria-label="Pagination" className="flex flex-wrap items-center justify-between gap-2 pt-3 text-mute">
      <span>{total.toLocaleString()} result{total === 1 ? '' : 's'} · page {page} of {pages}</span>
      <span className="flex gap-2">
        <button className="btn" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
        <button className="btn" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
      </span>
    </nav>
  )
}

export function Field({ label: text, error, children, className = '' }: { label: string; error?: string; children: ReactNode; className?: string }) {
  return (
    <div className={className}>
      <label className="block">
        <span className="mb-1 block text-xs font-medium text-mute">{text}</span>
        {children}
      </label>
      {error && <p role="alert" className="mt-1 text-xs text-sev-critical">{error}</p>}
    </div>
  )
}

export function Select({ label: text, value, onChange, options, all = 'All' }: {
  label: string; value: string; onChange: (v: string) => void; options: readonly (string | [string, string])[]; all?: string | null
}) {
  return (
    <Field label={text}>
      <select className="input" value={value} onChange={(e) => onChange(e.target.value)}>
        {all !== null && <option value="">{all}</option>}
        {options.map((o) => {
          const [v, t] = Array.isArray(o) ? o : [o, label(o)]
          return <option key={v} value={v}>{t}</option>
        })}
      </select>
    </Field>
  )
}

/** Text filter that applies on Enter or blur, not on every keystroke. */
export function TextFilter({ label: text, value, onApply, placeholder }: { label: string; value: string; onApply: (v: string) => void; placeholder?: string }) {
  const [draft, setDraft] = useState(value)
  useEffect(() => setDraft(value), [value])
  const apply = () => draft.trim() !== value && onApply(draft.trim())
  return (
    <form onSubmit={(e) => { e.preventDefault(); apply() }}>
      <Field label={text}>
        <input className="input" value={draft} maxLength={100} placeholder={placeholder} onChange={(e) => setDraft(e.target.value)} onBlur={apply} />
      </Field>
    </form>
  )
}

export const FilterBar = ({ children }: { children: ReactNode }) => (
  <div className="mb-3 grid grid-cols-2 items-end gap-3 sm:grid-cols-3 lg:grid-cols-5">{children}</div>
)

export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null)
  const heading = useId()
  const close = useRef(onClose)
  close.current = onClose
  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null
    ref.current?.focus()
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') close.current()
      if (e.key !== 'Tab' || !ref.current) return
      const items = ref.current.querySelectorAll<HTMLElement>('button,input,select,textarea,a[href]')
      const first = items[0]
      const last = items[items.length - 1]
      if (e.shiftKey && (document.activeElement === first || document.activeElement === ref.current)) { e.preventDefault(); last?.focus() }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first?.focus() }
    }
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('keydown', onKey); opener?.focus() }
  }, [])
  return (
    <div className="fixed inset-0 z-40 flex items-start justify-center overflow-y-auto bg-black/70 p-4">
      <div ref={ref} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby={heading} className="mt-10 w-full max-w-lg rounded-md border border-line bg-panel p-4">
        <h2 id={heading} className="mb-3 text-base font-semibold">{title}</h2>
        {children}
      </div>
    </div>
  )
}

/** Confirmation for sensitive actions, optionally collecting the reason the backend requires. */
export function Confirm({ title, message, confirmLabel = 'Confirm', reason = false, busy, onConfirm, onClose }: {
  title: string; message: string; confirmLabel?: string; reason?: boolean; busy?: boolean
  onConfirm: (reason: string) => void; onClose: () => void
}) {
  const [text, setText] = useState('')
  return (
    <Modal title={title} onClose={onClose}>
      <form onSubmit={(e) => { e.preventDefault(); if (!reason || text.trim()) onConfirm(text.trim()) }}>
        <p className="mb-3 text-mute">{message}</p>
        {reason && (
          <Field label="Reason (required)">
            <textarea className="input" rows={3} maxLength={1000} required value={text} onChange={(e) => setText(e.target.value)} />
          </Field>
        )}
        <div className="mt-3 flex justify-end gap-2">
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn btn-primary" disabled={busy || (reason && !text.trim())}>{confirmLabel}</button>
        </div>
      </form>
    </Modal>
  )
}

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-[10rem_1fr]">
      {items.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-mute">{k}</dt>
          <dd className="min-w-0 break-words">{v === null || v === undefined || v === '' ? '—' : v}</dd>
        </div>
      ))}
    </dl>
  )
}

export const Json = ({ value, title }: { value: unknown; title: string }) => (
  <pre tabIndex={0} aria-label={title} className="mono max-h-96 overflow-auto rounded border border-line bg-base p-2 whitespace-pre-wrap break-all">
    {JSON.stringify(value, null, 2)}
  </pre>
)
