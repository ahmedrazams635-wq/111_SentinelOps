import { zodResolver } from '@hookform/resolvers/zod'
import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { z } from 'zod'
import { send, useAction, useApi, usePage } from '../api/hooks'
import { ROLES, type Audit, type Session, type User } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { Card, Confirm, Facts, Field, Json, Modal, PageHeader, Pagination, Query, Table, Tag, TextFilter } from '../components/ui'
import { label, when } from '../lib/format'
import { useFilters } from '../lib/useFilters'
import { endSession } from '../api/tokens'

/** Same policy the backend enforces. */
export const password = z.string().min(12, 'At least 12 characters').max(128)
  .refine((v) => [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(v)).length >= 3, 'Use three of: lower, upper, digit, symbol')

export const userSchema = z.object({
  email: z.email('Enter a valid email address'),
  full_name: z.string().trim().min(1, 'Name is required').max(120),
  role: z.enum(ROLES),
  password,
})
type NewUser = z.infer<typeof userSchema>

function CreateUser({ onClose }: { onClose: () => void }) {
  const { register, handleSubmit, formState: { errors } } = useForm<NewUser>({ resolver: zodResolver(userSchema), defaultValues: { role: 'soc_analyst' } })
  const create = useAction((v: NewUser) => send('post', '/users', v), 'User created', onClose)
  return (
    <Modal title="Create user" onClose={onClose}>
      <form noValidate className="space-y-3" onSubmit={handleSubmit((v) => create.mutate(v))}>
        <Field label="Email" error={errors.email?.message}><input className="input" type="email" autoComplete="off" {...register('email')} /></Field>
        <Field label="Full name" error={errors.full_name?.message}><input className="input" {...register('full_name')} /></Field>
        <Field label="Role"><select className="input" {...register('role')}>{ROLES.map((r) => <option key={r} value={r}>{label(r)}</option>)}</select></Field>
        <Field label="Initial password" error={errors.password?.message}><input className="input" type="password" autoComplete="new-password" {...register('password')} /></Field>
        <div className="flex justify-end gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button><button className="btn btn-primary" disabled={create.isPending}>Create</button></div>
      </form>
    </Modal>
  )
}

function Sessions({ user, onClose }: { user: User; onClose: () => void }) {
  const sessions = useApi<Session[]>(`/users/${user.id}/sessions`)
  const revoke = useAction(() => send('post', `/users/${user.id}/sessions/revoke`), 'Sessions revoked', onClose)
  return (
    <Modal title={`Sessions for ${user.full_name}`} onClose={onClose}>
      <Query query={sessions}>{(rows) => <Table caption="Sessions" rows={rows} empty="No sessions." columns={[
        { head: 'Started', cell: (s) => <span className="mono">{when(s.created_at)}</span> },
        { head: 'IP', cell: (s) => s.ip },
        { head: 'State', cell: (s) => (s.revoked_at ? 'Revoked' : new Date(s.expires_at) < new Date() ? 'Expired' : 'Active') },
      ]} />}</Query>
      <div className="mt-3 flex justify-between"><button className="btn btn-danger" disabled={revoke.isPending} onClick={() => revoke.mutate()}>Revoke all sessions</button><button className="btn" onClick={onClose}>Close</button></div>
    </Modal>
  )
}

export function Users() {
  const f = useFilters()
  const { me } = useAuth()
  const query = usePage<User>('/users', { page: f.page, page_size: 25, sort: 'email' })
  const [creating, setCreating] = useState(false)
  const [sessions, setSessions] = useState<User | null>(null)
  const [change, setChange] = useState<{ user: User; body: { role?: string; is_active?: boolean } } | null>(null)
  const update = useAction((c: NonNullable<typeof change>) => send('patch', `/users/${c.user.id}`, c.body), 'User updated', () => setChange(null))
  const unlock = useAction((id: string) => send('post', `/users/${id}/unlock`), 'Account unlocked')
  return (
    <>
      <PageHeader title="Users and Access" actions={<button className="btn btn-primary" onClick={() => setCreating(true)}>Create user</button>} />
      <Card>
        <Query query={query}>
          {(d) => (
            <>
              <Table caption="Users" rows={d.items} columns={[
                { head: 'Name', cell: (u) => <>{u.full_name}<div className="text-mute">{u.email}</div></> },
                { head: 'Role', cell: (u) => (
                  <select aria-label={`Role for ${u.email}`} className="input min-w-40" value={u.role} disabled={u.id === me?.id} onChange={(e) => setChange({ user: u, body: { role: e.target.value } })}>
                    {ROLES.map((r) => <option key={r} value={r}>{label(r)}</option>)}
                  </select>) },
                { head: 'Status', cell: (u) => (
                  <span className="flex flex-wrap gap-1"><Tag tone={u.is_active ? 'ok' : 'warn'}>{u.is_active ? 'Active' : 'Disabled'}</Tag>
                    {u.locked_until && new Date(u.locked_until) > new Date() && <Tag tone="warn">Locked</Tag>}</span>) },
                { head: 'Last sign-in', cell: (u) => <span className="mono">{when(u.last_login_at)}</span> },
                { head: 'Actions', cell: (u) => (
                  <span className="flex flex-wrap gap-2">
                    <button className="btn" onClick={() => setSessions(u)}>Sessions<span className="sr-only"> for {u.email}</span></button>
                    {u.locked_until && new Date(u.locked_until) > new Date() && <button className="btn" onClick={() => unlock.mutate(u.id)}>Unlock</button>}
                    {u.id !== me?.id && <button className={`btn ${u.is_active ? 'btn-danger' : ''}`} onClick={() => setChange({ user: u, body: { is_active: !u.is_active } })}>{u.is_active ? 'Disable' : 'Enable'}<span className="sr-only"> {u.email}</span></button>}
                  </span>) },
              ]} />
              <Pagination page={f.page} pageSize={25} total={d.total} onPage={(p) => f.set({ page: String(p) })} />
            </>
          )}
        </Query>
      </Card>
      {creating && <CreateUser onClose={() => setCreating(false)} />}
      {sessions && <Sessions user={sessions} onClose={() => setSessions(null)} />}
      {change && (
        <Confirm title="Change user access" busy={update.isPending} onClose={() => setChange(null)} onConfirm={() => update.mutate(change)}
          message={change.body.role ? `Change ${change.user.email} to ${label(change.body.role)}?` : `${change.body.is_active ? 'Enable' : 'Disable'} ${change.user.email}?`} />
      )}
    </>
  )
}

export function AuditPage() {
  const f = useFilters()
  const query = usePage<Audit>('/audit', { action: f.value('action'), page: f.page, page_size: 50 })
  return (
    <>
      <PageHeader title="Audit Activity" subtitle="Append-only record of sign-ins and administrative and incident changes" />
      <Card>
        <div className="mb-3 max-w-72"><TextFilter label="Exact action (e.g. auth.login_failed)" value={f.value('action')} onApply={(v) => f.set({ action: v })} /></div>
        <Query query={query}>
          {(d) => (
            <>
              <Table caption="Audit log" rows={d.items} empty="No audit records." columns={[
                { head: 'Time', cell: (a) => <span className="mono whitespace-nowrap">{when(a.created_at)}</span> },
                { head: 'Actor', cell: (a) => <span className="break-all">{a.actor_label}</span> },
                { head: 'Action', cell: (a) => a.action },
                { head: 'Target', cell: (a) => <span className="mono">{a.target_type} {a.target_id?.slice(0, 8)}</span> },
                { head: 'IP', cell: (a) => a.ip },
                { head: 'Details', cell: (a) => (Object.keys(a.details).length ? <details><summary>Show</summary><Json title="Audit details" value={a.details} /></details> : '—') },
              ]} />
              <Pagination page={f.page} pageSize={50} total={d.total} onPage={(p) => f.set({ page: String(p) })} />
            </>
          )}
        </Query>
      </Card>
    </>
  )
}

export const passwordSchema = z.object({ current_password: z.string().min(1, 'Required'), new_password: password, confirm: z.string() })
  .refine((v) => v.new_password === v.confirm, { path: ['confirm'], message: 'Passwords do not match' })

export function Profile() {
  const { me } = useAuth()
  const { register, handleSubmit, formState: { errors } } = useForm<z.infer<typeof passwordSchema>>({ resolver: zodResolver(passwordSchema) })
  // Changing the password revokes every session, including this one.
  const change = useAction(({ current_password, new_password }: z.infer<typeof passwordSchema>) => send('post', '/auth/password', { current_password, new_password }), 'Password changed. Sign in again.', endSession)
  if (!me) return null
  return (
    <>
      <PageHeader title="My Account" />
      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="Current user">
          <Facts items={[['Name', me.full_name], ['Email', me.email], ['Role', label(me.role)], ['Permissions', me.permissions.join(', ')], ['Last sign-in', when(me.last_login_at)]]} />
        </Card>
        <Card title="Change password">
          <form noValidate className="space-y-3" onSubmit={handleSubmit((v) => change.mutate(v))}>
            <Field label="Current password" error={errors.current_password?.message}><input className="input" type="password" autoComplete="current-password" {...register('current_password')} /></Field>
            <Field label="New password" error={errors.new_password?.message}><input className="input" type="password" autoComplete="new-password" {...register('new_password')} /></Field>
            <Field label="Confirm new password" error={errors.confirm?.message}><input className="input" type="password" autoComplete="new-password" {...register('confirm')} /></Field>
            <button className="btn btn-primary" disabled={change.isPending}>Change password</button>
          </form>
        </Card>
      </div>
    </>
  )
}

