import { useEffect, useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router'
import { useAuth } from '../auth/AuthContext'
import { label } from '../lib/format'

const NAV: { group: string; items: { to: string; text: string; permission: string }[] }[] = [
  { group: 'Monitor', items: [
    { to: '/', text: 'Dashboard', permission: 'analytics:read' },
    { to: '/events', text: 'Event Explorer', permission: 'events:read' },
    { to: '/sources', text: 'Event Sources', permission: 'sources:read' },
  ] },
  { group: 'Respond', items: [
    { to: '/alerts', text: 'Alerts', permission: 'alerts:read' },
    { to: '/incidents', text: 'Incidents', permission: 'incidents:read' },
  ] },
  { group: 'Detect', items: [
    { to: '/detections', text: 'Detections', permission: 'detections:read' },
    { to: '/mitre', text: 'MITRE ATT&CK', permission: 'rules:read' },
    { to: '/analytics', text: 'Analytics & Reports', permission: 'analytics:read' },
  ] },
  { group: 'Manage', items: [
    { to: '/users', text: 'Users', permission: 'users:manage' },
    { to: '/audit', text: 'Audit Log', permission: 'audit:read' },
  ] },
]

export default function Layout() {
  const { me, can, logout } = useAuth()
  const [open, setOpen] = useState(false)
  const location = useLocation()
  useEffect(() => setOpen(false), [location.pathname])
  return (
    <div className="min-h-screen lg:flex">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:bg-panel focus:p-2">Skip to content</a>
      <aside className="border-line bg-panel lg:sticky lg:top-0 lg:h-screen lg:w-56 lg:shrink-0 lg:overflow-y-auto lg:border-r">
        <div className="flex items-center justify-between border-b border-line px-4 py-3">
          <span className="font-bold tracking-wide">⛨ SentinelOps <span className="text-xs font-normal text-mute">SOC</span></span>
          <button className="btn lg:hidden" aria-expanded={open} aria-controls="nav" onClick={() => setOpen(!open)}>Menu</button>
        </div>
        <nav id="nav" aria-label="Primary" className={`${open ? 'block' : 'hidden'} p-2 lg:block`}>
          {NAV.map((g) => {
            const items = g.items.filter((i) => can(i.permission))
            return items.length === 0 ? null : (
              <div key={g.group} className="mb-3">
                <p className="px-2 pb-1 text-[11px] font-semibold tracking-widest text-mute uppercase">{g.group}</p>
                {items.map((i) => (
                  <NavLink key={i.to} to={i.to} end={i.to === '/'}
                    className={({ isActive }) => `block rounded px-2 py-1.5 text-ink no-underline hover:bg-raised ${isActive ? 'border-l-2 border-accent bg-raised font-semibold' : ''}`}>
                    {i.text}
                  </NavLink>
                ))}
              </div>
            )
          })}
        </nav>
      </aside>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center justify-end gap-3 border-b border-line bg-panel px-4 py-2">
          <span className="text-mute">All times UTC</span>
          <NavLink to="/profile">{me?.full_name}</NavLink>
          <span className="rounded border border-line px-1.5 text-xs">{label(me?.role ?? '')}</span>
          <button className="btn" onClick={() => void logout().catch(() => {})}>Sign out</button>
        </div>
        <main id="main" className="p-4"><Outlet /></main>
      </div>
    </div>
  )
}
