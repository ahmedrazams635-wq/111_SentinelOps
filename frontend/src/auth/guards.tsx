import type { ReactNode } from 'react'
import { Navigate, Outlet, useLocation } from 'react-router'
import { Loading } from '../components/ui'
import { useAuth } from './AuthContext'

export function RequireAuth() {
  const { status, retry, logout } = useAuth()
  const location = useLocation()
  if (status === 'loading') return <Loading />
  if (status === 'offline') {
    return (
      <div role="alert" className="mx-auto mt-24 max-w-md rounded border border-line bg-panel p-4">
        <p className="mb-3">Cannot reach the SentinelOps API. Your session is kept.</p>
        <button className="btn btn-primary mr-2" onClick={retry}>Retry</button>
        <button className="btn" onClick={() => void logout().catch(() => {})}>Sign out</button>
      </div>
    )
  }
  if (status === 'out') return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />
  return <Outlet />
}

/** Hides UI the role cannot use. The backend remains the authority. */
export function Can({ permission, children }: { permission: string; children: ReactNode }) {
  return useAuth().can(permission) ? <>{children}</> : null
}

export function RequirePermission({ permission, children }: { permission: string; children: ReactNode }) {
  return useAuth().can(permission) ? (
    <>{children}</>
  ) : (
    <div role="alert" className="rounded border border-sev-medium p-4">
      <h1 className="font-semibold">Access denied</h1>
      <p className="text-mute">Your role does not permit this page.</p>
    </div>
  )
}
