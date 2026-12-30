import { Suspense, lazy } from 'react'
import { Link, Route, Routes } from 'react-router'
import { RequireAuth, RequirePermission } from './auth/guards'
import Layout from './components/Layout'
import { Loading } from './components/ui'
import { AuditPage, Profile, Users } from './pages/Admin'
import Alerts, { AlertPage } from './pages/Alerts'
import Detections, { DetectionPage, RulePage } from './pages/Detections'
import Events, { EventPage } from './pages/Events'
import Incidents, { IncidentPage } from './pages/Incidents'
import Login from './pages/Login'
import Mitre from './pages/Mitre'
import Sources, { SourcePage } from './pages/Sources'

// Chart-heavy pages are split out so the triage views load without the charting library.
const Analytics = lazy(() => import('./pages/Analytics'))
const Dashboard = lazy(() => import('./pages/Dashboard'))

const guard = (permission: string, element: React.ReactNode) => <RequirePermission permission={permission}>{element}</RequirePermission>

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<RequireAuth />}>
        <Route element={<Layout />}>
          <Route index element={guard('analytics:read', <Suspense fallback={<Loading />}><Dashboard /></Suspense>)} />
          <Route path="events" element={guard('events:read', <Events />)} />
          <Route path="events/:id" element={guard('events:read', <EventPage />)} />
          <Route path="alerts" element={guard('alerts:read', <Alerts />)} />
          <Route path="alerts/:id" element={guard('alerts:read', <AlertPage />)} />
          <Route path="incidents" element={guard('incidents:read', <Incidents />)} />
          <Route path="incidents/:id" element={guard('incidents:read', <IncidentPage />)} />
          <Route path="detections" element={guard('detections:read', <Detections />)} />
          <Route path="detections/rules/:id" element={guard('rules:read', <RulePage />)} />
          <Route path="detections/:id" element={guard('detections:read', <DetectionPage />)} />
          <Route path="mitre" element={guard('rules:read', <Mitre />)} />
          <Route path="sources" element={guard('sources:read', <Sources />)} />
          <Route path="sources/:id" element={guard('sources:read', <SourcePage />)} />
          <Route path="analytics" element={guard('analytics:read', <Suspense fallback={<Loading />}><Analytics /></Suspense>)} />
          <Route path="users" element={guard('users:manage', <Users />)} />
          <Route path="audit" element={guard('audit:read', <AuditPage />)} />
          <Route path="profile" element={<Profile />} />
          <Route path="*" element={<p>Page not found. <Link to="/">Go to the dashboard</Link></p>} />
        </Route>
      </Route>
    </Routes>
  )
}
