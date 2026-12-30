import type { components } from './schema'

type S = components['schemas']
export interface Page<T> { items: T[]; total: number; page: number; page_size: number }

export type Me = S['MeOut']
export type User = S['UserOut']
export type UserRef = S['UserRef']
export type Session = S['SessionOut']
export type TokenPair = S['TokenOut']
export type EventSummary = S['EventSummary']
export type EventDetail = S['EventDetail']
export type Detection = S['DetectionOut']
export type DetectionDetail = S['DetectionDetail']
export type Alert = S['AlertOut']
export type AlertDetail = S['AlertDetail']
export type Incident = S['IncidentOut']
export type IncidentDetail = S['IncidentDetail']
export type TimelineItem = S['TimelineItem']
export type History = S['HistoryOut']
export type Note = S['NoteOut']
export type Rule = S['RuleOut']
export type Source = S['SourceOut']
export type SourceWithKey = S['SourceWithKey']
export type ContextEntry = S['ContextOut']
export type Failure = S['FailureOut']
export type Audit = S['AuditOut']
export type CountItem = S['CountItem']
export type SeriesItem = S['SeriesItem']
export type NamedCount = S['NamedCount']
export type TechniqueCount = S['TechniqueCount']

export interface Mapping {
  technique_id: string
  technique?: string
  url?: string
  rationale?: string
  tactics?: { id: string; name: string }[]
}
export interface Catalog {
  attack_version: string
  source: string
  techniques: Record<string, { name: string; url: string; tactics: { id: string; name: string }[] }>
}

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'] as const
export const CATEGORIES = ['authentication', 'authorization', 'endpoint', 'network', 'firewall', 'application', 'cloud', 'system', 'admin'] as const
export const ALERT_STATUSES = ['new', 'acknowledged', 'investigating', 'resolved', 'false_positive'] as const
export const INCIDENT_STATUSES = ['open', 'investigating', 'contained', 'resolved', 'closed'] as const
export const CLASSIFICATIONS = ['suspected', 'confirmed', 'not_an_incident'] as const
export const ROLES = ['read_only', 'soc_analyst', 'incident_responder', 'security_admin'] as const
