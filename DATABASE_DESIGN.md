# Database design

PostgreSQL 16 is authoritative. OpenSearch holds a rebuildable search copy without raw payloads.

```
roles 1-* users 1-* user_sessions
event_sources 1-* security_events *-* detections *-1 detection_rules
                                    detections *-1 alerts *-* incidents
alerts 1-* alert_history, investigation_notes
incidents 1-* incident_activities, investigation_notes
```

Migration `0001` creates the schema and the audit-log triggers. Upgrade, downgrade and drift check (`alembic check`)
were run against PostgreSQL 16. After a model change: `alembic revision --autogenerate -m "..."` and review it.

## Constraints that carry behaviour
* `security_events (source_id, fingerprint)` unique: race-safe de-duplication.
* `alerts.dedup_key` unique while status is open: one open alert per rule and group.
* `detection_events` primary key: idempotent reprocessing.
* `investigation_notes`: check that exactly one parent is set.
* `audit_logs`: triggers reject update, delete and truncate (a database owner can still disable them).

`user_sessions`, `alert_history` and similar tables use UUID keys. Times are `timestamptz` in UTC.

## audit_logs
Append-only audit trail

| Column | Type | Null | Key |
|---|---|---|---|
| created_at | TIMESTAMP WITH TIME ZONE | no |  |
| actor_id | UUID | yes |  |
| actor_label | VARCHAR(254) | no |  |
| action | VARCHAR(64) | no |  |
| target_type | VARCHAR(32) | no |  |
| target_id | VARCHAR(64) | yes |  |
| details | JSONB | no |  |
| ip | VARCHAR(45) | yes |  |
| id | UUID | no | PK |

Indexes: `ix_audit_logs_action`, `ix_audit_logs_actor_id`, `ix_audit_logs_created_at`

## context_entries
Enrichment data

| Column | Type | Null | Key |
|---|---|---|---|
| kind | VARCHAR(16) | no |  |
| key | VARCHAR(255) | no |  |
| attributes | JSONB | no |  |
| id | UUID | no | PK |
| created_at | TIMESTAMP WITH TIME ZONE | no |  |
| updated_at | TIMESTAMP WITH TIME ZONE | no |  |

## detection_rules
Configurable rules

| Column | Type | Null | Key |
|---|---|---|---|
| key | VARCHAR(64) | no |  |
| name | VARCHAR(150) | no |  |
| description | TEXT | no |  |
| severity | VARCHAR(16) | no |  |
| enabled | BOOLEAN | no |  |
| definition | JSONB | no |  |
| mitre | JSONB | no |  |
| version | INTEGER | no |  |
| id | UUID | no | PK |
| created_at | TIMESTAMP WITH TIME ZONE | no |  |
| updated_at | TIMESTAMP WITH TIME ZONE | no |  |

## event_sources
Registered sources; hashed API key

| Column | Type | Null | Key |
|---|---|---|---|
| name | VARCHAR(100) | no |  |
| source_type | VARCHAR(32) | no |  |
| description | VARCHAR(500) | no |  |
| key_id | VARCHAR(16) | no |  |
| key_hash | VARCHAR(64) | no |  |
| is_active | BOOLEAN | no |  |
| is_synthetic | BOOLEAN | no |  |
| allowed_categories | JSONB | no |  |
| syslog_ips | JSONB | no |  |
| last_seen_at | TIMESTAMP WITH TIME ZONE | yes |  |
| id | UUID | no | PK |
| created_at | TIMESTAMP WITH TIME ZONE | no |  |
| updated_at | TIMESTAMP WITH TIME ZONE | no |  |

## roles
Role reference

| Column | Type | Null | Key |
|---|---|---|---|
| name | VARCHAR(32) | no | PK |
| description | VARCHAR(200) | no |  |

## ingestion_failures
Rejected items, redacted

| Column | Type | Null | Key |
|---|---|---|---|
| source_id | UUID | no | FK event_sources.id |
| created_at | TIMESTAMP WITH TIME ZONE | no |  |
| errors | JSONB | no |  |
| payload | JSONB | no |  |
| id | UUID | no | PK |

Indexes: `ix_ingestion_failures_created_at`, `ix_ingestion_failures_source_id`

## security_events
Normalized events with raw JSONB

| Column | Type | Null | Key |
|---|---|---|---|
| source_id | UUID | no | FK event_sources.id |
| source_type | VARCHAR(32) | no |  |
| external_id | VARCHAR(128) | yes |  |
| fingerprint | VARCHAR(64) | no |  |
| event_time | TIMESTAMP WITH TIME ZONE | no |  |
| received_at | TIMESTAMP WITH TIME ZONE | no |  |
| time_inferred | BOOLEAN | no |  |
| category | VARCHAR(32) | no |  |
| action | VARCHAR(64) | no |  |
| outcome | VARCHAR(16) | no |  |
| severity | VARCHAR(16) | no |  |
| description | TEXT | no |  |
| username | VARCHAR(255) | yes |  |
| src_ip | VARCHAR(45) | yes |  |
| dst_ip | VARCHAR(45) | yes |  |
| dst_port | INTEGER | yes |  |
| host | VARCHAR(255) | yes |  |
| resource | VARCHAR(512) | yes |  |
| process | VARCHAR(255) | yes |  |
| privileged | BOOLEAN | no |  |
| off_hours | BOOLEAN | no |  |
| normalized | JSONB | no |  |
| enrichment | JSONB | no |  |
| raw | JSONB | no |  |
| processing_status | VARCHAR(16) | no |  |
| attempts | INTEGER | no |  |
| last_error | VARCHAR(200) | yes |  |
| processed_at | TIMESTAMP WITH TIME ZONE | yes |  |
| indexed_at | TIMESTAMP WITH TIME ZONE | yes |  |
| is_synthetic | BOOLEAN | no |  |
| id | UUID | no | PK |

Indexes: `ix_events_action_time`, `ix_events_category_time`, `ix_events_srcip_time`, `ix_events_time`, `ix_events_unprocessed`, `ix_events_user_time`

## users
Accounts (Argon2id hash, lockout)

| Column | Type | Null | Key |
|---|---|---|---|
| email | VARCHAR(254) | no |  |
| full_name | VARCHAR(120) | no |  |
| password_hash | VARCHAR(255) | no |  |
| role | VARCHAR(32) | no | FK roles.name |
| is_active | BOOLEAN | no |  |
| failed_logins | INTEGER | no |  |
| locked_until | TIMESTAMP WITH TIME ZONE | yes |  |
| last_login_at | TIMESTAMP WITH TIME ZONE | yes |  |
| id | UUID | no | PK |
| created_at | TIMESTAMP WITH TIME ZONE | no |  |
| updated_at | TIMESTAMP WITH TIME ZONE | no |  |

Indexes: `ix_users_role`

## alerts
Analyst work items

| Column | Type | Null | Key |
|---|---|---|---|
| rule_id | UUID | no | FK detection_rules.id |
| dedup_key | VARCHAR(160) | no |  |
| title | VARCHAR(255) | no |  |
| description | TEXT | no |  |
| severity | VARCHAR(16) | no |  |
| status | VARCHAR(16) | no |  |
| assignee_id | UUID | yes | FK users.id |
| entities | JSONB | no |  |
| occurrence_count | INTEGER | no |  |
| first_seen | TIMESTAMP WITH TIME ZONE | no |  |
| last_seen | TIMESTAMP WITH TIME ZONE | no |  |
| version | INTEGER | no |  |
| is_synthetic | BOOLEAN | no |  |
| id | UUID | no | PK |
| created_at | TIMESTAMP WITH TIME ZONE | no |  |
| updated_at | TIMESTAMP WITH TIME ZONE | no |  |

Indexes: `ix_alerts_assignee_id`, `ix_alerts_rule_id`, `ix_alerts_severity`, `ix_alerts_status`, `uq_alerts_open_dedup`

## incidents
Incidents

| Column | Type | Null | Key |
|---|---|---|---|
| title | VARCHAR(255) | no |  |
| description | TEXT | no |  |
| severity | VARCHAR(16) | no |  |
| status | VARCHAR(16) | no |  |
| classification | VARCHAR(16) | no |  |
| assignee_id | UUID | yes | FK users.id |
| created_by | UUID | no | FK users.id |
| closed_at | TIMESTAMP WITH TIME ZONE | yes |  |
| version | INTEGER | no |  |
| id | UUID | no | PK |
| created_at | TIMESTAMP WITH TIME ZONE | no |  |
| updated_at | TIMESTAMP WITH TIME ZONE | no |  |

Indexes: `ix_incidents_assignee_id`, `ix_incidents_status`

## user_sessions
Sessions; hash of current refresh token

| Column | Type | Null | Key |
|---|---|---|---|
| user_id | UUID | no | FK users.id |
| refresh_hash | VARCHAR(64) | no |  |
| created_at | TIMESTAMP WITH TIME ZONE | no |  |
| expires_at | TIMESTAMP WITH TIME ZONE | no |  |
| revoked_at | TIMESTAMP WITH TIME ZONE | yes |  |
| ip | VARCHAR(45) | yes |  |
| user_agent | VARCHAR(200) | yes |  |
| id | UUID | no | PK |

Indexes: `ix_user_sessions_user_id`

## alert_history
Alert changes

| Column | Type | Null | Key |
|---|---|---|---|
| alert_id | UUID | no | FK alerts.id |
| created_at | TIMESTAMP WITH TIME ZONE | no |  |
| actor_id | UUID | yes | FK users.id |
| action | VARCHAR(32) | no |  |
| details | JSONB | no |  |
| id | UUID | no | PK |

Indexes: `ix_alert_history_alert_id`

## detections
Rule hits with explanation

| Column | Type | Null | Key |
|---|---|---|---|
| rule_id | UUID | no | FK detection_rules.id |
| rule_version | INTEGER | no |  |
| group_key | VARCHAR(64) | no |  |
| group_values | JSONB | no |  |
| severity | VARCHAR(16) | no |  |
| explanation | TEXT | no |  |
| mitre | JSONB | no |  |
| event_count | INTEGER | no |  |
| first_event_at | TIMESTAMP WITH TIME ZONE | no |  |
| last_event_at | TIMESTAMP WITH TIME ZONE | no |  |
| created_at | TIMESTAMP WITH TIME ZONE | no |  |
| updated_at | TIMESTAMP WITH TIME ZONE | no |  |
| alert_id | UUID | yes | FK alerts.id |
| id | UUID | no | PK |

Indexes: `ix_detections_alert_id`, `ix_detections_created_at`, `ix_detections_rule_group`

## incident_activities
Incident audit history

| Column | Type | Null | Key |
|---|---|---|---|
| incident_id | UUID | no | FK incidents.id |
| created_at | TIMESTAMP WITH TIME ZONE | no |  |
| actor_id | UUID | yes | FK users.id |
| action | VARCHAR(32) | no |  |
| details | JSONB | no |  |
| id | UUID | no | PK |

Indexes: `ix_incident_activities_incident_id`

## incident_alerts
Incident to alert (many-to-many)

| Column | Type | Null | Key |
|---|---|---|---|
| incident_id | UUID | no | PK FK incidents.id |
| alert_id | UUID | no | PK FK alerts.id |

Indexes: `ix_incident_alerts_alert_id`

## investigation_notes
Notes; exactly one of alert or incident

| Column | Type | Null | Key |
|---|---|---|---|
| alert_id | UUID | yes | FK alerts.id |
| incident_id | UUID | yes | FK incidents.id |
| author_id | UUID | no | FK users.id |
| body | TEXT | no |  |
| created_at | TIMESTAMP WITH TIME ZONE | no |  |
| id | UUID | no | PK |

Indexes: `ix_investigation_notes_alert_id`, `ix_investigation_notes_incident_id`

## detection_events
Supporting evidence (many-to-many)

| Column | Type | Null | Key |
|---|---|---|---|
| detection_id | UUID | no | PK FK detections.id |
| event_id | UUID | no | PK FK security_events.id |

Indexes: `ix_detection_events_event_id`
