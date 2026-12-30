# API documentation

Live: `/docs` (Swagger). Static contract: `docs/openapi.json` (`python -m scripts.export_openapi`).

## Conventions
* Users send `Authorization: Bearer <access token>`; event sources send `X-API-Key`.
* Lists return `{items, total, page, page_size}`; `page`, `page_size` (max 200), `sort` (`-field` descending).
  `/users/assignees`, `/sources/context`, `related`, `timeline`, `history` and analytics return plain arrays.
* Errors: `{"error": {"code", "message", "details", "request_id"}}`. Statuses: 401, 403, 404, 409 (state or
  version conflict), 413, 422, 429 (with `Retry-After`), 503.
* Times are ISO 8601 UTC.

Sort fields: events `event_time received_at`; alerts `last_seen created_at status severity`; detections
`last_event_at created_at`; incidents `created_at updated_at`; rules `key name`; sources `name last_seen_at`;
users `email created_at`.

## Endpoints
| Method | Path | Access | Notes |
|---|---|---|---|
| POST | `/api/v1/auth/login` | public | email, password; returns token pair |
| POST | `/api/v1/auth/refresh` | refresh token | rotates; replaying an old token ends the session |
| POST | `/api/v1/auth/logout` | signed in | revokes the session |
| GET | `/api/v1/auth/me` | signed in | user plus `permissions` |
| POST | `/api/v1/auth/password` | signed in | change password; revokes all sessions |
| GET | `/api/v1/users/assignees` | alerts:read | active users who can be assigned |
| GET | `/api/v1/users` | users:manage |  |
| POST | `/api/v1/users` | users:manage |  |
| PATCH | `/api/v1/users/{user_id}` | users:manage | name, role, active |
| POST | `/api/v1/users/{user_id}/unlock` | users:manage |  |
| GET | `/api/v1/users/{user_id}/sessions` | users:manage |  |
| POST | `/api/v1/users/{user_id}/sessions/revoke` | users:manage |  |
| GET | `/api/v1/sources/context` | sources:read | enrichment entries |
| PUT | `/api/v1/sources/context` | sources:manage | create or replace by kind+key |
| DELETE | `/api/v1/sources/context/{entry_id}` | sources:manage |  |
| GET | `/api/v1/sources` | sources:read | `active` |
| POST | `/api/v1/sources` | sources:manage | returns `api_key` once |
| PATCH | `/api/v1/sources/{source_id}` | sources:manage |  |
| POST | `/api/v1/sources/{source_id}/rotate-key` | sources:manage |  |
| POST | `/api/v1/events` | source key | 202 accepted, 200 duplicate, 422 rejected |
| GET | `/api/v1/events` | events:read | category severity action outcome username host ip source_id start end q |
| POST | `/api/v1/events/batch` | source key | `{events: []}`, per-item results |
| POST | `/api/v1/events/syslog` | source key | `{lines: []}` |
| GET | `/api/v1/events/search` | events:read | OpenSearch; `q` (max page_size 25); 503 if unavailable |
| GET | `/api/v1/events/failures` | events:manage | rejected items |
| POST | `/api/v1/events/reprocess` | events:manage | retry failed events |
| GET | `/api/v1/events/{event_id}` | events:read | `raw` is null without events:raw |
| GET | `/api/v1/detections` | detections:read | rule_id event_id severity technique tactic start end |
| GET | `/api/v1/detections/{detection_id}` | detections:read | up to 500 supporting events |
| GET | `/api/v1/rules/mitre-catalog` | rules:read |  |
| GET | `/api/v1/rules` | rules:read | `enabled` |
| POST | `/api/v1/rules` | rules:manage |  |
| GET | `/api/v1/rules/{rule_id}` | rules:read |  |
| PATCH | `/api/v1/rules/{rule_id}` | rules:manage | edit, enable, disable |
| GET | `/api/v1/alerts` | alerts:read | status severity assignee_id unassigned rule_id technique q start end |
| GET | `/api/v1/alerts/{alert_id}` | alerts:read | detections, notes, history, allowed_statuses |
| GET | `/api/v1/alerts/{alert_id}/events` | alerts:read | paged evidence |
| GET | `/api/v1/alerts/{alert_id}/related` | alerts:read | shared user, address or host |
| PATCH | `/api/v1/alerts/{alert_id}/status` | alerts:manage | status, reason, version |
| PATCH | `/api/v1/alerts/{alert_id}/assignee` | alerts:manage | assignee_id or null, version |
| POST | `/api/v1/alerts/{alert_id}/notes` | alerts:manage | body |
| GET | `/api/v1/incidents` | incidents:read | status severity assignee_id alert_id q |
| POST | `/api/v1/incidents` | incidents:write | title, alert_ids, description, severity |
| GET | `/api/v1/incidents/{incident_id}` | incidents:read |  |
| PATCH | `/api/v1/incidents/{incident_id}` | incidents:write | confirm, resolve, close, reopen need incidents:close |
| POST | `/api/v1/incidents/{incident_id}/alerts` | incidents:write | link alerts |
| POST | `/api/v1/incidents/{incident_id}/notes` | incidents:write |  |
| GET | `/api/v1/incidents/{incident_id}/events` | incidents:read |  |
| GET | `/api/v1/incidents/{incident_id}/timeline` | incidents:read |  |
| GET | `/api/v1/incidents/{incident_id}/history` | incidents:read | audit history |
| GET | `/api/v1/analytics/events-by-category` | analytics:read | start end (default 7 days, max 366) |
| GET | `/api/v1/analytics/alerts-by-severity` | analytics:read | start end (default 7 days, max 366) |
| GET | `/api/v1/analytics/incident-status` | analytics:read | start end (default 7 days, max 366) |
| GET | `/api/v1/analytics/activity` | analytics:read | start end (default 7 days, max 366); interval=hour|day |
| GET | `/api/v1/analytics/detection-trends` | analytics:read | start end (default 7 days, max 366); interval=hour|day |
| GET | `/api/v1/analytics/top-sources` | analytics:read | start end (default 7 days, max 366); limit |
| GET | `/api/v1/analytics/top-rules` | analytics:read | start end (default 7 days, max 366); limit |
| GET | `/api/v1/analytics/mitre-techniques` | analytics:read | start end (default 7 days, max 366) |
| GET | `/api/v1/audit` | audit:read | action actor_id start end |
| GET | `/health/live` | public |  |
| GET | `/health/ready` | public | database, redis, opensearch |

## Added for the SOC interface
Both are optional, read-only filters on existing routes, with unchanged permissions:
* `GET /detections?event_id=`: detections supported by one event.
* `GET /incidents?alert_id=`: incidents that contain one alert.

The frontend client and its token handling are in `frontend/src/api`.

## Roles
| Permission | read_only | soc_analyst | incident_responder | security_admin |
|---|:-:|:-:|:-:|:-:|
| events, sources, rules, detections, alerts, incidents, analytics `:read` | yes | yes | yes | yes |
| events:raw, alerts:manage, incidents:write | | yes | yes | yes |
| incidents:close | | | yes | yes |
| events:manage, sources:manage, rules:manage, users:manage, audit:read | | | | yes |

## State machines
Alerts: `new` -> acknowledged, investigating, resolved, false_positive; `acknowledged` -> investigating,
resolved, false_positive; `investigating` -> resolved, false_positive; `resolved` / `false_positive` ->
investigating. Closing needs a reason.

Incidents: `open` -> investigating, closed; `investigating` -> contained, resolved, closed; `contained` ->
investigating, resolved; `resolved` -> investigating, closed; `closed` -> investigating. Resolving, closing
and changing classification (`suspected`, `confirmed`, `not_an_incident`) need a reason.

## Event input
`category` and `action` are required. Optional: `event_id timestamp outcome severity description user host
src_ip dst_ip dst_port resource process privileged metadata`. Severity is a name or 0-10. Timestamps are ISO
8601 or epoch; without a zone they are taken as UTC; without a value receipt time is used.
