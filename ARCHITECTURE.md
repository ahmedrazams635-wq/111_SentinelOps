# Architecture

```
sources --REST/syslog--> API / syslog listener --> validate, sanitize, normalize, de-duplicate
                                                        |
                                                  PostgreSQL (authoritative)
                                                        |  ids
                                                  Redis --> Celery worker --> detection engine --> alerts
                                                        |                \--> OpenSearch (search copy)
                                              beat sweep (every 60 s) recovers anything missed
analysts --> REST API (JWT + RBAC) --> alerts, incidents, analytics, audit
```

## Frontend (`frontend/src`)
| Path | Responsibility |
|---|---|
| `api/` | one Axios client, token custody, query hooks, types generated from `docs/openapi.json` |
| `auth/` | session state, idle limit, cross-tab sign-out, route and permission guards |
| `components/` | layout, tables, filters, dialogs, charts, shared record views |
| `pages/` | one module per screen |
| `lib/` | formatting, URL filters, CSV export, rule-form schema |
| `test/` | Vitest suites with an in-memory API adapter |

* TanStack Query owns server state; filters and page numbers live in the URL. Alerts and the dashboard are
  polled (20 to 30 s) because the API has no push channel.
* Every change refetches cached views; alert and incident changes send `version` and reload on 409.
* The interface shows controls from `permissions` in `/auth/me`. The API remains the only authority.
* Dashboard and analytics are lazy-loaded so triage screens start without the charting library.

## Components
| Path | Responsibility |
|---|---|
| `app/api/v1` | HTTP only: auth, validation, calling services |
| `app/services` | Ingestion, normalization, processing, alerts, incidents, analytics, search, audit |
| `app/detection` | Rule format, condition evaluation, engine, ATT&CK catalog. No FastAPI imports |
| `app/ingestion` | Syslog parser and listener |
| `app/workers` | Thin Celery tasks |
| `app/core`, `app/db`, `app/models`, `app/schemas` | Config, security, errors, persistence, contracts |

## Event lifecycle
1. **Authenticate the source** by API key (syslog: peer IP allow-list).
2. **Sanitize**: bound depth and size, strip control characters, redact secret-looking fields.
3. **Validate** against `EventIn` (unknown top-level fields rejected; extras go in `metadata`).
4. **Normalize** time (UTC), severity, category, outcome, action, identity and host case.
5. **Enrich** from operator-supplied context (identity, host, network zone) and IP scope.
6. **De-duplicate** by unique `(source_id, fingerprint)`: source `event_id`, else content including timestamp.
   Events with neither are all kept, because identical failures cannot be told apart from resends.
7. **Store** as `pending`; invalid items go to `ingestion_failures`.
8. **Queue**. If the broker is down the request still succeeds and the sweep picks the event up.
9. **Process**: one transaction per event, row locked with `SKIP LOCKED`; `processed` or `failed`
   (retried up to `MAX_PROCESSING_ATTEMPTS`, then `POST /events/reprocess`).
10. **Index** into OpenSearch; `indexed_at` stays null until it succeeds.

The preserved "raw" payload is the submitted structure after redaction and control-character removal.

## Detection engine
Rules are data (JSON in `detection_rules`), with whitelisted fields and operators and no code evaluation.

| Type | Fires when |
|---|---|
| `match` | one event satisfies the conditions |
| `threshold` | at least N matching events per group inside the window |
| `distinct` | at least N distinct values of a field per group inside the window |
| `sequence` | N events matching `conditions`, then one matching `then_conditions` |

* The window is searched both sides of the new event, so late or out-of-order arrivals correlate.
* A PostgreSQL advisory lock per (rule, group) stops concurrent workers creating duplicates.
* Matching events extend an open detection within `suppression_seconds`. A separate later burst makes a new
  detection that correlates into the same open alert.
* Once an alert is resolved or marked false positive, its events cannot trigger again.
* `escalate_privileged` raises severity one level for privileged accounts.
* Each detection stores its explanation, rule version, ATT&CK snapshot and supporting events.

### Rule example
```json
{"key": "auth-repeated-failures", "name": "Repeated failed authentication", "severity": "medium",
 "description": "Five or more failed sign-ins for one account from one address.",
 "definition": {"type": "threshold",
   "conditions": [{"field": "category", "op": "eq", "value": "authentication"},
                  {"field": "outcome", "op": "eq", "value": "failure"}],
   "group_by": ["username", "src_ip"], "window_seconds": 300, "threshold": 5,
   "escalate_privileged": true, "explanation": "$count failed sign-ins within $window seconds for $group."},
 "mitre": [{"technique_id": "T1110.001", "rationale": "Repeated failures against one account."}]}
```
Fields: `category action outcome severity username src_ip dst_ip dst_port host resource process
source_type privileged off_hours`. Operators: `eq ne in not_in contains startswith exists`.
Placeholders: `$count $distinct $window $group`. Defaults are in `app/detection/default_rules.json`.

## MITRE ATT&CK
`app/detection/attack_catalog.json` was extracted from MITRE's official STIX data, Enterprise ATT&CK 20.2.
That release revoked several long-used IDs (`T1562.*`, `T1070.001`), so their replacements are used
(`T1685`, `T1685.002`, `T1685.005`, `T1686.001`) and tactic TA0005 is now "Stealth".
Refresh check: `python -m scripts.verify_attack_catalog enterprise-attack.json`.
`access-repeated-denials` is deliberately unmapped: a policy violation is not necessarily a technique.

| Rule | Techniques |
|---|---|
| auth-repeated-failures | T1110.001 |
| auth-multi-account-targeting | T1110.003 |
| auth-success-after-failures | T1110, T1078 |
| auth-many-source-addresses, priv-off-hours-signin | T1078 |
| admin-account-created | T1136 |
| admin-privilege-granted (event must be privileged) | T1098, T1098.003 |
| defense-cloud-logging-disabled | T1685.002 |
| defense-security-tool-disabled | T1685 |
| defense-event-log-cleared | T1685.005 |
| defense-cloud-firewall-opened | T1686.001 |
| network-denied-port-sweep | T1046 |
| cloud-bulk-object-read | T1530 |
| access-repeated-denials | none |

## Design decisions
* PostgreSQL does correlation, so detection works with OpenSearch down or absent.
* Synchronous SQLAlchemy: simpler transactions and locking; FastAPI runs handlers in a thread pool.
* Sessions are checked on every request so logout, disabling and role changes take effect immediately.
* Rules are disabled, never deleted, so detection history stays explainable.
