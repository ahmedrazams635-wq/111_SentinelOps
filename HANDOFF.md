# SentinelOps: handoff

## Verified identifiers
| Item | Value |
|---|---|
| Project ID (global) | **111** (highest existing: 110 SupplyGuard) |
| Category Project No. | **Cybersecurity 07** (existing: 56-61) |
| Tracker sheet | `Cybersecurity` |
| Folder | `Cybersecurity_projects/111_SentinelOps` |

The project's tracker row is on the `Cybersecurity` sheet; follow `TRACKER_FORMATTING_STANDARD.md` when
updating it. The ZIP backup is `Cybersecurity_projects/111_SentinelOps.zip`. Note: ID 107 (TravelMate) was
not found on any tracker sheet when Phase 1 checked.

## Module status
| Module | Status |
|---|---|
| Auth, sessions, RBAC, audit | Implemented, tested |
| REST ingestion, normalization, enrichment, de-duplication | Implemented, tested |
| Syslog | Parser and HTTP endpoint tested; UDP/TCP listener exercised in a manual live run |
| Celery worker, beat, retry sweep | Live run on real Redis; sweep and failure paths tested |
| Detection engine, 14 rules, ATT&CK | Implemented, tested, including concurrency |
| Alerts, incidents, analytics | Implemented, tested |
| OpenSearch | Implemented; **tested with mocks only, never run against a server** |
| SOC interface (`frontend/`) | Implemented; unit tests and a browser run against the live backend |
| Dockerfile, compose | Written; `compose config` passes; **images never built or run** |

## Design, database, API, rules
`ARCHITECTURE.md` (design and rule format), `DATABASE_DESIGN.md` (17 tables, migration `0001`),
`API_DOCUMENTATION.md` and `docs/openapi.json` (contract). Routes are in `app/api/v1/`.

## Test results and commands
See `PROJECT_REPORT.md` for results and `README.md` for run and test commands.

## Frontend notes
* Setup is in `README.md`, design in `ARCHITECTURE.md`, risks in `SECURITY.md`.
* After a contract change run `python -m scripts.export_openapi`, then `npm run generate:api`.

## Known gaps
* Interface: names of inactive users show as short ids; no bulk alert actions; alerts CSV stops at 2,000 rows;
  updates are polled; only a dark theme; the main bundle is over Vite's 500 kB warning size.
* Compose does not serve the interface; there is no production web server configuration.
* Browser testing used Chrome on Linux only. No Firefox, Safari or screen-reader testing.
* OpenSearch and Docker unverified (above); nothing run on Windows.
* No load testing. Each event runs one query per matching rule.
* A correlation query reads at most 5,000 events per window.
* Rule edits are not applied retroactively.
* Off-hours is one global UTC window.
* The syslog listener buffers in memory (lost on restart) and frames TCP by newline only.
* Synthetic events have fresh timestamps and ids each run, so re-seeding adds another copy.

## Still to verify
1. `docker compose up -d --build`, then the workflow in `README.md`.
2. Full-text search against a real OpenSearch server (only the database fallback ran live).
3. Windows setup.
