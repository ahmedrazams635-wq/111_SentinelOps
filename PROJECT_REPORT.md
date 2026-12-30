# SentinelOps: Phase 2 report (2026-12-30)

React SOC interface integrated with the Phase 1 API.

## Delivered
Sign-in and session handling; dashboard; event explorer; detection rules and history; alert queue and triage;
incident investigation; ATT&CK explorer; event sources; analytics with CSV export; users, audit log and
profile. Backend changes were limited to two optional filters (`detections?event_id=`, `incidents?alert_id=`).

## Test results (actual)
| Run | Result |
|---|---|
| Pytest, Python 3.13, real PostgreSQL 16 + Redis | 128 passed, 0 failed |
| Ruff | clean |
| Vitest (3 files, API mocked) | 32 passed, 0 failed |
| `tsc -b` and `vite build` | succeeded (one bundle-size warning) |
| `npm audit`, `pip-audit -r requirements.txt` | no known vulnerabilities |
| Browser run against the live stack | 21 of 21 checks passed |

## Live browser run
Production build in headless Chrome against uvicorn, Celery worker and beat, PostgreSQL 16 and Redis with
synthetic data. Covered: sign-in; dashboard; REST ingestion processed by the worker; search, filters and
pagination; detection to alert; assignment, status and note; incident from alert; timeline and evidence;
resolution by a responder; persistence after reload; read-only and analyst restrictions in the UI and as API
403s; rule create, edit and disable; ATT&CK filters; CSV export; audit log; source disable; two-tab refresh,
sign-out and session revocation; a 390 px wide screen. The run script was a throwaway and is not in the project.

## Not verified
* OpenSearch: disabled in the run; search used the database fallback.
* Docker: images could not be downloaded in the build environment, so nothing was built or started.
* Windows, other browsers, screen readers, load testing.
* No independent review: all testing was done by the author of the code.

## Security
See `SECURITY.md`. The main accepted risk is the refresh token in `localStorage`.

---

# Phase 1 report (2026-12-30)

Project 111, Cybersecurity 07. Backend of a SIEM and security orchestration platform.

## Delivered
FastAPI app with 10 route groups (59 `/api/v1` operations plus 2 health checks), 17-table PostgreSQL schema
with an Alembic migration, JWT + four-role RBAC, REST and syslog ingestion, normalization and enrichment,
configurable detection engine with 14 rules mapped to ATT&CK v20.2, alert and incident workflows, analytics,
audit trail, Celery processing, OpenSearch adapter, synthetic data generator, Docker files and documentation.

## Test results (actual)
| Run | Result |
|---|---|
| Pytest, Python 3.13.18, real PostgreSQL 16 + Redis | 126 passed, 0 failed, 0 skipped |
| Pytest, Python 3.12.3, same services | 126 passed, 0 failed, 0 skipped |
| Without `TEST_DATABASE_URL` | 27 passed, 99 skipped |
| Ruff | clean |
| Alembic upgrade, downgrade, upgrade, drift check | succeeded |
| ATT&CK catalog against official STIX data | 15 of 15 techniques current |

## Runtime verification
Run live on Linux: uvicorn, Celery worker and beat, syslog listener, PostgreSQL 16, Redis. Checked sign-in,
synthetic seeding (all 14 rules fired), REST batch processed through the worker, syslog over UDP and TCP,
analytics, and that the admin password did not appear in logs.

## Not verified
* OpenSearch: no server available; the adapter is tested only with mocks.
* Docker: `docker compose config` passes; no image was built and the stack was never started.
* Windows: not run.
* Performance under load: not measured.
* No independent review: all testing was done by the author of the code.

## Security measures and limitations
See `SECURITY.md`. Open items and Phase 2 requirements: `HANDOFF.md`.
