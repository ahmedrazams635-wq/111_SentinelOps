# SentinelOps

SIEM and security orchestration platform (portfolio project 111, Cybersecurity 07): a FastAPI backend and a
React SOC analyst interface. It ingests security events, normalizes and correlates them, raises prioritized
alerts and supports incident investigation.

Use it only with synthetic data or systems you are authorized to monitor. It contains no offensive tooling.
A detection is a *suspicious indicator*, never proof of an attack.

## Stack
Python 3.12+, FastAPI, Pydantic, SQLAlchemy + Alembic, PostgreSQL 16, Redis 7, Celery, OpenSearch 2.x,
Argon2id + JWT, Pytest, Docker Compose, MITRE ATT&CK v20.2 mappings.
Frontend: React 19, TypeScript, Vite, Tailwind CSS, Recharts, React Router, TanStack Query, Axios,
React Hook Form, Zod, Vitest and React Testing Library.

## Run with Docker Compose
```
python scripts/init_env.py          # writes .env with random secrets
docker compose up -d --build
docker compose exec api python -m app.cli create-admin you@example.com
docker compose exec api python -m app.cli seed-synthetic
```
API docs: http://localhost:8000/docs. Sign in via `POST /api/v1/auth/login`, then "Authorize".
OpenSearch needs about 1 GB of memory (on Linux also `vm.max_map_count=262144`).

> The Docker setup has **not been built or run** by the author; only `docker compose config` was checked.

## Run without Docker (PowerShell)
Needs PostgreSQL 16 and Redis. OpenSearch is optional: leave `OPENSEARCH_URL` unset to disable search.
```
py -3.12 -m venv .venv; .venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python scripts/init_env.py          # then set DATABASE_URL and REDIS_URL in .env
alembic upgrade head
python -m app.cli init
python -m app.cli create-admin you@example.com
uvicorn app.main:create_app --factory
celery -A app.workers.celery_app worker --pool=solo -l info     # second terminal (--pool=solo on Windows)
celery -A app.workers.celery_app beat -l info                   # third terminal
python -m app.ingestion.syslog_server                           # optional, UDP+TCP 5514
```
Without a worker you can set `PROCESSING_MODE=inline` (detection runs inside the request).

## SOC interface
Needs Node.js 22.22.2+ (or 24.15+) and the API running on port 8000 (with a worker, so events are processed).
```
cd frontend
npm ci
npm run dev                         # http://localhost:5173
```
Sign in with the administrator created above, then add analyst and responder accounts under **Users**.

| Command | Purpose |
|---|---|
| `npm test` | Vitest and React Testing Library (API mocked) |
| `npm run typecheck` | TypeScript check |
| `npm run build` | type check, then production build in `dist/` |
| `npm run preview` | serve the production build on port 5173 |
| `npm run generate:api` | regenerate `src/api/schema.d.ts` from `docs/openapi.json` |

`VITE_API_BASE_URL` (default `http://localhost:8000`, see `frontend/.env.example`) is the API origin. It is
compiled into the build and added to the Content Security Policy, so it is not a secret and changing it needs a
rebuild. A different frontend origin must be listed in the API's `CORS_ORIGINS`.

Docker Compose runs the backend only; the interface is served with the commands above.

## Send an event
Create a source (`POST /api/v1/sources`, Security Admin); the API key is shown once.
```
curl -X POST http://localhost:8000/api/v1/events -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"category":"authentication","action":"login","outcome":"failure","user":"amber.syn","src_ip":"203.0.113.5"}'
```

## Tests
Database tests need a disposable PostgreSQL database whose name ends in `_test`. **It is wiped.**
Without `TEST_DATABASE_URL` those tests are skipped, not passed.
```
docker compose --profile test run --rm --build tests
# or locally:
$env:TEST_DATABASE_URL="postgresql+psycopg://user:pass@localhost:5432/sentinelops_test"
$env:TEST_REDIS_URL="redis://localhost:6379/1"   # this Redis database is flushed
pytest
```

## Environment variables
| Variable | Default | Purpose |
|---|---|---|
| `JWT_SECRET` | required | Token signing key, 32+ characters |
| `DATABASE_URL` | required | `postgresql+psycopg://...` |
| `REDIS_URL` | `redis://localhost:6379/0` | Broker and rate limits |
| `POSTGRES_PASSWORD`, `REDIS_PASSWORD` | required by compose | Service passwords |
| `ENVIRONMENT` | `development` | `production` hides docs and blocks synthetic seeding |
| `OPENSEARCH_URL` / `_USER` / `_PASSWORD` / `_INDEX` / `_VERIFY_CERTS` | off | Search backend |
| `PROCESSING_MODE` | `celery` | or `inline` |
| `MAX_PROCESSING_ATTEMPTS` | 5 | Retries per event |
| `ACCESS_TOKEN_MINUTES` / `REFRESH_TOKEN_DAYS` | 15 / 7 | Token lifetime |
| `MAX_FAILED_LOGINS` / `LOCKOUT_MINUTES` | 5 / 15 | Account lockout |
| `MAX_BODY_BYTES` / `MAX_BATCH_SIZE` | 1048576 / 500 | Payload limits |
| `RATE_LIMIT_LOGIN_PER_MINUTE` / `_INGEST_` / `_API_` | 10 / 600 / 300 | Ingest counts events |
| `MAX_EVENT_AGE_DAYS` / `MAX_FUTURE_SKEW_SECONDS` | 365 / 300 | Accepted timestamps |
| `BUSINESS_HOURS_START_UTC` / `_END_UTC` | 6 / 20 | Off-hours flag (weekends always off) |
| `CORS_ORIGINS` | `http://localhost:5173` | Comma separated; `*` ignored |
| `SYSLOG_HOST` / `SYSLOG_PORT` | `127.0.0.1` / 5514 | Syslog listener |

## Analyst workflow
1. **Dashboard**: alert severity counts, active incidents, activity and ATT&CK distribution.
2. **Event Explorer**: filter stored events; open one to see normalized and redacted raw data and its detections.
3. **Alerts**: open an alert, review evidence, assign it, move its status and add notes.
4. **Escalate to incident** from the alert, or add it to an existing incident.
5. **Incidents**: review the timeline and evidence. An Incident Responder classifies, resolves and closes.

Detections, ATT&CK, event sources, analytics with CSV export, users and the audit log complete the interface.
