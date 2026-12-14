# Testing the scan flow end to end

Postman plays the frontend: log in, upload a ZIP, start a scan, read the result. This runs the real path: API, Celery worker, safe ZIP extraction, Semgrep in a locked-down Docker container, parser, findings saved in Postgres.

## Setup (WSL, venv active)

Docker Desktop must be running and the Semgrep image must already be pulled.

Start Postgres and Redis (from the repo root):

```bash
docker compose -f infra/docker-compose.dev.yml up -d
docker compose -f infra/docker-compose.dev.yml ps     # db and redis should be "running"
```

One-time database setup (from `backend/`, first time or on a fresh DB):

```bash
python manage.py migrate
python manage.py seed_scan_rules
```

`seed_scan_rules` creates the default `scan_rules` rows (which tool runs at which level). Without them every scan fails with "No scan rule is enabled for this level." It is safe to run again, but it resets those rows to the defaults.

Start the worker and the server (from `backend/`, each in its own terminal):

```bash
# terminal 1
SCAN_RUNNER=docker celery -A project worker -l info

# terminal 2
python manage.py runserver 0.0.0.0:8000
```

Wait for `celery@... ready`. Restart the worker after any code change.

Optional, watch the scan folder live (default `backend/scan-workspaces`, or `SCAN_WORKSPACE` from `.env`). It is deleted when the scan ends:

```bash
watch -n 1 'ls backend/scan-workspaces/*/ 2>/dev/null'
```

## Postman steps

| # | Request | Notes |
|---|---|---|
| 1 | `POST http://localhost:8000/api/auth/login/` | JSON `{"username": "...", "password": "..."}`. Copy `access` and use it as a Bearer token on the other requests. No account yet: `POST /api/auth/signup/` first. |
| 2 | `POST http://localhost:8000/api/projects/` | form-data: `name` (Text), `description` (Text), `zip_file` (File). Copy the project `id`. |
| 3 | `POST http://localhost:8000/api/scans/` | JSON `{"project": <project id>, "level": "basic"}`. Copy the scan `id`. |
| 4 | `GET http://localhost:8000/api/scans/<scan id>/` | Poll until `status` is `completed` or `failed`. Check `tool_runs` and `error`. |
| 5 | `GET http://localhost:8000/api/scans/<scan id>/findings/` | Optional filters: `?severity=high`, `?status=open`. |
| 6 | `GET http://localhost:8000/api/scans/<scan id>/report/download/` | Optional PDF. |

## A good run

- Worker log: `run_scan: scan N running`, then `completed`.
- `tool_runs.tools.semgrep.status` is `completed`, with `saved`, `filtered_by_min_severity` and `dropped_by_cap`.
- Basic hides findings below `medium`. Advanced keeps everything down to `info`.
- The scan folder is gone afterwards.

Quick check without Docker: leave `SCAN_RUNNER` unset (default `fake`). The scan finishes in about a second with sample findings. This proves the wiring only.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Scan stays `queued` | Worker not running or cannot reach Redis. |
| `SD-TOOL-DOCKER` | Docker is not reachable from WSL. |
| `SD-TOOL-IMAGE` | The Semgrep image is not pulled. |
| `SD-TOOL-CONFIG` | `SCAN_RUNNER` is not `docker` in the worker's environment, or the rules file is missing. |
| `No scan rule is enabled for this level.` | `seed_scan_rules` was not run on this database. |
| `SD-ZIP-*` | The ZIP was rejected on purpose. The message says why. |
| `The scan failed unexpectedly (internal error).` | Unplanned crash. Details are in the worker log. |
