# SecureDeploy – Code Security Scanner

## Overview

SecureDeploy is a web application that helps developers check their code for security issues. Users can create an account, sign in, and upload a ZIP file of their code to a project. They can choose a basic or advanced scan and track its progress.

Each scan checks for security issues in the code, vulnerable dependencies, and exposed secrets. Users can review findings by severity, see where an issue was found, and use AI-assisted explanations to understand what to fix. They can update the status of findings and download a PDF report to share the results.

Users can also rate scans, report issues, and suggest improvements. Administrators can review feedback and manage scan rules.

## Screenshots

_Screenshots will be added as the pages are built._

| Page | Screenshot |
| --- | --- |
| Home | _coming soon_ |
| Sign up / Log in | _coming soon_ |
| Dashboard (projects) | _coming soon_ |
| Scan progress | _coming soon_ |
| Findings list and detail | _coming soon_ |
| PDF report | _coming soon_ |
| Admin: feedback and scan rules | _coming soon_ |

## Technologies Used

**Frontend**

- React 19
- React Router 7
- Axios
- Vite 7

**Backend**

- Python / Django 6
- Django REST Framework
- Simple JWT (token authentication, refresh, and logout via blacklist)
- django-cors-headers
- python-dotenv

**Database**

- PostgreSQL (via psycopg2); SQLite is used when `DB_NAME` is left empty

## Run locally

Requirements: Docker Desktop, Python 3.12+, Node 20+.

Choose a setup:
- **Git Bash on Windows**: for frontend, routes, parsers. Scans use sample output (`SCAN_RUNNER=fake`).
- **Ubuntu (WSL)**: needed only to run the real scanners (`SCAN_RUNNER=docker`).

### 1. Start Postgres and Redis (repo root)
```bash
docker compose -f infra/docker-compose.dev.yml up -d
```

### 2. Backend (from `backend/`)
```bash
python -m venv venv            # WSL: python3 -m venv venv-wsl
source venv/Scripts/activate   # WSL: source venv-wsl/bin/activate
pip install -r requirements.txt
cp .env.example .env           # fill in SECRET_KEY
python manage.py migrate
python manage.py seed_scan_rules   # default scan rules; without them every scan fails
python manage.py createsuperuser   # creates an admin (is_staff) account, needed for /admin and the scan rules page
python manage.py runserver
```

After pulling, run `python manage.py seed_scan_rules` again: it updates the existing rows to the current defaults.

The API runs at `http://localhost:8000/api/`.

### 3. Celery worker
| | Git Bash | WSL |
|---|---|---|
| `.env` | `SCAN_RUNNER=fake` | `SCAN_RUNNER=docker`, `SCAN_WORKSPACE=/home/<user>/scan-workspaces` |
| Worker | `celery -A project worker -l info -P solo` (needs `project/celery.py` from #27) | `celery -A project worker -l info` in a second terminal |

### 4. Frontend (from `frontend/`)
```bash
npm install
cp .env.example .env
npm run dev
```

The app runs at `http://localhost:5173`.

Postgres: `localhost:5433`, user `sd`, password `dev`, database `securedeploy`.

Testing a scan end to end with Postman: [docs/testing-the-scan-flow.md](docs/testing-the-scan-flow.md).

### Environment variables (`backend/.env`)

| Variable | Description |
| --- | --- |
| `SECRET_KEY` | Django secret key. Use a unique value outside development. |
| `DEBUG` | `True` for development only. |
| `ALLOWED_HOSTS` | Comma-separated hostnames. |
| `CORS_ALLOWED_ORIGINS` | Frontend origin, e.g. `http://localhost:5173`. |
| `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`, `DB_PORT` | PostgreSQL settings. Leave `DB_NAME` empty to use SQLite. |
| `REDIS_URL` | Redis connection URL, e.g. `redis://localhost:6379/0`. |
| `SCAN_WORKSPACE` | Folder where uploaded code is unpacked for scanning. |
| `SCAN_RUNNER` | `docker` runs the real scanners, `fake` returns sample findings. |
| `TRUFFLEHOG_IMAGE`, `TRIVY_IMAGE`, `CLAMAV_IMAGE` | Scanner images (version tags). A missing image fails the scan with `SD-TOOL-IMAGE`; nothing is pulled at scan time. |
| `TRIVY_CACHE_PATH`, `CLAMAV_DB_PATH` | Preloaded Trivy database and ClamAV signatures (default `backend/tool-data/`). A missing one fails with `SD-TOOL-DATA`. |
| `TRUFFLEHOG_MEMORY_LIMIT`, `TRIVY_MEMORY_LIMIT`, `CLAMAV_MEMORY_LIMIT` | Memory limit per tool container. |

### Tool data setup (once, in WSL, with internet)

The scanners run with no network, so their data is downloaded once by an administrator, never at scan time. Repeat the commands to refresh it.

```bash
cd backend && mkdir -p tool-data/trivy-cache tool-data/clamav-db
docker pull trufflesecurity/trufflehog:3.94.1 && docker pull aquasec/trivy:0.77.0 && docker pull clamav/clamav:1.5.5
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/tool-data/trivy-cache:/cache" \
  aquasec/trivy:0.77.0 --cache-dir /cache image --download-db-only
docker run --rm --user "$(id -u):$(id -g)" --entrypoint freshclam -v "$PWD/tool-data/clamav-db:/clamav-db" \
  clamav/clamav:1.5.5 --datadir=/clamav-db --log=/dev/null
```

Both run as your user, so the files belong to the same user as `TOOL_RUN_USER` (default `1000:1000`).

`ScanRule.config` is not read by the runner: each tool's options are fixed in `tool_runner.py`.

Sandbox options, per-tool limits and the `sandbox_check` command: [docs/scan-sandbox.md](docs/scan-sandbox.md).

### Worker crash check (manual, WSL, `SCAN_RUNNER=docker`)

1. Start a scan, and while it is `running` kill the worker (`Ctrl+C` twice, or `kill -9 <pid>`).
2. Start the worker again. It removes old tool containers at start (log: `removed N old tool containers`).
3. Redis delivers the scan again (within the visibility timeout, 1 hour). It restarts from a clean state and ends `completed`, `partial` or `failed`.
4. Check that nothing is left: `docker ps -a --filter label=securedeploy=tool-run` is empty and `$SCAN_WORKSPACE/<scan id>` does not exist.

### Running the tests

From `backend/`, with Postgres running:

    python manage.py test main_app

The tests need no Docker; one real-Docker Semgrep test only runs when `SCAN_RUNNER=docker`.

## User Stories

- As a user, I want to create an account, sign in, and sign out so I can manage my projects.
- As a user, I want to create a project and upload my code as a ZIP file so I can scan it.
- As a user, I want to view my projects and their previous scans so I can revisit earlier results.
- As a user, I want to choose between a basic and an advanced scan so I can select the level of review I need.
- As a user, I want to track the status of a scan so I know when the results are ready.
- As a user, I want to see each finding's severity, file, and line number when available so I can prioritize fixes and locate the issue.
- As a user, I want an AI-assisted explanation of a finding so I can understand the issue and how to address it.
- As a user, I want to mark findings as open, fixed, false positives, or accepted risks so I can track my review.
- As a user, I want to download a scan report as a PDF so I can share the results.
- As a user, I want to rate a scan, report an issue, or suggest an improvement so I can give feedback.
- As an administrator, I want to review and resolve feedback so I can track which submissions have been addressed.
- As an administrator, I want to manage scan rules so I can control which checks run at each scan level.

## Database Design

### Entity Relationship Diagram

![SecureDeploy ERD](docs/erd.png)

### Tables

| Table | Purpose |
| --- | --- |
| `users` | Accounts. `is_staff` marks administrators. |
| `projects` | A named upload (ZIP file) owned by a user. |
| `scans` | One run of a basic or advanced scan on a project. Stores status, timing, score (0-100), and a `tool_runs` JSON snapshot of the rules used plus progress. |
| `findings` | Individual issues from a scan: tool, rule, severity, CWE, OWASP category, file, line, description, AI explanation, and review status. |
| `reports` | The generated PDF for a scan (one per scan). |
| `feedback` | User ratings, issue reports, and proposals, optionally linked to a scan. Admins track them as new, reviewed, or resolved. |
| `scan_rules` | Admin-managed rules: which tool runs at which level, its config, timeout, and minimum severity. Unique on tool + level. |

### Relationships

| Relationship | Delete behavior |
| --- | --- |
| A user **owns** many projects | cascade |
| A project **has** many scans | cascade |
| A scan **produces** many findings | cascade |
| A scan **has one** report | cascade |
| A user **writes** many feedback entries | cascade |
| A scan is **rated in** many feedback entries (optional) | set null |

`scan_rules` is standalone. Its rules are copied into `scans.tool_runs` when a scan starts, so later rule changes do not alter past scans.

### Enumerations

| Field | Values |
| --- | --- |
| `scans.level`, `scan_rules.level` | `basic`, `advanced` |
| `scans.status` | `queued`, `running`, `completed`, `partial`, `failed` |
| `findings.severity`, `scan_rules.min_severity` | `critical`, `high`, `medium`, `low`, `info` |
| `findings.status` | `open`, `fixed`, `false_positive`, `accepted_risk` |
| `feedback.type` | `rating`, `issue`, `proposal` |
| `feedback.admin_status` | `new`, `reviewed`, `resolved` |

## Routes

All API routes are mounted under `/api/`. Routes marked **Implemented** exist in the code today. The rest are planned.

### Authentication

| Method | Route | Description | Access | Status |
| --- | --- | --- | --- | --- |
| POST | `/api/auth/signup/` | Create an account | Public | Implemented |
| POST | `/api/auth/login/` | Returns `access` and `refresh` tokens | Public | Implemented |
| POST | `/api/auth/google/` | Exchange a verified Google ID token for SecureDeploy JWTs | Public | Implemented |
| POST | `/api/auth/refresh/` | Refresh the access token | Public | Implemented |
| POST | `/api/auth/logout/` | Blacklist the refresh token | User | Implemented |
| GET | `/api/auth/me/` | Current user | User | Implemented |
| GET | `/api/dashboard/` | Dashboard data for the signed-in user | User | Implemented |

### Projects

| Method | Route | Description | Access | Status |
| --- | --- | --- | --- | --- |
| GET | `/api/projects/` | List my projects | User | Implemented |
| POST | `/api/projects/` | Create a project with an archive upload | User | Implemented |
| GET | `/api/projects/:id/` | Retrieve project details | Owner | Implemented |
| PUT/PATCH | `/api/projects/:id/` | Update project fields or replace the archive | Owner | Implemented |
| DELETE | `/api/projects/:id/` | Delete a project | Owner | Implemented |

### Scans

| Method | Route | Description | Access | Status |
| --- | --- | --- | --- | --- |
| POST | `/api/scans/` | Start a `basic` or `advanced` scan (body: `project`, `level`) and queue it | Owner | Implemented |
| GET | `/api/scans/:id/` | Scan status, progress, and score | Owner | Implemented |
| GET | `/api/scans/:id/findings/` | Findings, filterable by severity and status | Owner | Implemented |
| GET | `/api/scan-levels/` | Enabled tools per scan level (`{"basic": [...], "advanced": [...]}`) | User | Implemented |

### Reports

Each scan has at most one report (`reports.scan_id` is unique).

| Method | Route | Description | Access | Status |
| --- | --- | --- | --- | --- |
| POST | `/api/scans/:id/report/` | Generate the PDF report for a finished scan | Owner | Implemented |
| GET | `/api/scans/:id/report/` | Get the report details (`pdf_file`, `generated_at`) | Owner | Implemented |
| GET | `/api/scans/:id/report/download/` | Download the PDF file | Owner | Implemented |
| DELETE | `/api/scans/:id/report/` | Delete the report so it can be regenerated | Owner | Implemented |

### Findings

| Method | Route | Description | Access | Status |
| --- | --- | --- | --- | --- |
| GET | `/api/findings/:id/` | Finding details | Owner | Implemented |
| PUT | `/api/findings/:id/` | Update status (`open`, `fixed`, `false_positive`, `accepted_risk`). Only `status` is writable. | Owner | Implemented |
| POST | `/api/findings/:id/explain/` | Generate or retrieve a saved AI-assisted explanation | Owner | Implemented |

### Feedback

| Method | Route | Description | Access | Status |
| --- | --- | --- | --- | --- |
| POST | `/api/feedback/submit/` | Submit a rating, issue, or proposal | User | Implemented |
| GET | `/api/feedback/mine/` | List my own feedback and review status | User | Implemented |
| GET | `/api/feedback/` | List all feedback | Admin | Implemented |
| PUT | `/api/feedback/:id/` | Set `admin_status`. Only `admin_status` is writable. | Admin | Implemented |

### Admin Analytics

| Method | Route | Description | Access | Status |
| --- | --- | --- | --- | --- |
| GET | `/api/admin/analytics/overview/` | Platform totals, scan statuses, finding severities, average rating, and scans per day | Admin (`is_staff`) | Implemented |
| GET | `/api/admin/analytics/common-risks/` | Top 10 CWEs and OWASP Top 10 (2021) categories, each with its name, finding count and number of projects affected | Admin (`is_staff`) | Implemented |

This endpoint supplies page 14 with one platform-wide response, including records belonging to every user. It returns `401` when signed out and `403` for authenticated non-staff users.

Response fields:

| Field | Value |
| --- | --- |
| `total_users` | All user accounts, including staff |
| `total_projects` | All projects |
| `total_scans` | All scans, across every status and date |
| `scans_by_status` | Counts for `queued`, `running`, `completed`, `partial`, and `failed` |
| `findings_by_severity` | Counts for `critical`, `high`, `medium`, `low`, and `info` |
| `average_feedback_rating` | Average non-null `stars` for feedback with `type="rating"`; `0` when no ratings exist |
| `scans_per_day` | 30 ascending `{ "date": "YYYY-MM-DD", "count": 0 }` entries, including zero-scan days |

The chart covers today and the preceding 29 calendar days in the configured Django time zone (`Asia/Bahrain` by default). It groups scans by `created_at` and excludes timestamps outside that window. Totals and other groups remain all-time. Empty groups return zero. Counts and averages are calculated in the database; Python only fills missing dates from the grouped results. No model migration or frontend change is required for this API issue.

Run the focused tests with `python manage.py test main_app.test_analytics`, and the required backend suite with `python manage.py test main_app` from `backend`.

### Scan Rules

| Method | Route | Description | Access | Status |
| --- | --- | --- | --- | --- |
| GET | `/api/scan-rules/` | List rules | Admin | Implemented |
| POST | `/api/scan-rules/` | Create a rule for a tool and scan level | Admin | Implemented |
| PUT | `/api/scan-rules/:id/` | Enable or disable a rule, change config, timeout, or minimum severity | Admin | Implemented |
| DELETE | `/api/scan-rules/:id/` | Delete a rule | Admin | Implemented |

### Frontend Pages

| Path | Page | Access | Status |
| --- | --- | --- | --- |
| `/` | Home | Public | Implemented |
| `/signup` | Sign up | Guests only | Implemented |
| `/login` | Log in | Guests only | Implemented |
| `/dashboard` | Dashboard | Signed-in users | Implemented |
| `/projects/:id` | Project details, scan history, and score trend | Signed-in users | Implemented |
| `/scans/:id` | Scan progress and findings | Signed-in users | Planned |
| `/feedback` | Submit feedback | Signed-in users | Planned |
| `/admin/feedback` | Review feedback | Admin | Planned |
| `/admin/rules` | Manage scan rules | Admin | Planned |

## Features

**Accounts**

- Sign up, log in, and log out with JWT authentication
- Access tokens refresh automatically; logout blacklists the refresh token
- Protected pages for signed-in users and guest-only pages for sign in and sign up

**Projects**

- Create projects and upload code as a ZIP file
- View all projects and each project's scan history

**Scanning**

- Basic and advanced scan levels (Basic: Semgrep + TruffleHog; Advanced: Semgrep, TruffleHog, Trivy and ClamAV)
- Checks for code issues, vulnerable dependencies, and exposed secrets
- Live scan status: queued, running, completed, partial, or failed
- Security score from 0 to 100
- A snapshot of the rules used is stored with each scan

**Findings**

- Severity levels: critical, high, medium, low, and info
- File and line number when available, plus CWE and OWASP category
- AI-assisted explanation of the issue and how to fix it
- Mark findings as open, fixed, false positive, or accepted risk

**Reports**

- Download a PDF report of any scan

**Feedback**

- Rate a scan, report an issue, or suggest an improvement

**Administration**

- Review feedback and mark it new, reviewed, or resolved
- Enable or disable scan rules and set their config, timeout, and minimum severity for each level

## Security score

Completed and partial scans get a score from 0 to 100; failed scans have none. Each severity takes a penalty that grows with the number of findings and levels off at a cap:

    penalty = cap × (1 − e^(−count / k))
    score   = 100 − sum of penalties, rounded down

| Severity | Cap | k |
| --- | --- | --- |
| Critical | 35 | 3 |
| High | 25 | 5 |
| Medium | 15 | 10 |
| Low | 5 | 20 |
| Info | 0 | – |

The caps add up to 80, so the lowest possible score is 20. Only a scan with no counted findings scores 100. Examples: 2 high + 2 medium → 89; 4 critical, 3 high, 5 medium, 1 low → 56; 32 critical, 76 high, 46 medium, 3 low → 24.

## AI data and limits

Finding explanations send a redacted copy of the finding ID, tool, rule ID,
title, severity, description, file path, line number, CVE, CWE/CWE list, and
OWASP category to Gemini, together with any redacted follow-up question.
Scan summaries send status and complete severity counts plus IDs, titles,
severities, and shortened redacted descriptions for up to 30 findings.
Original finding evidence is preserved in the database and PDF, so parsers
must sanitize sensitive stored evidence. Heuristic redaction can miss unusual
secrets or mask harmless identifiers.

The FAQ sends the user's question with approved product facts. Its limit is
10 requests per minute per authenticated user, falling back to the connecting
IP for guests. The private explainer allows 10 requests per minute per user.
Scans create an initial findings PDF and queue a separate summary task with
90-second soft and 120-second hard limits. The task refreshes the PDF when the
summary is available. See [AI integration](backend/AI_INTEGRATION.md).

## Future Enhancements

- Connect a Git repository (GitHub or GitLab) instead of uploading a ZIP
- Re-scan automatically on every push
- Compare two scans to see new and fixed findings
- Export findings as CSV or SARIF
- Email or Slack notifications when a scan finishes
- Team workspaces with shared projects and roles
- Trend charts of the security score over time
- Suggested code patches for common findings
- Support for more languages and scanning tools

## Credits

- Built as a General Assembly Unit 4 project.
- Authentication scaffold: Django REST Framework with Simple JWT, and a React + Vite frontend.
- Scanning tools and the AI provider are to be listed here once they are chosen.
