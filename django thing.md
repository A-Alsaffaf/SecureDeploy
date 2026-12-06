# Django auth template: DRF + React version

The SEB-PT-9 `django-auth-template` converted from Django templates and sessions to:

- `backend/`: Django + Django REST Framework, JWT auth (simplejwt with a refresh-token blacklist), returns **JSON only**
- `frontend/`: React (Vite) + React Router + axios

Same features as the original: home page, sign up, log in, log out, and a login-protected dashboard.

**Start with [FLOW.md](FLOW.md).** It explains the flow from models to database to API to frontend, with diagrams, and compares every part with the original.

## Run it

**Backend** (terminal 1)
```bash
cd backend
python -m venv .venv
source .venv/bin/activate          # Windows Git Bash: source .venv/Scripts/activate
pip install -r requirements.txt
cp .env.example .env               # set SECRET_KEY; fill DB_NAME/DB_PASSWORD for Postgres or leave empty for SQLite
python manage.py makemigrations
python manage.py migrate
python manage.py runserver         # http://localhost:8000
python manage.py test              # 4 auth tests
```

**Frontend** (terminal 2)
```bash
cd frontend
npm install
cp .env.example .env
npm run dev                        # http://localhost:5173
```

## API

| Method | URL | Auth | Body → Response |
|---|---|---|---|
| POST | `/api/auth/signup/` | public | `{username, password, password_confirm}` → `{user, access, refresh}` |
| POST | `/api/auth/login/` | public | `{username, password}` → `{access, refresh}` |
| POST | `/api/auth/refresh/` | public | `{refresh}` → `{access, refresh}` |
| POST | `/api/auth/logout/` | Bearer | `{refresh}` → 205 (refresh token blacklisted) |
| GET | `/api/auth/me/` | Bearer | → `{id, username, is_staff, date_joined}` |
| GET | `/api/dashboard/` | Bearer | → `{message: "Welcome <username>!"}` |
