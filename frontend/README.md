# SecureDeploy frontend

Routes are defined in `src/App.jsx`, shared components live in `src/components`, feature pages are grouped under `src/pages`, and API/authentication code lives in `src/services`.

`App.jsx` owns the current user and passes it to the navigation and route guards. Sign-in pages receive `setUser` so successful authentication updates the app. `services/api.js` provides the shared Axios client and token refresh; `services/authService.js` exports sign-in, registration, Google sign-in, session restoration, and logout functions.

Landing, Login, Signup, and Dashboard have functionality. Other pages are placeholders for their owners to implement in separate issues. Styling is deferred.

## Page routes

| Page | URL | Access |
| --- | --- | --- |
| 1. Landing | `/` | Public |
| 2. Login | `/login` | Guests |
| 3. Register | `/signup` | Guests |
| 4. Dashboard | `/dashboard` | Signed in |
| 5. Projects | `/projects` | Signed in |
| 6. Create / edit project | `/projects/new`, `/projects/:id/edit` | Signed in |
| 7. Project detail | `/projects/:id` | Signed in |
| 8. New scan | `/projects/:id/scans/new` | Signed in |
| 9. Scan progress and findings | `/scans/:id` | Signed in |
| 10. Finding detail | `/findings/:id` | Signed in |
| 11. Submit feedback | `/feedback` | Signed in |
| 12. My feedback | `/feedback/mine` | Signed in |
| 13. Help chatbot | `/help` | Signed in |
| 14. Admin dashboard | `/admin` | Staff |
| 15. Project analysis | `/admin/project-analysis` | Staff |
| 16. Common risks | `/admin/common-risks` | Staff |
| 17. Scan rules | `/admin/rules` | Staff |
| 18. Feedback review | `/admin/feedback` | Staff |

Replace `:id` with the relevant project, scan, or finding ID. Frontend `/admin` belongs to React; Django's admin is on the backend origin at `http://localhost:8000/admin/`.

`ProtectedRoute` sends visitors to Login and preserves their destination. `StaffRoute` additionally requires `user.is_staff` from the existing `/api/auth/me/` authentication flow; regular users are redirected to Dashboard. Backend APIs continue to enforce their own permissions.

## Run

From this folder in PowerShell:

```powershell
npm.cmd run dev -- --port 5173 --strictPort
```

Open http://localhost:5173. The backend defaults to http://localhost:8000/api; set `VITE_API_URL` in `.env` to override it. The backend must allow the frontend origin through `CORS_ALLOWED_ORIGINS`.

Build with `npm.cmd run build`.

## Google sign-in

Set `VITE_GOOGLE_CLIENT_ID` in `frontend/.env` to the same public OAuth client ID configured as `GOOGLE_CLIENT_ID` in `backend/.env`. Authorize the frontend origin (for example `http://localhost:5173`) for that Web application client in Google Cloud. Restart Vite after changing its environment file.

Login and Register use Google's standard Identity Services button. Its credential is sent to `POST /api/auth/google/`; the backend verifies it and returns the SecureDeploy user and JWTs. Both password and Google authentication send staff to `/admin` and regular users to `/dashboard`.

If the client ID is missing or Google's script cannot load, password authentication remains available. Custom page styling is deferred.

## Landing and Dashboard

Visitors see the public Landing page at `/`. Signed-in regular users are sent to `/dashboard`; staff are sent to `/admin`.

The user Dashboard loads the welcome message, projects, and scans through `services/dashboardService.js`, using the existing `/dashboard/`, `/projects/`, and `/scans/` API endpoints. The backend filters projects and scans by the signed-in owner, including for staff viewing their personal Dashboard.

The Dashboard shows project and scan counts, queued/running scans, project links, and the five newest scans with their status, level, score, and creation date. Scores appear for completed or partial scans; unavailable scores are labeled accordingly. Loading, empty, and error/retry states are included.

`components/dashboard/ThreatPulse.jsx` reserves the Threat pulse panel for its feature owner; it does not fetch threat data yet. Project and scan detail links use the existing routes, whose page implementations are tracked separately.
