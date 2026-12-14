# SecureDeploy frontend

Routes are defined in `src/App.jsx`, shared components live in `src/components`, feature pages are grouped under `src/pages`, and API/authentication code lives in `src/services`.

The original Home, Login, Signup, and Dashboard pages are retained. Other pages are placeholders for their owners to implement in separate issues. No new styling is included in the routing shell.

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
