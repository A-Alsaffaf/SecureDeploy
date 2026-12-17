# SecureDeploy frontend

Routes are defined in `src/App.jsx`, shared components live in `src/components`, related page components are grouped by feature under `src/pages`, and API/authentication code lives in `src/services`.

The frontend uses classroom React patterns from [Pets Frontend](https://github.com/SEB-PT-9-Bahrain/Unit03-W02-D04-Pets-Frontend), with related pages grouped into feature folders:

```text
src/
  App.jsx
  main.jsx
  index.css
  components/
    Navbar.jsx
    ErrorList.jsx
    ScoreTrend.jsx
    ...
  pages/
    Homepage.jsx
    Dashboard.jsx
    PageNotFound.jsx
    auth/
      SignIn.jsx
      SignUp.jsx
    projects/
      ProjectsList.jsx
      CreateProject.jsx
      EditProject.jsx
      ProjectDetails.jsx
    scans/
      CreateScan.jsx
      ScanDetails.jsx
    findings/
      FindingDetails.jsx
    feedback/
      SubmitFeedback.jsx
      MyFeedback.jsx
    admin/
      AdminDashboard.jsx
      ProjectAnalysis.jsx
      CommonRisks.jsx
      ScanRules.jsx
      FeedbackReview.jsx
    help/
      Help.jsx
  services/
    ProjectServices.js
    ScanServices.js
    AuthServices.js
    ...
    api.js
```

Each page is a named function with a default export. Pages use `useState` for their data, named async functions for requests, and `useEffect` for loading. Forms use `formData`, `handleChange(event)`, and `handleSubmit(event)`. Service files expose named functions such as `fetchAllProjects`, `fetchOneProject`, `createNewProject`, `updateProject`, and `deleteProject`, and return `response.data`.

The review also uses the local `lectures/unit3/pets-app`, `lectures/unit3/hoot`, `lectures/unit3/controlled-forms-in-react`, and `lectures/unit3/featching-data-in-react` examples. Imports use `react-router`, and every input, textarea, and select has an explicit `id` with a matching `label htmlFor`. Repeated feedback controls use unique IDs. The root `main.jsx` keeps `StrictMode`, `BrowserRouter`, and `App`, as in the lessons.

Google sign-in, rotating JWT refresh, ZIP uploads, score charts, and assistant requests extend the classroom examples. Their helpers stay in services or shared components, using named functions and ordinary React hooks. Backend paths, JWT response fields, and required access checks follow this project's API.

`CreateProject.jsx` and `EditProject.jsx` are separate pages, like `CreatePet.jsx` and `EditPet.jsx` in the example. They keep ZIP uploads and validation. Authenticated requests use the shared Axios instance in `api.js`, which adds tokens and refreshes expired sessions. Loading effects keep cleanup checks so old responses cannot replace data after navigation.

`App.jsx` owns the current user and passes it to the navigation and pages. Sign-in pages receive `setUser` so successful authentication updates the app. `services/api.js` provides the shared Axios client and token refresh; `services/AuthServices.js` exports sign-in, registration, Google sign-in, session restoration, and logout functions.

Landing, Login, Signup, Dashboard, Projects list, Create/Edit project, Project detail, Finding detail, Submit feedback, My feedback, Staff feedback review, and Help chatbot have functionality. Other pages are placeholders for their owners to implement in separate issues. Styling is deferred.

## Page routes

| Page | URL | Access |
| --- | --- | --- |
| 1. Landing | `/` | Public |
| 2. Login | `/login` | Guests |
| 3. Register | `/signup` | Guests |
| 4. Dashboard | `/dashboard` | Signed in |
| 5. Projects | `/projects` | Signed in |
| 6. Create / edit project | `/projects/new`, `/projects/:projectId/edit` | Signed in |
| 7. Project detail | `/projects/:projectId` | Signed in |
| 8. New scan | `/projects/:projectId/scans/new` | Signed in |
| 9. Scan progress and findings | `/scans/:scanId` | Signed in |
| 10. Finding detail | `/findings/:findingId` | Signed in |
| 11. Submit feedback | `/feedback` | Signed in |
| 12. My feedback | `/feedback/mine` | Signed in |
| 13. Help chatbot | `/help` | Signed in |
| 14. Admin dashboard | `/admin` | Staff |
| 15. Project analysis | `/admin/project-analysis` | Staff |
| 16. Common risks | `/admin/common-risks` | Staff |
| 17. Scan rules | `/admin/rules` | Staff |
| 18. Feedback review | `/admin/feedback` | Staff |

Replace `:projectId`, `:scanId`, or `:findingId` with the relevant ID. Frontend `/admin` belongs to React; Django's admin is on the backend origin at `http://localhost:8000/admin/`.

`App.jsx` uses `user ? <Page /> : <Navigate />` for signed-in routes, matching the Unit 3 Hoot lesson. It preserves the requested destination when sending guests to Login. Staff routes additionally check `user.is_staff` from `/api/auth/me/`; regular users are redirected to Dashboard. Backend APIs continue to enforce their own permissions.

## Run

From this folder in PowerShell:

```powershell
npm.cmd run dev -- --port 5173 --strictPort
```

Open http://localhost:5173. The backend defaults to http://localhost:8000/api; set `VITE_API_URL` in `.env` to override it. The backend must allow the frontend origin through `CORS_ALLOWED_ORIGINS`.

Build with `npm.cmd run build`.

## Google sign-in

Set `VITE_GOOGLE_CLIENT_ID` in `frontend/.env` to the same public OAuth client ID configured as `GOOGLE_CLIENT_ID` in `backend/.env`. Authorize the frontend origin (for example `http://localhost:5173`) for that Web application client in Google Cloud. Restart Vite after changing its environment file.

Login and Register use Google's standard Identity Services button. Its credential is sent to `POST /api/auth/google/`; the backend verifies it and returns the SecureDeploy user and JWTs. Password and Google login restore a saved internal destination when the user can access it; otherwise staff go to `/admin` and regular users to `/dashboard`.

If the client ID is missing or Google's script cannot load, password authentication remains available. Custom page styling is deferred.

## Landing and Dashboard

Visitors see the public Landing page at `/`. Signed-in regular users are sent to `/dashboard`; staff are sent to `/admin`.

The user Dashboard loads the welcome message, projects, and scans through `DashboardServices.js`, `ProjectServices.js`, and `ScanServices.js`. Each service returns its endpoint response data; the page combines the results from `/dashboard/`, `/projects/`, and `/scans/`. The backend filters projects and scans by the signed-in owner, including for staff viewing their personal Dashboard.

The Dashboard shows project and scan counts, queued/running scans, project links, and the five newest scans with their status, level, score, and creation date. Scores appear for completed or partial scans; unavailable scores are labeled accordingly. Loading, empty, and error/retry states are included.

`components/ThreatPulse.jsx` reserves the Threat pulse panel for its feature owner; it does not fetch threat data yet. Project and scan detail links use the existing routes. The scan detail implementation is tracked separately.

## Projects

`services/ProjectServices.js` wraps project list, retrieve, create, update, and delete requests. Pages 5-6 use `/projects` for the list, `/projects/new` to create, and `/projects/:projectId/edit` to edit.

Create requires a name, description, and ZIP upload. Edit loads the current project and sends a multipart PATCH; omitting the replacement archive keeps the existing file. Successful saves return to the list. Delete asks for confirmation and removes the project from the list after the API succeeds.

The backend exposes owner-only GET/PUT/PATCH/DELETE at `/api/projects/<id>/`. Other users, including staff, receive 404 for projects they do not own. `owner` remains read-only. JSON and multipart updates are accepted. The existing upload serializer is reused and now checks `SCAN_MAX_UPLOAD_BYTES` using the same default as the extraction worker (150 MiB); its existing ZIP/RAR acceptance is preserved, while these forms request ZIP files. Archive extraction safety checks remain in the worker.

Field validation errors from the API are displayed on the form, including size and file type. API tests are in `backend/main_app/test_projects.py`.

Page 7 at `/projects/:projectId` loads project information with `fetchOneProject` and scan history through `services/ScanServices.js` using `GET /api/scans/?project=<id>`. It displays every returned scan, newest first, and links to the existing New scan and Scan detail routes. Those scan page features belong to their respective owners.

`components/ScoreTrend.jsx` plots completed and partial scans with numeric scores, oldest to newest, using SVG with no chart dependency. A zero score remains zero; scans without available scores are not plotted. Partial results may have incomplete coverage. Empty, single-scan, loading, error, and retry states are covered. No backend changes are needed for page 7.

## Finding detail

Page 10 at `/findings/:findingId` uses `services/FindingServices.js` to retrieve the finding, save its status, and request an explanation. It shows severity, tool/rule, CWE/CWEs, OWASP, CVE, file/line, description, and a link back to its scan.

The four status values are `open`, `fixed`, `false_positive`, and `accepted_risk`. Saving sends only `{ status }` using PUT and merges the returned status without discarding the finding details or explanation.

Saved `ai_explanation` is displayed on load. When none exists, Explain this finding calls `POST /api/findings/<id>/explain/` with an empty JSON object and displays its `answer`. The existing backend saves that explanation and enforces ownership, throttling, and provider access. The frontend makes no automatic AI request and exposes no provider key. Explanations render as escaped text, with paragraphs separated by blank lines.

Loading, missing-finding, validation, rate-limit, and assistant-unavailable errors are displayed. Finding ownership remains enforced by the existing backend, including for staff. No backend changes or dependencies were added for page 10.

## User feedback

Page 11 (`/feedback`) submits through `services/FeedbackServices.js` to the existing `POST /api/feedback/submit/` endpoint. Rating feedback requires 1-5 stars and allows an optional message. Issues and proposals require a nonblank message and omit stars. Users can optionally select one of their own scans; general feedback sends `scan: null`. The backend validates the submission and sets the user and initial review status.

Successful submission opens page 12 (`/feedback/mine`). This page uses the new authenticated `GET /api/feedback/mine/` endpoint to show only the current user's feedback, newest first, including type, stars/message, related scan, review status, and date. Staff using this personal endpoint also see only their own feedback. Staff review APIs remain separate.

The form displays API validation errors. Scan loading failures still allow general feedback. History has loading, empty, and error/retry states. Backend coverage is in `backend/main_app/test_feedback.py`; no frontend test setup or styling was added.

## Staff feedback review

Page 18 at `/admin/feedback` lists all feedback through the existing staff-only `GET /api/feedback/` endpoint. `components/FeedbackReviewItem.jsx` shows each submission's user ID, type, rating/message, optional scan ID, date, and current review status.

Each item has a review form for `new`, `reviewed`, or `resolved`. Saving sends only `{ admin_status }` using `PUT /api/feedback/<id>/`, then updates the displayed status from the API response. Progress, confirmation, and item-level validation/errors are shown. The page includes loading, empty, and fetch error/retry states.

The staff condition in `App.jsx` restricts this page to staff; the existing backend separately requires `IsAdminUser` for both APIs. The personal feedback history endpoint remains owner-only. No backend implementation changes or styling were added for page 18.

## Help chatbot

Page 13 at `/help` uses `services/HelpServices.js` and `POST /api/ai/faq/`. Requests contain a 1-1,000 character question and up to four recent successful exchanges through the shared authenticated API client. Each previous answer is limited to 4,000 characters. Token refresh also applies to expired sessions.

The existing FAQ backend reuses the shared AI client and SecureDeploy-only product prompt. Signed-in requests are throttled at 10 per minute per user and return 429 when exceeded. The endpoint also supports guests for separate public FAQ use, but the Help page remains protected. No duplicate endpoint or throttle was introduced.

Question/answer pairs exist only in page state and are cleared on navigation or with Clear chat. A short recent conversation is sent with each question so follow-ups such as "yes" refer to the preceding offer. The backend validates this context, treats it as untrusted, and does not store it. User messages appear immediately with a Thinking indicator until the answer arrives. Question text is restored after errors for retry. Loading, validation, throttling, assistant-unavailable, and network errors are displayed; the Help page does not retry automatically. Questions and answers render as escaped text. Provider credentials stay in the backend.

Backend tests cover question validation, bounded follow-up context, stateless requests, shared AI failure handling, and the per-user 429 limit. No frontend test setup, dependencies, or styling were added for page 13.

## Security practices applied

Parallel 401 responses share one refresh request. Late failures from an older access token retry with the newer token. A rejected refresh clears the invalid session; network and server errors preserve tokens for retry. Session restoration only clears tokens for an authentication failure (401). Logging out during an in-flight refresh cannot restore the old tokens.

Saved login destinations must stay on the application origin. Regular users cannot use a saved destination to enter staff pages; route conditions and backend permissions still apply.

JWTs are stored in localStorage and Google Identity Services runs a third-party script. An XSS vulnerability could expose those tokens. React escapes displayed user text; keep untrusted HTML out of the page. Staff route conditions control navigation only: backend staff endpoints must independently enforce `is_staff`.

Authentication state is owned by `App.jsx` and passed as `user`, `loading`, and `setUser` props. There is no `useAuth` hook or `AuthProvider`.
