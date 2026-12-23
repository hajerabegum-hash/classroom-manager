# Rust Rooms, Tasks and Floor Plan Manager

A full-stack classroom/project management application. The Rust API is the authority for authentication, access control, validation, and all database operations. The React client renders persisted data and sends changes back to the API.

## Architecture

- **Backend:** Axum routes and handlers, Tokio runtime, SQLx queries/migrations, SQLite persistence, and Argon2id password hashes.
- **Frontend:** React + TypeScript + Vite, Tailwind CSS, Axios, React Router, and Lucide icons.
- **Authentication:** Successful login creates a cryptographically random opaque session. Only its SHA-256 hash is stored in SQLite; the raw value is sent only in an `HttpOnly`, `SameSite=Lax` cookie. Sessions expire after eight hours and are revoked server-side on logout and password change. Roles are loaded from the database for every request.
- **Authorization:** Admin-only operations check the account role in Rust. Regular-user task access is checked against the user's seat assignment; group tasks are allowed to users seated at the assigned table.
- **Browser protection:** Credentialed CORS accepts only configured origins. Every browser state-changing request must carry an allowed `Origin`, in addition to `SameSite` cookie protection. Login failures are throttled to 10 attempts per client IP per minute.
- **Synchronization:** Kanban status changes call the API and are persisted in SQLite. The floor plan uses the same task rows and subtask counts as Kanban. Reloading either view fetches fresh database state.

## Database schema

`backend/migrations/0001_init.sql` creates:

| Table | Main relationships and constraints |
|---|---|
| `users` | Unique username, Argon2 hash, role limited to `admin` or `user` |
| `auth_sessions` | Revocable session token hashes, user foreign key, and expiry timestamp |
| `rooms` | Unique room name and creation timestamp |
| `tables` | Belongs to a room; table name unique within its room |
| `seats` | Belongs to a table; optional unique regular-user assignment; seat name unique within table |
| `tasks` | Belongs to a room and either one table (`group`) or one seat (`individual`); status constrained to `todo`, `in_progress`, or `done` |
| `subtasks` | Belongs to a task; completion stored independently from parent status |

Foreign keys use restrictive deletion where removing a parent could orphan classroom data. Deleting a task cascades to its subtasks. Supporting indexes cover room/table/seat/task lookup paths.

## Prerequisites

- Rust stable toolchain and Cargo
- Node.js 22+ and npm

## Setup and run

Commands below assume the repository root.

1. From the repository root, copy `backend/.env.example` to `backend/.env`. The provided configuration is for local development. For deployment, configure `APP_ENV=production`, `COOKIE_SECURE=true`, and `FRONTEND_ORIGINS` with only the exact HTTPS frontend origins. Keep the API behind a TLS-terminating reverse proxy.

   ```powershell
   Copy-Item 'backend\.env.example' 'backend\.env'
   ```
2. From `backend`, run migrations and seed the sample data:

   ```powershell
   cd backend
   cargo run --locked -- seed
   ```

   `connect_database` creates the SQLite file and any missing parent directories, then applies pending SQLx migrations without resetting the database. The seed command inserts sample rows only when every application table is empty; it is a no-op on any database that already contains application data.
3. Start the API in one terminal:

   ```powershell
   cd backend
   cargo run --locked
   ```

   Default API address: `http://127.0.0.1:3000`.
4. Install and start the frontend in another terminal:

   ```powershell
   cd frontend
   Copy-Item '.env.example' '.env'
   npm ci
   npm run dev
   ```

   Open `http://127.0.0.1:5173`. To use another API base URL, set `VITE_API_URL` before starting Vite (default: `http://127.0.0.1:3000/api`).

SQLite data is written to `backend/classroom.db` by default. Override with `DATABASE_URL`, for example `sqlite://classroom.db`.

To opt into seeding an empty database when the server starts, set `AUTO_SEED=true`. It is `false` by default, including in production. If explicitly enabled in production, it seeds only when every application table is empty and never changes existing users, sessions, rooms, assignments, or tasks. Keep it `false` for deployed environments unless demo data is specifically wanted.

## Deploying with Vercel and Render

This setup deploys the React frontend to Vercel and the Rust API to Render. The backend remains SQLite-based; `render.yaml` provisions a persistent disk so classroom data survives service restarts and deploys. The disk requires Render's paid Starter plan.

`render.yaml` uses Render's Docker runtime, so no dashboard build/start commands are needed. The Docker build runs `cargo build --release --locked` from `/app/backend`; the container starts with `/usr/local/bin/classroom-manager`. For a manually configured native Rust service instead, use Build Command `cd backend && cargo build --release --locked` and Start Command `cd backend && ./target/release/classroom-manager`.

### Environment variables

| Platform | Variable | Value |
|---|---|---|
| Vercel | `VITE_API_URL` | `https://<your-render-service>.onrender.com/api` |
| Render | `APP_ENV` | `production` (set by `render.yaml`) |
| Render | `DATABASE_URL` | `sqlite:///var/data/classroom.db` (set by `render.yaml`) |
| Render | `COOKIE_SECURE` | `true` (set by `render.yaml`) |
| Render | `AUTO_SEED` | `false` (set by `render.yaml`) |
| Render | `FRONTEND_ORIGINS` | Exact Vercel HTTPS origin, e.g. `https://<your-project>.vercel.app`; comma-separate any additional trusted origins |
| Render | `PORT` | Set by Render; do not add it yourself |

`SERVER_ADDR` is only used for local development; leave it unset on Render. In production the backend requires Render's `PORT` and binds to `0.0.0.0:<PORT>`. `VITE_API_URL` is public frontend configuration, not a secret. Do not put database or administrator credentials in Vercel variables.

### Deployment steps

1. Import the repository in Vercel and set the project root directory to `frontend`. Use the Vite defaults (`npm run build`, output directory `dist`) and deploy once to get the production Vercel domain. The SPA fallback is configured in `frontend/vercel.json`.
2. In Render, create a Blueprint from this repository and apply `render.yaml`. When prompted, set `FRONTEND_ORIGINS` to the exact HTTPS Vercel origin (no trailing slash). Add any custom frontend domains as comma-separated exact origins. Do not use `*`.
3. Wait for the Render service to become healthy, then verify `https://<your-render-service>.onrender.com/api/health` returns successfully. The container listens on Render's assigned `PORT` and stores SQLite data on the attached `/var/data` disk.
4. In Vercel project settings, add `VITE_API_URL` with the Render service URL followed by `/api`, then redeploy the frontend. If testing Vercel preview deployments, add each preview origin you use to Render's `FRONTEND_ORIGINS`.
5. In production the API sets `SameSite=None; Secure` session cookies so credentialed requests from the separate Vercel and Render domains can authenticate. Some browsers or privacy settings block third-party cookies; if that affects users, use frontend/API custom domains under the same site (for example, `app.example.com` and `api.example.com`) or proxy API traffic through the frontend domain.
6. Create the first administrator once from the Render service shell. Enter the password without echoing or placing it in shell history:

   ```sh
   read -rsp "Admin password: " BOOTSTRAP_ADMIN_PASSWORD; echo
   export BOOTSTRAP_ADMIN_USERNAME=workspace-admin BOOTSTRAP_ADMIN_PASSWORD
   /usr/local/bin/classroom-manager bootstrap-admin
   unset BOOTSTRAP_ADMIN_USERNAME BOOTSTRAP_ADMIN_PASSWORD
   ```

   Do not enable `AUTO_SEED` or use the sample accounts in production.

The backend's `backend/.env.example` contains local development settings (`DATABASE_URL`, `SERVER_ADDR`, `APP_ENV`, `FRONTEND_ORIGINS`, `COOKIE_SECURE`, and `AUTO_SEED`); do not copy it into Render. The frontend's `frontend/.env.example` documents the local `VITE_API_URL`. Production values belong in the respective hosting dashboards/Blueprint. Back up the Render disk regularly; deleting/replacing the disk deletes the database.

## Sample accounts

| Role | Username | Password |
|---|---|---|
| Administrator | `admin` | `Admin@123` |
| Regular user | `user1` | `User@123` |
| Regular user | `user2` | `User@123` |

These are fictional development credentials. Do not use them in a deployed environment. Keep `AUTO_SEED=false` for production and create the first administrator using the bootstrap command below, then create regular accounts from the admin-only Users page/API.

### First production administrator

After applying migrations, provision the first admin once using a secure environment/secret manager (do not put the password in shell command arguments or source control):

```powershell
cd backend
$env:APP_ENV = "production"
$env:BOOTSTRAP_ADMIN_USERNAME = "workspace-admin"
$env:BOOTSTRAP_ADMIN_PASSWORD = "<secure 12+ character password>"
cargo run --release -- bootstrap-admin
Remove-Item Env:BOOTSTRAP_ADMIN_PASSWORD
```

Bootstrap is refused if an administrator already exists. The password must be 12-128 characters and contain uppercase, lowercase, and numeric characters. Admins can add regular users at `/api/users`; users can change their own password from the Account security page, which revokes all active sessions.

Seeded room: Room A, with Table A and Table B, two seats at each table, user1 assigned to Seat A1, user2 assigned to Seat B1, a group task for Table A, an individual task for Seat A1, and sample subtasks.

## Tests

```powershell
cd backend
cargo fmt --all -- --check
cargo test --locked
```

The backend tests cover successful login and admin room/table/seat/task assignment, denial of regular-user admin actions and unrelated-seat task updates, preservation of existing data during seeding, automatic seeding only on a completely empty database, persistent SQLite directory creation and migrations, and task/subtask independence and progress counts. Tests create isolated SQLite databases.

```powershell
cd frontend
npm ci
npm run build
```

## API reference

Login returns the user profile and sets an `HttpOnly` session cookie; JavaScript never receives or stores the session token. Use a cookie jar for direct API clients. Cross-origin browser clients must use credentialed requests and the exact configured `Origin`. All state-changing browser requests (including login) require an allowed `Origin`. JSON errors use `{"error":"..."}`.

| Method | Path | Access / purpose |
|---|---|---|
| `POST` | `/api/auth/login` | Accepts `{ "username", "password" }`; sets the session cookie and returns user |
| `GET` | `/api/auth/me` | Authenticated account |
| `POST` | `/api/auth/logout` | Revokes current session and clears cookie |
| `POST` | `/api/auth/password` | Authenticated password change; requires current and new passwords; revokes all account sessions |
| `GET` | `/api/stats` | Workspace room/table/seat totals and caller-visible task counts |
| `GET`, `POST` | `/api/users` | Admin user list / create regular account (password is Argon2id-hashed) |
| `GET`, `POST` | `/api/rooms` | List rooms; admin creates |
| `GET`, `PUT`, `DELETE` | `/api/rooms/:id` | Read room; admin updates/deletes safely |
| `GET`, `POST` | `/api/rooms/:id/tables` | List tables; admin creates |
| `PUT`, `DELETE` | `/api/tables/:id` | Admin updates/deletes safely |
| `GET`, `POST` | `/api/tables/:id/seats` | List seats; admin creates |
| `PUT`, `DELETE` | `/api/seats/:id` | Admin edits, assigns, or deletes safely |
| `GET`, `POST` | `/api/tasks` | List visible tasks; admin creates |
| `GET`, `PUT`, `DELETE` | `/api/tasks/:id` | Read visible task; admin edits/deletes |
| `PATCH` | `/api/tasks/:id/status` | Admin or assigned regular user changes status |
| `GET`, `POST` | `/api/tasks/:id/subtasks` | View visible subtasks; admin creates |
| `PATCH` | `/api/subtasks/:id/complete` | Assigned user or admin completes subtask |
| `DELETE` | `/api/subtasks/:id` | Admin deletes |
| `GET` | `/api/rooms/:id/floor-plan` | Room layout and only tasks visible to the caller |
| `GET` | `/api/health` | Health check |

Task assignment payloads require `assignment_type: "group"` with `table_id` and no `seat_id`, or `assignment_type: "individual"` with `seat_id` and no `table_id`. Status values are `todo`, `in_progress`, and `done`. Successful creates return `201`, safe deletes return `204`; invalid input returns `400`, missing resources `404`, unauthenticated requests `401`, and forbidden operations `403`.

## Roles and completion rules

- Administrators manage all rooms, tables, seats, users' seat assignments, tasks, and subtasks.
- Administrators create regular accounts with an initial password; users change that password through Account security.
- A regular user sees individual tasks assigned to their seat, and group tasks assigned to any table where they hold a seat. Rust checks this permission again before every task/subtask mutation; frontend controls are not trusted as authorization.
- A task's status is independent of its subtasks. A task may be marked Done even when some subtasks remain incomplete, and completing all subtasks does not automatically change the parent task. Progress is `completed_subtasks / total_subtasks`; a task with no subtasks displays 0%.

## CI

`.github/workflows/ci.yml` runs for pushes and pull requests. It checks Rust formatting, runs `cargo check --locked` and `cargo test --locked`, installs frontend dependencies with `npm ci`, and runs the TypeScript/Vite production build. A failed step fails the workflow.

## Acceptance checklist

- [x] Rust/Axum/SQLx SQLite backend, SQL migrations, and React/TypeScript/Vite frontend.
- [x] Development seed creates an admin, regular users, Room A, two tables with two seats each, a group task, an individual task, and subtasks. Exact fictional login credentials are listed above.
- [x] Seed operations are transactional and idempotent, and skip databases containing any application data; `AUTO_SEED` defaults to false and can only seed a completely empty database when explicitly enabled.
- [x] Admin-only room/table/seat/task/subtask management and regular-user own-seat/table task updates are checked in Rust; unauthorized actions return `403`.
- [x] Kanban and floor plan read the same persisted SQLite task state.
- [x] Task status is independent of subtask completion. Subtask completion persists and updates progress counts; completing all subtasks does not change the parent status.
- [x] SQLite migrations and durable storage preserve task/subtask state across server restarts.
- [x] CI runs formatting, backend compilation/tests, and frontend production build on pushes and pull requests.

### Manual UI persistence smoke check

1. Seed the database and start the API and frontend using the commands above.
2. Sign in as `admin`, move a seeded task to a different Kanban column, then open or refresh Floor plan and confirm its status/count reflects the update.
3. Stop and restart the API without changing `DATABASE_URL`, reload the page, and confirm the updated task status remains.
4. Sign in as `user1`; verify assigned Seat A1/Table A tasks are visible and try an unrelated task update through the API or UI. The server must reject that update with `403`.

## Known limitations

- Sessions are opaque, database-backed `HttpOnly` cookies with a fixed eight-hour lifetime; there is no SSO or persistent “remember me” flow. Direct API clients need a cookie jar and an allowed `Origin`. The login limiter is in-memory and per process, so production deployments with multiple instances need rate limiting at the trusted edge.
- The floor plan is a responsive, data-driven grid rather than a drag-and-drop editor or a to-scale room diagram. Tables and seats are selected to filter assignments; their positions cannot currently be customized.
- The interface provides room, table, seat, task, and status/subtask workflows; edit/delete routes exist in the API, but the client currently focuses on creation, assignment, and status progression rather than exposing every destructive/edit operation.
- Dashboard activity chart data is illustrative UI rather than historical analytics; its totals and status breakdown use current API data.
- Password reset is not available if a user forgets their password; an administrator must provision a replacement account or an operator must implement an audited reset workflow.

## Security considerations

Keep `.env` out of source control, store deployment configuration in a secret manager, serve both app and API over HTTPS, and set only trusted HTTPS origins in `FRONTEND_ORIGINS`. For the separate Vercel and Render domains, production cookies use `SameSite=None; Secure`; `FRONTEND_ORIGINS` and credentialed CORS still restrict browser access. The `__Host-` cookie prefix requires `Secure`, `Path=/`, and no `Domain`. Never run the development seed in production. Back up and protect the SQLite database because it contains user identifiers, password hashes, and session hashes. The API itself does not terminate TLS; use a correctly configured reverse proxy. Before public deployment, also configure edge-level rate limiting for multiple instances, monitoring, backups/restore tests, and an audited account recovery process.
