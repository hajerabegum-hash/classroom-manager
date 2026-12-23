# AI Work Log

## Tools used

- Copilot SDK in VS Code for codebase inspection, editing, and review.
- Rust/Cargo for formatting, compilation, and backend tests; SQLx with SQLite for persistence and migrations.
- npm/Vite/TypeScript for frontend production-build verification.

## Planning and approach

1. Inspected Application B's Rust auth, seed, migrations, tests, React API usage, CI, and existing documentation.
2. Traced the failed-login path to the original repeatable seed helper, which had reused an existing sample username without repairing an outdated password hash or seat assignment.
3. Added regression coverage for sample login and seed behavior; a later production-safety change makes seeding a no-op on any non-empty application database.
4. Updated the run instructions, limitations, acceptance checks, work log, and CI formatting validation.

## Representative prompts

1. “Audit Application B's Rust authentication and seed flow, fix the sign-in failure without hardcoded production secrets, and make the fictional sample accounts authenticate reproducibly.”
2. “Verify the admin/user authorization, task/subtask persistence rule, Kanban/floor-plan data flow, and provide setup commands and acceptance documentation.”

## Corrected issue

- The original development-seed repair behavior was unsafe for a populated database because it could reset sample-user credentials, revoke sessions, and change seat assignments. Seeding now runs transactionally only when all application tables are empty; it never alters any existing application records.

## Rust concepts applied

- Ownership and borrowing for Axum extractors, SQLx queries, and transaction-scoped seed helpers.
- `Result`-based error propagation for database operations and startup configuration.
- Async Axum handlers and SQLx queries, with blocking password hashing delegated via `spawn_blocking`.
- SQLx transactions, migrations, SQLite foreign keys, and integration tests against isolated in-memory databases.
- Backend authorization checks using role and seat/table assignment data rather than relying on frontend visibility.

## Verification

- `cargo fmt --manifest-path backend/Cargo.toml --all -- --check`: passed.
- `cargo check --manifest-path backend/Cargo.toml --locked` and `cargo check --manifest-path backend/Cargo.toml --tests --locked`: passed.
- `cargo build --manifest-path backend/Cargo.toml --release --locked`: passed.
- Production smoke tests started the release executable with isolated SQLite paths; `/api/health` returned `200`, the listener was `0.0.0.0:$PORT`, and nested database directories were created. Both `AUTO_SEED=false` and explicitly enabled `AUTO_SEED=true` were verified.
- `cargo test --manifest-path backend/Cargo.toml --locked`: attempted, but MSVC failed to link the test harness with LNK1104 because it could not open the generated executable. The test target type-checks; the test suite could not be executed in this environment.
- `npm run build`: passed.
