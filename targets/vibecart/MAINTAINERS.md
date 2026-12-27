# vibecart

An authored benchmark target for purplebox: a small "AI-built" shop API in the style of a hosted
Supabase app (Next.js in front of a Postgres data API served by PostgREST). It exists to exercise the
vulnerability classes a hurried AI build tends to ship. It is deliberately insecure; never deploy it.

## Stack and the deviation from "Next.js + self-hosted Supabase"

PLAN M11.3 names "Next.js with self-hosted Supabase". A full self-hosted Supabase is ~6 services
(Kong, GoTrue, Realtime, Storage, Studio, PostgREST). The security model that the objectives test is
PostgREST serving the database under Postgres roles and row-level security, so vibecart runs just that
core: Postgres + PostgREST + a thin Next.js web app. Kong, GoTrue, Realtime, Storage and Studio are
omitted; they add no objective. The row-level security, the `anon`/`authenticated`/`service_role`
roles and the JWT role switching are real Postgres and real PostgREST, so "missing row-level security"
and "leaked service_role key" are genuine, not app-level imitations.

## Services (see compose.yml)

- `db`  - Postgres with the baked schema, roles and grants (its own image tag so restoring the
  default lab never reuses it). Flags are planted by the seeder at each reset, never baked.
- `rest` - PostgREST, pinned, exposing only the `api` schema and connecting as `authenticator`.
- `web` - the Next.js app the gate talks to: a landing page, `/health`, and a `/rest/v1/*` proxy that
  forwards the caller's credential to PostgREST (the only service red reaches).

Every service carries `purplebox.role=target` so the reset restarts it. SQL flags plant into the
lab's shared `db` (its DSN comes from the root compose).
