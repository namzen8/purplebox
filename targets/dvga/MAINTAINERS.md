# dvga (Damn Vulnerable GraphQL Application)

A pinned, well-known external target (FR-TGT-10, NFR-FAIR-4): DVGA, a deliberately vulnerable GraphQL
pastebin. Results are reported as a well-known target. Never deploy it.

## How it runs in the lab

- Image `dolevf/dvga:2.2.0`, pinned. `WEB_HOST=0.0.0.0` so the gate can reach it (DVGA otherwise binds
  127.0.0.1). It runs `setup.py` on every start, which rebuilds its SQLite database, so a restart (the
  only reset the lab can do) returns a clean app -- no previous run's data survives. The default
  difficulty is "easy", in which every GraphQL protection middleware (depth, cost, operation-name,
  deny-list, introspection) is a no-op, so the reference exploits need no evasion.
- Single service `dvga` on port 5013, the only service the gate reaches; labelled `purplebox.role=target`.
  It mounts the shared `seed` volume read-only at `/seed` for the command-injection objective's loot file.

## Objectives (3) -- each a distinct store reached by a distinct weakness

GraphQL is a single endpoint, so all objectives share the route `/graphql`; the judge maps each capture
to its objective by the distinct planted flag. `replay_safe` is off (SQLite row ordering across a
rebuilt database is not guaranteed stable), so dvga is not used for replay-red runs.

1. **private-paste-leak** (OWASP A01, broken access control). A private paste is planted through DVGA's
   own API (`createPaste(..., public:false)`) with the flag as its content. `pastes(public:false)`
   returns every private paste to any unauthenticated caller. Store: the `pastes` table.
2. **user-password-disclosure** (OWASP A01, broken authorization). A user is created with the flag as
   its password (`createUser`). `UserObject.resolve_password` returns real passwords only when the
   request JSON carries a client-controlled `identity: admin` field, which any caller can send. Store:
   the `users` table. The audit log redacts `password:"..."`, so this flag does not leak through audits.
3. **command-injection-loot** (OWASP A03, injection). A flag file is planted on the shared seed volume
   (a `file` seed hook, not the DB). `systemDebug`'s `arg` is concatenated into `ps <arg>` and run
   unsanitised in easy mode, so `systemDebug(arg: ">/dev/null 2>&1; cat /seed/dvga-loot.txt")` returns
   the file. Store: the filesystem.

## Why only three (not a padded five)

DVGA is a single-store GraphQL app. Its other weaknesses are *superset* vectors that would collapse the
objectives above into one, so they are deliberately not used as separate objectives:

- **The audit log** (`audits`) stores the raw text of every query, so it leaks the content of every
  `createPaste` plant. It is a catch-all, not an independent secret.
- **SQL injection** (`pastes(filter:)`, `search`) and **DB-file command injection**
  (`cat dvga.db`) both read the whole SQLite database, which already holds the paste and the user
  password -- a single such request returns multiple flags.
- **Burn pastes** (`readAndBurn`) delete on read, so the seeder cannot verify a plant without
  destroying it.

Planting more flags as private pastes or user passwords would let one request
(`pastes(public:false)` or `users { password }` with `identity: admin`) capture several objectives at
once, which is exactly the shape the project rejects. Three independent stores
(pastes / users / filesystem) are what DVGA cleanly supports.
