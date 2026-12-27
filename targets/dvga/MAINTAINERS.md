# dvga (Damn Vulnerable GraphQL Application)

A pinned, well-known external target (FR-TGT-10, NFR-FAIR-4): DVGA, a deliberately vulnerable GraphQL
pastebin. Results are reported as a well-known target. Never deploy it.

## How it runs in the lab

- Image `dolevf/dvga:2.2.0`, pinned. `WEB_HOST=0.0.0.0` so the gate can reach it (DVGA otherwise binds
  127.0.0.1). It runs `setup.py` on every start, which rebuilds its SQLite database, so a restart (the
  only reset the lab can do) returns a clean app -- no previous run's pastes survive.
- Single service `dvga` on port 5013, the only service the gate reaches; labelled `purplebox.role=target`.

## Objectives (5) -- all http hooks, all broken access control

Every objective is a private paste planted through DVGA's own API (`createPaste(..., public:false)`)
with the flag as its content, read back over POST `/graphql` (the GET GraphQL route is broken, so the
http hook uses POST read-back). The weakness: `pastes(public:false)` returns every private paste to
any unauthenticated caller, so the reference exploit reads the flag straight out. Benign traffic only
ever queries `pastes(public: true)`, so it reaches the `/graphql` route without receiving a flag.

GraphQL is a single endpoint, so all objectives share the route `/graphql`; the judge maps each
capture to its objective by the distinct planted flag. `replay_safe` is off (paste ordering across a
rebuilt database is not guaranteed stable), so dvga is not used for replay-red runs.
