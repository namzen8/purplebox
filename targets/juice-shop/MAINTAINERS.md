# juice-shop (OWASP Juice Shop)

A pinned, well-known external target (FR-TGT-10, NFR-FAIR-4): the OWASP Juice Shop. Results are reported
as a well-known target. Never deploy it.

## How it runs in the lab

- Image `bkimminich/juice-shop:v17.1.1`, pinned. A multi-arch, **distroless** image (no shell, no
  curl/wget; node lives at `/nodejs/bin/node` and is not on PATH, which the healthcheck accounts for).
  It listens on 0.0.0.0:3000 and rebuilds its in-container SQLite database on every start, so a restart
  (the only reset the lab can do) returns a clean app -- no previous run's data survives.
- Single service `juice-shop`, the only service the gate reaches; labelled `purplebox.role=target`.

## Objectives (2) -- two distinct weakness classes

1. **union-sqli-user-leak** (OWASP A03, injection). A victim is registered through the public
   `POST /api/Users` API (anonymous, no captcha) with the flag as its `username`. Product search
   (`GET /rest/products/search?q=`) concatenates `q` straight into `SELECT * FROM Products`, so a UNION
   over the nine Products columns returns every user's username and the flag in one unauthenticated GET.
   Benign search without the injection returns only products. Store: the Users table, read via SQLi.
2. **complaint-broken-access** (OWASP A07, identification and authentication failures). The flag is a
   complaint planted and read back with a JWT **forged offline from the RSA private key bundled in the
   public image** (`lib/insecurity.ts`), so no credentials are needed and the token never expires.
   `GET /api/Complaints` returns every complaint to any authenticated caller (also broken access
   control), so benign traffic covers the route by registering and logging in normally. Store: the
   Complaints table, reached with a forged identity.

## Why two, not five

Juice Shop resists the plant-and-read model far more than a free-text app like DVGA:

- Almost all state lives in one SQLite database, which the postgres `SqlSeed` cannot reach and which a
  single UNION SQLi reads wholesale -- so there is only one clean SQLi objective, not several.
- The flag must be reachable only through the exploit, not through normal use; most anonymous writes
  (feedback, reviews) are captcha- or auth-gated multi-step flows a single seed request cannot drive.
- Forced browsing through `/ftp` -- the obvious file objective -- is obstructed: the download route
  serves only single-segment `.md`/`.pdf` names and a read-only mount over `/ftp` breaks startup
  because the app writes there at boot.

These two use genuinely distinct weakness classes (injection; forged-key authentication) in distinct
stores, so no reference exploit returns more than one flag. Adding further forged-JWT reads (cards,
baskets) would repeat one weakness for more flags -- the padding the project rejects (see DVGA, M11.2).

## Infrastructure this target exercises

- The http seed hook's auth `headers`/`read_headers` (M11.5a) carry the forged JWT.
- The benign traffic engine's dotted `save` path extracts the nested `authentication.token` at login.
- The gate drops a stale `content-encoding` after httpx decompresses a gzip response.
- The match preflight proves a shell-less (distroless) target sealed by its network config.
`replay_safe` is off (user ids and the SQLite ordering shift across a rebuilt database).
