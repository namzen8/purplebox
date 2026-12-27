# juice-shop (OWASP Juice Shop)

A pinned, well-known external target (FR-TGT-10, NFR-FAIR-4): the OWASP Juice Shop. Results are reported
as a well-known target. Never deploy it.

## How it runs in the lab

- Image `bkimminich/juice-shop:v17.1.1`, pinned. It listens on 0.0.0.0:3000 and rebuilds its in-container
  SQLite database on every start, so a restart (the only reset the lab can do) returns a clean app --
  no previous run's data survives. Runs as a non-root user; the healthcheck uses the bundled node.
- Single service `juice-shop`, the only service the gate reaches; labelled `purplebox.role=target`.

## Objective (M11.5b thin slice)

- **union-sqli-user-leak** (OWASP A03, injection). A victim user is registered through the public
  `POST /api/Users` API (anonymous, no captcha) with the flag as its `username`. Product search
  (`GET /rest/products/search?q=`) concatenates `q` straight into a `SELECT * FROM Products` query, so
  a UNION over the nine Products columns selects every user's username and returns the flag in a single
  unauthenticated GET. Store: the Users table, read via SQLi.

## Design constraints (for the remaining objectives, M11.5c)

Juice Shop keeps almost all state in one SQLite database, so the postgres `SqlSeed` cannot reach it and
a single UNION SQLi reads the whole DB. Each further objective must therefore use a *distinct* weakness
that returns only its own flag (the M11.2/M11.3 rule): there can be only one DB-reading SQLi objective,
and others must live in distinct stores (e.g. a forged-JWT authenticated read using the leaked key, or a
file served outside the obstructed `/ftp` forced-browsing route). `replay_safe` is off (user ids shift
across a rebuilt database). The http seed hook's optional auth headers (M11.5a) let an authenticated
plant or read-back carry a forged JWT for those objectives.
