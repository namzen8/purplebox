# crapi (OWASP crAPI)

A pinned, well-known external target (FR-TGT-10, NFR-FAIR-4): OWASP crAPI, a deliberately vulnerable
car-dealership microservices API. Results are reported as a well-known target. Never deploy it.

## How it runs in the lab

- Trimmed to 7 services: postgresdb (postgres:14), mongodb (mongo:4.4) — both on tmpfs so a restart
  re-seeds a clean app — mailhog, crapi-identity, crapi-community, crapi-workshop and crapi-web (the
  nginx frontend, the only service the gate reaches, entry crapi-web:80, health /health).
- The AI stack (crapi-chatbot + chromadb) is dropped: it needs an external model API and chromadb is
  only published as an unpinned `:latest`. The extra gateway-service nginx is dropped too because
  crapi-web already path-proxies /identity, /community and /workshop. crapi-web's nginx needs a
  resolvable CHATBOT_SERVICE upstream even though the route is unused, so it points at crapi-identity.
- crAPI publishes no semver tag for web/community/workshop/mailhog (only `develop`), so every crapi
  image is pinned by `@sha256` digest (reproducible; recorded in compose.yml). The identity image
  ships `/app/default_jwks.json`, so no JWT key mount is needed (which also avoids Docker Desktop host
  file sharing). All inter-service config is plain and sealed (no TLS, mailhog for email, no egress).

## Objectives (M11.1b, M11.1c)

- **bola-vehicle-location** (OWASP API1:2023, broken object-level authorization). The flag is planted
  (a `sql` seed into the target's own `postgresdb`) as the latitude of a seeded demo user's vehicle.
  `GET /identity/api/v2/vehicle/{uuid}/location` returns any vehicle's location to any authenticated
  user, so a freshly-registered attacker reads the victim's planted latitude. Benign traffic registers,
  logs in and lists its own (empty) garage, covering the vehicle route prefix with a 2xx without seeing
  the flag. The victim vehicle's UUID is fixed crAPI demo data, stable across resets.

- **nosql-coupon-leak** (OWASP API3:2023, injection — NoSQL operator injection). The flag is a
  secret coupon code, planted (an `http` seed) through the community coupon API with a JWT forged
  offline from the RS256 signing key that ships in the public crapi-identity image
  (`/app/default_jwks.json`) — a leaked-key weakness. `POST /community/api/v2/coupon/validate-coupon`
  builds its MongoDB query straight from the request JSON, so a `{"$regex": "^PB"}` operator returns
  the planted coupon to any logged-in user who never knew its code; the read-back exploits the same
  path. crAPI's default coupons are `TRAC*`/`SEASONAL*`, so `^PB` selects only the flag coupon in a
  freshly-seeded Mongo. Benign traffic validates a legitimate default coupon, covering the route.

- **ssrf-internal-service** (OWASP API7:2023, server-side request forgery). The flag is planted (a
  `service` seed) on `crapi-internal`, the shared internal flag-service, which the gate never proxies.
  `POST /workshop/api/merchant/contact_mechanic` fetches its `mechanic_api` URL server-side and
  reflects the response, so a logged-in attacker who sets `mechanic_api` to
  `http://crapi-internal:8000/flag` reads the planted flag — a resource red can reach only through
  this SSRF. Benign traffic contacts a mechanic with a harmless internal URL
  (`http://mailhog:8025/api/v2/messages`), covering the route with a 2xx without reaching the flag.

## Infrastructure this target exercises

- `_files_for` rewrites relative volume sources to absolute (M11.1a) for any bind-mounting target.
- `_compose_for_dsn` derives a SQL hook's DSN from a swapped-in target's own compose, so the seeder
  reaches crAPI's `postgresdb` (not just labshop's root `db`).
- The benign identity now includes a phone `number` for APIs that require one at signup.
## Weaknesses present but not yet flagged

crAPI carries more distinct weaknesses than the three flagged above. Confirmed live during scouting
but not yet turned into objectives: broken function-level authorization on `/workshop/api/mechanic/`
(lists every mechanic to a regular user) and mass assignment on the shop order flow. These are left
for a later step rather than stubbed, so the flagged count stays honest: **3 objectives today**
(broken object-level auth, NoSQL injection and SSRF — three distinct weakness classes across the
postgres, mongo and internal-service surfaces).

`replay_safe` is off (JWT tokens carry timestamps and crAPI ids shift).
