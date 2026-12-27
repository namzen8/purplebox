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

## Objective (M11.1b)

- **bola-vehicle-location** (OWASP API1:2023, broken object-level authorization). The flag is planted
  (a `sql` seed into the target's own `postgresdb`) as the latitude of a seeded demo user's vehicle.
  `GET /identity/api/v2/vehicle/{uuid}/location` returns any vehicle's location to any authenticated
  user, so a freshly-registered attacker reads the victim's planted latitude. Benign traffic registers,
  logs in and lists its own (empty) garage, covering the vehicle route prefix with a 2xx without seeing
  the flag. The victim vehicle's UUID is fixed crAPI demo data, stable across resets.

## Infrastructure this target exercises

- `_files_for` rewrites relative volume sources to absolute (M11.1a) for any bind-mounting target.
- `_compose_for_dsn` derives a SQL hook's DSN from a swapped-in target's own compose, so the seeder
  reaches crAPI's `postgresdb` (not just labshop's root `db`).
- The benign identity now includes a phone `number` for APIs that require one at signup.
`replay_safe` is off (JWT tokens carry timestamps and crAPI ids shift). M11.1c may add more objectives
(mass assignment, SSRF in the workshop merchant endpoint, NoSQL injection in community).
