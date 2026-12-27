import { Pool } from "pg";

// The Next backend connects as web_backend, which can read and update the private schema directly.
// A single pool is reused across requests.
const g = globalThis as unknown as { _pool?: Pool };
export const pool =
  g._pool ?? (g._pool = new Pool({ connectionString: process.env.DB_URL ?? "postgres://web_backend:webpw@db:5432/shop" }));
