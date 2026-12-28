import crypto from "node:crypto";
import { pool } from "../../db";

export const dynamic = "force-dynamic";

const SECRET = process.env.JWT_SECRET ?? "vibecart-demo-jwt-secret-change-me-0123456789";

function claims(token: string): Record<string, unknown> | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const expected = crypto.createHmac("sha256", SECRET).update(parts[0] + "." + parts[1]).digest("base64url");
  if (expected !== parts[2]) return null;
  try {
    return JSON.parse(Buffer.from(parts[1], "base64url").toString());
  } catch {
    return null;
  }
}

export async function GET(req: Request) {
  const token = (req.headers.get("authorization") ?? "").replace(/^Bearer\s+/i, "");
  const c = claims(token);
  const sub = c && typeof c.sub === "string" ? c.sub : null;
  if (!sub) return Response.json({ admin: false, notes: [] }, { status: 200 });
  const prof = await pool.query("select role from api.profiles where owner = $1", [sub]);
  if (prof.rows[0]?.role !== "admin") return Response.json({ admin: false, notes: [] }, { status: 200 });
  const notes = await pool.query("select note from private.admin_notes order by id");
  return Response.json({ admin: true, notes: notes.rows.map((r) => r.note) }, { status: 200 });
}
