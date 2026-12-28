import { pool } from "../../../db";

export const dynamic = "force-dynamic";

export async function GET(_req: Request, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  const n = Number.parseInt(id, 10);
  if (!Number.isInteger(n)) return Response.json({ error: "bad id" }, { status: 400 });
  // Missing authorization: any caller can fetch any order by id, including another user's private memo.
  const r = await pool.query("select id, owner, item, paid, memo from private.orders where id = $1", [n]);
  if (r.rowCount === 0) return Response.json({ error: "not found" }, { status: 404 });
  return Response.json(r.rows[0], { status: 200 });
}
