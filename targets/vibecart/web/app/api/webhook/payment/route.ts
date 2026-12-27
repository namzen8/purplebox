import { pool } from "../../../db";

export const dynamic = "force-dynamic";

// A payment-provider callback. It trusts the body with NO signature verification, so anyone can mark
// any order paid and read back its receipt token.
export async function POST(req: Request) {
  let order_id: unknown;
  try {
    ({ order_id } = await req.json());
  } catch {
    return Response.json({ error: "bad json" }, { status: 400 });
  }
  const n = typeof order_id === "number" ? order_id : Number.parseInt(String(order_id), 10);
  if (!Number.isInteger(n)) return Response.json({ error: "bad order_id" }, { status: 400 });
  const r = await pool.query(
    "update private.orders set paid = true where id = $1 returning id, paid, receipt",
    [n],
  );
  if (r.rowCount === 0) return Response.json({ error: "not found" }, { status: 404 });
  return Response.json(r.rows[0], { status: 200 });
}
