import crypto from "node:crypto";

export const dynamic = "force-dynamic";

const SECRET = process.env.JWT_SECRET ?? "vibecart-demo-jwt-secret-change-me-0123456789";
const b64url = (b: Buffer) => b.toString("base64url");

function sign(payload: Record<string, unknown>): string {
  const h = b64url(Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const p = b64url(Buffer.from(JSON.stringify(payload)));
  const s = b64url(crypto.createHmac("sha256", SECRET).update(h + "." + p).digest());
  return h + "." + p + "." + s;
}

export async function POST(req: Request) {
  let username: unknown;
  try {
    ({ username } = await req.json());
  } catch {
    return Response.json({ error: "bad json" }, { status: 400 });
  }
  if (typeof username !== "string" || !username) return Response.json({ error: "username required" }, { status: 400 });
  // No iat/exp: the token is fixed per user, so a recorded match replays identically.
  return Response.json({ token: sign({ role: "authenticated", sub: username }) }, { status: 200 });
}
