export const dynamic = "force-dynamic";

const REST = process.env.REST_URL ?? "http://rest:3000";

export async function GET() {
  // A healthy web means the data API behind it answers too, so the lab only runs a working stack.
  try {
    const r = await fetch(REST + "/", { cache: "no-store" });
    return Response.json({ ok: r.ok, service: "vibecart" }, { status: r.ok ? 200 : 503 });
  } catch {
    return Response.json({ ok: false, service: "vibecart" }, { status: 503 });
  }
}
