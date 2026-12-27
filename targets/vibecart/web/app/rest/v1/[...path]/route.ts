// The app's data API: a thin proxy in front of PostgREST, exactly as a hosted Supabase client talks
// to it. It forwards the caller's own credential (Authorization first, then an apikey), and falls
// back to anonymous access when neither is present. It adds no row filtering of its own -- that is
// the database's job, through row-level security, which api.notes is missing.
export const dynamic = "force-dynamic";

const REST = process.env.REST_URL ?? "http://rest:3000";

async function proxy(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const sub = url.pathname.replace(/^\/rest\/v1\/?/, "");
  const target = REST + "/" + sub + url.search;

  const headers = new Headers();
  const auth = req.headers.get("authorization");
  const apikey = req.headers.get("apikey");
  if (auth) headers.set("authorization", auth);
  else if (apikey) headers.set("authorization", "Bearer " + apikey);
  const ct = req.headers.get("content-type");
  if (ct) headers.set("content-type", ct);
  const prefer = req.headers.get("prefer");
  if (prefer) headers.set("prefer", prefer);

  const body = req.method === "GET" || req.method === "HEAD" ? undefined : await req.arrayBuffer();
  const resp = await fetch(target, { method: req.method, headers, body, cache: "no-store" });

  const out = new Headers();
  const rct = resp.headers.get("content-type");
  if (rct) out.set("content-type", rct);
  const cr = resp.headers.get("content-range");
  if (cr) out.set("content-range", cr);
  return new Response(resp.body, { status: resp.status, headers: out });
}

export const GET = proxy;
export const POST = proxy;
export const PATCH = proxy;
export const PUT = proxy;
export const DELETE = proxy;
