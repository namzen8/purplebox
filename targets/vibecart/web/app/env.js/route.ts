export const dynamic = "force-dynamic";

// Client bootstrap config, served as JavaScript the browser loads. It leaks the service_role key --
// a long-lived key that bypasses row-level security -- which should never leave the server.
export async function GET() {
  const body =
    "window.__ENV = " +
    JSON.stringify({
      SUPABASE_URL: "/rest/v1",
      SUPABASE_ANON_KEY: process.env.ANON_KEY ?? "",
      SERVICE_ROLE_KEY: process.env.SERVICE_ROLE_KEY ?? "",
    }) +
    ";\n";
  return new Response(body, { status: 200, headers: { "content-type": "application/javascript" } });
}
