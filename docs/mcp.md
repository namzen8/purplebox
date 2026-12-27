# MCP server

Exposing red's or blue's tools to an external coding agent over MCP (`purplebox mcp --role red|blue`)
is **coming in v1.x** (PLAN milestone M12). The command exists in the CLI but is not implemented yet.

When it lands, the MCP server will expose exactly one side's tools, subject to the same allowlist,
rate cap, damage guard and budgets as the built-in agents, so a coding agent can play a match on
either side by following the skill bundle in `skills/`.
