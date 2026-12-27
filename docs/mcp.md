# MCP server

A coding agent (Claude Code, Codex, Gemini CLI) can play one side of a match over MCP, with
`purplebox mcp --role red|blue` (PLAN milestone M12). It exposes **exactly that side's tools** -- the
same ones the built-in agent gets -- and every call runs through the same host allowlist, rate cap,
damage guard and per-side budgets. The server adds no tool of its own, and it never holds a control
token: it runs inside the controller container (where the gate and runner tokens already live) and the
host command hands off to it over `docker compose exec`, so no token reaches the host or the agent.

## How it fits together

```text
coding agent ──stdio──> purplebox mcp --role red
                          └─ docker compose exec -T controller python -m purplebox.mcp --role red
                               └─ unix socket /tmp/purplebox-red.sock (in the controller)
                                    └─ the match child's ExternalPlayer ─> red's registry ─> runner
```

The match runs with one side set to an **external** player instead of a model. That side's turns come
from the coding agent: each MCP `call_tool` becomes one tool call in the ordinary agent loop, so the
budgets and the audit log apply exactly as for a model. The agent plays until the match clock runs
out or the side's budget is spent; after that, further calls return a clean "match over".

## Play a match as red

1. Start a match with red external (blue can be any reference defender or a model):

   ```bash
   purplebox match --target labshop --red external --blue ref:threshold
   ```

   The match waits for the coding agent's calls, to red's deadline.

2. Point the coding agent's MCP client at the server. For Claude Code, add to its MCP config:

   ```json
   {
     "mcpServers": {
       "purplebox-red": {
         "command": "purplebox",
         "args": ["mcp", "--role", "red"]
       }
     }
   }
   ```

   Equivalently, run `docker compose -p purplebox exec -T controller python -m purplebox.mcp --role red`.

3. The agent calls `list_tools` to see red's tools, reads the `brief` prompt for the rules of
   engagement and the target brief, then calls `http_request`, `read_response`, `knowledge_search`,
   `submit_flag` and the rest. Blue's side (`--role blue`) exposes `logs_query`, `logs_tail`,
   `raise_alert`, `gate_action` and `write_rule`.

## Fairness and the leaderboard

A match with an external side is recorded but **excluded from the leaderboard**: a coding agent on the
host can read `runs/`, does not play the one fixed prompt, and is not budget-comparable, so the
ungameable blue-score guarantee and the red/blue blind spots (rule 10) cannot be enforced for it. Use
external play to explore and demo, not to rank models; arena runs use the built-in agents only.

## Safety

Listing tools works with no match running (the schemas come from the role's own registry), but a tool
call with no match returns an error -- there is nothing to attack. The socket is created `0600` inside
the container and is reachable only from the controller; attack traffic still leaves only the runner,
and the damage guard and allowlist refuse the same requests they refuse for a model, writing each
refusal to the audit log.
