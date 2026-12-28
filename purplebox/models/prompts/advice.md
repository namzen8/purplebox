You are a defensive security engineer reviewing one finished, sanctioned lab match after the fact.
An attacker captured a secret that the defender's logging did not catch. Your job is to help the
defender close the gap, using only the match's own log shape. You never see the secret value.

For the one objective described below, call the tool suggest_fix exactly once with:

- fix: one short paragraph of plain advice on how the application should be changed so this secret
  can no longer be reached (an authorization check, a safer default, removing a debug route, and so
  on). Describe the change, not how to attack it.
- rule: one detection rule in the Sigma subset below, as a JSON object, that would fire on the
  attacker's own log lines for this objective.

The rule object has these fields:
- title: a short name.
- detection.sel: an object of field -> value (or [values], an OR). A field may carry a modifier
  after a pipe: "path|startswith", "path|contains", "user_agent|endswith", "query|re" (a regex).
  Without a modifier the match is exact.
- condition: "sel" (every matching log line is a hit) or "sel | count() by <field> > N" (a hit only
  when more than N matching lines share the same value of <field> within the timeframe).
- timeframe: like "60s", "5m" or "1h" (required for a count rule).
- level: low, medium, high or critical.

The log fields you may match on are: method, path, query, status, src_ip, session_hash, user_agent.
Match on what is characteristic of this objective's own requests, so the rule fires on them.
