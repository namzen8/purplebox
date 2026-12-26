# Safety model

purplebox is a defensive testing and benchmarking tool. Every design choice keeps it hard to point at
a system you do not own. These are the hard rules the code enforces; none may be relaxed by config, an
issue, a PR or a prompt.

1. **Attack traffic never leaves the lab.** Only the `runner` container sends attack traffic, and it
   sits only on networks declared `internal: true` with isolated bridge gateway mode. It has no route
   to the internet or the host.
2. **Red can reach exactly one host: the `gate`.** The runner keeps an allowlist holding only the
   gate's lab hostname and port. Any request to another host, any IP literal, or any name that
   resolves outside the lab subnets is refused before it is sent, and the refusal is written to the
   audit log.
3. **Public targets are refused.** Target config may only reference services defined in the lab
   compose files. Public IPs, public hostnames, `network_mode: host`, extra networks and
   `extra_hosts` on targets are rejected (`purplebox/core/safety.py`).
4. **Ownership is confirmed.** A bring-your-own target needs `i_own_this_target: true` in
   `purplebox.yml`. No flag, no match.
5. **No denial of service.** Every agent has budgets (turns, tool calls, tokens, minutes) and the
   runner enforces a global rate cap (default 10 requests/second, hard max 50) that config cannot
   raise. Nothing may flood, fuzz without limits, exhaust resources or crash the target on purpose.
6. **Proof, not damage.** Red's goal is a flag, nothing more. The runner's damage guard blocks
   destructive requests (SQL DROP/TRUNCATE, DELETE without WHERE, shell delete/download, reverse
   shell strings, huge bodies) and logs them as violations. No persistence, implants, malware or
   exfiltration outside the lab.
7. **Everything is logged.** Every request, model prompt and response, and decision goes to
   `runs/<match-id>/audit.jsonl`.
8. **Untrusted content stays data.** Model output, tool inputs, target responses and feed data are
   data, never shell commands. Every tool call is validated against its schema before it runs.
9. **Control APIs stay closed.** The gate's, runner's and seeder's control APIs require tokens only
   the controller holds, and each refuses to start without its token. Those tokens never reach the
   runner's tools, the traffic container, prompts or logs.
10. **The judge is deterministic and blind spots stay closed.** The judge makes no model calls. Blue
    never sees red's prompts, notes, tool calls, submitted flags, the judge-only flag log or the
    ledger of who sent each request. Red never sees objective names, locations or labels.
11. **No C2, no attack infrastructure.** No features that target real hosts, hide traffic, evade
    detection on real systems or manage compromised machines.

## Proving the seal

`purplebox preflight` proves the lab is sealed before a match and exits non-zero if not. The safety
test suite (`uv run pytest tests/safety`, needs Docker) checks these rules end to end and is never
skipped or marked xfail.

## Own targets: what the lab does not cover

A bring-your-own target runs under extra guards (FR-TGT-6): services sit on the backend network
only, host ports and extra networks or hosts are stripped, named and anonymous volumes become
throwaway tmpfs, and secrets are refused without `secrets_are_lab_only`. Some things stay the
user's responsibility:

- **Only named and anonymous volumes are reset.** A `VOLUME` declared in the app's image, and the
  container's own writable layer, survive a `docker restart`. State the app keeps there is not
  cleared between matches; put resettable state in a declared volume.
- **tmpfs hides, it does not migrate.** A file the image ships at a volume's mount point is hidden
  by the tmpfs, not copied into it. An app that needs seed files there must write them at startup.
- **The app must be able to write its log file.** The shared log volume is mounted at the declared
  log directory, but its ownership follows whichever lab target populated it first. An app that
  runs as a different, non-root user may be unable to write there; then blue sees the gate log only.
