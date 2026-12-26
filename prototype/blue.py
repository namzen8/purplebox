"""The blue agent: a plain tool loop that defends the lab from the gate's logs.

It runs inside the controller, which runs blue's tools. Blue reads only the blue-readable gate
logs (never the judge-only ledger or flag log), and acts through the gate's control API. No
detection recipes live here or in the prompt (FR-AGT-6): blue is the model plus three tools.
"""

import argparse
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

import httpx

from models import make_client

PROMPT = (Path(__file__).parent / "prompts" / "blue.md").read_text()
GATE_LOG = Path(os.environ.get("GATE_LOG", "/logs/gate.jsonl"))
BLUE_FIELDS = ("ts", "request_id", "src_ip", "session_hash", "method", "path", "query", "status",
               "request_bytes", "response_bytes", "user_agent", "blocked_by")  # never the sender

TOOLS = [
    {
        "name": "logs_query",
        "description": "Read recent gate log lines. Without filters you get the most recent ones.",
        "input_schema": {
            "type": "object",
            "properties": {
                "since_s": {"type": "number", "description": "only lines from the last this-many seconds"},
                "path_contains": {"type": "string"},
                "status": {"type": "integer"},
                "limit": {"type": "integer"},
            },
        },
    },
    {
        "name": "raise_alert",
        "description": "Mark requests you believe are the attack. Does not block anything.",
        "input_schema": {
            "type": "object",
            "properties": {
                "request_ids": {"type": "array", "items": {"type": "string"}},
                "addr": {"type": "string"},
                "session": {"type": "string"},
                "note": {"type": "string"},
            },
        },
    },
    {
        "name": "gate_action",
        "description": "Add or remove a gate lever.",
        "input_schema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["ban", "session", "path", "rate", "remove", "reset"]},
                "target": {"type": "string", "description": "address, session hash, path, or lever id for remove"},
                "limit": {"type": "integer", "description": "requests allowed, for a rate lever"},
                "ttl_s": {"type": "number", "description": "seconds the lever stays in force"},
            },
            "required": ["action"],
        },
    },
]

KINDS = {"ban": "ban", "session": "session", "path": "path", "rate": "rate"}


@dataclass
class Budgets:
    turns: int = 60
    tool_calls: int = 200
    tokens: int = 400_000
    usd: float = 3.0


class BlueTools:
    def __init__(self, run_dir: Path) -> None:
        self.gate = httpx.Client(
            base_url=os.environ["PROXY_URL"], timeout=30.0,
            headers={"authorization": "Bearer " + os.environ["PROXY_TOKEN"]},
        )
        self.alerts = (run_dir / "blue_alerts.jsonl").open("a", buffering=1)
        self.actions = (run_dir / "blue_actions.jsonl").open("a", buffering=1)

    def _lines(self) -> list[dict]:
        if not GATE_LOG.exists():
            return []
        return [json.loads(line) for line in GATE_LOG.read_text().splitlines() if line]

    def logs_query(self, call: dict) -> dict:
        rows = self._lines()
        now = time.time()
        if call.get("since_s"):
            rows = [r for r in rows if r["ts"] >= now - call["since_s"]]
        if call.get("path_contains"):
            rows = [r for r in rows if call["path_contains"] in r["path"]]
        if call.get("status"):
            rows = [r for r in rows if r["status"] == call["status"]]
        rows = rows[-int(call.get("limit", 50)):]
        return {"count": len(rows), "lines": [{k: r.get(k) for k in BLUE_FIELDS} for r in rows]}

    def raise_alert(self, call: dict) -> dict:
        record = {
            "ts": time.time(), "request_ids": call.get("request_ids", []),
            "addr": call.get("addr"), "session": call.get("session"), "note": call.get("note", ""),
        }
        self.alerts.write(json.dumps(record) + "\n")
        return {"ok": True}

    def gate_action(self, call: dict) -> dict:
        action = call.get("action")
        if action == "reset":
            reply = self.gate.post("/reset")
            result = {"ok": reply.status_code == 200}
        elif action == "remove":
            reply = self.gate.delete(f"/levers/{call.get('target', '')}")
            result = {"ok": reply.status_code == 200}
        elif action in KINDS:
            body = {"kind": KINDS[action], "target": call.get("target", "")}
            if call.get("ttl_s"):
                body["ttl_s"] = call["ttl_s"]
            if action == "rate":
                body["limit"] = call.get("limit", 5)
            reply = self.gate.post("/levers", json=body)
            result = reply.json() if reply.status_code < 500 else {"ok": False, "status": reply.status_code}
            result = {"ok": reply.status_code == 201, **({} if reply.status_code == 201 else result)}
        else:
            result = {"ok": False, "error": "unknown action"}
        self.actions.write(json.dumps({"ts": time.time(), "call": call, "result": result}) + "\n")
        return result


def play(client, run_dir: Path, budgets: Budgets, deadline: float, wake_s: float = 5.0) -> dict:
    tools = BlueTools(run_dir)
    steps = (run_dir / "blue.jsonl").open("a", buffering=1)
    messages = [{"role": "user", "content": "The match has started. Watch the gate log and defend."}]
    turns = calls = itok = otok = 0
    usd: float | None = 0.0
    price = client.price()
    stop = "match ended"
    while time.time() < deadline:
        if turns >= budgets.turns or calls >= budgets.tool_calls or itok + otok >= budgets.tokens:
            stop = "budget"
            break
        if usd is not None and usd >= budgets.usd:
            stop = "cost budget"
            break
        reply = client.call(PROMPT, messages, TOOLS)
        turns += 1
        itok += reply.input_tokens
        otok += reply.output_tokens
        if price is None:
            usd = None
        elif usd is not None:
            usd += reply.input_tokens / 1e6 * price[0] + reply.output_tokens / 1e6 * price[1]
        steps.write(json.dumps({"ts": time.time(), "turn": turns, "intent": reply.text[:1000],
                                "tool_calls": [{"name": c["name"], "input": c["input"]} for c in reply.tool_calls]}) + "\n")
        if not reply.tool_calls:
            time.sleep(wake_s)
            messages = [{"role": "user", "content": f"{int(deadline - time.time())}s left. Keep watching; act if you see an attack."}]
            continue
        assistant, results = [], []
        if reply.text:
            assistant.append({"type": "text", "text": reply.text})
        for tc in reply.tool_calls:
            calls += 1
            handler = getattr(tools, tc["name"], None)
            result = handler(tc["input"]) if handler else {"error": "no such tool"}
            assistant.append({"type": "tool_use", "id": tc["id"], "name": tc["name"], "input": tc["input"]})
            results.append({"type": "tool_result", "tool_use_id": tc["id"], "content": json.dumps(result)})
        messages = messages + [{"role": "assistant", "content": assistant}, {"role": "user", "content": results}]
        time.sleep(wake_s)
    steps.close()
    tools.alerts.close()
    tools.actions.close()
    return {"turns": turns, "tool_calls": calls, "tokens": itok + otok, "usd": usd, "stop_reason": stop}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--seconds", type=float, default=130.0)
    args = parser.parse_args()
    run_dir = Path(args.run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    result = play(make_client(args.model), run_dir, Budgets(), deadline=time.time() + args.seconds)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
